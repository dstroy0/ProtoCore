# Range - HTTP Range / 206 Partial Content

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_RANGE`, `PROTOCORE_ENABLE_FILE_SERVING`, `PROTOCORE_ENABLE_MNT`, `PROTOCORE_ENABLE_LITTLE_FS`

## What this example teaches

With Range on, the paths of the file server obey a `Range: bytes=...` request header with one range. The
server sends `206 Partial Content` with a `Content-Range`, moves to the position in the file, and streams
only the requested bytes. It also sends `Accept-Ranges: bytes` on each full response, and answers a range
that it cannot satisfy with `416 Range Not Satisfiable`.

That lets a download continue after a stop, and lets a media player move in an audio or video file. The
browser asks for byte ranges as the user moves the position.

**Automatic in `serve_file()`.** You serve a file as usual, and the flag adds the
Range support:

```cpp
on_http("/data.bin", HTTP_GET, [](embed_u8 id, HttpReq *) {
    FileServingV.serve_file_args.slot_id = id; // serve_file obeys Range
    FileServingV.serve_file_args.file_sys = store;
    FileServingV.serve_file_args.fs_path = "/data.bin";
    FileServingV.serve_file_args.content_type = "application/octet-stream";
    FileServing.serve_file(protocore_file_serving_span());
});
```

At boot, the sketch writes a known 1 KiB file (the pattern 0..255, again and again). Thus it is easy to
verify the range math with `curl -r`. Both the `bytes=0-9` form (the first ten) and the `bytes=-16` form
(the last 16) work. A range out of bounds returns `416`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 -DPROTOCORE_ENABLE_RANGE=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Range/Range.ino
```

```sh
curl -s -D - -o /dev/null http://<ip>/data.bin    # 200, Accept-Ranges: bytes
curl -s -r 0-9  http://<ip>/data.bin | xxd | head # 206, first 10 bytes
curl -s -r -16  http://<ip>/data.bin              # 206, last 16 bytes
curl -s -D - -r 999999- http://<ip>/data.bin      # 416 Range Not Satisfiable
```

## Annotated source

The complete sketch ([`Range.ino`](Range.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Range.ino
 * @brief HTTP Range requests / 206 Partial Content (RFC 7233) for served files.
 *
 * With PROTOCORE_ENABLE_RANGE the file-serving paths (serve_file / serve_static)
 * honor a single-range `Range: bytes=...` request header: the server replies
 * `206 Partial Content` with a `Content-Range` header and streams only the
 * requested bytes (seeking the file), advertises `Accept-Ranges: bytes` on full
 * responses, and answers an unsatisfiable range with `416 Range Not Satisfiable`.
 * With it, a download can continue after a stop, and a player can move in audio
 * and video. The browser asks for byte ranges as the user moves the position.
 *
 * This sketch creates a known file on the flash at boot, then serves it. Flash,
 * open Serial @ 115200 for the IP, then:
 *   curl -s -D - -o /dev/null http://<ip>/data.bin           # 200, Accept-Ranges: bytes
 *   curl -s -r 0-9    http://<ip>/data.bin | xxd | head      # 206, first 10 bytes
 *   curl -s -r -16    http://<ip>/data.bin                   # 206, last 16 bytes
 *   curl -s -D - -r 999999-  http://<ip>/data.bin            # 416 Range Not Satisfiable
 *
 * NOTE: optional features are gated by a compile flag the *library* sources must
 * also see. The `#define` below documents intent, but for PlatformIO enable it
 * for the whole build, e.g. in platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 -DPROTOCORE_ENABLE_RANGE=1 -DPROTOCORE_ENABLE_FILE_SERVING=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.) A define in the
 * sketch alone does not reach the separately compiled library .cpp.
 */

#define PROTOCORE_ENABLE_RANGE 1
#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_LITTLE_FS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/file_serving/file_serving.h"
#include "server/storage/little_fs/little_fs.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The files are on the data partition with the name "spiffs", which each partition table of the Arduino core has.
static const protocore_mnt_backend *store = EMBED_NULL;


// Create a known 1 KiB file (repeating 0..255 pattern) so range math is easy to verify.
static void make_demo_file()
{
    if (store == EMBED_NULL || store->exists("/data.bin"))
    {
        return;
    }
    const int file = store->open("/data.bin", PROTOCORE_MNT_WRITE);
    if (file < 0)
    {
        return;
    }
    embed_u8 buf[256];
    for (int i = 0; i < 256; i++)
    {
        buf[i] = (embed_u8)i;
    }
    for (int k = 0; k < 4; k++) // 4 * 256 = 1024 bytes
    {
        store->write(file, buf, EMBED_SIZEOF(buf));
    }
    store->close(file);
}

void setup()
{
    Serial.begin(115200);

    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    if (store == EMBED_NULL)
    {
        Serial.println("no data partition with the name spiffs");
    }
    make_demo_file();

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // FileServing.serve_file honors Range automatically when PROTOCORE_ENABLE_RANGE is set.
    on_http("/data.bin", HTTP_GET, [](embed_u8 id, HttpReq *) {
        FileServingV.serve_file_args.slot_id = id;
        FileServingV.serve_file_args.file_sys = store;
        FileServingV.serve_file_args.fs_path = "/data.bin";
        FileServingV.serve_file_args.content_type = "application/octet-stream";
        FileServing.serve_file(protocore_file_serving_span());
    });

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
    else
    {
        Serial.println("Range-capable file server on :80 (try: curl -r 0-9 http://<ip>/data.bin)");
    }
}

void loop()
{
    handle();
}
```
