# FileUpload - stream a POST body straight to a file

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_UPLOAD`, `PROTOCORE_ENABLE_MNT`, `PROTOCORE_ENABLE_LITTLE_FS`, `PROTOCORE_ENABLE_FILE_SERVING`

## What this example teaches

This streams a request body into a file on the flash, in parts of `FILE_CHUNK_SIZE`, through the stream body
hook of the parser. OTA uses the same mechanism. Thus an upload never has to fit in RAM. A GET route
serves the stored file back, to verify the round trip.

**One call wires the upload sink.** `protocore_upload_begin(path, dest)`
registers a POST route, whose body goes to `dest` as it arrives:

```cpp
MntV.args.backend = protocore_little_fs_begin("spiffs", EMBED_FALSE);
Mnt.mount(work);
protocore_upload_begin("/upload", DEST);     // POST body -> file, chunk by chunk
on_http("/file", HTTP_GET, [](embed_u8 id, HttpReq *) {   // read it back
    FileServingV.serve_file_args.slot_id = id;
    FileServingV.serve_file_args.file_sys = store;
    FileServingV.serve_file_args.fs_path = DEST;
    FileServingV.serve_file_args.content_type = "application/octet-stream";
    FileServing.serve_file(protocore_file_serving_span());
});
```

**Two important constraints (from the header):**

- The upload sink shares the stream hook of the parser with OTA. **Turn on only one of the two.**
- Upload makes `RX_BUF_SIZE` go up to the stream minimum of **8192** (a full TCP receive window) by itself.
  A smaller ring holds a large upload in backpressure for a long time. Then the idle time limit removes the
  connection, in the middle of the transfer. That ring is real DRAM for each connection. The board profile sizes
  `MAX_CONNS` so that `8192 * MAX_CONNS` fits: 2 on the classic ESP32, more on a
  board with PSRAM or a large SRAM.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 -DPROTOCORE_ENABLE_UPLOAD=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/FileUpload/FileUpload.ino
```

```sh
curl --data-binary @somefile.bin http://<ip>/upload   # 200 OK <n> bytes
curl http://<ip>/file > roundtrip.bin                 # read it back
```

## Annotated source

The complete sketch ([`FileUpload.ino`](FileUpload.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file FileUpload.ino
 * @brief Streaming file upload: POST a body straight into a file on the flash.
 *
 * The request body is streamed into a file in FILE_CHUNK_SIZE pieces via the
 * parser's streaming-body hook (the same mechanism OTA uses). Thus an upload never
 * has to fit in RAM. A GET route serves the stored file back so you can verify.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl --data-binary @somefile.bin http://<ip>/upload     # 200 OK <n> bytes
 *   curl http://<ip>/file > roundtrip.bin                   # read it back
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 -DPROTOCORE_ENABLE_UPLOAD=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.) The upload
 * sink shares the parser streaming hook with OTA - enable one or the other, not both.
 *
 * Enabling upload raises RX_BUF_SIZE to the streaming floor of 8192 (a full TCP
 * receive window) automatically - a smaller ring stalls a large upload into the
 * idle-timeout reset. That ring is real DRAM for each connection, and the board
 * profile sizes MAX_CONNS so the rings fit: 2 on the classic ESP32.
 */

#define PROTOCORE_ENABLE_UPLOAD 1
#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_LITTLE_FS 1
#define PROTOCORE_ENABLE_FILE_SERVING 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/upload_service/upload_service.h"
#include "server/storage/little_fs/little_fs.h"
#include "server/storage/mnt/mnt.h"            // Mnt.mount
#include "network_drivers/application/file_serving/file_serving.h"

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The files are on the data partition with the name "spiffs", which each partition table of the Arduino core has.
static const protocore_mnt_backend *store = EMBED_NULL;

static const char *DEST = "/uploaded.bin";


void setup()
{
    Serial.begin(115200);

    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    if (store == EMBED_NULL)
    {
        Serial.println("no data partition with the name spiffs");
    }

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

    // The upload service writes to the store that the mount names.
    MntV.args.backend = store;
    Mnt.mount(mnt_work);

    // POST /upload -> stream the body into DEST on the mounted store.
    UploadService.begin(protocore_upload_service_span(), "/upload", DEST);

    // GET /file -> serve the stored file back.
    on_http("/file", HTTP_GET, [](embed_u8 id, HttpReq *) {
        FileServingV.serve_file_args.slot_id = id;
        FileServingV.serve_file_args.file_sys = store;
        FileServingV.serve_file_args.fs_path = DEST;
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
        Serial.println("Upload server on :80 (curl --data-binary @file http://<ip>/upload)");
    }
}

void loop()
{
    handle();
}
```
