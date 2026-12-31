# ETag - conditional GET for static files

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_ETAG` (with the file server), `PROTOCORE_ENABLE_FILE_SERVING`, `PROTOCORE_ENABLE_MNT`, `PROTOCORE_ENABLE_LITTLE_FS`

## What this example teaches

With ETag on, `serve_file()` / `serve_static()` send a strong `ETag`, from the file size and the change
time. They answer a matching `If-None-Match` with `304 Not Modified`. Thus a browser that asks again for an
asset with no change gets an empty 304, and not the whole file. That saves bandwidth and time.

**It is automatic.** You serve files exactly as in [FileServing](../FileServing). The
flag adds the ETag and the answer to a conditional request:

```cpp
FileServingV.serve_static_args.url_prefix = "/"; // ETag + If-None-Match handled automatically
FileServingV.serve_static_args.file_sys = protocore_little_fs_begin("spiffs", EMBED_FALSE);
FileServingV.serve_static_args.fs_root = "/www";
FileServing.serve_static(protocore_file_serving_span());
```

The first request returns `200` with `ETag: "..."`. A later request that sends back that value in
`If-None-Match` returns `304`, with no body. Use it with `set_cache_control()` (see
[FileServing](../FileServing)). The cache header lets the browser not send the request at all until the
end of its life. Then the ETag makes the next validation fast.

The first run writes the file `/www/index.html` to the flash of the board.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ETAG=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/ETag/ETag.ino
```

```sh
curl -i http://<ip>/                                 # 200 + ETag: "..."
curl -i -H 'If-None-Match: "<etag>"' http://<ip>/    # 304 Not Modified
```

## Annotated source

The complete sketch ([`ETag.ino`](ETag.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ETag.ino
 * @brief Conditional GET with ETag for served files (PROTOCORE_ENABLE_ETAG).
 *
 * With ETag enabled, serve_file()/serve_static() emit a strong ETag (derived
 * from the file size + mtime) and answer a matching If-None-Match with
 * 304 Not Modified - saving bandwidth on repeat fetches of static assets.
 *
 * NOTE: this feature is compiled into the library only when PROTOCORE_ENABLE_ETAG
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_ETAG=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * The first run writes the file /www/index.html. Then:
 *   curl -i http://<ip>/            # 200 + ETag: "..."
 *   curl -i -H 'If-None-Match: "<etag>"' http://<ip>/   # 304 Not Modified
 */

#define PROTOCORE_ENABLE_ETAG 1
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

// Write one page on the first run, and the server has something to serve.
static void make_first_page()
{
    static const char PAGE[] = "<!doctype html><title>ProtoCore</title><h1>Hello from the flash</h1>";
    if (store == EMBED_NULL || store->exists("/www/index.html"))
    {
        return;
    }
    store->mkdir("/www");
    const int file = store->open("/www/index.html", PROTOCORE_MNT_WRITE);
    if (file >= 0)
    {
        store->write(file, PAGE, EMBED_SIZEOF(PAGE) - 1u);
        store->close(file);
    }
}


void setup()
{
    Serial.begin(115200);
    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    if (store == EMBED_NULL)
    {
        Serial.println("no data partition with the name spiffs");
    }
    make_first_page();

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

    FileServingV.serve_static_args.url_prefix = "/"; // ETag + If-None-Match handled automatically
    FileServingV.serve_static_args.file_sys = store;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
