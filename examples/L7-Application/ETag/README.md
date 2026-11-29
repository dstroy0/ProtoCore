# ETag - conditional GET for static files

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_ETAG` (with the file server), `PROTOCORE_ENABLE_FILE_SERVING`, `PROTOCORE_ENABLE_MNT`

## What this example teaches

With ETag on, `serve_file()` / `serve_static()` send a strong `ETag`, from the file size and the change
time. They answer a matching `If-None-Match` with `304 Not Modified`. Thus a browser that asks again for an
asset with no change gets an empty 304, and not the whole file. That saves bandwidth and time.

**It is automatic.** You serve files exactly as in [FileServing](../FileServing). The
flag adds the ETag and the answer to a conditional request:

```cpp
FileServingV.serve_static_args.url_prefix = "/"; // ETag + If-None-Match handled automatically
FileServingV.serve_static_args.file_sys = protocore_mnt_fs(&LittleFS);
FileServingV.serve_static_args.fs_root = "/www";
FileServing.serve_static(protocore_file_serving_span());
```

The first request returns `200` with `ETag: "..."`. A later request that sends back that value in
`If-None-Match` returns `304`, with no body. Use it with `set_cache_control()` (see
[FileServing](../FileServing)). The cache header lets the browser not send the request at all until the
end of its life. Then the ETag makes the next validation fast.

Put a file at `data/www/index.html` and upload the LittleFS image before running.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ETAG=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1" \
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
// SPDX-License-Identifier: AGPL-3.0-or-later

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
 *     build_flags = -DPROTOCORE_ENABLE_ETAG=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Put a file at `data/www/index.html`, upload the LittleFS image, then:
 *   curl -i http://<ip>/            # 200 + ETag: "..."
 *   curl -i -H 'If-None-Match: "<etag>"' http://<ip>/   # 304 Not Modified
 */

#define PROTOCORE_ENABLE_ETAG 1
#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_MNT 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/file_serving/file_serving.h"
#include "test/core_setup/hal/esp/esp_mnt_fs.h"
#include <LittleFS.h>

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


void setup()
{
    Serial.begin(115200);
    if (!LittleFS.begin(true))
    {
        Serial.println("LittleFS mount failed (upload a filesystem image)");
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    FileServingV.serve_static_args.url_prefix = "/"; // ETag + If-None-Match handled automatically
    FileServingV.serve_static_args.file_sys = protocore_mnt_fs(&LittleFS);
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
