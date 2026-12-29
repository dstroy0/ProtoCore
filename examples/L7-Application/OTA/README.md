# OTA - authenticated over-the-air firmware update

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_OTA`

## What this example teaches

This registers a `POST /update` endpoint that streams. The parser gives a firmware image with valid HTTP
Basic credentials directly to the ESP32 `Update` API, through its stream body hook. Thus the image never
has to fit in RAM. Then the device starts again with the new firmware.

**One call wires authenticated streaming OTA:**

```cpp
OtaServiceV.args.path = "/update";
OtaServiceV.args.user = "admin";
OtaServiceV.args.pass = "s3cret";
OtaService.begin(ota_service_work);
```

The body goes into flash part by part as it arrives. The server accepts only requests with the configured
Basic credentials. One request writes the image at a time, and another update that starts then gets a `503`. With an
empty credential, or one that is too long, there is no route, and `OtaServiceV.ok` tells it.

The service uses the same stream body hook as the file upload. Thus **turn on OTA or upload, not both** (see
[FileUpload](../FileUpload)). Build your `firmware.bin` with `pio run` (it lands at `.pio/build/<env>/firmware.bin`).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_OTA=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/OTA/OTA.ino
```

```sh
curl -u admin:s3cret --data-binary @firmware.bin http://<ip>/update
```

## Annotated source

The complete sketch ([`OTA.ino`](OTA.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file OTA.ino
 * @brief Authenticated over-the-air firmware update (PROTOCORE_ENABLE_OTA).
 *
 * Registers a streaming `POST /update` endpoint: a firmware image POSTed with
 * valid HTTP Basic credentials is fed straight into the ESP32 Update API via
 * the parser's streaming-body hook (the image never has to fit in RAM), then
 * the device reboots into the new firmware.
 *
 * Upload with:
 *   curl -u admin:s3cret --data-binary @firmware.bin http://<ip>/update
 *
 * (Generate firmware.bin with `pio run` - it is .pio/build/<env>/firmware.bin.)
 */

#define PROTOCORE_ENABLE_OTA 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/update/ota_service/ota_service.h"

static embed_u8 ota_service_work[16]; // the borrow an entry takes; OtaService never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "OTA demo - POST a firmware image to /update");
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET, handle_root);
    if (begin_http(80, EMBED_NULL) < 0)
    {
        Serial.println("begin() failed");
        return;
    }

    // Authenticated streaming OTA at POST /update.
    OtaServiceV.args.path = "/update";
    OtaServiceV.args.user = "admin";
    OtaServiceV.args.pass = "s3cret";
    OtaService.begin(ota_service_work);
    if (!OtaServiceV.ok)
    {
        Serial.println("no update route: a credential is empty or too long");
        return;
    }

    Serial.println("Server up; OTA at POST /update");
}

void loop()
{
    handle();
}
```
