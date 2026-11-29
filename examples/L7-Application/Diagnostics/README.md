# Diagnostics - a build configuration endpoint

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_DIAG`

## What this example teaches

`diag(slot_id)` serves a JSON snapshot of the features that are on, and of the size of each buffer. It is
useful during development, because one route tells you exactly what the firmware build has. But it shows
the build configuration, and thus keep it **off (or behind authentication) in production**.

**One call renders the build snapshot:**

```cpp
on_http("/diag", HTTP_GET, [](uint8_t id, HttpReq *) { diag(id); });
```

Every value in the document is a compile-time constant: each feature flag renders
as `true` or `false`, each sizing constant as a decimal. The code finds nothing at
run time, and thus the report cannot drift from the real configuration.

The document itself is a frame specification: a `DIAG_DOC` table of literal segments, with the values
between them. `diag()` fills it into 975 bytes from the plaintext arena, sends it, and then releases them. If the borrow or the fill fails the route
answers 503 with an empty body. Thus no partial document reaches the wire.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DIAG=1" \
  --lib="." examples/L7-Application/Diagnostics/Diagnostics.ino
```

```sh
curl http://<ip>/diag   # JSON: enabled features + buffer sizes
```

## Annotated source

The complete sketch ([`Diagnostics.ino`](Diagnostics.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file Diagnostics.ino
 * @brief Build configuration endpoint (PROTOCORE_ENABLE_DIAG).
 *
 * diag(slot_id) serves a JSON snapshot of the enabled features and buffer
 * sizes. Every value in it is a compile-time constant. Handy while developing;
 * it exposes the build configuration. Thus keep it OFF (or behind auth) in
 * production.
 *
 * NOTE: this feature is compiled into the library only when PROTOCORE_ENABLE_DIAG
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_DIAG=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, open Serial @ 115200 for the IP, then GET http://<ip>/diag.
 */

#define PROTOCORE_ENABLE_DIAG 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

void setup()
{
    Serial.begin(115200);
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

    on_http("/diag", HTTP_GET, [](uint8_t id, HttpReq *) { diag(id); });
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
