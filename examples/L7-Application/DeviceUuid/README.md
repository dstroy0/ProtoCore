# DeviceUuid - a stable MAC-derived device UUID

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_DEVICE_ID`

## What this example teaches

A large set of devices with the same firmware image needs a stable identity for each device.
`protocore_device_uuid()` derives a deterministic RFC 4122 v5 UUID from the factory MAC of the chip. It
is the same value on each boot, with no storage that can wear or that you must provision. Use it for mDNS
host names, MQTT client IDs and telemetry tags.

**Compute once, reuse everywhere:**

```cpp
static char g_uuid[PROTOCORE_UUID_STR_LEN];
protocore_device_uuid(g_uuid);          // stable per-chip UUID string
```

`PROTOCORE_UUID_STR_LEN` sets the size of the buffer that the caller owns (no heap). The code derives the
value (a hash of the MAC, and not random). Thus the value is the same each time, and needs no NVS. `GET /id`
returns it as JSON.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DEVICE_ID=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/DeviceUuid/DeviceUuid.ino
```

```sh
curl http://<ip>/id   # {"uuid":"...."} - identical across reboots
```

## Annotated source

The complete sketch ([`DeviceUuid.ino`](DeviceUuid.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file DeviceUuid.ino
 * @brief Stable MAC-derived device UUID (PROTOCORE_ENABLE_DEVICE_ID).
 *
 * protocore_device_uuid() derives a deterministic RFC 4122 v5 UUID from the chip's
 * factory MAC - the same value on every boot, with no storage. Use it as a
 * stable identity for mDNS hostnames, MQTT client IDs, telemetry tags, etc.
 *
 * Flash, open Serial @ 115200 for the IP + UUID, then GET http://<ip>/id.
 */

#define PROTOCORE_ENABLE_DEVICE_ID 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/signaling/device_id/device_id.h"

static embed_u8 device_id_work[16]; // the borrow an entry takes; DeviceId never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static char g_uuid[PROTOCORE_UUID_STR_LEN];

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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    DeviceIdV.args.out = g_uuid; // stable per-chip UUID
    DeviceId.uuid(device_id_work);
    Serial.printf("device UUID: %s\n", g_uuid);

    on_http("/id", HTTP_GET, [](embed_u8 id, HttpReq *) {
        char body[64];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"uuid\":\"") - 1u), "{\"uuid\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(g_uuid))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 1u); }());
        send_text(id, 200, "application/json", body);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
