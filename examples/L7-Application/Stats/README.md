# Stats - a runtime statistics endpoint

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_STATS`, `PROTOCORE_ENABLE_WEB_ASSETS`

## What this example teaches

`stats(slot_id)` writes a JSON snapshot of the live state of the server directly to the
response. It has the uptime, the request and error counts, the use of the connection pool, and the free heap. Connect it to
a route, and you have a health and diagnostics endpoint with no more work. The Prometheus exporter in
[PrometheusMetrics](../PrometheusMetrics) uses the same counters, and this one sends plain JSON.

**One call renders the snapshot:**

```cpp
on_http("/stats", HTTP_GET, [](uint8_t id, HttpReq *) { stats(id); });
```

The code writes the JSON directly into the response buffer (no heap). Thus it is safe to poll it
frequently.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_STATS=1 -DPROTOCORE_ENABLE_WEB_ASSETS=1" \
  --lib="." examples/L7-Application/Stats/Stats.ino
```

```sh
curl http://<ip>/stats   # JSON: uptime, requests, errors, pool usage, free heap
```

## Annotated source

The complete sketch ([`Stats.ino`](Stats.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file Stats.ino
 * @brief Runtime statistics endpoint (PROTOCORE_ENABLE_STATS).
 *
 * stats(slot_id) writes a JSON snapshot - uptime, request/error counts,
 * connection-pool usage, free heap - straight to the response. Wire it to a
 * route to expose live diagnostics.
 *
 * NOTE: this feature is compiled into the library only when PROTOCORE_ENABLE_STATS
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_STATS=1 -DPROTOCORE_ENABLE_WEB_ASSETS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, open Serial @ 115200 for the IP, then GET http://<ip>/stats.
 */

#define PROTOCORE_ENABLE_STATS 1
#define PROTOCORE_ENABLE_WEB_ASSETS 1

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

    on_http("/stats", HTTP_GET, [](uint8_t id, HttpReq *) { stats(id); });
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
