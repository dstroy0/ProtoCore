# PrometheusMetrics - a Prometheus `/metrics` endpoint

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_STATS`, `PROTOCORE_ENABLE_METRICS`, `PROTOCORE_ENABLE_WEB_ASSETS`

## What this example teaches

This gives the run time counters of the server in the Prometheus text exposition format (0.0.4). Thus a
Prometheus server can scrape the device directly. The counters are the uptime, the total requests, the
responses by status class, the active connections, the connection capacity and the free heap.

The counters come from the statistics subsystem of the library (`PROTOCORE_ENABLE_STATS`). `metrics()` only
writes them in the Prometheus format, and thus this example builds on top of [`Stats`](../Stats).

**One call renders the scrape body:**

```cpp
on_http("/metrics", HTTP_GET, [](uint8_t id, HttpReq *) { metrics(id); });
```

The sketch also registers a couple of ordinary routes so the counters have
something to report. Point Prometheus at the device with a scrape configuration such as
`static_configs: [{ targets: ['<ip>'] }]`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_STATS=1 -DPROTOCORE_ENABLE_METRICS=1 -DPROTOCORE_ENABLE_WEB_ASSETS=1" \
  --lib="." examples/L7-Application/PrometheusMetrics/PrometheusMetrics.ino
```

```sh
curl http://<ip>/metrics   # Prometheus text exposition format
```

## Annotated source

The complete sketch ([`PrometheusMetrics.ino`](PrometheusMetrics.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file PrometheusMetrics.ino
 * @brief Prometheus `/metrics` endpoint (text exposition format 0.0.4).
 *
 * Gives the run time counters of the server as Prometheus metrics. Thus a
 * Prometheus server can scrape the device directly - uptime, total requests, responses by
 * status class, active connections, slot capacity, and free heap. The counters
 * come from the built-in stats subsystem (PROTOCORE_ENABLE_STATS); metrics() just
 * renders them in Prometheus format.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl http://<ip>/metrics
 *   # or point Prometheus at it:  scrape_configs: [{ static_configs: [{ targets: ['<ip>'] }] }]
 *
 * NOTE: optional features are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable them for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_STATS=1 -DPROTOCORE_ENABLE_METRICS=1 -DPROTOCORE_ENABLE_WEB_ASSETS=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_STATS 1
#define PROTOCORE_ENABLE_METRICS 1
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

    // A couple of normal routes so the counters have something to report.
    on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "hello"); });
    on_http("/work", HTTP_GET,
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "did work"); });

    // The Prometheus scrape endpoint.
    on_http("/metrics", HTTP_GET, [](uint8_t id, HttpReq *) { metrics(id); });

    int32_t result = begin_http(80, NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
    else
    {
        Serial.println("Prometheus metrics on :80 (curl http://<ip>/metrics)");
    }
}

void loop()
{
    handle();
}
```
