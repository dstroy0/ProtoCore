# PerIpThrottle - per-source-IP flood defense

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_PER_IP_THROTTLE`

## What this example teaches

The global [accept throttle](../AcceptThrottle) puts a cap on all accepts. But it cannot tell one client
with too many connections from many correct clients. This throttle, for each IP, closes that gap.

The accept callback rejects a new connection when one source IPv4 opens more than
`PROTOCORE_PER_IP_THROTTLE_MAX` connections in `PROTOCORE_PER_IP_THROTTLE_WINDOW_MS`. Thus the throttle
stops one bad host, and it has no effect on the other hosts.

**Bounded memory, no heap.** A fixed BSS table of `PROTOCORE_PER_IP_THROTTLE_SLOTS`
slots tracks the recent addresses with the most connections. It is a set that removes the least recent
entry first, and not one slot for each possible IP. Thus the defense itself stays deterministic.

**Only at build time.** As for the global throttle, there is no run time API. The handler is plain, and
the flag starts the defense in the accept path:

```cpp
on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "per-IP throttled"); });
begin_http(80, NULL); // per-IP throttle is active automatically when the flag is built in
```

**Adjustment, and use with the global throttle.** Set the values as build flags (cap, window, table size).
Use it with the global accept throttle, for a defense in layers:

```text
build_flags = -DPROTOCORE_ENABLE_PER_IP_THROTTLE=1 -DPROTOCORE_PER_IP_THROTTLE_MAX=10 \
              -DPROTOCORE_PER_IP_THROTTLE_WINDOW_MS=10000 -DPROTOCORE_PER_IP_THROTTLE_SLOTS=16
```

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PER_IP_THROTTLE=1" \
  --lib="." examples/L4-Transport/PerIpThrottle/PerIpThrottle.ino
```

From one host, open many fast connections. The device rejects that host, and another host still connects.

## Annotated source

The complete sketch ([`PerIpThrottle.ino`](PerIpThrottle.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file PerIpThrottle.ino
 * @brief Per-source-IP connection-flood defense (PROTOCORE_ENABLE_PER_IP_THROTTLE).
 *
 * When enabled, the accept callback rejects a new connection once one source IPv4
 * address has opened more than PROTOCORE_PER_IP_THROTTLE_MAX connections within
 * PROTOCORE_PER_IP_THROTTLE_WINDOW_MS. A fixed BSS table of PROTOCORE_PER_IP_THROTTLE_SLOTS
 * buckets tracks the busiest recent addresses. Thus one noisy client is throttled
 * without affecting others - the gap the global accept throttle cannot close (it
 * cannot tell one noisy client from many). There is no runtime API: it is a
 * build-time defense, and this sketch just shows enabling it. Pairs well with the
 * global accept throttle (PROTOCORE_ENABLE_ACCEPT_THROTTLE) - see the AcceptThrottle example.
 *
 * NOTE: this feature is compiled into the library only when the flag is set for
 * the whole build (a .ino #define does not reach the separately compiled
 * library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_PER_IP_THROTTLE=1
 *                   -DPROTOCORE_PER_IP_THROTTLE_MAX=10
 *                   -DPROTOCORE_PER_IP_THROTTLE_WINDOW_MS=10000
 *                   -DPROTOCORE_PER_IP_THROTTLE_SLOTS=16
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_PER_IP_THROTTLE 1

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

    on_http("/", HTTP_GET,
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "per-IP throttled"); });
    begin_http(80, NULL); // per-IP throttle is active automatically when the flag is built in
}

void loop()
{
    handle();
}
```
