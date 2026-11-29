# AcceptThrottle - global connection-flood defense

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_ACCEPT_THROTTLE`

## What this example teaches

This is a defense that the build sets, and not an API. When it is on, the accept callback rejects new
connections after it accepts more than `PROTOCORE_ACCEPT_THROTTLE_MAX` in
`PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS`. That is a global fixed window with two counters, and no table for
each IP.

It puts a limit on the rate of new connections (a flood of new connections, or of brute force attempts). The
connection pool already has its own bound. The only work of the sketch is to show that the flag is all
that you need.

**No run time surface.** There is nothing to call, because the throttle is in the accept path. The handler
is a plain route. The defense is active only because the build has the flag:

```cpp
on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "throttled server"); });
begin_http(80, NULL); // the accept throttle is active automatically when the flag is built in
```

**Adjustment.** Set the two values as build flags, with the flag that turns it on. For example, a window
of 1000 ms and a cap of 20 accepts in each window:

```text
build_flags = -DPROTOCORE_ENABLE_ACCEPT_THROTTLE=1 -DPROTOCORE_ACCEPT_THROTTLE_MAX=20 -DPROTOCORE_ACCEPT_THROTTLE_WINDOW_MS=1000
```

For a throttle for each source IP (thus one host with too many connections cannot stop all other hosts),
see [PerIpThrottle](../PerIpThrottle).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ACCEPT_THROTTLE=1" \
  --lib="." examples/L4-Transport/AcceptThrottle/AcceptThrottle.ino
```

Send many fast connections to it (for example `ab -n 500 -c 50 http://<ip>/`). Then the device rejects
each connection above the cap at accept time.

## Annotated source

The complete sketch ([`AcceptThrottle.ino`](AcceptThrottle.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file AcceptThrottle.ino
 * @brief Connection-flood defense via the accept-rate throttle (PROTOCORE_ENABLE_ACCEPT_THROTTLE).
 *
 * When enabled, the accept callback rejects new connections once more than
 * PROTOCORE_ACCEPT_THROTTLE_MAX have been accepted within
 * PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS (a global fixed window, two counters, no per-IP
 * table). It bounds connection churn (e.g. reconnect brute force) on top of the
 * bounded connection pool. There is no runtime API - it is purely a build-time
 * defense; this sketch just shows enabling it.
 *
 * NOTE: this feature is compiled into the library only when the flag is set for
 * the whole build (a .ino #define does not reach the separately compiled
 * library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_ACCEPT_THROTTLE=1
 *                   -DPROTOCORE_ACCEPT_THROTTLE_MAX=20
 *                   -DPROTOCORE_ACCEPT_THROTTLE_WINDOW_MS=1000
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_ACCEPT_THROTTLE 1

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
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "throttled server"); });
    begin_http(80, NULL); // accept throttle is active automatically when the flag is built in
}

void loop()
{
    handle();
}
```
