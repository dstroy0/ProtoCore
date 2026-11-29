# Guardrails - runtime heap/stack guardrails

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_GUARDRAILS`

## What this example teaches

A device that runs for a long time stops with no signal when it has no more heap or stack. This
feature monitors four resources. They are the free heap, the lowest free heap, the largest free block
(fragmentation), and the free stack of this task.

When one of them goes below its `PROTOCORE_GUARDRAIL_*` minimum, a callback runs. Thus the application can
do less work, go to a safe state, or reboot, _before_ the resource is empty. The server also gives the live
snapshot as JSON at `/health`.

**Install a breach callback, then check periodically:**

```cpp
protocore_guardrails_begin(on_breach);

void loop() {
    if (/* once a second */)
        protocore_guardrails_check(); // fires on_breach() if any floor is crossed
}
```

The callback receives a bitmask of the minimum values that the resources went below, and the full health
snapshot:

```cpp
static void on_breach(uint8_t breaches, const protocore_health *h) {
    Serial.printf("[guardrail] breach=0x%02x heap=%u frag=%u stack=%u\n",
                  breaches, (unsigned)h->free_heap, (unsigned)h->largest_free_block, (unsigned)h->stack_free);
    // Real app: shed load, drop to a safe state, or ESP.restart().
}
```

`protocore_guardrails_sample(&h)` fills a snapshot when you call it, and `protocore_health_json()`
writes it as JSON for the `/health` endpoint.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_GUARDRAILS=1" \
  --lib="." examples/L7-Application/Guardrails/Guardrails.ino
```

```sh
curl http://<ip>/health   # JSON: free heap, largest block, stack free
```

## Annotated source

The complete sketch ([`Guardrails.ino`](Guardrails.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file Guardrails.ino
 * @brief Runtime heap/stack guardrails (PROTOCORE_ENABLE_GUARDRAILS).
 *
 * Installs a breach callback and checks the guardrails once a second: free heap,
 * heap low-water, largest free block (fragmentation), and this task's remaining
 * stack. When any crosses its PROTOCORE_GUARDRAIL_* floor the callback fires so the
 * app can shed load / drop to a safe state / reboot before exhaustion bites. The
 * live snapshot is also served as JSON at GET /health.
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_GUARDRAILS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_GUARDRAILS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/core/guardrails/guardrails.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static void on_breach(uint8_t breaches, const protocore_health *h)
{
    Serial.printf("[guardrail] breach=0x%02x heap=%u frag=%u stack=%u\n", breaches, (unsigned)h->free_heap,
                  (unsigned)h->largest_free_block, (unsigned)h->stack_free);
    // Real app: shed load, drop to a safe state, or ESP.restart().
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    GuardrailsV.cb = on_breach;
    Guardrails.begin(protocore_guardrails_span());

    on_http("/health", HTTP_GET, [](uint8_t id, HttpReq *) {
        protocore_health h;
        GuardrailsV.health = &h;
        Guardrails.sample(protocore_guardrails_span());
        char buf[128];
        GuardrailsV.out.out = buf;
        GuardrailsV.out.cap = sizeof(buf);
        Guardrails.json(protocore_guardrails_span());
        send_text(id, 200, "application/json", buf);
    });
    begin_http(80, NULL);
}

void loop()
{
    static uint32_t last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        Guardrails.check(protocore_guardrails_span()); // fires on_breach() if any floor is crossed
    }
}
```
