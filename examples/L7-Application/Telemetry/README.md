# Telemetry - moving-window stats, rate of change, and a totalizer

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_TELEMETRY`

## What this example teaches

A dashboard almost never wants a raw sensor value. The telemetry helper functions turn a periodic sample
into derived values, with no heap. They give the mean, `stddev`, min and max over a moving window, and the
rate of change (slope) of the signal. They also give a totalizer of the run time, which adds up the value
over time. `GET /telemetry`
returns them as JSON for a dashboard or an alert rule.

**Storage that the caller owns, and three accumulator structures.** The ring buffer of the window is yours
(no heap). You start each helper once:

```cpp
static float g_window_buf[16]; // caller-owned window storage (no heap)
static TelemetryWindow g_window;
static TelemetryRate g_rate;
static TelemetryTotalizer g_total;

TelemetryV.window.w = &g_window;
TelemetryV.window.buf = g_window_buf;
TelemetryV.window.cap = 16;
Telemetry.window_init(telemetry_work);
TelemetryV.rate.r = &g_rate;
Telemetry.rate_init(telemetry_work);
TelemetryV.totalizer.t = &g_total;
Telemetry.totalizer_init(telemetry_work);
```

**Fold each sample in, read the derived values out.** Once a second the loop pushes
a sample and updates the rate and totalizer:

```cpp
TelemetryV.window.w = &g_window; // stats over the last 16 readings
TelemetryV.window.sample = sample;
Telemetry.window_push(telemetry_work);
TelemetryV.rate.r = &g_rate; // slope (units/s)
TelemetryV.rate.value = sample;
TelemetryV.rate.now_ms = now;
Telemetry.rate_update(telemetry_work);
g_last_rate = TelemetryV.f32;
TelemetryV.totalizer.t = &g_total; // integrate the reading over time
TelemetryV.totalizer.rate = sample;
TelemetryV.totalizer.now_ms = now;
Telemetry.totalizer_add(telemetry_work);
```

The handler reads back `protocore_window_mean/stddev/min/max/count`, the last rate, and
`protocore_totalizer_total`, and writes them as JSON. The example samples an ADC pin. Use each other sensor
in its place as you need.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TELEMETRY=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Telemetry/Telemetry.ino
```

```sh
curl http://<ip>/telemetry   # {"samples":..,"mean":..,"stddev":..,"rate_per_s":..,"total":..}
```

## Annotated source

The complete sketch ([`Telemetry.ino`](Telemetry.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Telemetry.ino
 * @brief Moving-window stats, rate-of-change, and a totalizer (PROTOCORE_ENABLE_TELEMETRY).
 *
 * Turns a periodic sensor reading into dashboard figures with zero heap: a
 * moving-window mean/stddev/min/max, the rate of change (slope) of the signal,
 * and a run-time totalizer that integrates the reading over time (an odometer).
 * GET /telemetry returns them as JSON for a dashboard or alert rule.
 *
 * NOTE: enable the helpers for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_TELEMETRY=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_TELEMETRY 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/telemetry/telemetry.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static float g_window_buf[16]; // caller-owned window storage (no heap)
static TelemetryWindow g_window;
static TelemetryRate g_rate;
static TelemetryTotalizer g_total;
static embed_u8 telemetry_work[16]; // the borrow an entry takes; Telemetry never reads it
static float g_last_rate = 0.0f;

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

    TelemetryV.window.w = &g_window;
    TelemetryV.window.buf = g_window_buf;
    TelemetryV.window.cap = 16;
    Telemetry.window_init(telemetry_work);
    TelemetryV.rate.r = &g_rate;
    Telemetry.rate_init(telemetry_work);
    TelemetryV.totalizer.t = &g_total;
    Telemetry.totalizer_init(telemetry_work);

    on_http("/telemetry", HTTP_GET, [](embed_u8 id, HttpReq *) {
        TelemetryV.window.w = &g_window;
        Telemetry.window_count(telemetry_work);
        const unsigned samples = TelemetryV.u16;
        Telemetry.window_mean(telemetry_work);
        const float mean = TelemetryV.f32;
        Telemetry.window_stddev(telemetry_work);
        const float stddev = TelemetryV.f32;
        Telemetry.window_min(telemetry_work);
        const float min = TelemetryV.f32;
        Telemetry.window_max(telemetry_work);
        const float max = TelemetryV.f32;
        TelemetryV.totalizer.t = &g_total;
        Telemetry.totalizer_total(telemetry_work);
        const double total = TelemetryV.f64;
        char body[192];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"samples\":") - 1u), "{\"samples\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"mean\":") - 1u), ",\"mean\":"}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"stddev\":") - 1u), ",\"stddev\":"}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"min\":") - 1u), ",\"min\":"}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"max\":") - 1u), ",\"max\":"}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"rate_per_s\":") - 1u), ",\"rate_per_s\":"}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"total\":") - 1u), ",\"total\":"}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(samples)), MMGR_VFIX((double)(mean)), MMGR_VFIX((double)(stddev)), MMGR_VFIX((double)(min)), MMGR_VFIX((double)(max)), MMGR_VFIX((double)(g_last_rate)), MMGR_VFIX((double)(total))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 7u); }());
        send_text(id, 200, "application/json", body);
    });

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();

    // Sample once a second and fold it into the telemetry helpers.
    static embed_u32 last_ms = 0;
    embed_u32 now = millis();
    if (now - last_ms >= 1000)
    {
        last_ms = now;
        float sample = (float)analogRead(34) * (3.3f / 4095.0f); // example: ADC voltage

        TelemetryV.window.w = &g_window; // stats over the last 16 readings
        TelemetryV.window.sample = sample;
        Telemetry.window_push(telemetry_work);
        TelemetryV.rate.r = &g_rate; // slope (units/s)
        TelemetryV.rate.value = sample;
        TelemetryV.rate.now_ms = now;
        Telemetry.rate_update(telemetry_work);
        g_last_rate = TelemetryV.f32;
        TelemetryV.totalizer.t = &g_total; // integrate the reading over time
        TelemetryV.totalizer.rate = sample;
        TelemetryV.totalizer.now_ms = now;
        Telemetry.totalizer_add(telemetry_work);
    }
}
```
