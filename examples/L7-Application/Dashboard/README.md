# Dashboard - a real-time SVG dashboard with live telemetry and controls

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_DASHBOARD`, `PROTOCORE_ENABLE_JSON`, `PROTOCORE_ENABLE_SSE`, `PROTOCORE_ENABLE_WEBSOCKET`, `PROTOCORE_ENABLE_WEB_ASSETS`

## What this example teaches

This puts several layers together into a complete feature: a fixed compile time widget table, served at
`/dashboard`. Each display widget (gauge / value / chart) gets live updates over SSE. Each control widget
(switch / slider / button) sends values back to the device over WebSocket, to a control callback. The
library makes the page itself, and you only list each widget and give the data.

**The widget list is a compile time table, the deterministic source of truth.** Each entry is the type,
the label, the data key, the min, the max and the unit:

```cpp
static const protocore_widget WIDGETS[] = {
    {protocore_widget_type::PROTOCORE_WIDGET_GAUGE,  "Free heap",  "heap",   0, 320000000, "B"},
    {protocore_widget_type::PROTOCORE_WIDGET_VALUE,  "Uptime",     "uptime", 0, 0,      "s"},
    {protocore_widget_type::PROTOCORE_WIDGET_CHART,  "WiFi RSSI",  "rssi",  -100000, 0, "dBm"},
    {protocore_widget_type::PROTOCORE_WIDGET_TOGGLE, "Onboard LED","led",    0, 1000,   ""},
    {protocore_widget_type::PROTOCORE_WIDGET_SLIDER, "Brightness", "bright", 0, 255000, ""},
    {protocore_widget_type::PROTOCORE_WIDGET_BUTTON, "Identify",   "ident",  0, 0,      ""},
};
```

**Give data to each display widget, and receive from each control widget.** A control callback runs when
the browser moves a control:

```cpp
static void on_control(const char *key, embed_i64 value_milli)
{
    Serial.printf("control %s = %ld / 1000\n", key, (long)value_milli);
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (key), .cap = MMGR_CARCER_MAX, .other = ("led"), .ci = EMBED_FALSE)) == 0)
    {
        digitalWrite(LED_PIN, value_milli >= 500 ? HIGH : LOW);
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (key), .cap = MMGR_CARCER_MAX, .other = ("bright"), .ci = EMBED_FALSE)) == 0)
    {
        analogWrite(LED_PIN, (int)(value_milli / 1000));
    }
    // "ident" is momentary - just log it above.
}

DashboardV.on_control_args.cb = on_control;
Dashboard.on_control(protocore_dashboard_span());
DashboardV.begin_args.path = "/dashboard";
DashboardV.begin_args.widgets = WIDGETS;
DashboardV.begin_args.count = EMBED_SIZEOF(WIDGETS) / EMBED_SIZEOF(WIDGETS[0]);
Dashboard.begin(protocore_dashboard_span());
```

Then push a frame at an interval. `set()` puts a value in the frame by its key, and `publish()` sends the
frame to each connected browser over SSE:

```cpp
DashboardV.set_args.key = "heap";
DashboardV.set_args.value_milli = (embed_i64)ESP.getFreeHeap() * 1000;
Dashboard.set(protocore_dashboard_span());
DashboardV.set_args.key = "uptime";
DashboardV.set_args.value_milli = now;
Dashboard.set(protocore_dashboard_span());
DashboardV.set_args.key = "rssi";
DashboardV.set_args.value_milli = protocore_physical_rssi() * 1000;
Dashboard.set(protocore_dashboard_span());
Dashboard.publish(protocore_dashboard_span());
```

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WEBSOCKET=1 -DPROTOCORE_ENABLE_SSE=1 -DPROTOCORE_ENABLE_DASHBOARD=1 -DPROTOCORE_ENABLE_WEB_ASSETS=1 -DPROTOCORE_ENABLE_JSON=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Dashboard/Dashboard.ino
```

Flash, then open `http://<ip>/dashboard` in a browser: each gauge and the chart get
live updates, and the switch, slider and button drive the LED.

## Annotated source

The complete sketch ([`Dashboard.ino`](Dashboard.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Dashboard.ino
 * @brief Real-time SVG dashboard with live telemetry and WebSocket controls
 *        (PROTOCORE_ENABLE_DASHBOARD).
 *
 * Declares a fixed compile-time widget table and serves it at /dashboard. Display
 * widgets (gauge / value / chart) update live over SSE; control widgets (toggle /
 * slider / button) send values back to the device over WebSocket, delivered to a
 * control callback. The sketch feeds readings with protocore_dashboard_set(key, value_milli)
 * and pushes a frame with protocore_dashboard_publish().
 *
 * NOTE: enable the dashboard for the whole build (a .ino #define does not reach
 * the separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_WEBSOCKET=1 -DPROTOCORE_ENABLE_SSE=1 -DPROTOCORE_ENABLE_DASHBOARD=1
 *                   -DPROTOCORE_ENABLE_WEB_ASSETS=1 -DPROTOCORE_ENABLE_JSON=1
 * (The dashboard needs PROTOCORE_ENABLE_SSE and PROTOCORE_ENABLE_JSON. PROTOCORE_ENABLE_WEB_ASSETS has the page,
 * WebSocket enables the controls. Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it
 * builds as-is.)
 *
 * Flash, then open http://<ip>/dashboard.
 */

#define PROTOCORE_ENABLE_DASHBOARD 1
#define PROTOCORE_ENABLE_JSON 1
#define PROTOCORE_ENABLE_SSE 1
#define PROTOCORE_ENABLE_WEBSOCKET 1
#define PROTOCORE_ENABLE_WEB_ASSETS 1

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/web/dashboard/dashboard.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const int LED_PIN = 2; // onboard LED on many ESP32 dev boards

// Compile-time widget table - the dashboard's deterministic source of truth.
// Display widgets are fed over SSE; control widgets send values back over WS. Each value is in thousandths.
static const protocore_widget WIDGETS[] = {
    {protocore_widget_type::PROTOCORE_WIDGET_GAUGE, "Free heap", "heap", 0, 320000000, "B"},
    {protocore_widget_type::PROTOCORE_WIDGET_VALUE, "Uptime", "uptime", 0, 0, "s"},
    {protocore_widget_type::PROTOCORE_WIDGET_CHART, "WiFi RSSI", "rssi", -100000, 0, "dBm"},
    {protocore_widget_type::PROTOCORE_WIDGET_TOGGLE, "Onboard LED", "led", 0, 1000, ""},
    {protocore_widget_type::PROTOCORE_WIDGET_SLIDER, "Brightness", "bright", 0, 255000, ""},
    {protocore_widget_type::PROTOCORE_WIDGET_BUTTON, "Identify", "ident", 0, 0, ""},
};

// Invoked when a control widget sends a value from the browser.
static void on_control(const char *key, embed_i64 value_milli)
{
    Serial.printf("control %s = %ld / 1000\n", key, (long)value_milli);
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (key), .cap = MMGR_CARCER_MAX, .other = ("led"), .ci = EMBED_FALSE)) == 0)
    {
        digitalWrite(LED_PIN, value_milli >= 500 ? HIGH : LOW);
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (key), .cap = MMGR_CARCER_MAX, .other = ("bright"), .ci = EMBED_FALSE)) == 0)
    {
        analogWrite(LED_PIN, (int)(value_milli / 1000));
    }
    // "ident" is momentary - just log it above.
}

void setup()
{
    Serial.begin(115200);
    pinMode(LED_PIN, OUTPUT);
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

    DashboardV.on_control_args.cb = on_control;
    Dashboard.on_control(protocore_dashboard_span());
    DashboardV.begin_args.path = "/dashboard";
    DashboardV.begin_args.widgets = WIDGETS;
    DashboardV.begin_args.count = EMBED_SIZEOF(WIDGETS) / EMBED_SIZEOF(WIDGETS[0]);
    Dashboard.begin(protocore_dashboard_span());
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();

    // Push a telemetry frame once a second.
    static embed_u32 last_ms = 0;
    embed_u32 now = millis();
    if (now - last_ms >= 1000)
    {
        last_ms = now;
        DashboardV.set_args.key = "heap";
        DashboardV.set_args.value_milli = (embed_i64)ESP.getFreeHeap() * 1000;
        Dashboard.set(protocore_dashboard_span());
        DashboardV.set_args.key = "uptime";
        DashboardV.set_args.value_milli = now;
        Dashboard.set(protocore_dashboard_span());
        DashboardV.set_args.key = "rssi";
        DashboardV.set_args.value_milli = protocore_physical_rssi() * 1000;
        Dashboard.set(protocore_dashboard_span());
        Dashboard.publish(protocore_dashboard_span());
    }
}
```
