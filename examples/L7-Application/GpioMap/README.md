# GpioMap - a browser GPIO pin-mapper / diagnostics panel

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_GPIO_MAP`

## What this example teaches

This gives a compile time table of GPIO pins (number, label, direction). It serves them at `GET /gpio` as
JSON, with their live levels. `POST /gpio` (body `pin=<n>&level=0|1`) drives a pin that has the output
mark.

A small inline page at `/` reads the JSON again and again, and shows the pin map with a button for each
pin. It is a diagnostics tool for the browser, with no dependencies. A host test covers the JSON writer and
the control parser. Only the digital read and write run on the ESP32.

**Give the pins, then mount the endpoint.** The caller owns the table, and it must stay longer than the
server. Mark a pin `PROTOCORE_GPIO_OUT`, and then the panel can drive it:

```cpp
static protocore_gpio_pin gpio_pins[] = {
    {2, "Onboard LED", PROTOCORE_GPIO_DIR_OUT, 0},
    {0, "BOOT button", PROTOCORE_GPIO_DIR_IN_PULLUP, 0},
    {4, "Relay", PROTOCORE_GPIO_DIR_OUT, 0},
    {34, "ADC sense", PROTOCORE_GPIO_DIR_IN, 0},
};
static const embed_u8 gpio_count = EMBED_SIZEOF(gpio_pins) / EMBED_SIZEOF(gpio_pins[0]);

GpioMapV.args.path = "/gpio";
GpioMapV.args.pins_rw = gpio_pins;
GpioMapV.args.count = gpio_count;
GpioMap.begin(gpio_map_work);
```

`protocore_gpio_map_begin()` applies `pinMode` for each entry, and registers both the JSON read route and
the write route. Thus the only application code that stays is to serve the page that drives it.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_GPIO_MAP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/GpioMap/GpioMap.ino
```

Flash, then open `http://<ip>/` for the live pin map, or hit the API directly:

```sh
curl http://<ip>/gpio                                 # {"pins":[...]}
curl -X POST http://<ip>/gpio --data "pin=2&level=1"  # drive an output high
```

## Annotated source

The complete sketch ([`GpioMap.ino`](GpioMap.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file GpioMap.ino
 * @brief Browser GPIO pin-mapper / diagnostics panel (PROTOCORE_ENABLE_GPIO_MAP).
 *
 * Declares a compile-time table of GPIO pins (number, label, direction) and serves
 * them at GET /gpio as JSON with live levels; POST /gpio (body `pin=<n>&level=0|1`)
 * drives a pin marked as an output. A small inline page at "/" polls the JSON and
 * renders the pin map, with toggle buttons for the outputs - a zero-dependency
 * browser diag tool. The serializer + control parser are host-tested; the digital
 * read / write run on the ESP32.
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_GPIO_MAP=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_GPIO_MAP 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/signaling/gpio_map/gpio_map.h"

static embed_u8 gpio_map_work[16]; // the borrow an entry takes; GpioMap never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// The pins to expose. Caller-owned and must outlive the server. Mark a pin
// PROTOCORE_GPIO_DIR_OUT to make it drivable from the panel.
static protocore_gpio_pin gpio_pins[] = {
    {2, "Onboard LED", PROTOCORE_GPIO_DIR_OUT, 0},
    {0, "BOOT button", PROTOCORE_GPIO_DIR_IN_PULLUP, 0},
    {4, "Relay", PROTOCORE_GPIO_DIR_OUT, 0},
    {34, "ADC sense", PROTOCORE_GPIO_DIR_IN, 0},
};
static const embed_u8 gpio_count = EMBED_SIZEOF(gpio_pins) / EMBED_SIZEOF(gpio_pins[0]);

// A tiny zero-dependency diag page: fetch /gpio, render rows, toggle outputs.
static const char DIAG_PAGE[] = R"HTML(<!doctype html><meta name=viewport content="width=device-width">
<title>GPIO map</title><style>body{font:14px system-ui;margin:2rem}
table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3rem .6rem}
button{cursor:pointer}</style><h1>GPIO map</h1><table id=t>
<tr><th>Pin<th>Label<th>Dir<th>Level<th></tr></table>
<script>
async function load(){
 let r=await fetch('/gpio'),j=await r.json(),t=document.getElementById('t');
 t.innerHTML='<tr><th>Pin<th>Label<th>Dir<th>Level<th></tr>';
 for(const p of j.pins){
  let tr=t.insertRow(),btn=p.dir=='out'
   ?`<button onclick="set(${p.pin},${p.level?0:1})">set ${p.level?0:1}</button>`:'';
  tr.innerHTML=`<td>${p.pin}<td>${p.label}<td>${p.dir}<td>${p.level}<td>${btn}`;
 }
}
async function set(pin,level){
 await fetch('/gpio',{method:'POST',body:`pin=${pin}&level=${level}`});load();
}
load();setInterval(load,2000);
</script>)HTML";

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

    // GET /gpio (JSON) + POST /gpio (drive an output); pinMode is applied here.
    GpioMapV.args.path = "/gpio";
    GpioMapV.args.pins_rw = gpio_pins;
    GpioMapV.args.count = gpio_count;
    GpioMap.begin(gpio_map_work);

    on_http("/", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/html", DIAG_PAGE); });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
