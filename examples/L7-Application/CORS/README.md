# CORS - cross-origin headers and preflight

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

A web app from another origin can need to call the JSON API of this device from the browser. Then the
device must send CORS headers. `set_cors(origin)` builds the `Access-Control-Allow-*` block once, and puts
it in each response. It also answers the CORS preflight `OPTIONS` request by itself.

**One call turns it on.** Configure the policy at setup. Then the response of each handler carries the
headers, and the server answers each preflight for you:

```cpp
set_cors("*"); // allow any origin (tighten to your web app's origin in production)
on_http("/api", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "application/json", "{\"ok\":true}"); });
```

The code builds the header block once, into `CORS_HDR_BUF_SIZE`, and uses it again. Thus there is no cost
for each request. In production, use a specific origin, and not `*`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/CORS/CORS.ino
```

From a page on another origin: `fetch('http://<ip>/api').then(r=>r.json()).then(console.log)`.

## Annotated source

The complete sketch ([`CORS.ino`](CORS.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file CORS.ino
 * @brief Cross-Origin Resource Sharing headers via set_cors().
 *
 * set_cors(origin) builds an Access-Control-Allow-* block once and injects it
 * into every response (and answers CORS preflight OPTIONS requests). Thus a web
 * app served from another origin can call this device's JSON API from the
 * browser. Use a specific origin in production rather than "*".
 *
 * Flash, open Serial @ 115200 for the IP, then from a page on another origin:
 *   fetch('http://<ip>/api').then(r=>r.json()).then(console.log)
 */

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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    set_cors("*"); // allow any origin (tighten to your web app's origin in production)
    on_http("/api", HTTP_GET,
              [](embed_u8 id, HttpReq *) { send_text(id, 200, "application/json", "{\"ok\":true}"); });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
