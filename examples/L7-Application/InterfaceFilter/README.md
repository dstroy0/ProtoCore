# InterfaceFilter - per-interface (STA / softAP) routes

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

A device with a station link (your LAN) and a `softAP` (its own network) can give different routes on each.
This starts AP+STA mode. It lets the configuration page work only on the `softAP`, and the application API
work only on the station. Thus the LAN can never get to the setup page of the first boot, and the reverse
is also true.

**Tell the server which IP is the AP.** The server finds the interface: it compares the
local IP of each connection to the `softAP` IP. Thus you must register it one time, after you start the
AP:

```cpp
PhysicalV.wifi.ssid = AP_SSID;
PhysicalV.wifi.password = AP_PASS;
Physical.wifi_ap_init(protocore_physical_span());
PhysicalV.wifi.ssid = SSID;
PhysicalV.wifi.password = PASSWORD;
Physical.wifi_init(protocore_physical_span());
...
Physical.wifi_ap_ip(protocore_physical_span());
set_ap_ip(PhysicalV.u32); // required for STA/AP classification
```

**Routes for one interface.** Register the route with `on_http_iface()`, and give `PROTOCORE_IF_WIFI_AP`
or `PROTOCORE_IF_WIFI_STA` as the last argument. Use `on_http()` for "each interface":

```cpp
on_http_iface("/setup", HTTP_GET, handle_setup, PROTOCORE_IF_WIFI_AP);   // softAP only
on_http_iface("/api/data", HTTP_GET, handle_api, PROTOCORE_IF_WIFI_STA); // station only
on_http("/", HTTP_GET, handle_root);                                     // each interface
```

A request for `/setup` that arrives on the station link gets no route match (404). The same occurs for
`/api/data` on the `softAP`. Thus each surface is only on its own network.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/InterfaceFilter/InterfaceFilter.ino
```

```sh
# from the LAN (station):     curl http://<sta-ip>/api/data -> 200 ; /setup -> 404
# joined to the softAP:       curl http://192.168.4.1/setup -> 200 ; /api/data -> 404
```

## Annotated source

The complete sketch ([`InterfaceFilter.ino`](InterfaceFilter.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file InterfaceFilter.ino
 * @brief Gate routes to the station or softAP interface (ON_STA / ON_AP style).
 *
 * Brings up WiFi in AP+STA mode and registers the same kinds of routes on
 * different interfaces: a setup/config page visible only on the softAP, and an
 * app API visible only on the station link. The interface is determined by
 * comparing each connection's local IP to the softAP IP. Thus call
 * Physical.wifi_ap_ip, then set_ap_ip(PhysicalV.u32), once after starting the AP.
 *
 * Test from a station client (your LAN):    curl http://<sta-ip>/api/data   -> 200
 *                                            curl http://<sta-ip>/setup      -> 404
 * Test from a softAP client (join the AP):  curl http://192.168.4.1/setup   -> 200
 *                                            curl http://192.168.4.1/api/data-> 404
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";
static const char *AP_SSID = "PC-Setup";
static const char *AP_PASS = "configme123";


void handle_setup(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/html", "<h1>Setup</h1><p>softAP only</p>");
}

void handle_api(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "application/json", "{\"data\":42,\"iface\":\"sta\"}");
}

void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "available on both interfaces");
}

void setup()
{
    Serial.begin(115200);

    // AP + STA so both interfaces exist simultaneously.
    PhysicalV.wifi.ssid = AP_SSID;
    PhysicalV.wifi.password = AP_PASS;
    Physical.wifi_ap_init(protocore_physical_span()); // softAP (also enables AP+STA coexistence)
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());      // station link
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the station IPv4: octet n is PhysicalV.ip[n]
    Serial.printf("\nSTA IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
    Physical.wifi_ap_ip(protocore_physical_span()); // the softAP IPv4: octet n is PhysicalV.ip[n]
    Serial.printf("AP  IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // Required for STA/AP classification.
    set_ap_ip(PhysicalV.u32);

    on_http_iface("/setup", HTTP_GET, handle_setup, PROTOCORE_IF_WIFI_AP);   // softAP only
    on_http_iface("/api/data", HTTP_GET, handle_api, PROTOCORE_IF_WIFI_STA); // station only
    on_http("/", HTTP_GET, handle_root);                            // any interface

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on port 80");
}

void loop()
{
    handle();
}
```
