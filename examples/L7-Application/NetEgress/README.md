# NetEgress - report which interface outbound traffic uses

**Layer:** L7 Application · **Build flags:** none

## What this example teaches

A device with both WiFi and Ethernet has a "default route" that the OS selects for outbound traffic. That
route can change when you pull the cable. `Physical.link->egress()` reports the live egress interface, and
`protocore_physical_egress_ipv4()` reports its IP, when you ask. There is no manager and no poll loop.

The OS (`esp_netif`) does the failover. This only reports the current state. That is useful for a log, a
telemetry tag, or an "online through Ethernet / WiFi" label in a UI.

**Query on demand:**

```cpp
protocore_if_kind i = Physical.link->egress();       // PROTOCORE_IF_ETH / PROTOCORE_IF_WIFI_STA / PROTOCORE_IF_WIFI_AP / none
uint32_t ip = protocore_physical_egress_ipv4();   // current egress IP (network byte order)
```

The handler maps the `enum` to a name, and formats the IP as JSON. Wire an Ethernet
PHY alongside WiFi and the reported interface flips when you pull the cable.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --lib="." examples/L7-Application/NetEgress/NetEgress.ino
```

```sh
curl http://<ip>/net   # {"egress":"wifi-sta","ip":"192.168.1.42"}
```

## Annotated source

The complete sketch ([`NetEgress.ino`](NetEgress.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file NetEgress.ino
 * @brief Report which interface outbound traffic is using (protocore_physical_egress_kind()).
 *
 * The OS (esp_netif) handles failover between links by reselecting the default
 * route; this sketch just *reports* the live egress interface and its IP, queried
 * on demand - no manager, no polling loop. Useful for logging, telemetry tags, or
 * showing "online via Ethernet / WiFi" in a UI. (Wire an Ethernet PHY alongside
 * WiFi to watch it flip on a cable pull.)
 *
 * Flash, open Serial @ 115200 for the IP, then GET http://<ip>/net.
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const char *iface_name(protocore_if_kind i)
{
    switch (i)
    {
    case protocore_if_kind::PROTOCORE_IF_ETH:
        return "ethernet";
    case protocore_if_kind::PROTOCORE_IF_WIFI_AP:
        return "softap";
    case protocore_if_kind::PROTOCORE_IF_WIFI_STA:
        return "wifi-sta";
    default:
        return "none";
    }
}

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

    Serial.printf("egress interface: %s\n", iface_name(protocore_physical_egress_kind()));

    on_http("/net", HTTP_GET, [](uint8_t id, HttpReq *) {
        uint32_t ip = protocore_physical_egress_ipv4(); // network byte order
        char body[96];
        snprintf(body, sizeof(body), "{\"egress\":\"%s\",\"ip\":\"%u.%u.%u.%u\"}", iface_name(protocore_physical_egress_kind()),
                 (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
                 (unsigned)((ip >> 24) & 0xFF));
        send_text(id, 200, "application/json", body);
    });
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
