# Provisioning - first-boot WiFi setup via a captive portal

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_PROVISIONING`

## What this example teaches

At the first boot, with no stored credentials, the device starts a `softAP` ("PC-Setup"). It also starts a
DNS responder that answers each name (UDP, no added library). Thus when a phone joins the AP, a
credentials form opens.

The device writes the SSID and PSK from the form to NVS. At the next boot, the device finds them, connects
as a station, and serves as usual. It needs no external library: only the WiFi `softAP`, UDP and
Preferences (NVS).

**The boot decision: load credentials, else open the portal.**

```cpp
char ssid[33];
char psk[64];
if (Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), psk, EMBED_SIZEOF(psk)))
{
    // Credentials present: connect as a normal station.
    PhysicalV.wifi.ssid = ssid;
    PhysicalV.wifi.password = psk;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to ");
    Serial.println(ssid);
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET, handle_root);
    begin_http(80, EMBED_NULL);
    Serial.println("Station mode; serving on port 80");
}
else
{
    // No credentials: bring up the captive portal.
    begin_http(80, EMBED_NULL);
    Prov.begin(protocore_provisioning_service_span(), "PC-Setup");
    Serial.println("Provisioning: join WiFi 'PC-Setup' and open any page");
}
```

`protocore_prov_load()` returns false until the device has its credentials. `protocore_prov_begin()` starts
the `softAP`, the DNS that answers each name, and the form handler that writes NVS and does a reboot. To
give new credentials later, call `protocore_prov_clear()` (for example from a button handler).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PROVISIONING=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_WEB_ASSETS=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Provisioning/Provisioning.ino
```

Flash, join the WiFi network "PC-Setup" with a phone, and open a page to get to the captive portal. Send
the SSID and password of your network. The device does a reboot into station mode.

## Annotated source

The complete sketch ([`Provisioning.ino`](Provisioning.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Provisioning.ino
 * @brief First-boot WiFi provisioning via a captive portal (PROTOCORE_ENABLE_PROVISIONING).
 *
 * On first boot (no stored credentials) the device starts a softAP
 * "PC-Setup" and a catch-all DNS responder (UDP - no add-on
 * library). Thus connecting a phone pops the credentials form. Submitted SSID/PSK
 * persist to NVS and the device reboots into station mode and serves normally.
 *
 * No external libraries: only WiFi (softAP), UDP, and Preferences (NVS).
 * To re-provision, call protocore_provisioning_clear() (e.g. from a button handler).
 */

#define PROTOCORE_ENABLE_PROVISIONING 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/core/provisioning_service/provisioning_service.h"


void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "Provisioned - hello from station mode!");
}

void setup()
{
    Serial.begin(115200);

    char ssid[33];
    char psk[64];
    if (Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), psk, EMBED_SIZEOF(psk)))
    {
        // Credentials present: connect as a normal station.
        PhysicalV.wifi.ssid = ssid;
        PhysicalV.wifi.password = psk;
        Physical.wifi_init(protocore_physical_span());
        Serial.print("Connecting to ");
        Serial.println(ssid);
        while (!protocore_physical_wifi_up())
        {
            delay(250);
        }
        Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
        Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

        on_http("/", HTTP_GET, handle_root);
        begin_http(80, EMBED_NULL);
        Serial.println("Station mode; serving on port 80");
    }
    else
    {
        // No credentials: bring up the captive portal.
        begin_http(80, EMBED_NULL);
        Prov.begin(protocore_provisioning_service_span(), "PC-Setup");
        Serial.println("Provisioning: join WiFi 'PC-Setup' and open any page");
    }
}

void loop()
{
    handle();
}
```
