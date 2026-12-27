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
