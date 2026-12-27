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
