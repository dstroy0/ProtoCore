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
#include "numeros_scribo/numeros_scribo.h"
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
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"egress\":\"") - 1u), "{\"egress\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\",\"ip\":\"") - 1u), "\",\"ip\":\""}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(iface_name(protocore_physical_egress_kind()))), MMGR_VU64((uint64_t)((unsigned)(ip & 0xFF))), MMGR_VU64((uint64_t)((unsigned)((ip >> 8) & 0xFF))), MMGR_VU64((uint64_t)((unsigned)((ip >> 16) & 0xFF))), MMGR_VU64((uint64_t)((unsigned)((ip >> 24) & 0xFF)))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (size_t)(sizeof(body)), .spec = spec, .vals = values, .nvals = 5u); }());
        send_text(id, 200, "application/json", body);
    });
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
