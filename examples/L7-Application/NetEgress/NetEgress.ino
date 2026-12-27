// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    Serial.printf("egress interface: %s\n", iface_name(protocore_physical_egress_kind()));

    on_http("/net", HTTP_GET, [](embed_u8 id, HttpReq *) {
        Physical.egress_ip(protocore_physical_span()); // octet n of the egress IPv4 is PhysicalV.ip[n]
        char body[96];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"egress\":\"") - 1u), "{\"egress\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"ip\":\"") - 1u), "\",\"ip\":\""}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(iface_name(protocore_physical_egress_kind()))), MMGR_VU64((embed_u64)(PhysicalV.ip[0])), MMGR_VU64((embed_u64)(PhysicalV.ip[1])), MMGR_VU64((embed_u64)(PhysicalV.ip[2])), MMGR_VU64((embed_u64)(PhysicalV.ip[3]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 5u); }());
        send_text(id, 200, "application/json", body);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
