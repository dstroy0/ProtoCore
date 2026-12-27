// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device physical (Layer 1) link bring-up test: exercises the physical/esp backend on real silicon end to end
// through ::Physical - wifi_init / eth_init, wifi_ready / eth_ready, egress_ip / egress, wifi_mac / egress_mac,
// wifi_ssid / wifi_channel / wifi_rssi - and prints "LT " lines over serial. A build with PROTOCORE_ENABLE_ETHERNET
// (the P4-POE-ETH) brings up the RMII Ethernet PHY; otherwise the S3 brings up the 802.11 station. A live RIG_IP and
// an egress interface class show that the L1 backend works on hardware, not only at compile time.
//
// Build/flash: S3 via pio (env rig_s3_linktest, WiFi); P4 via arduino-cli (p4/build_p4_linktest.sh, Ethernet).
#include <Arduino.h>

#include "network_drivers/physical/physical/physical.h"

// Credentials come from the build environment (sysenv RIG_WIFI_SSID / RIG_WIFI_PASS via the pio env), never
// committed - the placeholders below only keep an unconfigured build compiling.
#ifndef WIFI_SSID
#define WIFI_SSID "CHANGEME_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "CHANGEME_PASS"
#endif

static void lt_report(const char *tag)
{
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("LT %s RIG_IP=%u.%u.%u.%u\n", tag, PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2],
                  PhysicalV.ip[3]);
    const protocore_if_kind iface = protocore_physical_egress_kind();
    static const char *const names[] = {"ANY", "STA", "AP", "ETH"};
    const int kind = (int)iface;
    Serial.printf("LT %s egress_iface=%d (%s)\n", tag, kind, (kind >= 0 && kind <= 3) ? names[kind] : "?");
}

void setup()
{
    Serial.begin(115200);
    delay(2500); // USB-CDC enumeration window on the S3 native port
    Serial.println("LT boot: physical (L1) link-bringup test");

    embed_u8 mac[6] = {0};
    PhysicalV.read.mac = mac;
    Physical.wifi_mac(protocore_physical_span()); // WiFi STA MAC (zeros on an Ethernet-only device)
    if (PhysicalV.ok)
    {
        Serial.printf("LT wifi_sta_mac=%02x:%02x:%02x:%02x:%02x:%02x\n", mac[0], mac[1], mac[2], mac[3], mac[4],
                      mac[5]);
    }

#if PROTOCORE_ENABLE_ETHERNET
    Serial.println("LT link=ethernet (eth_init)");
    Physical.eth_init(protocore_physical_span());
    Serial.printf("LT eth_init=%d\n", (int)PhysicalV.ok);
    const embed_u32 t0 = millis();
    while (!protocore_physical_eth_up() && (millis() - t0) < 20000u)
    {
        delay(250);
    }
    Serial.printf("LT eth_ready=%d after %lums\n", (int)protocore_physical_eth_up(), (unsigned long)(millis() - t0));
#else
    Serial.printf("LT link=wifi-sta ssid=%s (wifi_init)\n", WIFI_SSID);
    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    Serial.printf("LT wifi_init=%d\n", (int)PhysicalV.ok);
    const embed_u32 t0 = millis();
    while (!protocore_physical_wifi_up() && (millis() - t0) < 25000u)
    {
        delay(250);
    }
    const bool up = protocore_physical_wifi_up();
    Serial.printf("LT wifi_ready=%d after %lums\n", (int)up, (unsigned long)(millis() - t0));
    if (up)
    {
        char ssid[33] = {0};
        PhysicalV.read.text = ssid;
        PhysicalV.read.cap = EMBED_SIZEOF(ssid);
        Physical.wifi_ssid(protocore_physical_span());
        Serial.printf("LT wifi ssid=%s channel=%u rssi=%d\n", ssid, (unsigned)protocore_physical_channel(),
                      (int)protocore_physical_rssi());
    }
#endif

    embed_u8 emac[6] = {0}; // the MAC on the wire (Ethernet PHY MAC on the P4, WiFi STA MAC on the S3)
    PhysicalV.read.mac = emac;
    Physical.egress_mac(protocore_physical_span());
    if (PhysicalV.ok)
    {
        Serial.printf("LT egress_mac=%02x:%02x:%02x:%02x:%02x:%02x\n", emac[0], emac[1], emac[2], emac[3], emac[4],
                      emac[5]);
    }
    else
    {
        Serial.println("LT egress_mac=<none> (no egress interface up)");
    }

    lt_report("up");
}

void loop()
{
    delay(3000);
    lt_report("tick");
}
