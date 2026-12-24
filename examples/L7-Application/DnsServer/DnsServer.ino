// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file DnsServer.ino
 * @brief Run a tiny DNS server so LAN devices can use names, not IPs (PROTOCORE_ENABLE_DNS_SERVER).
 *
 * On a network with no real DNS (offline, air-gapped, a lab bench), nothing turns
 * "printer.lan" into an address. This makes the ESP32 answer those lookups from a small table
 * you fill in - a companion to the NTP server (example 58) for self-hosted infrastructure.
 * It also registers its own name, so `esp32.lan` resolves to this board.
 *
 * Point another device's DNS at this board's IP, then `nslookup printer.lan <board-ip>`.
 *
 * Build flags (PlatformIO): `-DPROTOCORE_ENABLE_DNS_SERVER=1`
 */

#define PROTOCORE_ENABLE_DNS_SERVER 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/dns/dns_server/dns_server.h"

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

    // The name -> IPv4 records this server will answer. Edit these for your network.
    DnsServerV.rec.name = "esp32.lan";
    DnsServerV.rec.a = PhysicalV.ip[0];
    DnsServerV.rec.b = PhysicalV.ip[1];
    DnsServerV.rec.c = PhysicalV.ip[2];
    DnsServerV.rec.d = PhysicalV.ip[3];
    DnsServer.add(protocore_dns_server_span()); // this board, by name
    DnsServerV.rec.name = "printer.lan";
    DnsServerV.rec.a = 192;
    DnsServerV.rec.b = 168;
    DnsServerV.rec.c = 1;
    DnsServerV.rec.d = 50;
    DnsServer.add(protocore_dns_server_span());
    DnsServerV.rec.name = "nas.lan";
    DnsServerV.rec.a = 192;
    DnsServerV.rec.b = 168;
    DnsServerV.rec.c = 1;
    DnsServerV.rec.d = 60;
    DnsServer.add(protocore_dns_server_span());

    DnsServer.begin(protocore_dns_server_span());
    if (DnsServerV.ok)
    {
        Serial.println("DNS server on UDP/53 (point a device's DNS here, then: nslookup printer.lan <this-ip>)");
    }
    else
    {
        Serial.println("DNS server failed to bind :53");
    }
}

void loop()
{
    handle(); // the service step of the library: it gives each datagram to its handler
}
