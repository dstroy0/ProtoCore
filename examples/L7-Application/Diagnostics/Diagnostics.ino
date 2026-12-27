// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Diagnostics.ino
 * @brief Build configuration endpoint (PROTOCORE_ENABLE_DIAG).
 *
 * diag(slot_id) serves a JSON snapshot of the enabled features and buffer
 * sizes. Every value in it is a compile-time constant. Handy while developing;
 * it exposes the build configuration. Thus keep it OFF (or behind auth) in
 * production.
 *
 * NOTE: this feature is compiled into the library only when PROTOCORE_ENABLE_DIAG
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_DIAG=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, open Serial @ 115200 for the IP, then GET http://<ip>/diag.
 */

#define PROTOCORE_ENABLE_DIAG 1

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

    on_http("/diag", HTTP_GET, [](embed_u8 id, HttpReq *) { diag(id); });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
