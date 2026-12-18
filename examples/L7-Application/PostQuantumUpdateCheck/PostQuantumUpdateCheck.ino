// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file PostQuantumUpdateCheck.ino
 * @brief The check of an update image with HSS (RFC 8554) and XMSS (RFC 8391), over HTTP.
 *
 * The routes are those of update_check.h. POST /update/hss and POST /update/xmss take the length of a signature, the
 * signature, then the image. They answer 200 when the image verifies under the fixed key, and 403 when it does not.
 *
 * The device only verifies, as SP 800-208 sec 8.1 asks. The fixed keys are those of published vectors. Thus the
 * vectors of RFC 8554 Appendix F and of the XMSS KAT files give answers that a reader can check. A product puts the
 * public key of its vendor at the same place.
 *
 * The build flags are in build_opt.h. They turn on the two verifiers, and make the body buffer large enough for a
 * signature and an image.
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "update_check.h"

#if !PROTOCORE_ENABLE_LMS || !PROTOCORE_ENABLE_XMSS
#error "PostQuantumUpdateCheck needs the flags of its build_opt.h: PROTOCORE_ENABLE_LMS and PROTOCORE_ENABLE_XMSS"
#endif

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

    update_check_begin();
    int32_t result = begin_http(80, NULL);
    if (result < 0)
    {
        Serial.printf("begin_http() failed (error %d)\n", result);
        return;
    }
    Serial.println("Update check started on port 80: HSS and XMSS keys fixed");
}

void loop()
{
    handle();
}
