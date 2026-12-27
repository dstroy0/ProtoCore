// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file AuthLockout.ino
 * @brief Brute-force lockout for HTTP auth (PROTOCORE_ENABLE_AUTH_LOCKOUT).
 *
 * Adds a per-source-IP guard in front of authenticated routes: after a few wrong
 * passwords from one address, that address is locked out with an exponential
 * backoff and gets 429 Too Many Requests + Retry-After (no credential check)
 * instead of unlimited guesses. A correct login clears the address immediately.
 * State lives in a fixed BSS table (no heap).
 *
 * NOTE: enable the lockout for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_AUTH=1 -DPROTOCORE_ENABLE_AUTH_LOCKOUT=1 -DMAX_CONNS=2
 * (Arduino IDE: the build_opt.h beside this sketch already sets them. Thus it builds as it is.)
 *
 * Try: repeat `curl -u admin:wrong http://<ip>/secret` until you get 429, then
 * `curl -u admin:s3cret http://<ip>/secret` once the Retry-After elapses.
 */

#define PROTOCORE_ENABLE_AUTH_LOCKOUT 1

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

    on_http("/", HTTP_GET,
              [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "public page"); });

    // Protected route. Repeated wrong passwords from one IP trip the lockout
    // (429) with exponential backoff; the tuning lives in protocore_config.h
    // (PROTOCORE_AUTH_LOCKOUT_THRESHOLD / _BASE_MS / _MAX_MS).
    on_http_auth(
        "/secret", HTTP_GET,
        [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "authenticated!"); }, "Restricted", "admin",
        "s3cret", EMBED_FALSE);

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
