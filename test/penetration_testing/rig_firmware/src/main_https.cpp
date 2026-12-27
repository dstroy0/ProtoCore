// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main_https.cpp
 * @brief The HTTPS rig (env:rig_s3_https_hw): the sketch of examples/L4-Transport/HTTPS, with the counts of the
 *        classic ESP32.
 *
 * The rig serves the routes of the example over the TLS 1.3 engine on port 443. Its env keeps the high-water mark of
 * each tier of each MMgr cellblock. Run a load of HTTPS requests, and read the marks over JTAG with
 * build/scripts/s3_hw.py. Thus each pool of the classic profile gets the bytes that it needs.
 *
 * The S3 and the classic ESP32 are both 32-bit Xtensa parts. Thus a struct has the same size on each, and the marks of
 * this rig hold for the classic die. The Wi-Fi settings come from the RIG_WIFI_SSID and RIG_WIFI_PASS variables of the
 * environment.
 *
 * WARNING: the key pair is the public test key of RFC 8032 sec 7.1, TEST 1. Use it only on a test rig.
 */
#include "network_drivers/physical/physical/physical.h"
#include "protocore.h"
#include <Arduino.h>

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif

// RFC 8032 sec 7.1, TEST 1: the Ed25519 public key.
static const embed_u8 SERVER_PUBLIC_KEY[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

// RFC 8032 sec 7.1, TEST 1: the seed of that key.
static const embed_u8 SERVER_SEED[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

static void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "hello over TLS (the TLS 1.3 engine, no heap)\n");
}

void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("RIG_IP=%u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
    on_http("/", HTTP_GET, handle_root);
    const embed_i32 result = begin_tls(443, SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED,
                                       EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
    Serial.printf("TLS=%ld\n", (long)result);
}

void loop()
{
    handle();
}
