// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file OtaRollback.ino
 * @brief OTA rollback protection / soft-brick safeguard (PROTOCORE_ENABLE_OTA_ROLLBACK).
 *
 * After an OTA update the new image boots PENDING_VERIFY. Each loop this runs a
 * self-test (here: WiFi up + healthy heap) and ticks the rollback service: a
 * passing self-test commits the image, a failing one (or no confirm within
 * PROTOCORE_OTA_CONFIRM_WINDOW_MS) rolls back to the previous image - so a bad update
 * self-heals instead of soft-bricking. GET /ota-state shows the current state.
 *
 * Requires the bootloader's app-rollback support
 * (CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE) to actually roll back.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_OTA_ROLLBACK=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_OTA_ROLLBACK 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/update/ota_rollback/ota_rollback.h"

static embed_u8 ota_rollback_work[16]; // the borrow an entry takes; OtaRollback never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static bool self_test()
{
    return protocore_physical_wifi_up() && ESP.getFreeHeap() > 20000; // your real health checks here
}

void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/ota-state", HTTP_GET, [](embed_u8 id, HttpReq *) {
        char b[48];
        OtaRollback.state(ota_rollback_work);
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"img_state\":") - 1u), "{\"img_state\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)OtaRollbackV.img_state))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }());
        send_text(id, 200, "application/json", b);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    // Confirm (or roll back) a freshly updated image. A no-op once committed or on
    // a normally booted image.
    static bool done = false;
    if (!done)
    {
        OtaRollbackV.self_test_ok = self_test();
        OtaRollback.tick(ota_rollback_work);
        protocore_ota_action a = OtaRollbackV.action;
        if (a == protocore_ota_action::PROTOCORE_OTA_COMMIT)
        {
            Serial.println("[ota] image committed");
            done = true;
        }
    }
    handle();
}
