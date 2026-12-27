// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file EspNow.ino
 * @brief ESP-NOW peer messaging (PROTOCORE_ENABLE_ESPNOW).
 *
 * Connectionless peer-to-peer radio messaging - no AP, no IP. Each board
 * broadcasts a counter every 2 s and prints any framed message it receives.
 * Flash two boards (same channel) and they see each other over the Serial monitor.
 *
 * Each message carries a 1-byte type, and thus a receiver can demux it. Here type 1 = "counter".
 * To bridge into the web server, call this library's ws_send_* from the receive
 * callback to fan ESP-NOW traffic out to browser WebSocket clients.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_ESPNOW=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_ESPNOW 1

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/radio/espnow/espnow.h"

static const embed_u8 MSG_COUNTER = 1;
static const embed_u8 CHANNEL = 1;

static void on_espnow(const embed_u8 mac[6], embed_u8 type, const embed_u8 *payload, embed_word len)
{
    Serial.printf("rx from %02x:%02x:%02x:%02x:%02x:%02x type=%u: ", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                  type);
    Serial.write(payload, len);
    Serial.println();
}

void setup()
{
    Serial.begin(115200);
    // ESP-NOW needs the radio up but not associated; STA mode pinned to a fixed channel.
    PhysicalV.wifi.channel = CHANNEL;
    Physical.wifi_radio_init(protocore_physical_span());

    EspnowV.begin_args.channel = CHANNEL;
    EspnowV.begin_args.cb = on_espnow;
    Espnow.begin(protocore_espnow_span());
    if (!EspnowV.ok)
    {
        Serial.println("ESP-NOW init failed");
        return;
    }
    embed_u8 mac[6];
    PhysicalV.read.mac = mac;
    Physical.egress_mac(protocore_physical_span());
    Serial.printf("ESP-NOW up on channel %u, my MAC %02x:%02x:%02x:%02x:%02x:%02x\n", CHANNEL, mac[0], mac[1], mac[2],
                  mac[3], mac[4], mac[5]);
}

void loop()
{
    static embed_u32 last = 0;
    static embed_u32 n = 0;
    if (millis() - last >= 2000)
    {
        last = millis();
        char msg[24];
        int len = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("count=") - 1u), "count="}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)n++))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(msg), .cap = (embed_word)(EMBED_SIZEOF(msg)), .spec = spec, .vals = values, .nvals = 1u); }());
        EspnowV.broadcast_args.type = MSG_COUNTER;
        EspnowV.broadcast_args.payload = (const embed_u8 *)msg;
        EspnowV.broadcast_args.len = (embed_word)len;
        Espnow.broadcast(protocore_espnow_span());
        bool ok = EspnowV.ok;
        Serial.printf("broadcast %s -> %s\n", msg, ok ? "ok" : "FAIL");
    }
}
