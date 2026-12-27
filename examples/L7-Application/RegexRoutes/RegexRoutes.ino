// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file RegexRoutes.ino
 * @brief Match routes with a bounded, allocation-free regular expression.
 *
 * on_regex() matches the whole request path against a small regex subset:
 * `.`, quantifiers `* + ?`, classes `[...]`/`[^...]` with `a-z` ranges, the
 * shorthands `\d \w \s`, and `\` escapes. It is non-capturing (use `:name` path
 * params to capture) and bounded by RE_MAX_STEPS so it stays deterministic.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl http://<ip>/sensor/42        -> 200   (digits only)
 *   curl http://<ip>/sensor/abc       -> 404
 *   curl http://<ip>/img/cat.png      -> 200
 *   curl http://<ip>/img/cat.gif      -> 404
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


void handle_sensor(embed_u8 slot_id, HttpReq *req)
{
    char body[96];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"path\":\"") - 1u), "{\"path\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"matched\":\"numeric sensor id\"}") - 1u), "\",\"matched\":\"numeric sensor id\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(req->path))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 1u); }());
    send_text(slot_id, 200, "application/json", body);
}

void handle_png(embed_u8 slot_id, HttpReq *req)
{
    char body[96];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"path\":\"") - 1u), "{\"path\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"matched\":\"png image\"}") - 1u), "\",\"matched\":\"png image\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(req->path))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 1u); }());
    send_text(slot_id, 200, "application/json", body);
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

    on_regex("/sensor/[0-9]+", HTTP_GET, handle_sensor); // only numeric ids
    on_regex("/img/.+\\.png", HTTP_GET, handle_png);     // only *.png paths

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on port 80");
}

void loop()
{
    handle();
}
