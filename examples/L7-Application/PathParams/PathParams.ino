// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file PathParams.ino
 * @brief Capturing `:name` segments from the request path.
 *
 * A route path containing one or more `:name` segments captures the matching
 * path segment; the value is read back with http_get_param(). Literal segments
 * must match exactly. Up to MAX_PATH_PARAMS (default 4) per route.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl http://<ip>/users/42
 *   curl http://<ip>/users/42/posts/hello-world
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// GET /users/:id
void handle_user(uint8_t slot_id, HttpReq *req)
{
    const char *id = HttpParser.get_param(protocore_http_parser_span(), req, "id");
    char body[96];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"user_id\":\"") - 1u), "{\"user_id\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(id ? id : "?"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (size_t)(sizeof(body)), .spec = spec, .vals = values, .nvals = 1u); }());
    send_text(slot_id, 200, "application/json", body);
}

// GET /users/:id/posts/:slug  - two captured segments.
void handle_user_post(uint8_t slot_id, HttpReq *req)
{
    const char *id = HttpParser.get_param(protocore_http_parser_span(), req, "id");
    const char *slug = HttpParser.get_param(protocore_http_parser_span(), req, "slug");
    char body[160];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"user_id\":\"") - 1u), "{\"user_id\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\",\"slug\":\"") - 1u), "\",\"slug\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(id ? id : "?")), MMGR_VSTR((const char *)(slug ? slug : "?"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (size_t)(sizeof(body)), .spec = spec, .vals = values, .nvals = 2u); }());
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    // Register the more specific route first; routes match in registration order.
    on_http("/users/:id/posts/:slug", HTTP_GET, handle_user_post);
    on_http("/users/:id", HTTP_GET, handle_user);

    int32_t result = begin_http(80, NULL);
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
