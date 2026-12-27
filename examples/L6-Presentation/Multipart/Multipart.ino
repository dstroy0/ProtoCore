// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Multipart.ino
 * @brief Parse a multipart/form-data POST body (RFC 7578) in place.
 *
 * POST /upload with a multipart body; Multipart.parse() splits it into parts and
 * Multipart.get_field() returns a named text field. The whole body must fit in
 * BODY_BUF_SIZE (no streaming). Thus this suits small form fields / tiny uploads.
 * A test form is served at /.
 *
 * Flash, open Serial @ 115200 for the IP, then browse to http://<ip>/.
 */

#define PROTOCORE_ENABLE_MULTIPART 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static embed_u8 multipart_work[16]; // the borrow an entry takes; Multipart never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const char FORM[] = "<!doctype html><meta charset=utf-8><title>upload</title>"
                           "<form method=POST action=/upload enctype=multipart/form-data>"
                           "<input name=name placeholder=name> "
                           "<input type=file name=file> <button>upload</button></form>";

void handle_upload(embed_u8 id, HttpReq *req)
{
    MultipartBody mp;
    if (!Multipart.parse(multipart_work, req, &mp))
    {
        send_text(id, 400, "text/plain", "expected multipart/form-data (and within BODY_BUF_SIZE)");
        return;
    }
    const char *name = Multipart.get_field(multipart_work, &mp, "name");
    char out[160];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("parsed ") - 1u), "parsed "}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" part(s); field 'name' = ") - 1u), " part(s); field 'name' = "}, MMGR_STR, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(mp.part_count)), MMGR_VSTR((const char *)(name ? name : "(absent)"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(out), .cap = (embed_word)(EMBED_SIZEOF(out)), .spec = spec, .vals = values, .nvals = 2u); }());
    send_text(id, 200, "text/plain", out);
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

    on_http("/", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/html", FORM); });
    on_http("/upload", HTTP_POST, handle_upload);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
