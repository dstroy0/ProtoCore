# FormParams - reading urlencoded form fields

**Layer:** L6 Presentation · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

This shows the three access functions for request data together. `HttpParser.get_form` is for the
`application/x-www-form-urlencoded` body fields, `HttpParser.get_query` is for the parameters of the query
string, and `HttpParser.get_header` is for the request headers. They take no memory from the heap, and each reads
into a buffer that the caller gives.

**Form fields on demand.** `HttpParser.get_form` reads a named field out of the body
into your buffer, and returns if it found it. It works only with the
`Content-Type: application/x-www-form-urlencoded` header. It returns the raw value with no decode, as
`HttpParser.get_query` does:

```cpp
char name[48];
char email[64];
bool have_name = HttpParser.get_form(protocore_http_parser_span(), req, "name", name, EMBED_SIZEOF(name));
bool have_email = HttpParser.get_form(protocore_http_parser_span(), req, "email", email, EMBED_SIZEOF(email));
```

**More than one source.** A `?debug=1` query parameter (read with `HttpParser.get_query`) turns on more
output. That output also shows the `User-Agent` header (read with `HttpParser.get_header`). Thus one request reads from
the body, the query string and a header at the same time:

```cpp
const char *debug = HttpParser.get_query(protocore_http_parser_span(), req, "debug");
if (debug && strcmp(debug, "1") == 0) {
    const char *ua = HttpParser.get_header(protocore_http_parser_span(), req, "User-Agent");
    // ...include ua in the response...
}
```

With neither field, the answer is `400`. Else the handler sends them back as JSON, built with `snprintf`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/FormParams/FormParams.ino
```

```sh
curl -X POST http://<ip>/form -d "name=ada&email=ada@example.com"
curl -X POST "http://<ip>/form?debug=1" -d "name=ada&email=ada@example.com"
```

## Annotated source

The complete sketch ([`FormParams.ino`](FormParams.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file FormParams.ino
 * @brief Reading `application/x-www-form-urlencoded` POST fields.
 *
 * HttpParser.get_form parses a named field out of the request body on demand into a
 * caller-supplied buffer. It reads only a request with the
 * `Content-Type: application/x-www-form-urlencoded` header, and returns the raw
 * (un-decoded) value, as HttpParser.get_query does. The sketch also reads a query-string
 * parameter (HttpParser.get_query) and a request header (HttpParser.get_header).
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl -X POST http://<ip>/form -d "name=ada&email=ada@example.com"
 *   curl -X POST "http://<ip>/form?debug=1" -d "name=ada&email=ada@example.com"
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// POST /form - echo the urlencoded "name" and "email" fields back as JSON.
void handle_form(embed_u8 slot_id, HttpReq *req)
{
    char name[48];
    char email[64];
    bool have_name = HttpParser.get_form(protocore_http_parser_span(), req, "name", name, EMBED_SIZEOF(name));
    bool have_email = HttpParser.get_form(protocore_http_parser_span(), req, "email", email, EMBED_SIZEOF(email));

    if (!have_name && !have_email)
    {
        send_text(slot_id, 400, "text/plain", "expected urlencoded body with name= / email=");
        return;
    }

    // ?debug=1 in the query string mirrors the User-Agent header back too.
    const char *debug = HttpParser.get_query(protocore_http_parser_span(), req, "debug");
    char body[256];
    if (debug && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (debug), .cap = MMGR_CARCER_MAX, .other = ("1"), .ci = EMBED_FALSE)) == 0)
    {
        const char *ua = HttpParser.get_header(protocore_http_parser_span(), req, "User-Agent");
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"name\":\"") - 1u), "{\"name\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"email\":\"") - 1u), "\",\"email\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"ua\":\"") - 1u), "\",\"ua\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(have_name ? name : "")), MMGR_VSTR((const char *)(have_email ? email : "")), MMGR_VSTR((const char *)(ua ? ua : ""))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 3u); }());
    }
    else
    {
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"name\":\"") - 1u), "{\"name\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"email\":\"") - 1u), "\",\"email\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(have_name ? name : "")), MMGR_VSTR((const char *)(have_email ? email : ""))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 2u); }());
    }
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

    on_http("/form", HTTP_POST, handle_form);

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
```
