# FormParams - reading urlencoded form fields

**Layer:** L6 Presentation · **Build flags:** none (core features only)

## What this example teaches

This shows the three access functions for request data together. `http_get_form()` is for the
`application/x-www-form-urlencoded` body fields, `http_get_query()` is for the parameters of the query
string, and `http_get_header()` is for the request headers. They take no memory from the heap, and each reads
into a buffer that the caller gives.

**Form fields on demand.** `http_get_form()` reads a named field out of the body
into your buffer, and returns if it found it. It works only with the
`Content-Type: application/x-www-form-urlencoded` header. It returns the raw value with no decode, as
`http_get_query()` does:

```cpp
char name[48], email[64];
bool have_name  = http_get_form(req, "name",  name,  sizeof(name));
bool have_email = http_get_form(req, "email", email, sizeof(email));
```

**More than one source.** A `?debug=1` query parameter (read with `http_get_query`) turns on more output.
That output also shows the `User-Agent` header (read with `http_get_header`). Thus one request reads from
the body, the query string and a header at the same time:

```cpp
const char *debug = http_get_query(req, "debug");
if (debug && strcmp(debug, "1") == 0) {
    const char *ua = http_get_header(req, "User-Agent");
    // ...include ua in the response...
}
```

With neither field, the answer is `400`. Else the handler sends them back as JSON, built with `snprintf`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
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
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file FormParams.ino
 * @brief Reading `application/x-www-form-urlencoded` POST fields.
 *
 * http_get_form() parses a named field out of the request body on demand into a
 * caller-supplied buffer. It is gated on the
 * `Content-Type: application/x-www-form-urlencoded` header and returns the raw
 * (un-decoded) value, matching http_get_query(). Query-string params
 * (http_get_query) and request headers (http_get_header) are also shown.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl -X POST http://<ip>/form -d "name=ada&email=ada@example.com"
 *   curl -X POST "http://<ip>/form?debug=1" -d "name=ada&email=ada@example.com"
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// POST /form - echo the urlencoded "name" and "email" fields back as JSON.
void handle_form(uint8_t slot_id, HttpReq *req)
{
    char name[48];
    char email[64];
    bool have_name = HttpParser.get_form(protocore_http_parser_span(), req, "name", name, sizeof(name));
    bool have_email = HttpParser.get_form(protocore_http_parser_span(), req, "email", email, sizeof(email));

    if (!have_name && !have_email)
    {
        send_text(slot_id, 400, "text/plain", "expected urlencoded body with name= / email=");
        return;
    }

    // ?debug=1 in the query string mirrors the User-Agent header back too.
    const char *debug = HttpParser.get_query(protocore_http_parser_span(), req, "debug");
    char body[256];
    if (debug && strcmp(debug, "1") == 0)
    {
        const char *ua = HttpParser.get_header(protocore_http_parser_span(), req, "User-Agent");
        snprintf(body, sizeof(body), "{\"name\":\"%s\",\"email\":\"%s\",\"ua\":\"%s\"}", have_name ? name : "",
                 have_email ? email : "", ua ? ua : "");
    }
    else
    {
        snprintf(body, sizeof(body), "{\"name\":\"%s\",\"email\":\"%s\"}", have_name ? name : "",
                 have_email ? email : "");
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    on_http("/form", HTTP_POST, handle_form);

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
```
