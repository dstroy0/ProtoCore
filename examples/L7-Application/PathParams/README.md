# PathParams - capturing `:name` path segments

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

A route path can contain `:name` segments that capture the matching part of the
request path; you read the captured value back with `HttpParser.get_param`. Literal
segments must match exactly, and a route may capture up to `MAX_PATH_PARAMS`
(default 4) segments.

**Name and read the parameters.** Put `:id` (or other names) in the path. In the handler,
`HttpParser.get_param(protocore_http_parser_span(), req, "id")` returns the value from the path:

```cpp
// route: /users/:id
const char *id = HttpParser.get_param(protocore_http_parser_span(), req, "id");
// route: /users/:id/posts/:slug  -> two captures
const char *slug = HttpParser.get_param(protocore_http_parser_span(), req, "slug");
```

**The registration order is important.** The router tries the routes in the order of their registration.
Thus register the more specific route first. Here that is `/users/:id/posts/:slug` before `/users/:id`.
Else the second route would also match the paths of the first:

```cpp
on_http("/users/:id/posts/:slug", HTTP_GET, handle_user_post); // more specific first
on_http("/users/:id", HTTP_GET, handle_user);
```

For a pattern match that is more than simple segments (only digits, file extensions), see
[RegexRoutes](../RegexRoutes).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/PathParams/PathParams.ino
```

```sh
curl http://<ip>/users/42
curl http://<ip>/users/42/posts/hello-world
```

## Annotated source

The complete sketch ([`PathParams.ino`](PathParams.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file PathParams.ino
 * @brief Capturing `:name` segments from the request path.
 *
 * A route path containing one or more `:name` segments captures the matching
 * path segment, and HttpParser.get_param reads the value back. Literal segments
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
void handle_user(embed_u8 slot_id, HttpReq *req)
{
    const char *id = HttpParser.get_param(protocore_http_parser_span(), req, "id");
    char body[96];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"user_id\":\"") - 1u), "{\"user_id\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(id ? id : "?"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 1u); }());
    send_text(slot_id, 200, "application/json", body);
}

// GET /users/:id/posts/:slug  - two captured segments.
void handle_user_post(embed_u8 slot_id, HttpReq *req)
{
    const char *id = HttpParser.get_param(protocore_http_parser_span(), req, "id");
    const char *slug = HttpParser.get_param(protocore_http_parser_span(), req, "slug");
    char body[160];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"user_id\":\"") - 1u), "{\"user_id\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"slug\":\"") - 1u), "\",\"slug\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(id ? id : "?")), MMGR_VSTR((const char *)(slug ? slug : "?"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 2u); }());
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

    // Register the more specific route first; routes match in registration order.
    on_http("/users/:id/posts/:slug", HTTP_GET, handle_user_post);
    on_http("/users/:id", HTTP_GET, handle_user);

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
