# Middleware - a composable request pipeline

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

`use()` registers a middleware step, which runs before each request gets to its route handler. The steps
run in the order of their registration. Each step returns `MW_NEXT` to go on, or `MW_HALT` to stop the
chain (after it sends its own response).

A rate limiter of the library, with a fixed window, runs before the chain. This shows a log step, a step
that adds a header, a hard gate, and the limiter together.

**The chain.** Three middleware steps. One logs each request (also a request with no match). One adds a
response header. One blocks `/admin` completely:

```cpp
static MwResult mw_log(embed_u8 slot_id, HttpReq *req) {
    Serial.printf("[req %lu] %s %s\n", ++request_count, req->method, req->path);
    return MwResult::MW_NEXT;                               // fall through
}
static MwResult mw_block_admin(embed_u8 slot_id, HttpReq *req) {
    if (strcmp(req->path, "/admin") == 0) {
        send_text(slot_id, 403, "text/plain", "blocked by middleware");
        return MwResult::MW_HALT;                          // the route handler is never reached
    }
    return MwResult::MW_NEXT;
}
...
use(mw_log);
use(mw_brand);
use(mw_block_admin);
```

A middleware can queue response headers with `add_response_header()` (as
`mw_brand` does with `X-Powered-By`). Thus a concern of each route is in one place, and not in each
handler.

**The rate limiter.** `enable_rate_limit(max, window_ms)` puts a limiter with a fixed window before the
chain. When more than `max` requests arrive in the window, each later request gets `429` and `Retry-After`
by itself:

```cpp
enable_rate_limit(5, 10000); // 5 requests / 10 s
```

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Middleware/Middleware.ino
```

```sh
curl -D - http://<ip>/                         # see X-Powered-By stamped by middleware
for i in $(seq 1 8); do curl -s -o /dev/null -w "%{http_code} " http://<ip>/ping; done; echo  # some 429s
curl http://<ip>/admin                          # 403 from the gate middleware
```

## Annotated source

The complete sketch ([`Middleware.ino`](Middleware.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Middleware.ino
 * @brief Composable middleware chain + the built-in rate limiter.
 *
 * use() registers a Middleware that runs - in registration order - before every
 * request reaches its route handler. A middleware returns MwResult::MW_NEXT to fall
 * through, or MwResult::MW_HALT to short-circuit (after sending its own response). Common
 * uses: request logging, header stamping, custom gating.
 *
 * enable_rate_limit(max, window_ms) installs a fixed-window limiter that runs
 * ahead of the chain: once more than `max` requests arrive within `window_ms`,
 * further requests get 429 + Retry-After instead of being dispatched.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl -D - http://<ip>/        # note X-Powered-By stamped by middleware
 *   # trip the limiter (5 req / 10 s here): some 429s
 *   for i in $(seq 1 8); do curl -s -o /dev/null -w "%{http_code} " http://<ip>/ping; done; echo
 * Watch the Serial log: every request prints "[req N] METHOD path".
 */

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static unsigned long request_count = 0;

// Logging middleware: observe every request (even unmatched 404s), fall through.
static MwResult mw_log(embed_u8 slot_id, HttpReq *req)
{
    (void)slot_id;
    request_count++;
    Serial.printf("[req %lu] %s %s\n", request_count, req->method, req->path);
    return MW_NEXT;
}

// Header-stamp middleware: queue a header onto every response.
static MwResult mw_brand(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot_id, "X-Powered-By", "ProtoCore");
    return MW_NEXT;
}

// Gate middleware: block a path outright, demonstrating MwResult::MW_HALT.
static MwResult mw_block_admin(embed_u8 slot_id, HttpReq *req)
{
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (req->path), .cap = MMGR_CARCER_MAX, .other = ("/admin"), .ci = EMBED_FALSE)) == 0)
    {
        send_text(slot_id, 403, "text/plain", "blocked by middleware");
        return MW_HALT; // handler is never reached
    }
    return MW_NEXT;
}

void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "hello from the handler");
}

void handle_ping(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "pong");
}

// Registered, but the gate middleware blocks it before we get here.
void handle_admin(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "you should never see this");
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

    use(mw_log);
    use(mw_brand);
    use(mw_block_admin);
    enable_rate_limit(5, 10000); // 5 requests / 10 s window

    on_http("/", HTTP_GET, handle_root);
    on_http("/ping", HTTP_GET, handle_ping);
    on_http("/admin", HTTP_GET, handle_admin);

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
