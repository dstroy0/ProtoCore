# ResponseHeaders - custom headers and cookies

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

A handler can add more response headers and cookies before it sends. Those headers wait in a fixed buffer
of the connection. The server puts them into the next `send()` / `send_empty()` / `redirect()` on that
connection. It removes them by itself at the start of the next request.

**The three calls.**

```cpp
proto_add_response_header(slot_id, "X-Api-Version", "1.2.5");          // arbitrary header line
set_cookie(slot_id, "session", "abc123", "Path=/; HttpOnly; Max-Age=3600"); // Set-Cookie + attrs
clear_response_headers(slot_id);                                 // discard anything queued so far
```

The `/cleared` route adds a header, then calls `clear_response_headers()` before it sends. Thus the header
does not come out. That is useful when a later code path decides that the earlier header was wrong. The
server drops a header that is too large, whole, and never cuts it in the middle of a line. Thus the
response stays valid.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/ResponseHeaders/ResponseHeaders.ino
```

```sh
curl -D - http://<ip>/headers     # X-Api-Version + Set-Cookie present
curl -D - http://<ip>/cleared     # no X-Scratch (cleared before send)
```

## Annotated source

The complete sketch ([`ResponseHeaders.ino`](ResponseHeaders.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ResponseHeaders.ino
 * @brief Custom response headers and cookies.
 *
 * Demonstrates queuing extra headers onto a response from inside a handler:
 *   - proto_add_response_header()   - arbitrary `Name: value` lines
 *   - set_cookie()            - `Set-Cookie` with optional attributes
 *   - clear_response_headers() - discard anything queued so far
 *
 * Queued headers live in a fixed per-connection buffer and are injected into the
 * next send() / send_empty() / redirect() on that slot, then cleared
 * automatically at the start of the next request. Oversized headers are dropped
 * whole (never truncated mid-line).
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   # see X-Api-Version + Set-Cookie in the response headers
 *   curl -D - http://<ip>/headers
 *   # clear_response_headers() wins: no X-Scratch on this one
 *   curl -D - http://<ip>/cleared
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// GET /headers - attach a custom header and a cookie, then respond.
void handle_headers(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot_id, "X-Api-Version", "1.2.5");
    set_cookie(slot_id, "session", "abc123", "Path=/; HttpOnly; Max-Age=3600");
    send_text(slot_id, 200, "text/plain", "custom header + cookie attached");
}

// GET /cleared - queue a header, then change our mind before sending.
void handle_cleared(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot_id, "X-Scratch", "should-not-appear");
    clear_response_headers(slot_id);
    send_text(slot_id, 200, "text/plain", "headers were cleared before send");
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

    // Keep the radio responsive (the Arduino default modem sleep delays the
    // first packet after an idle gap).

    on_http("/headers", HTTP_GET, handle_headers);
    on_http("/cleared", HTTP_GET, handle_cleared);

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
