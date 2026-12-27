# KeepAlive - HTTP/1.1 persistent connections

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_KEEPALIVE`

## What this example teaches

By default, the server answers one request for each TCP connection, and closes it (`Connection: close`).
With keep-alive on, one connection serves many requests. That is a large gain when a browser gets a page
and its assets, or when a client does a poll of an endpoint. The important point: **your handler sees no
difference.** You write the same routes. The server decides keep-alive or close, and sends the correct
`Connection` header.

**The behavior rules.** Keep-alive follows the HTTP spec, with safety bounds:

- HTTP/1.1: the connection stays open unless the client sends `Connection: close`.
- HTTP/1.0: it closes unless the client sends `Connection: keep-alive`.
- Error responses (400/413/414) always close - the next request boundary is unknown after a parse error.
- Each connection serves at most `PROTOCORE_KEEPALIVE_MAX_REQUESTS`, then closes.
- The `conn_timeout` sweep still takes back each idle connection.

**There is no API to learn.** The flag changes the behavior of the transport, and each handler below is
usual. A client can poll the `/time` route again and again over the same socket,
and see that the socket stays the same:

```cpp
on_http("/time", HTTP_GET, [](embed_u8 id, HttpReq *) {
    char buf[32];
    snprintf(buf, EMBED_SIZEOF(buf), "uptime_ms=%lu", (unsigned long)millis());
    send_text(id, 200, "text/plain", buf);
});
```

**A note on the build flag.** `PROTOCORE_ENABLE_KEEPALIVE` must get to the library build. Thus give it as
a `build_flag`, because a `#define` in the sketch only affects the sketch. You
can also tune `PROTOCORE_KEEPALIVE_MAX_REQUESTS` the same way.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_KEEPALIVE=1 -DMAX_CONNS=2" \
  --lib="." examples/L4-Transport/KeepAlive/KeepAlive.ino
```

```sh
curl -v http://<ip>/                              # note "Connection: keep-alive"
curl -v http://<ip>/ http://<ip>/time http://<ip>/   # one socket serves all three
```

## Annotated source

The complete sketch ([`KeepAlive.ino`](KeepAlive.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file KeepAlive.ino
 * @brief HTTP/1.1 persistent connections (keep-alive).
 *
 * With PROTOCORE_ENABLE_KEEPALIVE the server reuses one TCP connection for many
 * requests instead of closing after each response - the big win when a browser
 * loads a page plus its assets, or a client polls an endpoint. Behavior:
 *   - HTTP/1.1: connection stays open unless the client sends `Connection: close`
 *   - HTTP/1.0: closes unless the client sends `Connection: keep-alive`
 *   - error responses (400/413/414) always close (unknown next-request boundary)
 *   - each connection serves at most PROTOCORE_KEEPALIVE_MAX_REQUESTS, then closes
 *   - idle connections are still reclaimed by the conn_timeout sweep
 *
 * It is fully transparent to handler code - you write the same routes; the
 * server picks keep-alive vs close and emits the right `Connection` header.
 *
 * Flash, open Serial @ 115200 for the IP, then watch one connection serve many
 * requests:
 *   curl -v http://<ip>/                 # note "Connection: keep-alive"
 *   curl -v http://<ip>/ http://<ip>/time http://<ip>/         # reuses the socket
 *
 * NOTE: optional features are gated by a compile flag the *library* sources must
 * also see. The `#define` below documents intent, but for PlatformIO enable it
 * for the whole build, e.g. in platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_KEEPALIVE=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.) A define in the
 * sketch alone does not reach the separately compiled library .cpp.
 */

#define PROTOCORE_ENABLE_KEEPALIVE 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const char PAGE[] = "<!doctype html><html><body><h1>Keep-Alive demo</h1>"
                           "<p>This page and its requests are served over one persistent connection.</p>"
                           "<p><a href=\"/time\">/time</a></p></body></html>";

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

    on_http("/", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/html", PAGE); });

    // A tiny endpoint a client can poll repeatedly over the same socket.
    on_http("/time", HTTP_GET, [](embed_u8 id, HttpReq *) {
        char buf[32];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("uptime_ms=") - 1u), "uptime_ms="}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)millis()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = values, .nvals = 1u); }());
        send_text(id, 200, "text/plain", buf);
    });

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
    else
    {
        Serial.println("HTTP server (keep-alive) on :80");
    }
}

void loop()
{
    handle();
}
```
