# ChunkedResponse - streaming a response of unknown length

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

When you do not know the response size before you start, or when it is large, stream it with the HTTP
chunked transfer encoding. Then you do not need to build the whole body in a buffer.

`send_chunked()` writes the status and the headers (`Transfer-Encoding: chunked`). Then it gets the body
from your generator one part at a time, puts each part in a chunk, and writes the last chunk. Thus the
output size has no limit, but the memory stays constant.

The send follows the TCP window, across loops. Thus the server never cuts a body that is larger than the
send buffer.

**A pull generator (`ChunkSource`).** You pass a function that writes the next
body bytes into `buf` (up to `cap`) and returns the count, or `0` to end. It
tracks its position in a `ctx` you provide - one call produces one chunk:

```cpp
struct LinesCtx { int i, n; };
static embed_word lines_source(embed_u8 *buf, embed_word cap, void *vctx) {
    LinesCtx *c = (LinesCtx *)vctx;
    if (c->i >= c->n) return 0;                                  // end of body
    int len = snprintf((char *)buf, cap, "line %d of %d\n", c->i + 1, c->n);
    c->i++;
    return (embed_word)(len < (int)cap ? len : (int)cap);            // one chunk
}
...
static LinesCtx ctx; ctx.i = 0; ctx.n = 50;                      // must outlive the call
send_chunked(slot_id, 200, "text/plain", lines_source, &ctx);
```

The `ctx` must stay longer than `send_chunked()`, because a large body ends on a later loop. Thus it is
`static`, and not on the stack. The same `send_chunked()` is what the binary
[CBOR](../../L6-Presentation/Cbor) and
[MessagePack](../../L6-Presentation/MsgPack) examples use to stream binary
payloads.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/ChunkedResponse/ChunkedResponse.ino
```

```sh
curl -N http://<ip>/stream     # 50 lines arrive incrementally
curl -N http://<ip>/count      # one number per chunk
```

## Annotated source

The complete sketch ([`ChunkedResponse.ino`](ChunkedResponse.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ChunkedResponse.ino
 * @brief Streaming a response of unknown length with chunked transfer.
 *
 * send_chunked() writes the status + headers (Transfer-Encoding: chunked), then
 * pulls the body from a ChunkSource generator one piece at a time, adding the
 * chunk framing and the terminating chunk. The generator returns the next bytes
 * each call (0 to end) and tracks its position in a ctx. Thus the server can page an
 * arbitrarily large body to the socket in constant memory, pacing with the TCP
 * window across loops - no big buffer, no truncation.
 *
 * NOTE: the ctx must stay valid after the response (the body can finish on a later
 * loop). Thus it is static here, and not on the stack of the handler.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl -N http://<ip>/stream     # watch 50 lines arrive incrementally
 *   curl -N http://<ip>/count      # one number per chunk
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Source: emit `n` numbered lines, one line per chunk, resuming from ctx->i.
struct LinesCtx
{
    int i, n;
};
static embed_word lines_source(embed_u8 *buf, embed_word cap, void *vctx)
{
    LinesCtx *c = (LinesCtx *)vctx;
    if (c->i >= c->n)
    {
        return 0; // done
    }
    int len = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("line ") - 1u), "line "}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" of ") - 1u), " of "}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(c->i + 1)), MMGR_VI64((embed_i64)(c->n))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = values, .nvals = 2u); }());
    c->i++;
    return (embed_word)(len < (int)cap ? len : (int)cap);
}

// Source: "counting up", then 0..10, then "done", one piece per chunk.
struct CountCtx
{
    int step;
};
static embed_word count_source(embed_u8 *buf, embed_word cap, void *vctx)
{
    CountCtx *c = (CountCtx *)vctx;
    int s = c->step++;
    if (s == 0)
    {
        return (embed_word)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("counting up:\n") - 1u), "counting up:\n"}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = nullptr, .nvals = 0u); }());
    }
    if (s <= 11)
    {
        return (embed_word)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("  ") - 1u), "  "}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(s - 1))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = values, .nvals = 1u); }());
    }
    if (s == 12)
    {
        return (embed_word)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("done\n") - 1u), "done\n"}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = nullptr, .nvals = 0u); }());
    }
    return 0; // done
}

void handle_stream(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    static LinesCtx ctx; // static: must outlive send_chunked (body may span loops)
    ctx.i = 0;
    ctx.n = 50;
    send_chunked(slot_id, 200, "text/plain", lines_source, &ctx);
}

void handle_count(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    static CountCtx ctx;
    ctx.step = 0;
    send_chunked(slot_id, 200, "text/plain", count_source, &ctx);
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

    on_http("/stream", HTTP_GET, handle_stream);
    on_http("/count", HTTP_GET, handle_count);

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
