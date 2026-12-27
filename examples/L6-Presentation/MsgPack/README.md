# MsgPack - compact binary telemetry with MessagePack

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_MSGPACK`

## What this example teaches

This is the [CBOR example](../Cbor) in a different wire format, in the two directions.
`GET /telemetry.msgpack` writes the same `{heap, uptime, rssi}` map with the MessagePack writer, and streams
it as `application/msgpack`. `POST /decode` reads a MessagePack map from the request with the cursor
decoder. The writer and the decoder use no heap.

Many languages support MessagePack. Thus select it, and not CBOR, when the stack that receives the data
already uses it. The API and the pattern with no heap are the same.

**Encode with `mmgr_span`.** Start over a stack buffer, give the map size, write the pairs, check
`w.overflow`, and write `w.pos` bytes:

```cpp
embed_u8 buf[64];
mmgr_span w;
const SpatiumCfg w_args = {.buf =  buf, .cap = EMBED_SIZEOF(buf)};
w = spat.from(&w_args);
MsgPack.put_map(&w, 3);
MsgPack.put_str(&w, "heap"); MsgPack.put_uint(&w, ESP.getFreeHeap());
MsgPack.put_str(&w, "uptime"); MsgPack.put_uint(&w, millis() / 1000);
MsgPack.put_str(&w, "rssi"); MsgPack.put_int(&w, protocore_physical_rssi());
ctx.len = w.overflow ? 0 : w.pos;   // page these bytes out below
```

As with CBOR, the payload is binary. Thus the sketch sends it through `send_chunked()`, which is safe for
binary data, and not through `send()`, which takes a C string. `send_chunked()` gets the encoded bytes
from a `ChunkSource` generator, one part at a time, and the generator returns 0 to finish. The `ctx` of the
generator must stay valid after the call, and thus it is `static`.

**Decode with `mmgr_cspan`.** The cursor decoder is the reverse of the writer. Bind a reader to the bytes,
read the map header, then each key/value. Check `r.err` once at the end. After an error it stays set, and
thus one check covers the whole parse. Strings point directly into the source buffer, with no copy:

```cpp
mmgr_cspan r;
const SpatiumCfg r_args = {.cbuf =  req->body, .cap = req->body_len};
r = spat.cfrom(&r_args);
embed_word count;
if (!MsgPack.get_map(&r, &count)) { /* not a map */ }
for (embed_word i = 0; i < count && !r.err; i++) {
    const char *key; embed_word klen; embed_i64 val;
    if (!MsgPack.get_str(&r, &key, &klen) || !MsgPack.get_int(&r, &val)) break;
    // use key[0..klen) and val
}
if (r.err) { /* malformed / truncated */ }
```

Each read has a bounds check. Thus input with an error, or input that is too short, fails closed, and the
decoder does not read past the end. `MsgPack.peek()` reports the type of the next object, if you must
select a path on it.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MSGPACK=1 -DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/MsgPack/MsgPack.ino
```

```sh
curl -s http://<ip>/telemetry.msgpack | xxd
# decode side: post a one-pair map {"led": 1} (0x81 0xa3 'led' 0x01)
printf '\x81\xa3led\x01' | curl -s --data-binary @- http://<ip>/decode
```

## Annotated source

The complete sketch ([`MsgPack.ino`](MsgPack.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file MsgPack.ino
 * @brief Encode and decode compact binary MessagePack (PROTOCORE_ENABLE_MSGPACK).
 *
 * GET /telemetry.msgpack encodes a small {heap, uptime, rssi} map with the
 * zero-heap MessagePack writer into a stack buffer and streams the bytes as
 * application/msgpack (via the binary-safe chunked writer). POST /decode runs the
 * other direction: it parses a posted MessagePack map with the cursor decoder
 * (MsgPack.peek / MsgPack.get_*, no heap, pointing into the request buffer) and
 * echoes the parsed integer fields as text. MessagePack is a widely supported
 * compact binary format - the same idea as the CBOR example, in the format your
 * stack may prefer.
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_MSGPACK=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Try: curl -s http://<ip>/telemetry.msgpack | xxd
 *      printf '\x81\xa3led\x01' | curl -s --data-binary @- http://<ip>/decode
 */

#define PROTOCORE_ENABLE_MSGPACK 1

#include "protocore.h"
#include "memoria_operor/memoria_operor.h"
#include "verba_scribo/verba_scribo.h" // verba: the counted key, the value, and the terminator of each line
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/codec/msgpack/msgpack.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// One MessagePack map {"heap","uptime","rssi"}, encoded into a ctx buffer and
// paged out by the chunk source (the same pattern scales to an arbitrarily large
// body: produce the next slice each call, return 0 when drained).
struct MpCtx
{
    embed_u8 buf[64];
    embed_word len, off;
};
static embed_word protocore_msgpack_source(embed_u8 *out, embed_word cap, void *vctx)
{
    MpCtx *c = (MpCtx *)vctx;
    if (c->off >= c->len)
    {
        return 0;
    }
    embed_word n = c->len - c->off;
    if (n > cap)
    {
        n = cap;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (c->buf + c->off), .bytes = (n));
    c->off += n;
    return n;
}

// Decodes a posted MessagePack map of {string: integer} and echoes each parsed
// field as "key=value" text. Shows the cursor decoder: read the map header, then
// each key (str) and value (int), checking r.err at the end.
static void on_decode(embed_u8 id, HttpReq *req)
{
    mmgr_cspan r;
    const SpatiumCfg r_args = {.cbuf = req->body, .cap = req->body_len};
    r = spat.cfrom(&r_args);
    embed_word count;
    if (!MsgPack.get_map(&r, &count))
    {
        send_text(id, 400, "text/plain", "expected a MessagePack map");
        return;
    }
    char out[160];
    embed_word o = 0;
    for (embed_word i = 0; i < count && !r.err; i++)
    {
        const char *key;
        embed_word klen;
        embed_i64 val;
        if (!MsgPack.get_str(&r, &key, &klen) || !MsgPack.get_int(&r, &val))
        {
            break;
        }
        // The key has a length and no terminator. Thus it goes in as a counted run.
        o = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = EMBED_SIZEOF(out), .at = o, .text = key,
                       .text_len = klen);
        o = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = EMBED_SIZEOF(out), .at = o, .ch = '=');
        o = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = out, .cap = EMBED_SIZEOF(out), .at = o, .sval = val);
        o = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = EMBED_SIZEOF(out), .at = o, .ch = '\n');
    }
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = EMBED_SIZEOF(out), .at = o);
    if (r.err)
    {
        send_text(id, 400, "text/plain", "malformed MessagePack");
        return;
    }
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

    on_http("/telemetry.msgpack", HTTP_GET, [](embed_u8 id, HttpReq *) {
        static MpCtx ctx; // static: must outlive send_chunked
        mmgr_span w;
        const SpatiumCfg w_args = {.buf = ctx.buf, .cap = EMBED_SIZEOF(ctx.buf)};
        w = spat.from(&w_args);
        MsgPack.put_map(&w, 3);
        MsgPack.put_str(&w, "heap");
        MsgPack.put_uint(&w, ESP.getFreeHeap());
        MsgPack.put_str(&w, "uptime");
        MsgPack.put_uint(&w, millis() / 1000);
        MsgPack.put_str(&w, "rssi");
        MsgPack.put_int(&w, protocore_physical_rssi());
        ctx.len = w.overflow ? 0 : w.pos;
        ctx.off = 0;
        send_chunked(id, 200, "application/msgpack", protocore_msgpack_source, &ctx);
    });
    on_http("/decode", HTTP_POST, on_decode);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
