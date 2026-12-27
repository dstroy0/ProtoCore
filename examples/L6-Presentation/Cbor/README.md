# Cbor - compact binary telemetry with CBOR

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_CBOR`

## What this example teaches

CBOR (RFC 8949) gives the same data as JSON in a small part of the bytes. That is important for telemetry
at a high rate, or for an uplink with little bandwidth. This serves a small `{heap, uptime, rssi}` map as
`application/cbor`. It uses the CBOR writer, which uses no heap, and streams it through the chunked writer,
which is safe for binary data.

**Encoding with `mmgr_span`.** You start the writer over a stack buffer,
give the map size, then write the key/value pairs. `w.overflow` reports overflow and
`w.pos` gives the encoded length:

```cpp
embed_u8 buf[64];
mmgr_span w;
const SpatiumCfg w_args = {.buf =  buf, .cap = EMBED_SIZEOF(buf)};
w = spat.from(&w_args);
Cbor.put_map(&w, 3);                    // a 3-entry map
Cbor.put_str(&w, "heap"); Cbor.put_uint(&w, ESP.getFreeHeap());
Cbor.put_str(&w, "uptime"); Cbor.put_uint(&w, millis() / 1000);
Cbor.put_str(&w, "rssi"); Cbor.put_int(&w, protocore_physical_rssi());   // signed
ctx.len = w.overflow ? 0 : w.pos;           // page these bytes out below
```

**Why `send_chunked()`.** The response is binary, and thus the sketch sends it with
`send_chunked()`, which is safe for binary data. It does not use `send()`, which takes a C string.
`send_chunked()` gets the body from a `ChunkSource` generator. The generator gives back the encoded bytes
one part at a time (here the whole small map in one part). It returns 0 to finish:

```cpp
struct CborCtx { embed_u8 buf[64]; embed_word len, off; };
static embed_word protocore_cbor_source(embed_u8 *out, embed_word cap, void *vctx) {
    CborCtx *c = (CborCtx *)vctx;
    if (c->off >= c->len) return 0;                 // done
    embed_word n = c->len - c->off; if (n > cap) n = cap;
    memcpy(out, c->buf + c->off, n); c->off += n; return n;
}
...
static CborCtx ctx;                                 // static: must outlive the call
/* encode into ctx.buf, set ctx.len/off ... */
send_chunked(id, 200, "application/cbor", protocore_cbor_source, &ctx);
```

For a different compact binary format, see [MsgPack](../MsgPack).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_CBOR=1 -DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/Cbor/Cbor.ino
```

```sh
curl -s http://<ip>/telemetry.cbor | xxd      # inspect the compact binary
```

## Annotated source

The complete sketch ([`Cbor.ino`](Cbor.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Cbor.ino
 * @brief Serve telemetry as compact binary CBOR (PROTOCORE_ENABLE_CBOR).
 *
 * Encodes a small {heap, uptime, rssi} map with the zero-heap CBOR writer into a
 * stack buffer and streams the bytes as application/cbor (via the chunked writer,
 * which is binary-safe). CBOR is a few bytes where the JSON equivalent is dozens,
 * which matters for high-rate telemetry or constrained uplinks.
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_CBOR=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Try: curl -s http://<ip>/telemetry.cbor | xxd
 */

#define PROTOCORE_ENABLE_CBOR 1

#include "protocore.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/codec/cbor/cbor.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// One CBOR map {"heap","uptime","rssi"}, encoded once into a ctx buffer and then
// paged out by the chunk source. (The body is tiny, but the same pattern serves an
// arbitrarily large one: produce the next slice each call, return 0 when drained.)
struct CborCtx
{
    embed_u8 buf[64];
    embed_word len, off;
};
static embed_word protocore_cbor_source(embed_u8 *out, embed_word cap, void *vctx)
{
    CborCtx *c = (CborCtx *)vctx;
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

    on_http("/telemetry.cbor", HTTP_GET, [](embed_u8 id, HttpReq *) {
        static CborCtx ctx; // static: must outlive send_chunked
        mmgr_span w;
        const SpatiumCfg w_args = {.buf = ctx.buf, .cap = EMBED_SIZEOF(ctx.buf)};
        w = spat.from(&w_args);
        Cbor.put_map(&w, 3);
        Cbor.put_str(&w, "heap");
        Cbor.put_uint(&w, ESP.getFreeHeap());
        Cbor.put_str(&w, "uptime");
        Cbor.put_uint(&w, millis() / 1000);
        Cbor.put_str(&w, "rssi");
        Cbor.put_int(&w, protocore_physical_rssi());
        ctx.len = w.overflow ? 0 : w.pos;
        ctx.off = 0;
        send_chunked(id, 200, "application/cbor", protocore_cbor_source, &ctx);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
