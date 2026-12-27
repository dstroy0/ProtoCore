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
