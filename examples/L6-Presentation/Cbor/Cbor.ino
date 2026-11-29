// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
    uint8_t buf[64];
    size_t len, off;
};
static size_t protocore_cbor_source(uint8_t *out, size_t cap, void *vctx)
{
    CborCtx *c = (CborCtx *)vctx;
    if (c->off >= c->len)
    {
        return 0;
    }
    size_t n = c->len - c->off;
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    on_http("/telemetry.cbor", HTTP_GET, [](uint8_t id, HttpReq *) {
        static CborCtx ctx; // static: must outlive send_chunked
        mmgr_span w;
        const SpatiumCfg w_args = {.buf = ctx.buf, .cap = sizeof(ctx.buf)};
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
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
