// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
static size_t lines_source(uint8_t *buf, size_t cap, void *vctx)
{
    LinesCtx *c = (LinesCtx *)vctx;
    if (c->i >= c->n)
    {
        return 0; // done
    }
    int len = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("line ") - 1u), "line "}, MMGR_I64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" of ") - 1u), " of "}, MMGR_I64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((int64_t)(c->i + 1)), MMGR_VI64((int64_t)(c->n))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (size_t)(cap), .spec = spec, .vals = values, .nvals = 2u); }());
    c->i++;
    return (size_t)(len < (int)cap ? len : (int)cap);
}

// Source: "counting up", then 0..10, then "done", one piece per chunk.
struct CountCtx
{
    int step;
};
static size_t count_source(uint8_t *buf, size_t cap, void *vctx)
{
    CountCtx *c = (CountCtx *)vctx;
    int s = c->step++;
    if (s == 0)
    {
        return (size_t)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("counting up:\n") - 1u), "counting up:\n"}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (size_t)(cap), .spec = spec, .vals = nullptr, .nvals = 0u); }());
    }
    if (s <= 11)
    {
        return (size_t)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("  ") - 1u), "  "}, MMGR_I64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((int64_t)(s - 1))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (size_t)(cap), .spec = spec, .vals = values, .nvals = 1u); }());
    }
    if (s == 12)
    {
        return (size_t)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("done\n") - 1u), "done\n"}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (size_t)(cap), .spec = spec, .vals = nullptr, .nvals = 0u); }());
    }
    return 0; // done
}

void handle_stream(uint8_t slot_id, HttpReq *req)
{
    (void)req;
    static LinesCtx ctx; // static: must outlive send_chunked (body may span loops)
    ctx.i = 0;
    ctx.n = 50;
    send_chunked(slot_id, 200, "text/plain", lines_source, &ctx);
}

void handle_count(uint8_t slot_id, HttpReq *req)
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    on_http("/stream", HTTP_GET, handle_stream);
    on_http("/count", HTTP_GET, handle_count);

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
