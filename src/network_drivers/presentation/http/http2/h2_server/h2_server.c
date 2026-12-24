// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore_h2_server.c
 * @brief HTTP/2 engine <-> request-pipeline bridge - implementation. See protocore_h2_server.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/h2_conn/h2_conn.h"
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#include "network_drivers/presentation/http/http_fields/http_fields.h" // the fields of a request, shared with HTTP/3
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/session/session.h" // the per-connection tables this reads
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/tcp.h"

EMBED_BEGIN_DECLS

// The engine of each connection is large (~28 KB). Thus the pool does not fit internal DRAM beside
// TLS, and PSRAM holds it (PROTOCORE_H2_POOL_IN_PSRAM). Same mechanism/caveat as the TLS arena: it
// needs a framework built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y. Without it, EXT_RAM_BSS_ATTR does
// nothing. See tools/psram/README.md.
#if PROTOCORE_H2_POOL_IN_PSRAM && PROTOCORE_HAS_PSRAM
#include <esp_attr.h> // pulls in sdkconfig.h -> CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY
#if !defined(CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY)
#error                                                                                                                 \
    "PROTOCORE_H2_POOL_IN_PSRAM needs a framework built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y. Without it, EXT_RAM_BSS_ATTR does nothing, and the pool would overflow internal DRAM. Rebuild the core (tools/psram/README.md) or unset PROTOCORE_H2_POOL_IN_PSRAM."
#endif
#if defined(EXT_RAM_BSS_ATTR)
#define PROTOCORE_H2_POOL_ATTR EXT_RAM_BSS_ATTR // IDF v5 / arduino-esp32 3.x
#elif defined(EXT_RAM_ATTR)
#define PROTOCORE_H2_POOL_ATTR EXT_RAM_ATTR // IDF v4 / arduino-esp32 2.x
#else
#define PROTOCORE_H2_POOL_ATTR
#endif
#else
#define PROTOCORE_H2_POOL_ATTR
#endif

/**
 * @brief The engine's compile-time storage: one HTTP/2 connection for each transport connection.
 *
 * One named owner, unreachable from any other translation unit.
 */
// The state of one connection: the bits of the header block that the bridge judges now. The regions
// are at fixed offsets in the borrow of the caller. Thus the macro below computes them from the
// pointer, and no context stores them.
typedef struct
{
    uint8_t seen; ///< what the header block has until now; cb_headers_end clears it when it judges the block
} H2Slot;

// One entry for each transport connection. Only what is not derivable: the region is at a fixed
// offset in the caller's borrow. Thus the macro below computes it from the pointer.
typedef struct
{
    H2Slot slot[MAX_CONNS];
} H2ServerCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define H2_SERVER_OFF_CTX 0u
static_assert(H2_SERVER_OFF_CTX + sizeof(H2ServerCtx) <= PROTOCORE_H2_SERVER_BORROW,
              "PROTOCORE_H2_SERVER_BORROW is short of the module context - raise it in"
              " protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(H2_SERVER_OFF_CTX % _Alignof(H2ServerCtx) == 0,
              "H2_SERVER_OFF_CTX is not a multiple of alignof(H2ServerCtx) - H2_SERVER_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The engine's bytes, stated at link time. Every width here is a compile-time constant. Thus the
// storage is BSS that the loader zeroes, and no run-time draw. It is one engine borrow for each
// transport connection, and the table of connection entries.
static uint8_t s_conn[MAX_CONNS][PROTOCORE_H2_CONN_BORROW];
static uint8_t s_work[PROTOCORE_H2_SERVER_BORROW];

// The region, at its offset in the caller's borrow.
#define H2_SERVER_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const H2ServerCtx *)(const void *)((w) + H2_SERVER_OFF_CTX),                                 \
        default: (H2ServerCtx *)(void *)((w) + H2_SERVER_OFF_CTX))

// --- engine callbacks (io / app carry the index of the connection) ---------------------------

static void cb_write(void *io, const uint8_t *data, size_t len)
{
    uint8_t slot = (uint8_t)(uintptr_t)io;
    size_t off = 0;
    while (off < len)
    {
        int w = protocore_tls_write(slot, data + off, len - off);
        if (w <= 0)
        {
            break; // error / would-block: best-effort for this path
        }
        off += (size_t)w;
    }
}

static void cb_header(void *app, uint32_t stream_id, const char *n, size_t nl, const char *v, size_t vl)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    uint8_t *work = protocore_h2_server_span();
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    uint8_t *seen = &H2_SERVER_CTX(work)->slot[slot].seen;
    HttpReq *r = &http_pool[slot];

    // The connection has one request at a time. The first field of a block starts the request of its stream. A
    // request of another stream gives way to it, and none of its fields stay.
    if (*seen == 0u)
    {
        if (r->parse_state != PARSE_METHOD)
        {
            HttpParser.reset(protocore_http_parser_span(), r);
        }
        http_h2_stream[slot] = stream_id;
    }
    HttpFields.take(work, r, seen, n, nl, v, vl);
}

static embed_bool cb_headers_end(void *app, uint32_t sid, embed_bool end_stream)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    uint8_t *work = protocore_h2_server_span();
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    uint8_t *seen = &H2_SERVER_CTX(work)->slot[slot].seen;
    HttpReq *const r = &http_pool[slot];

    // A block with no field is malformed. It started no request. Thus the engine resets its stream, and the request of
    // another stream stays.
    if (*seen == 0u && r->parse_state != PARSE_METHOD)
    {
        return EMBED_FALSE;
    }
    if (!HttpFields.end(work, seen)) // this call judges the block; the next one starts clean
    {
        HttpParser.reset(protocore_http_parser_span(), r); // never dispatch a malformed request
        return EMBED_FALSE;                                // the engine resets the stream
    }
    http_h2_stream[slot] = sid;
    // A refusal stays, and the handle() loop of the worker answers it on this stream.
    if (r->parse_state != PARSE_METHOD)
    {
        return EMBED_TRUE;
    }
    if (end_stream)
    {
        r->parse_state = PARSE_COMPLETE;
    }
    else
    {
        r->parse_state = PARSE_BODY; // the DATA frames of this stream fill the body
    }
    return EMBED_TRUE;
}

// The DATA of the stream that has a request in PARSE_BODY goes into its body. END_STREAM ends the body, and the
// handle() loop of the worker then dispatches the request. A body past BODY_BUF_SIZE gives 413. The call drops DATA of
// each other stream, and DATA after the request has a verdict.
static void cb_data(void *app, uint32_t stream_id, const uint8_t *data, size_t len, embed_bool end_stream)
{
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    HttpReq *const r = &http_pool[slot];
    if (r->parse_state != PARSE_BODY || stream_id != http_h2_stream[slot])
    {
        return;
    }
    // The end of a trailer section comes with no bytes and a NULL data.
    HttpFields.body(protocore_h2_server_span(), r, data, len);
    if (end_stream && r->parse_state == PARSE_BODY)
    {
        r->parse_state = PARSE_COMPLETE;
    }
}

// The engine reset the stream of the request on this connection. The request gets no response. Thus this call drops
// it, and the handle() loop of the worker does not dispatch it.
static void cb_stream_reset(void *app, uint32_t stream_id)
{
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    if (stream_id == http_h2_stream[slot] && http_pool[slot].parse_state != PARSE_METHOD)
    {
        HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
    }
}

static void open_conn(uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    H2Callbacks cb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &cb, .val = 0, .bytes = sizeof cb);
    cb.write = cb_write;
    cb.on_header = cb_header;
    cb.on_headers_end = cb_headers_end;
    cb.on_data = cb_data;
    cb.on_stream_reset = cb_stream_reset;
    cb.io = (void *)(uintptr_t)slot;
    cb.app = (void *)(uintptr_t)slot;
    H2_SERVER_CTX(work)->slot[slot].seen = 0u;
    H2ConnV.init_args.cb = &cb;
    H2Conn.init(s_conn[slot]); // emits our SETTINGS through cb_write
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
}

static void data(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    uint8_t buf[512];
    for (;;)
    {
        const int n = protocore_tls_read(slot, buf, sizeof buf);
        if (n <= 0)
        {
            return;
        }
        H2ConnV.recv_args.data = buf;
        H2ConnV.recv_args.len = (size_t)n;
        H2Conn.recv(s_conn[slot]);
        if (!H2ConnV.ok)
        {
            H2ConnV.goaway_args.error = 1; // PROTOCOL_ERROR
            H2Conn.goaway(s_conn[slot]);
            return;
        }
    }
}

static void respond(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    H2ConnV.respond_args.stream_id = http_h2_stream[slot];
    H2ConnV.respond_args.status = H2Server.resp.code;
    H2ConnV.respond_args.content_type = H2Server.resp.content_type;
    H2ConnV.respond_args.body = H2Server.resp.body;
    H2ConnV.respond_args.body_len = H2Server.resp.len;
    H2Conn.respond(s_conn[slot]);
    H2Server.ok = H2ConnV.ok;
    HttpParser.reset(protocore_http_parser_span(),
                     &http_pool[slot]); // ready for the next stream; keep the connection open
}

static void close_conn(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    http_h2[slot] = 0;
    http_h2_checked[slot] = 0;
    http_resp_sink[slot] = NULL;
}

// The presentation layer installs this at ALPN; its shape is the seam's, not this module's.
embed_bool protocore_h2_server_respond(uint8_t slot, int code, const char *content_type, const char *body, size_t len)
{
    H2Server.slot = slot;
    H2Server.resp.code = code;
    H2Server.resp.content_type = content_type;
    H2Server.resp.body = body;
    H2Server.resp.len = len;
    respond(protocore_h2_server_span());
    return H2Server.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_h2_server_span(void)
{
    return s_work;
}

H2ServerNs H2Server = {.open = open_conn, .data = data, .respond = respond, .close = close_conn};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS
