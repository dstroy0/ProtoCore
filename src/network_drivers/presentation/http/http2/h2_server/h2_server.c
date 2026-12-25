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
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h" // the error codes of RFC 9113 sec 7
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#include "network_drivers/presentation/http/http_fields/http_fields.h" // the fields of a request, shared with HTTP/3
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/session/session.h" // the per-connection tables this reads
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the send storage of the connection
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
    uint32_t answer; ///< the stream of the response in progress, from its head to its end; 0 is none
    uint8_t seen;    ///< what the header block has until now; cb_headers_end clears it when it judges the block
} H2Slot;

// One request fills the entry of the connection in http_pool, and its response can go out over many loops. Thus a
// second stream has no place to go.
EMBED_STATIC_ASSERT(PROTOCORE_H2_MAX_STREAMS == 1, "the HTTP/2 server has one request for each connection");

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
EMBED_STATIC_ASSERT(H2_SERVER_OFF_CTX + sizeof(H2ServerCtx) <= PROTOCORE_H2_SERVER_BORROW,
                    "PROTOCORE_H2_SERVER_BORROW is short of the module context - raise it in"
                    " protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    H2_SERVER_OFF_CTX % _Alignof(H2ServerCtx) == 0,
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

// The two ends of a connection share the state of HPACK and of the windows. Thus a frame that cannot go out ends the
// connection. The room of a response leaves H2_CONTROL_ROOM octets for the frames that the engine sends for itself.
static void cb_write(void *io, const uint8_t *data, size_t len)
{
    const uint8_t slot = (uint8_t)(uintptr_t)io;
    if (protocore_tls_write(slot, data, len) < 0)
    {
        protocore_tls_conn_at(slot)->state = TLS_CONN_FAILED;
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
    // The DATA frames of this stream fill the body. A refusal stays, and the handle() loop of the worker answers it on
    // this stream.
    if (!HttpFields.end(work, r, seen, end_stream))
    {
        HttpParser.reset(protocore_http_parser_span(), r); // never dispatch a malformed request
        return EMBED_FALSE;                                // the engine resets the stream
    }
    http_h2_stream[slot] = sid;
    return EMBED_TRUE;
}

// The DATA of the stream that has a request in PARSE_BODY goes into its body. END_STREAM ends the body, and the
// handle() loop of the worker then dispatches the request. A body past BODY_BUF_SIZE gives 413. The call drops DATA of
// each other stream, and DATA after the request has a verdict.
static void cb_data(void *app, uint32_t stream_id, const uint8_t *data, size_t len, embed_bool end_stream)
{
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    // The end of a trailer section comes with no bytes and a NULL data.
    if (stream_id == http_h2_stream[slot])
    {
        HttpFields.body(protocore_h2_server_span(), &http_pool[slot], data, len, end_stream);
    }
}

// The engine reset the stream of the request on this connection. The request gets no response. Thus this call drops
// it, and the handle() loop of the worker does not dispatch it. A request with a response in progress stays for the end
// of that response.
static void cb_stream_reset(void *app, uint32_t stream_id)
{
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    const embed_bool answered = (embed_bool)(H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer != 0u);
    if (!answered && stream_id == http_h2_stream[slot] && http_pool[slot].parse_state != PARSE_METHOD)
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
    H2_SERVER_CTX(work)->slot[slot].answer = 0u;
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

// --- the response sink ------------------------------------------------------------------------

// The room that a response leaves in the send storage: some acknowledgements, window updates and a RST_STREAM.
#define H2_CONTROL_ROOM 256u
// What one DATA frame adds to its octets at most: the frame header, and two records more than its part of the storage.
#define H2_PART_ADDS 64u

static embed_bool conn_failed(uint8_t slot)
{
    return (embed_bool)(protocore_tls_conn_at(slot)->state == TLS_CONN_FAILED);
}

// The stream that the response goes to: the one in progress, or else the one of the request.
static uint32_t answer_stream(uint8_t slot)
{
    const uint32_t answer = H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer;
    return answer != 0u ? answer : http_h2_stream[slot];
}

static embed_bool answer_head(uint8_t slot, const char *text, size_t len, embed_bool last)
{
    H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer = http_h2_stream[slot];
    H2ConnV.respond_args.stream_id = http_h2_stream[slot];
    H2ConnV.respond_args.head = text;
    H2ConnV.respond_args.head_len = len;
    H2ConnV.respond_args.end = last;
    H2Conn.respond_head(s_conn[slot]);
    return (embed_bool)(H2ConnV.ok && !conn_failed(slot));
}

static embed_bool answer_room(uint8_t slot, size_t *octets)
{
    H2ConnV.respond_args.stream_id = answer_stream(slot);
    H2Conn.respond_room(s_conn[slot]);
    *octets = 0u;
    if (!H2ConnV.ok || conn_failed(slot))
    {
        return EMBED_FALSE;
    }
    ConnPoolV.slot = slot;
    ConnPool.sndbuf(protocore_conn_pool_span());
    const size_t storage = ConnPoolV.u16;
    const size_t adds = H2_CONTROL_ROOM + (storage / PROTOCORE_H2_HDR_BLOCK + 1u) * H2_PART_ADDS;
    const size_t fits = storage > adds ? storage - adds : 0u;
    *octets = fits < H2ConnV.n ? fits : H2ConnV.n;
    return EMBED_TRUE;
}

static embed_bool answer_body(uint8_t slot, const void *octets, size_t len, embed_bool last)
{
    H2ConnV.respond_args.stream_id = answer_stream(slot);
    H2ConnV.respond_args.data = (const uint8_t *)octets;
    H2ConnV.respond_args.data_len = len;
    H2ConnV.respond_args.end = last;
    H2Conn.respond_data(s_conn[slot]);
    return (embed_bool)(H2ConnV.ok && !conn_failed(slot));
}

// The stream is still open when its response has no last octet with an end, or when it cannot go on. RFC 9113 sec 7:
// the code HTTP_1_1_REQUIRED tells the client to send the request again over HTTP/1.1.
static embed_bool answer_end(uint8_t slot, HttpRespEnd how)
{
    const uint32_t stream = answer_stream(slot);
    if (how == HTTP_RESP_WHOLE)
    {
        (void)answer_body(slot, NULL, 0u, EMBED_TRUE);
    }
    else
    {
        H2ConnV.respond_args.stream_id = stream;
        H2ConnV.respond_args.error = how == HTTP_RESP_CUT ? H2_INTERNAL_ERROR : H2_HTTP_1_1_REQUIRED;
        H2Conn.respond_reset(s_conn[slot]);
    }
    H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer = 0u;
    const embed_bool failed = conn_failed(slot);
    if (failed)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span());
    }
    // The client can cancel a stream and send its next request while the response of the first one goes out. That
    // request stays.
    return (embed_bool)(failed || http_h2_stream[slot] == stream);
}

const HttpRespSink protocore_h2_resp_sink = {
    .head = answer_head, .room = answer_room, .body = answer_body, .end = answer_end};

static void close_conn(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    http_h2[slot] = 0;
    http_h2_checked[slot] = 0;
    http_resp_sink[slot] = NULL;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_h2_server_span(void)
{
    return s_work;
}

H2ServerNs H2Server = {.open = open_conn, .data = data, .close = close_conn};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS
