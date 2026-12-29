// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_server.c
 * @brief HTTP/2 engine <-> request-pipeline bridge - implementation. See h2_server.h.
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
    embed_u32 answer; ///< the stream of the response in progress, from its head to its end; 0 is none
    embed_u8 seen;    ///< what the header block has until now; cb_headers_end clears it when it judges the block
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
EMBED_STATIC_ASSERT(H2_SERVER_OFF_CTX + EMBED_SIZEOF(H2ServerCtx) <= PROTOCORE_H2_SERVER_BORROW,
                    "PROTOCORE_H2_SERVER_BORROW is short of the module context - raise it in"
                    " protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    H2_SERVER_OFF_CTX % EMBED_ALIGNOF(H2ServerCtx) == 0,
    "H2_SERVER_OFF_CTX is not a multiple of alignof(H2ServerCtx) - H2_SERVER_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The engine's bytes, stated at link time. Every width here is a compile-time constant. Thus the
// storage is BSS that the loader zeroes, and no run-time draw. It is one engine borrow for each
// transport connection, and the table of connection entries.
//
// The engine of each connection is large (~28 KB). PROTOCORE_H2_POOL_IN_PSRAM places the table.
static EMBED_ALIGN(MMGR_CARCER_ALIGN) embed_u8 s_conn[MAX_CONNS][PROTOCORE_H2_CONN_BORROW] PROTOCORE_POOL_PLACEMENT_AT(
    PROTOCORE_H2_POOL_IN_PSRAM);
EMBED_STATIC_ASSERT(PROTOCORE_H2_CONN_BORROW % MMGR_CARCER_ALIGN == 0u, "each engine starts on MMGR_CARCER_ALIGN");
static EMBED_ALIGN(MMGR_CARCER_ALIGN) embed_u8 s_work[PROTOCORE_H2_SERVER_BORROW];

// The region, at its offset in the caller's borrow.
#define H2_SERVER_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const H2ServerCtx *)(const void *)((w) + H2_SERVER_OFF_CTX),                                \
        default: (H2ServerCtx *)(void *)((w) + H2_SERVER_OFF_CTX))

// --- engine callbacks (io / app carry the index of the connection) ---------------------------

// The two ends of a connection share the state of HPACK and of the windows. Thus a frame that cannot go out ends the
// connection. The room of a response leaves H2_CONTROL_ROOM octets for the frames that the engine sends for itself.
static void cb_write(void *io, const embed_u8 *data, embed_word len)
{
    const embed_u8 slot = (embed_u8)(embed_address)io;
    if (protocore_tls_write(slot, data, len) < 0)
    {
        protocore_tls_conn_at(slot)->state = TLS_CONN_FAILED;
    }
}

static void cb_header(void *app, embed_u32 stream_id, const char *n, embed_word nl, const char *v, embed_word vl)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_h2_server_span();
    const embed_u8 slot = (embed_u8)(embed_address)app;
    embed_u8 *seen = &H2_SERVER_CTX(work)->slot[slot].seen;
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

static embed_bool cb_headers_end(void *app, embed_u32 sid, embed_bool end_stream)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_h2_server_span();
    const embed_u8 slot = (embed_u8)(embed_address)app;
    embed_u8 *seen = &H2_SERVER_CTX(work)->slot[slot].seen;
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
static void cb_data(void *app, embed_u32 stream_id, const embed_u8 *data, embed_word len, embed_bool end_stream)
{
    const embed_u8 slot = (embed_u8)(embed_address)app;
    // The end of a trailer section comes with no bytes and a EMBED_NULL data.
    if (stream_id == http_h2_stream[slot])
    {
        HttpFields.body(protocore_h2_server_span(), &http_pool[slot], data, len, end_stream);
    }
}

// The engine reset the stream of the request on this connection. The request gets no response. Thus this call drops
// it, and the handle() loop of the worker does not dispatch it. A request with a response in progress stays for the end
// of that response.
static void cb_stream_reset(void *app, embed_u32 stream_id)
{
    const embed_u8 slot = (embed_u8)(embed_address)app;
    const embed_bool answered = (embed_bool)(H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer != 0u);
    if (!answered && stream_id == http_h2_stream[slot] && http_pool[slot].parse_state != PARSE_METHOD)
    {
        HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
    }
}

static void open_conn(embed_u8 *work)
{
    (void)work;
    const embed_u8 slot = H2Server.slot;
    H2Callbacks cb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &cb, .val = 0, .bytes = EMBED_SIZEOF(cb));
    cb.write = cb_write;
    cb.on_header = cb_header;
    cb.on_headers_end = cb_headers_end;
    cb.on_data = cb_data;
    cb.on_stream_reset = cb_stream_reset;
    cb.io = (void *)(embed_address)slot;
    cb.app = (void *)(embed_address)slot;
    H2_SERVER_CTX(work)->slot[slot].seen = 0u;
    H2_SERVER_CTX(work)->slot[slot].answer = 0u;
    H2ConnV.init_args.cb = &cb;
    H2Conn.init(s_conn[slot]); // emits our SETTINGS through cb_write
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
}

// Gives each octet that arrived to the engine.
//
// RFC 9113 sec 5.4.1: "After sending the GOAWAY frame for an error condition, the endpoint MUST close the TCP
// connection."
static void data(const embed_u8 *work)
{
    (void)work;
    const embed_u8 slot = H2Server.slot;
    H2Server.ended = EMBED_FALSE;
    embed_u8 buf[512];
    for (;;)
    {
        const int n = protocore_tls_read(slot, buf, EMBED_SIZEOF(buf));
        if (n <= 0)
        {
            return;
        }
        H2ConnV.recv_args.data = buf;
        H2ConnV.recv_args.len = (embed_word)n;
        H2Conn.recv(s_conn[slot]);
        if (!H2ConnV.ok)
        {
            H2ConnV.goaway_args.error = H2ConnV.error;
            H2Conn.goaway(s_conn[slot]);
            H2Server.ended = EMBED_TRUE;
            return;
        }
    }
}

// --- the response sink ------------------------------------------------------------------------

// The room that a response leaves in the send storage: some acknowledgements, window updates and a RST_STREAM.
#define H2_CONTROL_ROOM 256u
// What one DATA frame adds to its octets at most: the frame header, and two records more than its part of the storage.
#define H2_PART_ADDS 64u

static embed_bool conn_failed(embed_u8 slot)
{
    return (embed_bool)(protocore_tls_conn_at(slot)->state == TLS_CONN_FAILED);
}

// The stream that the response goes to: the one in progress, or else the one of the request.
static embed_u32 answer_stream(embed_u8 slot)
{
    const embed_u32 answer = H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer;
    return answer != 0u ? answer : http_h2_stream[slot];
}

static embed_bool answer_head(embed_u8 slot, const char *text, embed_word len, embed_bool last)
{
    H2_SERVER_CTX(protocore_h2_server_span())->slot[slot].answer = http_h2_stream[slot];
    H2ConnV.respond_args.stream_id = http_h2_stream[slot];
    H2ConnV.respond_args.head = text;
    H2ConnV.respond_args.head_len = len;
    H2ConnV.respond_args.end = last;
    H2Conn.respond_head(s_conn[slot]);
    return (embed_bool)(H2ConnV.ok && !conn_failed(slot));
}

// RFC 9113 sec 8.1: a response can have interim header sections in front of the final one. The stream stays open, and
// the response in progress of another stream stays.
static embed_bool answer_interim(embed_u8 slot, const char *text, embed_word len)
{
    H2ConnV.respond_args.stream_id = http_h2_stream[slot];
    H2ConnV.respond_args.head = text;
    H2ConnV.respond_args.head_len = len;
    H2ConnV.respond_args.end = EMBED_FALSE;
    H2Conn.respond_head(s_conn[slot]);
    return (embed_bool)(H2ConnV.ok && !conn_failed(slot));
}

static embed_bool answer_room(embed_u8 slot, embed_word *octets)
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
    const embed_word storage = ConnPoolV.u16;
    const embed_word adds = H2_CONTROL_ROOM + (storage / PROTOCORE_H2_HDR_BLOCK + 1u) * H2_PART_ADDS;
    const embed_word fits = storage > adds ? storage - adds : 0u;
    *octets = fits < H2ConnV.n ? fits : H2ConnV.n;
    return EMBED_TRUE;
}

static embed_bool answer_body(embed_u8 slot, const void *octets, embed_word len, embed_bool last)
{
    H2ConnV.respond_args.stream_id = answer_stream(slot);
    H2ConnV.respond_args.data = (const embed_u8 *)octets;
    H2ConnV.respond_args.data_len = len;
    H2ConnV.respond_args.end = last;
    H2Conn.respond_data(s_conn[slot]);
    return (embed_bool)(H2ConnV.ok && !conn_failed(slot));
}

// The stream is still open when its response has no last octet with an end, or when it cannot go on. RFC 9113 sec 7:
// the code HTTP_1_1_REQUIRED tells the client to send the request again over HTTP/1.1.
static embed_bool answer_end(embed_u8 slot, HttpRespEnd how)
{
    const embed_u32 stream = answer_stream(slot);
    if (how == HTTP_RESP_WHOLE)
    {
        (void)answer_body(slot, EMBED_NULL, 0u, EMBED_TRUE);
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
    .head = answer_head, .interim = answer_interim, .room = answer_room, .body = answer_body, .end = answer_end};

// Designated. Thus a member's position in the struct does not decide what it binds to.

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_h2_server_span(void)
{
    return s_work;
}

H2ServerNs H2Server = {.open = open_conn, .data = data};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS
