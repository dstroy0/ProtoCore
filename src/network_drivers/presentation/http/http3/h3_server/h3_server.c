// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_server.c
 * @brief The HTTP/3 request bridge. See h3_server.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#if PROTOCORE_ENABLE_HTTP3

#include "network_drivers/presentation/http/http.h" // Http.match_and_execute, Http.answer_refusal
#include "network_drivers/presentation/http/http3/h3_server/h3_server.h"
#include "network_drivers/presentation/http/http_fields/http_fields.h" // the fields of a request, shared with HTTP/2
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/session/session.h"                 // the per-connection tables this reads
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the reserved dispatch slot
#include "proximus_operor/proximus_operor.h"                 // proxim.read: each field moves into the slot

static uint8_t h3_server_work[16]; // the borrow an entry takes; H3Server never reads it

EMBED_BEGIN_DECLS

// Randomness for the QUIC ephemeral X25519 key, the ServerHello random, and our connection IDs:
// four bytes per platform draw, the last draw truncated to what is left.
static void rng(const uint8_t *work)
{
    (void)work;
    uint8_t *out = H3Server.rng_args.out;
    const size_t len = H3Server.rng_args.len;
    size_t i = 0;
    while (i < len)
    {
        uint32_t r = protocore_platform_rand_u32();
        size_t n = 4;
        if (len - i < n)
        {
            n = len - i;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + i, .at = &r, .size = n);
        i += n;
    }
}

// Response sink for the HTTP/3 dispatch slot: route (code, content_type, body) onto the QUIC stream
// the request arrived on (ids stashed on the slot by dispatch_h3_request). Installed as conn->protocore_resp_sink
// so send_text()/send_empty() stay protocol-agnostic.
static embed_bool protocore_h3_resp_sink(uint8_t slot, int code, const char *content_type, const char *body, size_t len)
{
    return protocore_quic_server_respond(http_h3_conn_id[slot], http_h3_stream[slot], code, content_type,
                                         (const uint8_t *)body, len);
}

// The request that the fields fill now. One request is in the dispatch slot at a time, because the engine gives the
// fields and the end of a request in one call.
typedef struct
{
    uint32_t conn_id;
    uint64_t stream_id;
    uint8_t seen; ///< what the header section has until now; zero before the first field
} H3ServerCtx;
static H3ServerCtx s_ctx;

// The dispatch slot, with the request of the stream that H3Server names. The first field of a request empties the
// slot. A request with no end, because its connection closed, thus leaves nothing in the next one.
static HttpReq *current_request(void)
{
    HttpReq *const r = &http_pool[PROTOCORE_H3_DISPATCH_SLOT];
    if (s_ctx.seen == 0u || s_ctx.conn_id != H3Server.stream.conn_id || s_ctx.stream_id != H3Server.stream.stream_id)
    {
        HttpParser.reset(protocore_http_parser_span(), r);
        s_ctx.conn_id = H3Server.stream.conn_id;
        s_ctx.stream_id = H3Server.stream.stream_id;
        s_ctx.seen = 0u;
    }
    return r;
}

static void field(const uint8_t *work)
{
    HttpFields.take(work, current_request(), &s_ctx.seen, H3Server.field_args.name, H3Server.field_args.name_len,
                    H3Server.field_args.value, H3Server.field_args.value_len);
}

// Give the request in the slot its last state: PARSE_COMPLETE, or the refusal. RFC 9114 sec 4.1.2: a server can answer
// a malformed request with a 400. A body with another length than the Content-Length makes the request malformed.
static void end_request(const uint8_t *work, HttpReq *r)
{
    if (!HttpFields.end(work, &s_ctx.seen))
    {
        r->parse_state = PARSE_ERROR;
        return;
    }
    if (r->parse_state != PARSE_METHOD)
    {
        return; // a field gave the refusal
    }
    if (r->content_length_count > 0u && r->content_length != H3Server.req.body_len)
    {
        r->parse_state = PARSE_ERROR;
        return;
    }
    HttpFields.body(work, r, H3Server.req.body, H3Server.req.body_len);
    if (r->parse_state == PARSE_METHOD)
    {
        r->parse_state = PARSE_COMPLETE;
    }
}

static void request(const uint8_t *work)
{
    const uint8_t slot = PROTOCORE_H3_DISPATCH_SLOT;
    HttpReq *const r = current_request();
    end_request(work, r);

    // Mark the reserved slot as HTTP/3 and install the response sink so send_text() / send_empty() route the
    // response back onto this stream (no TCP pcb here - the sink owns the QUIC framing).
    http_h3[slot] = 1;
    http_h3_conn_id[slot] = H3Server.stream.conn_id;
    http_h3_stream[slot] = H3Server.stream.stream_id;
    http_resp_sink[slot] = protocore_h3_resp_sink;
    ConnPoolV.slot = slot;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span()); // reserved slot: no bitmask bit (slot >= MAX_CONNS)

    HttpV.slot = slot;
    if (r->parse_state == PARSE_COMPLETE)
    {
        Http.match_and_execute(protocore_http_span()); // the handler answers through the response sink
    }
    else
    {
        Http.answer_refusal(protocore_http_span());
    }

    // Release the dispatch slot for the next request (a no-response handler simply leaves the stream open).
    http_h3[slot] = 0;
    http_resp_sink[slot] = NULL;
    ConnPoolV.slot = slot;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span()); // reserved slot: no bitmask bit (slot >= MAX_CONNS)
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
}

// The QUIC server gives these shapes. Each function puts its arguments onto the handle.
void protocore_h3_server_rng(uint8_t *out, size_t len)
{
    H3Server.rng_args.out = out;
    H3Server.rng_args.len = len;
    rng(h3_server_work);
}

void protocore_h3_server_field(void *app, uint32_t conn_id, uint64_t stream_id, const char *name, size_t name_len,
                               const char *value, size_t value_len)
{
    (void)app; // the route table and the slot pools have one owner each
    H3Server.stream.conn_id = conn_id;
    H3Server.stream.stream_id = stream_id;
    H3Server.field_args.name = name;
    H3Server.field_args.name_len = name_len;
    H3Server.field_args.value = value;
    H3Server.field_args.value_len = value_len;
    field(h3_server_work);
}

void protocore_h3_server_request(void *app, uint32_t conn_id, uint64_t stream_id, const uint8_t *body, size_t body_len)
{
    (void)app; // the route table and the slot pools have one owner each
    H3Server.stream.conn_id = conn_id;
    H3Server.stream.stream_id = stream_id;
    H3Server.req.body = body;
    H3Server.req.body_len = body_len;
    request(h3_server_work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
H3ServerNs H3Server = {.field = field, .request = request, .rng = rng};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3
