// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_server.c
 * @brief The HTTP/3 request bridge. See h3_server.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#if PROTOCORE_ENABLE_HTTP3

#include "cellularum_laboro/cellularum_laboro.h"    // str: the bounded-run walks
#include "network_drivers/presentation/http/http.h" // Http.match_and_execute
#include "network_drivers/presentation/http/http3/h3_server/h3_server.h"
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

static void request(const uint8_t *work)
{
    (void)work;
    const uint32_t conn_id = H3Server.stream.conn_id;
    const uint64_t stream_id = H3Server.stream.stream_id;
    const char *method = H3Server.req.method;
    const char *path = H3Server.req.path;
    const char *authority = H3Server.req.authority;
    const uint8_t *body = H3Server.req.body;
    const size_t body_len = H3Server.req.body_len;
    const uint8_t slot = PROTOCORE_H3_DISPATCH_SLOT;
    HttpReq *r = &http_pool[slot];
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);

    // Map the semantic request fields into the shared HttpReq (as protocore_h2_server does per stream).
    size_t mn = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = method, .cap = sizeof(r->method));
    if (mn >= sizeof(r->method))
    {
        mn = sizeof(r->method) - 1;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = r->method, .at = method, .size = mn);
    r->method[mn] = 0;

    // Bounded by everything the request could occupy here, path and query together, and not by
    // the path field alone: a '?' past the path cap still names a query this slot has room for, and
    // capping the search at the path would drop it while keeping the truncated path.
    const char *q = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = path, .cap = sizeof(r->path) + sizeof(r->query),
                               .other = "?", .other_cap = sizeof("?"), .ci = EMBED_FALSE);
    size_t plen =
        (q != NULL) ? (size_t)(q - path) : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = sizeof(r->path));
    if (plen >= sizeof(r->path))
    {
        plen = sizeof(r->path) - 1;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = r->path, .at = path, .size = plen);
    r->path[plen] = 0;
    r->path_idx = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->path, .cap = sizeof(r->path));
    if (q != NULL)
    {
        size_t ql = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = q + 1, .cap = sizeof(r->query));
        if (ql >= sizeof(r->query))
        {
            ql = sizeof(r->query) - 1;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = r->query, .at = q + 1, .size = ql);
        r->query[ql] = 0;
        r->query_idx = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->query, .cap = sizeof(r->query));
    }

    // :authority maps to Host, the way the h2 bridge does.
    if (authority && authority[0] && r->header_count < MAX_HEADERS)
    {
        Header *h = &r->headers[r->header_count];
        r->header_count++;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = h->key, .at = "host", .size = 5);
        size_t vl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = authority, .cap = sizeof(h->val));
        if (vl >= sizeof(h->val))
        {
            vl = sizeof(h->val) - 1;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = h->val, .at = authority, .size = vl);
        h->val[vl] = 0;
    }

    if (body && body_len)
    {
        size_t n = body_len > BODY_BUF_SIZE ? BODY_BUF_SIZE : body_len;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = r->body, .at = body, .size = n);
        r->body_len = n;
        r->body[r->body_len] = 0;
        r->body_bytes_read = body_len;
        r->content_length = body_len;
    }
    r->parse_state = PARSE_COMPLETE;

    // Mark the reserved slot as HTTP/3 and install the response sink so send_text() / send_empty() route the
    // response back onto this stream (no TCP pcb here - the sink owns the QUIC framing).
    http_h3[slot] = 1;
    http_h3_conn_id[slot] = conn_id;
    http_h3_stream[slot] = stream_id;
    http_resp_sink[slot] = protocore_h3_resp_sink;
    ConnPoolV.slot = slot;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span()); // reserved slot: no bitmask bit (slot >= MAX_CONNS)

    HttpV.slot = slot;
    Http.match_and_execute(
        protocore_http_span()); // -> handler -> send_text() -> protocore_resp_sink -> protocore_quic_server_respond()

    // Release the dispatch slot for the next request (a no-response handler simply leaves the stream open).
    http_h3[slot] = 0;
    http_resp_sink[slot] = NULL;
    ConnPoolV.slot = slot;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span()); // reserved slot: no bitmask bit (slot >= MAX_CONNS)
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
}

// The QUIC server's seam dictates these two shapes. Thus they carry their arguments onto the handle.
void protocore_h3_server_rng(uint8_t *out, size_t len)
{
    H3Server.rng_args.out = out;
    H3Server.rng_args.len = len;
    rng(h3_server_work);
}

void protocore_h3_server_request(void *app, uint32_t conn_id, uint64_t stream_id, const char *method, const char *path,
                                 const char *authority, const uint8_t *body, size_t body_len)
{
    (void)app; // the route table and the slot pools are global owners; nothing is carried here
    H3Server.stream.conn_id = conn_id;
    H3Server.stream.stream_id = stream_id;
    H3Server.req.method = method;
    H3Server.req.path = path;
    H3Server.req.authority = authority;
    H3Server.req.body = body;
    H3Server.req.body_len = body_len;
    request(h3_server_work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
H3ServerNs H3Server = {.request = request, .rng = rng};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3
