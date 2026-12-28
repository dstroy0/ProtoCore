// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file presentation.c
 * @brief Layer 6 (Presentation) - wires the transport ring buffer to the HTTP parser.
 *
 * A thin adapter. The parse is in http_parser.c. This layer holds the read scratch of the connection, the
 * per-connection HTTP state, and the ProtoHandler that the session layer dispatches through.
 *
 * The worker fills the scratch one time per data event through ::ConnPool, and the parser walks it. Nothing here
 * touches the ring of the transport, because the transport owns it.
 */

#include "presentation.h"
#include "cellularum_laboro/cellularum_laboro.h"             // The bounded-run walks (str).
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of a handler dispatch.
#include "server/core/proto_handler/proto_handler.h"         // ProtoHandler, the L5 dispatch seam of this registration.
#include "server/core/worker/worker.h"                       // The persistent end that holds the state of this module.
#if PROTOCORE_ENABLE_WEBSOCKET
#include "network_drivers/presentation/http/websocket/websocket.h" // Ws.find/Ws.free: never parse WS as HTTP.

#endif
#if PROTOCORE_ENABLE_SSE
#include "network_drivers/presentation/http/sse/sse.h" // Sse: the stream table

#endif
#if PROTOCORE_ENABLE_TLS
#include "network_drivers/tls/tls.h"
#if PROTOCORE_ENABLE_HTTP2
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#endif
// strcmp (ALPN check)
#endif

#if PROTOCORE_ENABLE_KEEPALIVE
embed_u16 http_req_count[MAX_CONNS];
#endif

// The own per-connection state of HTTP. All BSS, sized on the whole pool. Thus the HTTP/3 dispatch entry fits.

/**
 * @brief The compile-time storage of the glue: the read scratch for the bytes of each connection.
 *
 * The worker fills this once per data event and the parser walks it; nothing here reaches the
 * transport's ring a second time. All BSS.
 */
struct HttpConnStorage
{
    embed_u8 rx[PROTOCORE_HTTP_RX_CHUNK]; ///< one piece of the receive ring of a connection, for the parser
    void (*poll)(embed_u8 slot);          ///< the per-connection pump that the application installed
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HTTP_CONN_OFF_CTX 0u
EMBED_STATIC_ASSERT(HTTP_CONN_OFF_CTX + EMBED_SIZEOF(struct HttpConnStorage) <= PROTOCORE_HTTP_CONN_BORROW,
                    "PROTOCORE_HTTP_CONN_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define HTTP_CONN_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct HttpConnStorage *)(const void *)((w) + HTTP_CONN_OFF_CTX),                     \
        default: (struct HttpConnStorage *)(void *)((w) + HTTP_CONN_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_HTTP_CONN_BORROW persistent bytes
} HttpConnOwnCtx;
static HttpConnOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_conn_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_CONN_BORROW));
LocusCarcerum(http_conn_span_site, MMGR_MINIMUM_SECURITY(http_conn_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_http_conn_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&http_conn_span_site.http_conn_span_cells,
                                                              PROTOCORE_HTTP_CONN_BORROW);
    }
    return s_own.span;
}

void protocore_http_conn_reset(const embed_u8 *work)
{
    (void)work;
    if (HttpConnV.slot >= MAX_CONNS)
    {
        return;
    }
    http_pool[HttpConnV.slot].slot_id = HttpConnV.slot; // ensure slot_id is correct before reset reads it
    HttpParser.reset(protocore_http_parser_span(), &http_pool[HttpConnV.slot]);
}

// Release each WebSocket / SSE binding still on a connection. WS and SSE upgrades leave the connection as PROTO_HTTP.
// SSE is only a long-lived HTTP response, and a separate pump drives WS. Thus this HTTP proto handler owns their close.
// Both frees are no-ops when the connection has no such binding.
//
// Called on close AND on a fresh accept. The idle sweep can reap a connection, or the code can abort it (SSE pool
// full), and no close event fires. Thus a pool entry that a new connection uses must not keep a stale binding. A stale
// sse binding is the DoS. http_poll_slot() finds a stream on the entry, and skips HTTP dispatch. Each later connection
// on that entry then stops.
static inline void http_release_upgrade_bindings(embed_u8 slot_id)
{
#if !PROTOCORE_ENABLE_WEBSOCKET && !PROTOCORE_ENABLE_SSE
    (void)slot_id; // a build with neither upgrade has no binding to release
#endif
#if PROTOCORE_ENABLE_WEBSOCKET
    // The close of the channel tells the application before the release of the number (RFC 9293 sec 3.6 MUST-12). A
    // bare release does not do that.
    WsV.slot = slot_id;
    Ws.channel_close(protocore_ws_span());
#endif
#if PROTOCORE_ENABLE_SSE
    SseV.slot = slot_id;
    Sse.stream_close(protocore_sse_span());
#endif
}

void protocore_http_conn_conn_open(const embed_u8 *work)
{
    if (HttpConnV.slot >= MAX_CONNS)
    {
        return;
    }
    http_release_upgrade_bindings(HttpConnV.slot); // a new connection must not keep an old WS/SSE binding
#if PROTOCORE_ENABLE_KEEPALIVE
    http_req_count[HttpConnV.slot] = 0; // fresh connection: clear the keep-alive request tally
#endif
    protocore_http_conn_reset(work);
}

#if PROTOCORE_ENABLE_TLS
static void tls_data(embed_u8 slot);
#endif

// True when the parser takes no more bytes for this request.
static embed_bool parse_ended(const HttpReq *req)
{
    return req->parse_state == PARSE_COMPLETE || req->parse_state == PARSE_ERROR ||
           req->parse_state == PARSE_ENTITY_TOO_LARGE || req->parse_state == PARSE_URI_TOO_LONG ||
           req->parse_state == PARSE_NOT_IMPLEMENTED;
}

// The parser walks the bytes that the ring has at the start, one piece at a time. Check the terminal state before the
// parser takes a byte. Thus a pipelined next request stays where it is. The ack_consumed of the worker opens the window
// again.
void protocore_http_conn_parse(embed_u8 *work)
{
    if (HttpConnV.slot >= MAX_CONNS)
    {
        return;
    }

#if PROTOCORE_ENABLE_TLS
    ConnPoolV.slot = HttpConnV.slot;
    ConnPool.tls(protocore_conn_pool_span());
    if (ConnPoolV.ok)
    {
        tls_data(HttpConnV.slot); // the ring of this connection has ciphertext
        return;
    }
#endif

#if PROTOCORE_ENABLE_WEBSOCKET
    // After a connection upgrades to WebSocket, its bytes are WS frames, and not HTTP. A separate pump drives the WS
    // frame parser (handle()/the worker loop). If the HTTP parser gets those bytes here, it takes and corrupts the
    // first WS frame. This guard keeps every caller from an HTTP parse of a WS connection. The event-queue dispatch can
    // race the WS pump, and take the header byte of the first frame.
    WsV.slot = HttpConnV.slot;
    Ws.find(protocore_ws_span());
    if (WsV.found)
    {
        return;
    }
#endif

    const embed_u8 slot = HttpConnV.slot;
    HttpReq *const req = &http_pool[slot];

    // Peeked, and not read. A pipelined client sends the next request in the same segment as this one (RFC 9112 sec
    // 9.3). The parser stops at the end of the first. A read drains the ring. Then the bytes after the request leave
    // the ring, and nothing gets them.
    //
    // Thus the call drops from the tail only the bytes that it used. The rest stay for the next request. `rx` is one
    // shared staging buffer. Thus the rest cannot stay in it.
    ConnPoolV.slot = slot;
    ConnPool.available(protocore_conn_pool_span());
    embed_word left = ConnPoolV.n;
    while (left > 0u && !parse_ended(req))
    {
        const embed_word have =
            left < EMBED_SIZEOF(HTTP_CONN_CTX(work)->rx) ? left : EMBED_SIZEOF(HTTP_CONN_CTX(work)->rx);
        ConnPoolV.slot = slot;
        ConnPoolV.io.buf = HTTP_CONN_CTX(work)->rx;
        ConnPoolV.io.off = 0;
        ConnPoolV.io.count = have;
        ConnPool.peek(protocore_conn_pool_span());

        embed_word fed = 0;
        while (fed < have && !parse_ended(req))
        {
            HttpParser.feed(protocore_http_parser_span(), req, HTTP_CONN_CTX(work)->rx[fed]);
            fed++;
        }

        ConnPoolV.slot = slot;
        ConnPoolV.io.count = fed;
        ConnPool.consume(protocore_conn_pool_span());
        left -= fed;
    }
}

// ---------------------------------------------------------------------------
// HTTP ProtoHandler - the L5 dispatch seam for an HTTP connection.
//
// An HTTP connection gets its bytes here. The plaintext path drains the ring through http_parse() (above). The TLS path
// drives the handshake. It then routes decrypted bytes to the HTTP/2 engine (ALPN "h2"), the WebSocket pump (an
// upgraded connection), or the HTTP/1.1 parser.
//
// This code is in Layer 6, with the rest of the HTTP-connection glue. Thus the dispatcher of the session layer has no
// HTTP / TLS / h2 / ws details. It only routes events to registered handlers.
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_TLS
// End a TLS connection that failed. ConnPool.close owns the whole close: it sends the fatal alert (RFC 8446 sec 6.2),
// frees the TLS context, sends the FIN and frees the pool entry. An RST lets the stack of the peer throw the alert
// away.
static void tls_end(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPool.close(protocore_conn_pool_span());
    HttpConnV.slot = slot;
    protocore_http_conn_reset(protocore_http_conn_span());
}

// Pump a TLS connection. Drive the handshake to its end, then decrypt each application data byte directly into the HTTP
// parser. That is the same byte-by-byte feed as the plaintext path. The rx ring now holds ciphertext, and the BIO takes
// it.
static void tls_data(embed_u8 slot)
{
    if (!protocore_tls_established(slot))
    {
        int h = protocore_tls_handshake(slot);
        if (h < 0)
        {
            tls_end(slot);
            return;
        }
        if (h == 0)
        {
            return; // the handshake continues; wait for more ciphertext
        }
    }

#if PROTOCORE_ENABLE_HTTP2
    // Just after the handshake: if the client negotiated ALPN "h2", this connection uses HTTP/2 for its lifetime. Give
    // its decrypted bytes to the h2 engine, and not to the HTTP/1.1 parser.
    if (!http_h2_checked[slot])
    {
        http_h2_checked[slot] = 1;
        const char *alpn = protocore_tls_alpn(slot);
        if (alpn && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = alpn, .other = "h2", .cap = EMBED_SIZEOF("h2"),
                               .ci = EMBED_FALSE))
        {
            http_h2[slot] = 1;
            http_resp_sink[slot] = &protocore_h2_resp_sink; // the h2 engine frames each response
            H2Server.slot = slot;
            H2Server.open(protocore_h2_server_span());
        }
    }
    if (http_h2[slot])
    {
        H2Server.slot = slot;
        H2Server.data(protocore_h2_server_span());
        if (protocore_tls_conn_at(slot)->state == TLS_CONN_FAILED)
        {
            tls_end(slot);
        }
        return;
    }
#endif

#if PROTOCORE_ENABLE_WEBSOCKET
    // handle() pumps a TLS connection that upgraded to WebSocket. It decrypts records, feeds the WS frame parser, and
    // dispatches each frame. Leave the ciphertext in the rx ring for it, and do not feed the HTTP parser here.
    WsV.slot = slot;
    Ws.find(protocore_ws_span());
    if (WsV.found)
    {
        return;
    }
#endif

    // A request that is whole waits for its answer. The octets behind it are the next request (RFC 9112 sec 9.3.2), and
    // they stay in the TLS connection until the parser is ready for them.
    HttpReq *const req = &http_pool[slot];
    embed_u8 buf[256];
    int n = 0;
    while (!parse_ended(req) && (n = protocore_tls_read(slot, buf, EMBED_SIZEOF(buf))) > 0)
    {
        int fed = 0;
        while (fed < n && !parse_ended(req))
        {
            HttpParser.feed(protocore_http_parser_span(), req, buf[fed]);
            fed++;
        }
        protocore_tls_unread(slot, (embed_word)(n - fed)); // explicit cast: the count is zero or more
    }
    if (n < 0)
    {
        tls_end(slot);
    }
}
#endif // PROTOCORE_ENABLE_TLS

// The data/close paths branch on TLS, because the rx ring of a TLS connection holds ciphertext, decrypted into the
// parser. Accept maps directly.
static void http_evt_accept(embed_u8 slot)
{
    HttpConnV.slot = slot;
    protocore_http_conn_conn_open(
        protocore_http_conn_span()); // resets the parser + (keep-alive) the per-conn request tally
#if PROTOCORE_ENABLE_HTTP2
    http_h2[slot] = 0; // a new connection on an entry must run the post-handshake ALPN check again
    http_h2_checked[slot] = 0;
    http_resp_sink[slot] = EMBED_NULL; // back to the HTTP/1.1 builder until ALPN says otherwise
#endif
}
static void http_evt_data(embed_u8 slot)
{
    HttpConnV.slot = slot;
    protocore_http_conn_parse(protocore_http_conn_span()); // a no-op after a WebSocket upgrade (see parse)
}
static void http_evt_close(embed_u8 slot)
{
#if PROTOCORE_ENABLE_TLS
    ConnPoolV.slot = slot;
    ConnPool.tls(protocore_conn_pool_span());
    if (ConnPoolV.ok)
    {
        protocore_tls_conn_free(slot); // also covers timeouts (EVT_ERROR)
    }
#endif
    http_release_upgrade_bindings(slot); // FIN/RST/error on an SSE or WS connection must free its binding
    HttpConnV.slot = slot;
    protocore_http_conn_reset(protocore_http_conn_span());
}
// The poll pump of HTTP is bound to an instance, because it dispatches into the routes of a PC. Thus the routing core
// installs it through set_poll at begin(). The trampoline lets the ProtoHandler stay a plain static const, while the
// real pump is in the application TU. It is the on_poll analog of the http_resp_sink TX seam. Before the install (for
// example, the native harness before begin()), it is a no-op.
static void http_evt_poll(embed_u8 slot)
{
    if (HTTP_CONN_CTX(protocore_http_conn_span())->poll)
    {
        HTTP_CONN_CTX(protocore_http_conn_span())->poll(slot);
    }
}

void protocore_http_conn_set_poll(embed_u8 *work)
{
    HTTP_CONN_CTX(work)->poll = HttpConnV.poll;
}

// Designated. Thus a member's position in the struct does not decide what it binds to. on_abort is
// unset: a null one falls back to on_close.
static const ProtoHandler s_http_handler = {
    .on_accept = http_evt_accept, .on_data = http_evt_data, .on_close = http_evt_close, .on_poll = http_evt_poll};

void protocore_http_conn_proto_handler(const embed_u8 *work)
{
    (void)work;
    HttpConnV.handler = &s_http_handler;
}

#if PROTOCORE_ENABLE_KEEPALIVE || PROTOCORE_ENABLE_WEBSOCKET
// Case-insensitive search for @p token as a comma/space-delimited element of a
// Connection header value (e.g. "keep-alive" in "Keep-Alive, Upgrade"). Shared by
// keep-alive evaluation and the WebSocket Upgrade-token check.
void protocore_http_conn_has_token(embed_u8 *work)
{
    (void)work;
    HttpConnV.ok = EMBED_FALSE;
    if (HttpConnV.hdr_args.hdr == EMBED_NULL)
    {
        return;
    }
    const char *token = HttpConnV.hdr_args.token;
    const embed_word tlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = token, .cap = 32);
    const char *const text = HttpConnV.hdr_args.hdr;
    const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MAX_VAL_LEN);
    embed_word at = 0u;
    while (at < whole)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text + at, .cap = whole - at, .other = " ,\t",
                         .other_cap = 4u);
        const char *const start = text + at;
        const embed_word item = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = start, .cap = whole - at,
                                           .other = ",", .other_cap = 2u);
        const embed_word len = item - EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = start, .cap = item,
                                                 .other = " \t", .other_cap = 3u);
        // The element is a slice of the header value, and not its own string. Thus it has no terminator to measure
        // against. The trimmed length is the bound. The length test above it stops a match of a longer token on its
        // prefix.
        if (len == tlen && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = start, .other = token, .cap = tlen,
                                      .ci = EMBED_TRUE) == tlen)
        {
            HttpConnV.ok = EMBED_TRUE;
            return;
        }
        at += item;
    }
}
#endif // PROTOCORE_ENABLE_KEEPALIVE || PROTOCORE_ENABLE_WEBSOCKET

#if PROTOCORE_ENABLE_KEEPALIVE
void protocore_http_conn_keepalive_eval(embed_u8 *work)
{
    HttpConnV.ok = EMBED_FALSE;
    HttpReq *req = &http_pool[HttpConnV.slot];
    // Only a request with a clean parse has a known message boundary; errors close.
    if (req->parse_state != PARSE_COMPLETE)
    {
        return;
    }

    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Connection");
    HttpConnV.hdr_args.hdr = http_parser_text;
    embed_bool keep;
    if (req->version == HTTP_11)
    {
        HttpConnV.hdr_args.token = "close";
        protocore_http_conn_has_token(work);
        keep = !HttpConnV.ok; // 1.1 default: persistent
    }
    else
    {
        HttpConnV.hdr_args.token = "keep-alive";
        protocore_http_conn_has_token(work);
        keep = HttpConnV.ok; // 1.0/unknown default: close
    }
    HttpConnV.ok = EMBED_FALSE;
    if (!keep)
    {
        return;
    }

    // Fairness bound: serve at most PROTOCORE_KEEPALIVE_MAX_REQUESTS, then close.
    http_req_count[HttpConnV.slot]++;
    if (http_req_count[HttpConnV.slot] >= PROTOCORE_KEEPALIVE_MAX_REQUESTS)
    {
        return;
    }
    HttpConnV.ok = EMBED_TRUE;
}
#endif // PROTOCORE_ENABLE_KEEPALIVE

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
HttpConnVars HttpConnV;
