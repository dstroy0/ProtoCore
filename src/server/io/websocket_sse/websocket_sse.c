// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file websocket_sse.c
 * @brief WebSocket (RFC 6455) and Server-Sent Events upgrade, and the send/broadcast API for both.
 *
 * This file does the WebSocket handshake, with the optional permessage-deflate, and the 200 of an event stream. It
 * gives the connection to the frame code in websocket/ or sse/. protocore.h declares the two upgrade functions, and the
 * route dispatch calls them.
 */

#include "cellularum_laboro/cellularum_laboro.h" // cellul.has: the permessage-deflate token in Sec-WebSocket-Extensions
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h" // HttpReq, http_pool: the request of the upgrade
#include "network_drivers/transport/tcp/protocol/protocol.h"           // ConnPool: the connection of a refusal
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h" // protocore_resp_open and the other calls of an answer, and the two upgrade functions
#include "verba_scribo/verba_scribo.h"

#if PROTOCORE_ENABLE_WEBSOCKET
#include "network_drivers/presentation/codec/base64/base64.h"
#include "network_drivers/presentation/http/websocket/websocket.h"
#include "src/sha1.h" // sha1: the digest of the accept value

#include "server/core/worker/worker.h" // the pool the digest borrow comes from
#include "spatium/spatium.h"           // mmgr_span, spat.ok
#endif
#if PROTOCORE_ENABLE_SSE
#include "network_drivers/presentation/http/sse/sse.h"

#endif

#if PROTOCORE_ENABLE_WEBSOCKET
// Magic GUID concatenated to the client key for the WS accept hash (RFC 6455 4.2.2).
static const char WS_MAGIC[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
#endif

// ---------------------------------------------------------------------------
// WebSocket handshake helpers
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_WEBSOCKET
// Longest Sec-WebSocket-Key accepted, and the bound that lets the concat buffer below have a
// compile-time size.
#define WS_MAX_KEY_LEN 64u

/**
 * @brief Compute the Sec-WebSocket-Accept value for the HTTP 101 response.
 *
 * RFC 6455 sec 4.2.2: the value is a SHA-1 digest in base64. The digest is over the client key and a fixed GUID. @p out
 * needs 29 bytes, for 28 characters and the NUL.
 */
static embed_bool ws_accept_key(const embed_u8 *work, const char *client_key, char *out)
{
    embed_word key_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = client_key, .cap = WS_MAX_KEY_LEN + 1);
    if (key_len > WS_MAX_KEY_LEN)
    {
        out[0] = '\0';
        return EMBED_FALSE;
    }
    // RFC 6455 4.2.1: the Sec-WebSocket-Key must base64-decode to exactly 16 bytes.
    embed_u8 raw[24];
    Base64V.decode_args.src = client_key;
    Base64V.decode_args.dst = raw;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(raw);
    Base64.decode(work);
    if (Base64V.n != 16)
    {
        out[0] = '\0';
        return EMBED_FALSE;
    }
    embed_word magic_len = EMBED_SIZEOF(WS_MAGIC) - 1;
    char concat[WS_MAX_KEY_LEN + EMBED_SIZEOF(WS_MAGIC)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = concat, .src = client_key, .bytes = key_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = concat + key_len, .src = WS_MAGIC, .bytes = magic_len);

    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg,
                             .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_SHA1_WORK_BYTES,
                                                                                              protocore_secure_owner()),
                             .cap = IDEMIP_SHA1_WORK_BYTES);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        out[0] = '\0';
        return EMBED_FALSE;
    }
    sha1.begin(w.buf);
    sha1.take(w.buf, (const embed_u8 *)concat, key_len + magic_len); // the octets of the text
    Base64V.encode_args.src = sha1.finish(w.buf);
    Base64V.encode_args.src_len = IDEMIP_SHA1_LEN;
    Base64V.encode_args.dst = out;
    Base64.encode(work);
    protocore_secure_guard()->buf_release(w.buf, protocore_secure_owner());
    return EMBED_TRUE;
}

/**
 * @brief Send a 426 Upgrade Required for an unsupported Sec-WebSocket-Version.
 *
 * RFC 6455 §4.2.1: if the version is not 13 the server MUST respond with a
 * 426 and include a Sec-WebSocket-Version header listing the versions it
 * supports.  Closes the connection afterward.
 */
// RFC 6455 sec 4.4: "If the server doesn't support the requested version, it MUST respond with a
// |Sec-WebSocket-Version| header field"
void ws_send_version_required(embed_u8 slot_id)
{
    if (protocore_resp_needs_http11(slot_id) || !protocore_resp_open(slot_id))
    {
        return;
    }

    static const char resp[] = "HTTP/1.1 426 Upgrade Required\r\n"
                               "Sec-WebSocket-Version: 13\r\n"
                               "Content-Length: 0\r\n"
                               "Connection: close\r\n\r\n";

    protocore_resp_close(slot_id, protocore_resp_head(slot_id, resp, EMBED_SIZEOF(resp) - 1u, EMBED_TRUE));
}

// The origins that a web page can have, with a space between them, or EMBED_NULL for each origin.
static const char *s_ws_origins;

// The longest text of the setting.
#define WS_ORIGINS_MAX 1024u

embed_bool set_ws_origin(const char *origins)
{
    s_ws_origins = (origins != EMBED_NULL && origins[0] != '\0') ? origins : EMBED_NULL;
    if (s_ws_origins == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = origins, .cap = WS_ORIGINS_MAX);
    embed_word at = 0u;
    while (at < whole)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = origins + at, .cap = whole - at, .other = " ",
                         .other_cap = 2u);
        const embed_word length = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = origins + at, .cap = whole - at,
                                             .other = " ", .other_cap = 2u);
        // The parser cuts a value at MAX_VAL_LEN - 1 characters. Thus a value of that length can be the start of
        // another.
        if (length > MAX_VAL_LEN - 2u)
        {
            return EMBED_FALSE;
        }
        at += length;
    }
    return EMBED_TRUE;
}

// RFC 6455 sec 10.2: "Servers that are not intended to process input from any web page but only for certain sites
// SHOULD verify the |Origin| field is an origin they expect."
//
// A request with no Origin does not come from a browser. A table with no room for the field is not that request. It
// gives no answer about the origin, and the server refuses it.
static embed_bool origin_is_good(const HttpReq *req)
{
    if (s_ws_origins == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    const char *const origin = HttpParser.get_header(protocore_http_parser_span(), req, "Origin");
    if (origin == EMBED_NULL)
    {
        return (embed_bool)((req->headers_lost & PROTOCORE_HEADERS_LOST_OTHER) == 0u);
    }
    const embed_word origin_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = origin, .cap = MAX_VAL_LEN);
    const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_ws_origins, .cap = WS_ORIGINS_MAX);
    embed_word at = 0u;
    while (at < whole)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s_ws_origins + at, .cap = whole - at, .other = " ",
                         .other_cap = 2u);
        const embed_word length = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s_ws_origins + at,
                                             .cap = whole - at, .other = " ", .other_cap = 2u);
        if (length != 0u && length == origin_len && length <= MAX_VAL_LEN - 2u &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = s_ws_origins + at, .other = origin, .bytes = length) == 0)
        {
            return EMBED_TRUE;
        }
        at += length;
    }
    return EMBED_FALSE;
}

// The count of the fields with the name @p name in the table.
static embed_word field_count(const HttpReq *req, const char *name)
{
    embed_word count = 0u;
    for (embed_word k = 0u; k < req->header_count; k++)
    {
        count += EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->headers[k].key, .other = name, .cap = MAX_KEY_LEN,
                            .ci = EMBED_TRUE)
                     ? 1u
                     : 0u;
    }
    return count;
}

// RFC 6455 sec 11.3.1: "The |Sec-WebSocket-Key| header field MUST NOT appear more than once in an HTTP request."
//
// RFC 6455 sec 11.3.5: "the |Sec-WebSocket-Version| header field MUST NOT appear more than once in an HTTP request."
//
// Two origins give no answer about the page. Thus the server takes one of that field too.
static embed_bool fields_are_single(const HttpReq *req)
{
    return (embed_bool)(field_count(req, "Sec-WebSocket-Key") == 1u &&
                        field_count(req, "Sec-WebSocket-Version") <= 1u && field_count(req, "Origin") <= 1u);
}

#if PROTOCORE_ENABLE_WS_DEFLATE
// Whether the list of the client has an offer of permessage-deflate that this server can obey. The list has commas
// between the offers, and an offer has a semicolon before each parameter (RFC 6455 sec 9.1).
//
// RFC 6455 sec 9: "A server MUST NOT respond with any extension not requested by the client."
//
// RFC 7692 sec 7.1.2.1: a server that takes an offer with server_max_window_bits answers with that parameter, and it
// keeps its window in that size. The compressor here has one size of window. Thus the server does not take such an
// offer. The parser cuts a value at MAX_VAL_LEN. The last offer of a full value can thus have a parameter that is not
// here, and the server does not take it.
static embed_bool has_deflate_offer(const char *offers)
{
    static const char NAME[] = "permessage-deflate";
    static const char WINDOW[] = "server_max_window_bits";
    const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = offers, .cap = MAX_VAL_LEN);
    embed_word at = 0u;
    while (at < whole)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = offers + at, .cap = whole - at, .other = " \t,",
                         .other_cap = 4u);
        const char *const offer = offers + at;
        const embed_word length = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = offer, .cap = whole - at,
                                             .other = ",", .other_cap = 2u);
        const embed_word name =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = offer, .cap = length, .other = " \t;", .other_cap = 4u);
        const embed_bool cut = (embed_bool)(at + length >= MAX_VAL_LEN - 1u);
        if (!cut && name == EMBED_SIZEOF(NAME) - 1u &&
            EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = offer, .other = NAME, .cap = name) >= name &&
            !EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = offer, .cap = length, .other = WINDOW,
                        .other_cap = EMBED_SIZEOF(WINDOW)))
        {
            return EMBED_TRUE;
        }
        at += length + 1u;
    }
    return EMBED_FALSE;
}
#endif

/**
 * @brief Send the HTTP 101 Switching Protocols answer, and give the connection to the frame parser.
 */
// RFC 6455 sec 4.2.2: "If the server chooses to accept the incoming connection, it MUST reply with a valid HTTP
// response indicating the following."
//
// RFC 6455 sec 4.2.2: "If the server does not wish to accept this connection, it MUST return an appropriate HTTP
// error code (e.g., 403 Forbidden) and abort the WebSocket handshake described in this section."
//
// RFC 6455 sec 4.2.2: "if the server does not wish to agree to one of the suggested subprotocols, it MUST NOT send
// back a |Sec-WebSocket-Protocol| header field in its response"
//
// RFC 6455 sec 4.2.2: "Extensions not listed by the client MUST NOT be listed."
//
// RFC 6455 sec 10.7: "If the invalid data is sent during the WebSocket handshake, the server SHOULD return an
// appropriate HTTP [RFC2616] status code."
int ws_do_upgrade(const embed_u8 *work, embed_u8 slot_id, const HttpReq *req, embed_u8 route_id)
{
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Sec-WebSocket-Key");
    const char *client_key = http_parser_text;
    if (!client_key || !fields_are_single(req))
    {
        return 400;
    }
    // RFC 6455 sec 10.2: "If the origin indicated is unacceptable to the server, then it SHOULD respond to the
    // WebSocket handshake with a reply containing HTTP 403 Forbidden status code."
    if (!origin_is_good(req))
    {
        return 403;
    }

    char accept[32];
    if (!ws_accept_key(work, client_key, accept))
    {
        return 400;
    }

    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return 400;
    }

#if PROTOCORE_ENABLE_WS_DEFLATE
    // Negotiate permessage-deflate (RFC 7692) if the client offered it. We force
    // no_context_takeover in both directions so each message decompresses
    // independently (the INFLATE window is the message buffer, not a kept window).
    const char *http_parser_text2 =
        HttpParser.get_header(protocore_http_parser_span(), req, "Sec-WebSocket-Extensions");
    const char *ws_ext = http_parser_text2;
    const embed_bool pmd = (embed_bool)(ws_ext && has_deflate_offer(ws_ext));
    WsV.pmd = pmd;
#endif
    // The channel is the session layer's. It takes the number, and binds it to this connection. It comes before the
    // answer, because RFC 6455 sec 4.2.2 lets a server refuse the handshake, and nothing takes a 101 back.
    WsV.slot = slot_id;
    WsV.id = route_id;
    Ws.alloc(protocore_ws_span());
    if (WsV.found == EMBED_NULL)
    {
        return 503;
    }

    char hdr[WS_HDR_BUF_SIZE];
    int hlen;
#if PROTOCORE_ENABLE_WS_DEFLATE
    embed_word sb_hdr = 0;
    sb_hdr = EMBED_CALL(
        verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr,
        .text =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    sb_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr,
                        .text = accept);
    sb_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr,
                        .text = "\r\n");
    sb_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr,
                        .text = pmd ? "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; "
                                      "server_no_context_takeover\r\n"
                                    : "");
    sb_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr,
                        .text = "\r\n");
    hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr);
#else
    embed_word sb_hdr2 = 0;
    sb_hdr2 = EMBED_CALL(
        verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr2,
        .text =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    sb_hdr2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr2,
                         .text = accept);
    sb_hdr2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr2,
                         .text = "\r\n\r\n");
    hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = hdr, .cap = EMBED_SIZEOF(hdr), .at = sb_hdr2);
#endif

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = hdr;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send(protocore_conn_pool_span());
    ConnPoolV.slot = slot_id;
    ConnPool.flush(protocore_conn_pool_span());

    // The frame parser has the connection now, and the next request on it starts with an empty parser
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot_id]);

    WsV.slot = slot_id;
    Ws.channel_open(protocore_ws_span());
    return 0;
}
#endif // PROTOCORE_ENABLE_WEBSOCKET

// ---------------------------------------------------------------------------
// SSE upgrade helper
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_SSE
/**
 * @brief Send the header fields of an event stream, and give the connection to the stream.
 */
embed_bool protocore_sse_do_upgrade(const embed_u8 *work, embed_u8 slot_id, const HttpReq *req, embed_u8 route_id)
{
    (void)work;
    // An event stream takes its connection until the end. An HTTP/2 or HTTP/3 connection has one request at a time, and
    // each later request of the client would stay without an answer.
    if (protocore_resp_needs_http11(slot_id))
    {
        return EMBED_TRUE;
    }
    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return EMBED_FALSE;
    }

    // The stream is the session layer's. It takes the number, binds it to this connection, and copies the path that
    // protocore_sse_broadcast() compares. It comes before the answer, because nothing takes a 200 back.
    SseV.slot = slot_id;
    SseV.route.path = req->path;
    Sse.alloc(protocore_sse_span());
    if (SseV.conn == EMBED_NULL)
    {
        return EMBED_FALSE;
    }

    static const char SSE_HDR[] = "HTTP/1.1 200 OK\r\n"
                                  "Content-Type: text/event-stream\r\n"
                                  "Cache-Control: no-cache\r\n"
                                  "Connection: keep-alive\r\n\r\n";

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = SSE_HDR;
    ConnPoolV.io.len = (embed_u16)(EMBED_SIZEOF(SSE_HDR) - 1);
    ConnPool.send(protocore_conn_pool_span());
    ConnPoolV.slot = slot_id;
    ConnPool.flush(protocore_conn_pool_span());

    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot_id]);

    SseV.slot = slot_id;
    SseV.id = route_id;
    Sse.stream_open(protocore_sse_span());
    return EMBED_TRUE;
}
#endif // PROTOCORE_ENABLE_SSE

// ---------------------------------------------------------------------------
// WebSocket public API
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_WEBSOCKET
// RFC 6455 sec 5.5.1: "The application MUST NOT send any more data frames after sending a Close frame."
void ws_send_text(embed_u8 ws_id, const char *text)
{
    if (ws_id >= MAX_WS_CONNS || !ws_pool[ws_id].active)
    {
        return;
    }
    WsConn *ws = &ws_pool[ws_id];
    if (ws->parse_state == WS_CLOSED || ws->parse_state == WS_ERROR)
    {
        return;
    }
    embed_u16 len = (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 0xFFFF);
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = (const embed_u8 *)text;
    WsV.frame.len = len;
    Ws.send_frame(protocore_ws_span());
    if (WsV.ok)
    {
        // The send can go through the queue of another task. Thus the connection can end before the flush.
        ConnPoolV.slot = ws->slot_id;
        ConnPool.active(protocore_conn_pool_span());
        if (ConnPoolV.ok)
        {
            ConnPoolV.slot = ws->slot_id;
            ConnPool.flush(protocore_conn_pool_span());
        }
    }
}

// RFC 6455 sec 5.5.1: "The application MUST NOT send any more data frames after sending a Close frame."
void ws_send_binary(embed_u8 ws_id, const embed_u8 *data, embed_u16 len)
{
    if (ws_id >= MAX_WS_CONNS || !ws_pool[ws_id].active)
    {
        return;
    }
    WsConn *ws = &ws_pool[ws_id];
    if (ws->parse_state == WS_CLOSED || ws->parse_state == WS_ERROR)
    {
        return;
    }
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = data;
    WsV.frame.len = len;
    Ws.send_frame(protocore_ws_span());
    if (WsV.ok)
    {
        // connection. Thus the false half of this re-check is unreachable from a host test.
        ConnPoolV.slot = ws->slot_id;
        ConnPool.active(protocore_conn_pool_span());
        if (ConnPoolV.ok)
        {
            ConnPoolV.slot = ws->slot_id;
            ConnPool.flush(protocore_conn_pool_span());
        }
    }
}

void ws_disconnect(embed_u8 ws_id)
{
    if (ws_id >= MAX_WS_CONNS || !ws_pool[ws_id].active)
    {
        return;
    }
    WsConn *ws = &ws_pool[ws_id];
    if (ws->parse_state == WS_CLOSED || ws->parse_state == WS_ERROR)
    {
        return; // the Close frame is out, and the next pass ends the connection
    }
    WsV.conn = ws;
    WsV.frame.code = WS_CLOSE_NORMAL;
    Ws.close(protocore_ws_span());
    ConnPoolV.slot = ws->slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (ConnPoolV.ok)
    {
        ConnPoolV.slot = ws->slot_id;
        ConnPool.flush(protocore_conn_pool_span());
    }
    // handle() detects WS_CLOSED next tick and fires ws_close callback
}
#endif // PROTOCORE_ENABLE_WEBSOCKET

// ---------------------------------------------------------------------------
// Server-Sent Events public API
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_SSE
void protocore_sse_send(embed_u8 protocore_sse_id, const char *data, const char *event, const char *id)
{
    if (protocore_sse_id >= MAX_SSE_CONNS || !protocore_sse_pool[protocore_sse_id].active)
    {
        return;
    }
    SseConn *sse = &protocore_sse_pool[protocore_sse_id];
    SseV.stream = sse;
    SseV.event_args.data = data;
    SseV.event_args.event = event;
    SseV.event_args.event_id = id;
    Sse.write(protocore_sse_span());
    if (SseV.ok)
    {
        // The send can go through the queue of another task. Thus the connection can end before the flush.
        ConnPoolV.slot = sse->slot_id;
        ConnPool.active(protocore_conn_pool_span());
        if (ConnPoolV.ok)
        {
            ConnPoolV.slot = sse->slot_id;
            ConnPool.flush(protocore_conn_pool_span());
        }
    }
}

void protocore_sse_broadcast(const char *path, const char *data, const char *event, const char *id)
{
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (!protocore_sse_pool[i].active)
        {
            continue;
        }
        if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = protocore_sse_pool[i].path, .other = path,
                        .cap = MAX_PATH_LEN, .ci = EMBED_FALSE))
        {
            continue;
        }
        SseConn *sse = &protocore_sse_pool[i];
        SseV.stream = sse;
        SseV.event_args.data = data;
        SseV.event_args.event = event;
        SseV.event_args.event_id = id;
        Sse.write(protocore_sse_span());
        if (SseV.ok)
        {
            // connection. Thus the false half of this re-check is unreachable from a host test.
            ConnPoolV.slot = sse->slot_id;
            ConnPool.active(protocore_conn_pool_span());
            if (ConnPoolV.ok)
            {
                ConnPoolV.slot = sse->slot_id;
                ConnPool.flush(protocore_conn_pool_span());
            }
        }
    }
}
#endif // PROTOCORE_ENABLE_SSE
