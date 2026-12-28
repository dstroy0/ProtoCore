// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file presentation.h
 * @brief Layer 6 (Presentation) - wires the transport ring buffer to the HTTP parser.
 *
 * This layer owns two responsibilities:
 *   1. Hold the HTTP state of each connection, keyed on the transport connection index. That is
 *      the request tally, the request deadline, the response sink, and the h2/h3 fields.
 *   2. Expose ::HttpConn. The session layer dispatches through these calls, and the application
 *      layer drives them by connection.
 *
 * The parsing itself lives in `http_parser.h`, which this includes so callers need one include.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PRESENTATION_H
#define PROTOCORE_PRESENTATION_H

#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/session/session.h"       // the per-connection tables this reads
#include "network_drivers/transport/tcp/evt/evt.h" // EvtType: the event that a dispatch selects a handler on

// ---------------------------------------------------------------------------
// Connection-indexed wrappers that the session and application layers call
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_KEEPALIVE
/**
 * @brief Requests served on each connection (HTTP keep-alive fairness bound).
 *
 * The call http_conn_open() resets it to 0 when the server accepts a connection. The call keepalive_eval() increments
 * it for each response that it keeps alive. It lives here and not in TcpConn. Thus the transport layer stays free of
 * HTTP semantics. Defined in presentation.c.
 */
extern embed_u16 http_req_count[MAX_CONNS];
#endif

/**
 * @brief Response sink that frames itself (Layer 5 TX seam).
 *
 * HTTP/2 installs it at ALPN, HTTP/3 at dispatch. Thus the response methods route through it, and do not build an
 * HTTP/1.1 message. Null means plain HTTP/1.1, the default builder.
 */

#if PROTOCORE_ENABLE_KEEPALIVE

#endif

#if PROTOCORE_ENABLE_KEEPALIVE || PROTOCORE_ENABLE_WEBSOCKET

#endif

/**
 * @brief The HTTP connection ProtoHandler (the L5 dispatch seam).
 *
 * The accept/data/close handlers - the data path multiplexes the TLS handshake,
 * HTTP/2 ALPN, and the WebSocket upgrade before the HTTP/1.1 parser. Returned by
 * accessor (not self-registered) so this module carries no dependency on the
 * session layer; Session.proto->register_builtins() installs it.
 */
struct ProtoHandler;

/** @brief RFC 9110 sec 5.6.1: a comma-separated header, and the token looked for in it. */
typedef struct
{
    const char *hdr;   ///< the field value scanned
    const char *token; ///< the token looked for, case-insensitive
} HttpHdrArgs;

/**
 * @brief Layer 6 - the HTTP connection: what wires a transport connection to the HTTP parser.
 *
 * A caller sets the members a call takes, invokes it through ::HttpConn, and reads the outcome off
 * the same handle.
 *
 * @var HttpConnVars::slot
 *                              the connection a call acts on
 * @var HttpConnVars::hdr_args
 *                              the header value a token test reads, and the element it looks for
 * @var HttpConnVars::poll
 *                              the per-connection poll pump that the application installs
 * @var HttpConnVars::ok
 *                              a call's true/false outcome
 * @var HttpConnVars::handler
 *                              the ProtoHandler a lookup reports
 * @var HttpConnNs::reset
 *                              reset the parser between requests, and keep the keep-alive tally
 * @var HttpConnNs::conn_open
 *                              initialize the state of a newly accepted connection
 * @var HttpConnNs::parse
 *                              drain the bytes of the connection and advance the parser
 * @var HttpConnNs::keepalive_eval
 *                                  whether the connection stays open for the next request
 * @var HttpConnNs::has_token
 *                              whether hdr_args.token appears as an element of hdr_args.hdr
 * @var HttpConnNs::proto_handler
 *                                 the L5 dispatch seam this module registers into
 * @var HttpConnNs::set_poll
 *                              install the per-connection poll pump
 */
typedef struct
{
    embed_u8 slot;               ///< the connection every call names
    void (*poll)(embed_u8 slot); ///< what set_poll installs as the per-tick step
    HttpHdrArgs hdr_args;        ///< the header a token scan reads
    embed_bool ok;
    const struct ProtoHandler *handler;
#if PROTOCORE_ENABLE_KEEPALIVE
#endif
#if PROTOCORE_ENABLE_KEEPALIVE || PROTOCORE_ENABLE_WEBSOCKET
#endif
} HttpConnVars;

/** @brief The operands and the outcome. */
extern HttpConnVars HttpConnV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(const embed_u8 *work);
    void (*const conn_open)(const embed_u8 *work);
    void (*const parse)(embed_u8 *work);
    void (*const keepalive_eval)(embed_u8 *work);
    void (*const has_token)(embed_u8 *work);
    void (*const proto_handler)(const embed_u8 *work);
    void (*const set_poll)(embed_u8 *work);
} HttpConnNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HttpConnV, or a region of the borrow at a fixed offset.
/**
 * @brief Reset the HTTP parser for a connection.
 *
 * Delegates to http_parser_reset() for the request struct of the connection. Silently ignores out-of-range connection
 * IDs.
 */
void protocore_http_conn_reset(const embed_u8 *work);
/**
 * @brief Initialize the state of a newly accepted HTTP connection.
 *
 * Resets the HTTP parser (like http_reset()). With keep-alive on, it also zeroes the persistent request counter of the
 * connection. The session layer calls this on EvtType::EVT_CONNECT. The lighter inter-request reset, which must not
 * clear the counter, is http_reset(). With keep-alive off this is identical to http_reset().
 */
void protocore_http_conn_conn_open(const embed_u8 *work);
/**
 * @brief Drain the transport ring buffer and advance the HTTP parser.
 *
 * Reads all available bytes from the transport ring buffer of the connection, and feeds
 * each byte to `http_parser_feed()`. Stops early if the parser reaches a
 * terminal state (PARSE_COMPLETE, PARSE_ERROR, PARSE_ENTITY_TOO_LARGE,
 * PARSE_URI_TOO_LONG, PARSE_NOT_IMPLEMENTED).
 *
 * Silently ignores out-of-range connection IDs.
 */
void protocore_http_conn_parse(embed_u8 *work);
/**
 * @brief Whether the connection of the request of @p slot_id stays open for the next request.
 *
 * Reads the parsed request. A message with an unknown boundary closes. HTTP/1.1 is persistent unless Connection carries
 * "close", and 1.0 is the reverse. A kept connection counts against PROTOCORE_KEEPALIVE_MAX_REQUESTS, and closes when
 * it reaches the bound.
 */
void protocore_http_conn_keepalive_eval(embed_u8 *work);
/**
 * @brief Whether @p token appears as an element of the Connection header value @p hdr.
 *
 * The value is a comma-delimited list ("Keep-Alive, Upgrade"). The match is case-insensitive, on whole elements. Thus a
 * longer token cannot match on its prefix.
 */
void protocore_http_conn_has_token(embed_u8 *work);
void protocore_http_conn_proto_handler(const embed_u8 *work);
void protocore_http_conn_set_poll(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `HttpConn.reset(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const HttpConnNs HttpConn __attribute__((unused)) = {
    .reset = protocore_http_conn_reset,
    .conn_open = protocore_http_conn_conn_open,
    .parse = protocore_http_conn_parse,
    .keepalive_eval = protocore_http_conn_keepalive_eval,
    .has_token = protocore_http_conn_has_token,
    .proto_handler = protocore_http_conn_proto_handler,
    .set_poll = protocore_http_conn_set_poll,
};

/**
 * @brief The PROTOCORE_HTTP_CONN_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_http_conn_span(void);

EMBED_END_DECLS

#endif
