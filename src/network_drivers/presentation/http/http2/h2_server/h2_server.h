// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_server.h
 * @brief Bridge between the HTTP/2 engine (protocore_h2_conn) and the server's request pipeline.
 *
 * When a TLS connection negotiates ALPN "h2", the session layer gives its decrypted bytes to this module, and not to
 * the HTTP/1.1 parser. The module has one engine for each connection. It puts the pseudo-headers and the headers of a
 * request into the HttpReq of the connection. The route table then serves that request as it serves each other one. The
 * response goes through ::protocore_h2_resp_sink in HEADERS and DATA frames, and the connection stays open for the next
 * stream.
 *
 * An engine has room for a whole frame. Thus the engines are in PSRAM on a board that has it (ESP32-S3, ESP32-P4,
 * WROVER).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_H2_SERVER_H
#define PROTOCORE_H2_SERVER_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS

#include "network_drivers/session/session.h" // HttpRespSink: the calls that take a response

EMBED_BEGIN_DECLS

/**
 * @brief The HTTP/2 engine (RFC 9113): one for each transport connection.
 *
 * A caller sets the members a call takes, invokes it through ::H2Server, and reads the outcome off
 * the same handle.
 *
 * @var H2ServerNs::slot
 *                                the connection a call acts on
 * @var H2ServerNs::ended
 *                                whether data() found a connection error. The caller then closes the connection
 * @var H2ServerNs::open
 *                           start the engine after ALPN "h2"; sends our initial SETTINGS
 * @var H2ServerNs::data
 *                           give the decrypted bytes of the connection to its engine, which fills the HttpReq
 *
 * Every entry takes the borrow of the module. The file h2_server.c alone sets the layout of those bytes, and
 * this file never names it. A caller gets one from ::protocore_h2_server_span.
 */
typedef struct
{
    embed_u8 slot;    ///< the connection a call acts on
    embed_bool ended; ///< data() sent a GOAWAY for a connection error, and the caller closes the connection

    void (*const open)(embed_u8 *work);
    void (*const data)(const embed_u8 *work);

} H2ServerNs;

/** @brief The one symbol this module exports. */
extern H2ServerNs H2Server;

/** @brief Not an entry. An entry takes a borrow, and that borrow comes from here. */
embed_u8 *protocore_h2_server_span(void);

/** @brief The response sink of HTTP/2. The presentation layer installs it when ALPN gives "h2". */
extern const HttpRespSink protocore_h2_resp_sink;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS

#endif // PROTOCORE_H2_SERVER_H
