// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_conn.h
 * @brief HTTP/3 application engine over QUIC streams (RFC 9114).
 *
 * The engine is above the QUIC transport engine (::QuicConn). At the end of the handshake it opens the control stream
 * of the server with its SETTINGS, and the two QPACK streams. It reads the control stream of the client, and it puts
 * the frames of each request stream together. At the end of the request it gives each field of the HEADERS section to
 * the application, and then the DATA body.
 *
 * A response goes out in steps. The entry respond_head sends its HEADERS frame, and respond_data sends each part of its
 * body. The entry respond_room gives the size of the next part.
 *
 * QPACK uses the static table only: the engine advertises QPACK_MAX_TABLE_CAPACITY = 0. Thus it has no state of a
 * dynamic table, and each QPACK stream has only its type byte. The engine uses no heap.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_H3_CONN_H
#define PROTOCORE_H3_CONN_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

EMBED_BEGIN_DECLS

// PROTOCORE_H3_CONN_BORROW is the number of bytes that one connection needs. The file protocore_config.h gives it, and
// adds it to the plaintext arena. The connection has no key material. Thus its context is in the same span and needs no
// secure one. A caller takes the span one time and binds it. Only this module knows its layout.

/**
 * @brief One field of a request, whole and in its order. The texts have no NUL, and are valid only during the call.
 */
typedef void (*H3FieldFn)(void *app, embed_u8 *h3, embed_u64 stream_id, const char *name, embed_word name_len,
                          const char *value, embed_word value_len);

/**
 * @brief The end of the request, after its last field.
 * @param body / body_len  the request body (may be empty); valid only during the call.
 */
typedef void (*H3RequestFn)(void *app, embed_u8 *h3, embed_u64 stream_id, const embed_u8 *body, embed_word body_len);

/**
 * @brief Whether the application takes a request now. On a FALSE the request stays in its stream, and
 *        ::H3ConnNs::resume gives it later.
 */
typedef embed_bool (*H3ReadyFn)(void *app);

/** @brief The QUIC transport under this connection. The connection's own storage is the borrow. */
typedef struct
{
    embed_u8 *qc; ///< the QUIC connection's context span (::QuicConnNs::bind, member ctx)
} H3ConnBind;

/** @brief The callbacks of the application, and the opaque pointer that each one gets. */
typedef struct
{
    H3FieldFn on_field;     ///< invoked for each field of a completed request
    H3RequestFn on_request; ///< invoked after the last field
    H3ReadyFn ready;        ///< asked before the first field; EMBED_NULL is an application that is always ready
    void *app;              ///< opaque, passed back to the callbacks
} H3ConnAppArgs;

/** @brief RFC 9114 sec 4.1: what the steps of one response take. */
typedef struct
{
    embed_u64 stream_id;  ///< the request stream it answers
    const char *head;     ///< its head in the form of HTTP/1.1, from the status line to the empty line
    embed_word head_len;  ///< the length of the head
    const embed_u8 *data; ///< the next bytes of its body
    embed_word data_len;  ///< how many
    embed_bool end;       ///< the response ends with this step
    embed_u64 error;      ///< the code of a reset (RFC 9114 sec 8.1)
} H3ConnRespondArgs;

/**
 * @brief HTTP/3 server connection (RFC 9114).
 *
 * The storage of the connection is the borrow that the caller gives to each entry. The context and the buffer of each
 * stream are at compile-time offsets in it. A caller binds the QUIC connection, and sets the members that a call takes.
 * It then calls the entry through ::H3Conn with those bytes, and reads the result from ::H3ConnV.
 *
 * @code{.c}
 *   // Bind the QUIC connection, then start.
 *   H3Conn.bind.qc = quic_ctx_span;
 *   H3Conn.app_args.on_field = on_field;
 *   H3Conn.app_args.on_request = on_request;
 *   H3Conn.app_args.app = app;
 *   H3Conn.init(byte_span);
 *   // Send a response.
 *   H3Conn.respond_args.stream_id = id;
 *   H3Conn.respond_args.head = "HTTP/1.1 200 OK\r\n\r\n";
 *   H3Conn.respond_args.head_len = 19;
 *   H3Conn.respond_args.end = EMBED_TRUE;
 *   H3Conn.respond_head(byte_span);
 * @endcode
 *
 * @var H3ConnVars::bind
 *                                the QUIC connection under this one; the storage is the borrow
 * @var H3ConnVars::app_args
 *                                the callbacks of the application
 * @var H3ConnVars::respond_args
 *                                what a step of a response carries
 * @var H3ConnVars::ok
 *                                a call's true/false outcome
 * @var H3ConnVars::n
 *                                the bytes of a body that respond_room found
 * @var H3ConnNs::init
 *                              open the connection and install its hooks on the bound QUIC connection
 * @var H3ConnNs::resume
 *                              give the application the requests that came while it was not ready
 * @var H3ConnNs::respond_head
 *                              send the fields of the head in a HEADERS frame. A FALSE sent nothing
 * @var H3ConnNs::respond_room
 *                              the bytes of the body that the stream takes now. FALSE: our side of it ended
 * @var H3ConnNs::respond_data
 *                              send the bytes in DATA frames. More bytes than the room send nothing, and give FALSE
 * @var H3ConnNs::respond_reset
 *                              end the stream with the code in error, because it has no response
 *
 * @ref H3ConnNs::init overwrites the bound QUIC connection's callbacks with this engine's hooks. Thus
 * the application callback goes in @ref H3ConnVars::app_args and not on the transport.
 *
 * The bound span is the CALLER's, at an address it knows. The caller releases it, and the pool wipes
 * on release; this module neither takes it, holds it past the connection, nor releases it. The span
 * IS the connection. Thus two connections are two spans and never collide.
 *
 * No storage member: a caller binds, sets operands and reads @ref H3ConnVars::ok, and that is all the
 * surface there is.
 */
typedef struct
{
    H3ConnBind bind;
    H3ConnAppArgs app_args;
    H3ConnRespondArgs respond_args;
    embed_bool ok;
    embed_word n;
} H3ConnVars;

/** @brief The operands and the outcome. */
extern H3ConnVars H3ConnV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const resume)(embed_u8 *work);
    void (*const respond_head)(embed_u8 *work);
    void (*const respond_room)(embed_u8 *work);
    void (*const respond_data)(embed_u8 *work);
    void (*const respond_reset)(embed_u8 *work);
} H3ConnNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in H3ConnV, or a region of the borrow at a fixed offset.
void protocore_h3_conn_init(embed_u8 *work);
void protocore_h3_conn_resume(embed_u8 *work);
void protocore_h3_conn_respond_head(embed_u8 *work);
void protocore_h3_conn_respond_room(embed_u8 *work);
void protocore_h3_conn_respond_data(embed_u8 *work);
void protocore_h3_conn_respond_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `H3Conn.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const H3ConnNs H3Conn __attribute__((unused)) = {
    .init = protocore_h3_conn_init,
    .resume = protocore_h3_conn_resume,
    .respond_head = protocore_h3_conn_respond_head,
    .respond_room = protocore_h3_conn_respond_room,
    .respond_data = protocore_h3_conn_respond_data,
    .respond_reset = protocore_h3_conn_respond_reset,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_H3_CONN_H
