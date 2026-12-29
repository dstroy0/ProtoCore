// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_conn.h
 * @brief HTTP/2 connection + stream engine (RFC 9113) over the HPACK + frame layers.
 *
 * One H2Conn drives a single HTTP/2 connection. It reads the client connection preface, the
 * SETTINGS exchange, and the frame stream. It puts together the header block of each request
 * (HEADERS + CONTINUATION) and decodes its HPACK. It tracks the state of each stream and the flow
 * control of the connection and of each stream. It answers control frames (SETTINGS ACK, PING ACK,
 * WINDOW_UPDATE). Callbacks give the decoded requests and the body data to the application.
 *
 * protocore_h2_conn_respond() serializes a response as HEADERS + DATA frames. Outbound bytes go
 * through a writer that the caller supplies. Thus the engine has no transport dependency, and a host
 * test can give it a byte stream.
 *
 * Fixed storage, no heap: one frame-reassembly buffer, one header-block buffer, an HPACK decoder
 * table, and a small stream table per connection (sizes from PROTOCORE_H2_*).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_H2_CONN_H
#define PROTOCORE_H2_CONN_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2

EMBED_BEGIN_DECLS

#define PROTOCORE_H2_FRAME_HDR_CAP 16u
/** @brief The widest frame a received frame provokes us to send: a header plus 8 opaque bytes. */
#define PROTOCORE_H2_CTL_FRAME_MAX 17u
/**
 * @brief This module's draw on the plaintext pool, declared here and asserted in h2_conn.c.
 *
 * One borrow for each connection, from the table of h2_server.c. Offsets split it into
 * the engine context, the frame payload buffer, the header-block buffer, the HPACK emit scratch and
 * the 9-octet frame header. HTTP/2 runs over TLS. Thus the bytes are secure and the connection owns them.
 */
#define PROTOCORE_H2_CONN_BORROW                                                                                       \
    ((embed_word)PROTOCORE_H2_CONN_RECORD + PROTOCORE_H2_MAX_FRAME + PROTOCORE_H2_HDR_BLOCK + PROTOCORE_H2_HDR_BLOCK + \
     PROTOCORE_H2_FRAME_HDR_CAP)

/** @brief Application callbacks the engine drives (all optional except write). */
typedef struct
{
    /** @brief Send @p len bytes to the peer (through TLS/transport); must send all. */
    void (*write)(void *io, const embed_u8 *data, embed_word len);
    /** @brief One decoded request header on @p stream_id (pseudo-headers included). */
    void (*on_header)(void *app, embed_u32 stream_id, const char *name, embed_word nlen, const char *val,
                      embed_word vlen);
    /**
     * @brief The request header block for @p stream_id is complete. @p end_stream: no body.
     * @return false if the request is malformed; the engine resets the stream (RFC 9113 sec 8.1.1).
     */
    embed_bool (*on_headers_end)(void *app, embed_u32 stream_id, embed_bool end_stream);
    /**
     * @brief Request body bytes on @p stream_id (@p end_stream marks the last).
     *
     * A trailer section that ends the stream (RFC 9113 sec 8.1) comes here as @p len 0, a EMBED_NULL @p data and a TRUE
     * @p end_stream.
     */
    void (*on_data)(void *app, embed_u32 stream_id, const embed_u8 *data, embed_word len, embed_bool end_stream);
    /** @brief The engine sent or received a RST_STREAM for @p stream_id. The request on it gets no response. */
    void (*on_stream_reset)(void *app, embed_u32 stream_id);
    void *io;  ///< opaque, passed to write()
    void *app; ///< opaque, passed to the on_* callbacks
} H2Callbacks;

/** @brief What ::H2ConnNs::init installs. */
typedef struct
{
    const H2Callbacks *cb; ///< the callbacks the engine drives
} H2ConnInitArgs;

/** @brief The inbound bytes ::H2ConnNs::recv feeds through the state machine. */
typedef struct
{
    const embed_u8 *data; ///< the bytes that arrived
    embed_word len;       ///< how many
} H2ConnRecvArgs;

/** @brief RFC 9113 sec 8.1: what the steps of one response take. */
typedef struct
{
    embed_u32 stream_id;  ///< the stream it answers
    const char *head;     ///< its head in the form of HTTP/1.1, from the status line to the empty line
    embed_word head_len;  ///< the length of the head
    const embed_u8 *data; ///< the next octets of its body
    embed_word data_len;  ///< how many
    embed_bool end;       ///< the response ends with this step
    embed_u32 error;      ///< the code of a reset (RFC 9113 sec 7)
} H2ConnRespondArgs;

/** @brief RFC 9113 sec 6.8: the error a graceful shutdown reports. */
typedef struct
{
    embed_u32 error; ///< the code the GOAWAY carries
} H2ConnGoawayArgs;

/**
 * @brief One HTTP/2 connection's engine (RFC 9113).
 *
 * A caller sets the members a call takes, invokes it through ::H2Conn, and reads the outcome off
 * the same handle.
 *
 * @var H2ConnVars::init_args
 *                                the callbacks an init installs
 * @var H2ConnVars::recv_args
 *                                the bytes a feed carries
 * @var H2ConnVars::respond_args
 *                                what a step of a response carries
 * @var H2ConnVars::goaway_args
 *                                the error a shutdown reports
 * @var H2ConnVars::ok
 *                                a call's true/false outcome
 * @var H2ConnVars::error
 *                                the code of the connection error, when recv gives FALSE. The caller sends it with
 *                                goaway, and then closes the connection (RFC 9113 sec 5.4.1)
 * @var H2ConnVars::n
 *                                the octets of DATA that respond_room found
 * @var H2ConnNs::init
 *                         start the engine and send our initial SETTINGS through cb.write
 * @var H2ConnNs::recv
 *                         feed inbound bytes; drives the machine, invokes callbacks, writes control frames
 * @var H2ConnNs::respond_head
 *                         send the fields of the head in a HEADERS frame. A FALSE sent nothing
 * @var H2ConnNs::respond_room
 *                         the octets of DATA that the flow control windows permit now. FALSE: the stream has no entry
 * @var H2ConnNs::respond_data
 *                         send the octets in DATA frames. More octets than the room send nothing, and give FALSE
 * @var H2ConnNs::respond_reset
 *                         end the stream with a RST_STREAM of the code in error, because it has no response
 * @var H2ConnNs::goaway
 *                         send a GOAWAY with a code. The engine then ignores each octet
 *
 * Every entry takes one connection's borrow. The code in h2_conn.c splits those bytes, and this
 * header does not name the split. ::PROTOCORE_H2_CONN_BORROW is how many a caller must hand over.
 */
typedef struct
{
    H2ConnInitArgs init_args;       ///< the members ::H2ConnNs::init takes
    H2ConnRecvArgs recv_args;       ///< the members ::H2ConnNs::recv takes
    H2ConnRespondArgs respond_args; ///< the members the steps of a response take
    H2ConnGoawayArgs goaway_args;   ///< the members ::H2ConnNs::goaway takes
    embed_bool ok;                  ///< a call's true/false outcome
    embed_u32 error;                ///< the code of the connection error that recv found
    embed_word n;                   ///< the octets of DATA that respond_room found
} H2ConnVars;

/** @brief The operands and the outcome. */
extern H2ConnVars H2ConnV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const recv)(embed_u8 *work);
    void (*const respond_head)(embed_u8 *work);
    void (*const respond_room)(embed_u8 *work);
    void (*const respond_data)(embed_u8 *work);
    void (*const respond_reset)(embed_u8 *work);
    void (*const goaway)(embed_u8 *work);
} H2ConnNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in H2ConnV, or a region of the borrow at a fixed offset.
void protocore_h2_conn_init(embed_u8 *work);
void protocore_h2_conn_recv(embed_u8 *work);
void protocore_h2_conn_respond_head(embed_u8 *work);
void protocore_h2_conn_respond_room(embed_u8 *work);
void protocore_h2_conn_respond_data(embed_u8 *work);
void protocore_h2_conn_respond_reset(embed_u8 *work);
void protocore_h2_conn_goaway(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `H2Conn.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const H2ConnNs H2Conn __attribute__((unused)) = {
    .init = protocore_h2_conn_init,
    .recv = protocore_h2_conn_recv,
    .respond_head = protocore_h2_conn_respond_head,
    .respond_room = protocore_h2_conn_respond_room,
    .respond_data = protocore_h2_conn_respond_data,
    .respond_reset = protocore_h2_conn_respond_reset,
    .goaway = protocore_h2_conn_goaway,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2

#endif // PROTOCORE_H2_CONN_H
