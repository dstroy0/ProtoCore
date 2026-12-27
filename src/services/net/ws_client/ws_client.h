// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ws_client.h
 * @brief The WebSocket Protocol (RFC 6455), client end: the opening handshake and the base framing
 *        protocol (PROTOCORE_ENABLE_WS_CLIENT).
 *
 * RFC 6455 sec 3 gives the connection its four terms: /host/, /port/, /secure/ and the
 * /resource name/ the request-line targets. The opening handshake rides on HTTP/1.1 - a GET
 * request-line (RFC 9112 sec 3) carrying Host (RFC 9110 sec 7.2) and Upgrade (RFC 9110 sec 7.8),
 * answered by 101 Switching Protocols (RFC 9110 sec 15.2.2). After that the connection carries
 * frames, not messages, and every frame this end sends is masked (RFC 6455 sec 5.3).
 *
 * Two halves behind one handle:
 *
 *  - The codec (RFC 6455 sec 4 and sec 5) reads and writes octets in the caller's buffer and holds
 *    nothing. Thus it is unit-tested on the host (env:native_ws_client).
 *  - The transport drives one connection over the outbound TCP client, and wss:// over the shared
 *    persistent client TLS session. No heap; one connection at a time.
 *
 * Only a message that fits PROTOCORE_WS_CLIENT_BUF_SIZE is delivered.
 *
 * The module exports one symbol, @ref WsClient. Everything in ws_client.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_WS_CLIENT_H
#define PROTOCORE_WS_CLIENT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WS_CLIENT

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

/** @brief |Sec-WebSocket-Key| room: base64 of 16 octets is 24 characters plus NUL (RFC 6455 sec 4.1). */
#define PROTOCORE_WS_KEY_CAP 25

/** @brief |Sec-WebSocket-Accept| room: base64 of the 20-octet SHA-1 is 28 characters plus NUL (RFC 6455 sec 4.2.2). */
#define PROTOCORE_WS_ACCEPT_CAP 29

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

/** @brief The 4-bit opcode a frame carries (RFC 6455 sec 5.2); sec 5.6 data, sec 5.5 control. */
EMBED_ENUM_BYTE(WsClientOpcode,
                WSC_OP_CONT = 0x0,   ///< continuation frame (RFC 6455 sec 5.4)
                WSC_OP_TEXT = 0x1,   ///< text frame, UTF-8 Application data (RFC 6455 sec 5.6)
                WSC_OP_BINARY = 0x2, ///< binary frame (RFC 6455 sec 5.6)
                WSC_OP_CLOSE = 0x8,  ///< connection close (RFC 6455 sec 5.5.1)
                WSC_OP_PING = 0x9,   ///< ping (RFC 6455 sec 5.5.2)
                WSC_OP_PONG = 0xA,   ///< pong (RFC 6455 sec 5.5.3)
);

/** @brief Where a reassembled Text or Binary message is delivered (RFC 6455 sec 5.6). */
typedef void (*WsClientMessageCb)(embed_u8 opcode, const embed_u8 *payload, embed_word len);

/**
 * @brief RFC 6455 sec 3 and sec 4.1: the four URI terms and the three fields the handshake names.
 *
 * @c accept is both ends of one value: the accept computation writes it, and the server-handshake
 * check compares the field that arrived against it.
 */
typedef struct
{
    const char *host;          ///< /host/, the Host field's value (RFC 6455 sec 4.1, RFC 9110 sec 7.2)
    embed_u16 port;            ///< /port/, the port dialed (RFC 6455 sec 3)
    embed_bool secure;         ///< /secure/, the connection runs over TLS (RFC 6455 sec 3)
    const char *resource_name; ///< /resource name/, the request-line's target (RFC 6455 sec 3, RFC 9112 sec 3)
    const char *key;           ///< |Sec-WebSocket-Key|, base64 of 16 random octets (RFC 6455 sec 11.3.1)
    const char *subprotocol;   ///< |Sec-WebSocket-Protocol| offered; null or empty omits it (RFC 6455 sec 11.3.4)
    char *accept;              ///< |Sec-WebSocket-Accept|, written by one call and compared by another (sec 11.3.3)
    embed_word accept_cap;     ///< its room, at least ::PROTOCORE_WS_ACCEPT_CAP
} WsHandshakeArgs;

/** @brief RFC 6455 sec 5.2: the base framing protocol's fields, set by a build and filled by a parse. */
typedef struct
{
    embed_u8 opcode;             ///< the 4-bit opcode (RFC 6455 sec 5.2)
    embed_bool fin;              ///< FIN, the final fragment of a message (RFC 6455 sec 5.2, sec 5.4)
    embed_u8 rsv;                ///< RSV1 to RSV3 of a frame that a parse read, in the bits 0x70
    embed_bool masked;           ///< the frame that a parse read has a Masking-key
    const embed_u8 *payload;     ///< the Payload data a build masks into the frame
    embed_word payload_len;      ///< its octet count; a parse reports the Payload data length it found
    embed_word payload_off;      ///< where a parse found Payload data inside the frame
    embed_word consumed;         ///< the whole frame a parse read: header plus Payload data, or 0 before the header
    const embed_u8 *masking_key; ///< the 4-octet Masking-key a build applies (RFC 6455 sec 5.3)
} WsClientFrameArgs;

/** @brief The octets a codec call moves: one buffer it writes, one it reads. */
typedef struct
{
    embed_u8 *out;      ///< where a build writes
    embed_word cap;     ///< how much room it has
    const embed_u8 *in; ///< the octets a parse or a check reads
    embed_word avail;   ///< how many are readable there
} WsBufArgs;

/** @brief RFC 6455 sec 5.6: the Application data a Data frame carries, and where an inbound one lands. */
typedef struct
{
    const char *text;             ///< the UTF-8 Application data a Text frame carries
    const embed_u8 *data;         ///< the Application data a Binary frame carries
    embed_word len;               ///< its octet count
    WsClientMessageCb on_message; ///< where a reassembled Text or Binary message is delivered
} WsMessageArgs;

/**
 * @brief The client end of the WebSocket Protocol (RFC 6455).
 *
 * A caller sets the members a call takes, invokes it through ::WsClient, and reads the outcome off
 * the same handle. The connection and its buffers are internal.
 *
 * No slot member: this end drives one connection at a time. Thus no call names one.
 *
 * @var WsClientVars::handshake
 *                               the four URI terms and the three handshake fields (RFC 6455 sec 3, sec 4.1)
 * @var WsClientVars::frame
 *                               the base framing protocol's fields (RFC 6455 sec 5.2)
 * @var WsClientVars::buf
 *                               the octets a codec call writes or reads
 * @var WsClientVars::msg
 *                               the Application data a Data frame carries (RFC 6455 sec 5.6)
 * @var WsClientVars::ok
 *                               a call's true/false outcome
 * @var WsClientVars::n
 *                               the octets a build wrote, 0 when they would not fit @ref WsBufArgs::cap
 * @var WsClientNs::accept_for_key
 * Write base64(SHA-1(@c key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) into @c accept, the value the
 * server's |Sec-WebSocket-Accept| must carry (RFC 6455 sec 1.3, sec 4.2.2 step 5).
 * @var WsClientNs::build_opening_handshake
 * Build the client's opening handshake into @c buf: a GET request-line naming @c resource_name
 * (RFC 9112 sec 3) with Host, Upgrade, Connection, |Sec-WebSocket-Key|, an optional
 * |Sec-WebSocket-Protocol|, and |Sec-WebSocket-Version| 13 (RFC 6455 sec 4.1).
 * @var WsClientNs::check_server_handshake
 * True when the octets in @c buf are a 101 Switching Protocols status-line (RFC 9110 sec 15.2.2)
 * carrying a |Sec-WebSocket-Accept| field equal to @c accept (RFC 6455 sec 4.1).
 * @var WsClientNs::build_frame
 * Build one FIN frame for @c opcode into @c buf, its Payload data masked with @c masking_key
 * (RFC 6455 sec 5.2, sec 5.3).
 * @var WsClientNs::parse_frame
 * Read one inbound frame from @c buf, filling @c opcode, @c fin, @c rsv, @c masked, @c payload_off, @c payload_len and
 * @c consumed as soon as the header is whole. False when @c avail holds less than the whole frame (RFC 6455 sec 5.2).
 * A length that no buffer of a board holds gives PROTOCORE_WORD_MAX.
 * @var WsClientNs::on_message
 *                              record @c on_message; call it before @ref WsClientNs::connect
 * @var WsClientNs::connect
 * Dial /host/ and /port/, run TLS when /secure/ is set, then exchange the opening handshake and
 * verify the response. True once the WebSocket connection is established (RFC 6455 sec 4.1).
 * @var WsClientNs::send_text
 *                               send @c text as a masked Text frame (RFC 6455 sec 5.6)
 * @var WsClientNs::send_binary
 *                               send @c data as a masked Binary frame (RFC 6455 sec 5.6)
 * @var WsClientNs::loop
 * Read inbound frames, reassemble fragments, answer Ping with Pong (RFC 6455 sec 5.5.2) and echo a
 * Close (RFC 6455 sec 5.5.1). False once the connection is gone. Call once per loop().
 * @var WsClientNs::connected
 *                             true while the WebSocket connection is established
 * @var WsClientNs::close
 * Send a Close frame (RFC 6455 sec 5.5.1). The loop then waits for the server to close the connection
 * (sec 7.1.1), for PROTOCORE_WS_CLIENT_CLOSE_MS at most. Thus call the loop after it too.
 */
typedef struct
{
    WsHandshakeArgs handshake; ///< the URI terms and the handshake fields
    WsClientFrameArgs frame;   ///< the base framing protocol's fields
    WsBufArgs buf;             ///< the octets a codec call moves
    WsMessageArgs msg;         ///< the Application data a Data frame carries
    embed_bool ok;
    embed_word n;
} WsClientVars;

/** @brief The operands and the outcome. */
extern WsClientVars WsClientV;

/** @brief The entries. */
typedef struct
{
    void (*const accept_for_key)(const embed_u8 *work);
    void (*const build_opening_handshake)(const embed_u8 *work);
    void (*const check_server_handshake)(const embed_u8 *work);
    void (*const build_frame)(const embed_u8 *work);
    void (*const parse_frame)(const embed_u8 *work);
    void (*const on_message)(embed_u8 *work);
    void (*const connect)(embed_u8 *work);
    void (*const send_text)(embed_u8 *work);
    void (*const send_binary)(embed_u8 *work);
    void (*const loop)(embed_u8 *work);
    void (*const connected)(embed_u8 *work);
    void (*const close)(embed_u8 *work);
} WsClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in WsClientV, or a region of the borrow at a fixed offset.
void protocore_ws_client_accept_for_key(const embed_u8 *work);
void protocore_ws_client_build_opening_handshake(const embed_u8 *work);
void protocore_ws_client_check_server_handshake(const embed_u8 *work);
void protocore_ws_client_build_frame(const embed_u8 *work);
void protocore_ws_client_parse_frame(const embed_u8 *work);
void protocore_ws_client_on_message(embed_u8 *work);
void protocore_ws_client_connect(embed_u8 *work);
void protocore_ws_client_send_text(embed_u8 *work);
void protocore_ws_client_send_binary(embed_u8 *work);
void protocore_ws_client_loop(embed_u8 *work);
void protocore_ws_client_connected(embed_u8 *work);
void protocore_ws_client_close(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `WsClient.accept_for_key(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const WsClientNs WsClient __attribute__((unused)) = {
    .accept_for_key = protocore_ws_client_accept_for_key,
    .build_opening_handshake = protocore_ws_client_build_opening_handshake,
    .check_server_handshake = protocore_ws_client_check_server_handshake,
    .build_frame = protocore_ws_client_build_frame,
    .parse_frame = protocore_ws_client_parse_frame,
    .on_message = protocore_ws_client_on_message,
    .connect = protocore_ws_client_connect,
    .send_text = protocore_ws_client_send_text,
    .send_binary = protocore_ws_client_send_binary,
    .loop = protocore_ws_client_loop,
    .connected = protocore_ws_client_connected,
    .close = protocore_ws_client_close,
};

/**
 * @brief The PROTOCORE_WS_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
#if PROTOCORE_HAS_NET_STACK
embed_u8 *protocore_ws_client_span(void);
#endif // PROTOCORE_HAS_NET_STACK

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WS_CLIENT

#endif // PROTOCORE_WS_CLIENT_H
