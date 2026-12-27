// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#ifndef PROTOCORE_TCP_CLIENT_H
#define PROTOCORE_TCP_CLIENT_H

/**
 * @file client.h
 * @brief Layer 4 (Transport) - the active OPEN: the outbound client transport.
 *
 * RFC 9293 sec 3.9.1.1 gives OPEN an active/passive flag. This file is the active side, the dial
 * peer of the passive OPEN in server.h.
 *
 * A small fixed pool of outbound connections. Thus the clients of the application
 * (services/net/http_client, services/iot/mqtt, services/net/ws_client) own no private raw stack at
 * L7. As in the server transport, every raw stack call goes through a marshal into the context of
 * the stack (see lower.h). Thus the main-loop/worker task never races it. All storage is static
 * (no heap).
 *
 * The receive ring carries **wire bytes**. For a plaintext connection, those are the application
 * bytes. For a TLS connection, they are ciphertext. The library has no client-side TLS engine. Thus
 * a caller that needs TLS runs its own engine, with protocore_client_send() / protocore_client_read()
 * as its BIO.
 *
 * Nothing here blocks. open() takes a connection, sends the connect to the address, and returns a cid
 * at once. The connection has its own timer. The caller asks connected() or is_closed() from its own
 * loop, and the timeout_ms that it passed bounds the connect. The transport dials an address, and never a name. A
 * caller with a name resolves it first, through network_drivers/application/dns/dial.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TCP_CLIENT

EMBED_BEGIN_DECLS

/** @brief RFC 9293 sec 3.9.1.1 active OPEN: where a dial goes, and its time limit. */
typedef struct
{
    embed_u32 ipv4;       ///< the IPv4 address it dials, in host order. Zero is no address
    embed_u16 port;       ///< the port it dials
    embed_u32 timeout_ms; ///< the time limit of the connect
    /// The name that the peer must prove, or EMBED_NULL for a connection with no TLS. The text must live until the
    /// connection is up. Each open sets this member back to EMBED_NULL. Thus one dial cannot secure the next one.
    const char *secure_name;
} TcpDialArgs;

/** @brief What an open reports in i32 when it asks for TLS, and no security layer takes the connection. */
#define PROTOCORE_TCP_CLIENT_NO_TLS (-3)

/** @brief The bytes a send or a read moves. Nothing a dial reads. */
typedef struct
{
    const void *data; ///< bytes for a send
    embed_word len;   ///< how many
    embed_u8 *buf;    ///< where a read writes
    embed_word cap;   ///< how much room it has
} TcpClientIoArgs;

/**
 * @brief The outbound side of TCP.
 *
 * A caller sets the members that a call takes, and calls it through ::TcpClient. The caller then
 * reads the outcome off the same handle. The connection pool is internal.
 *
 * @var TcpClientVars::cid
 *                                 the connection of a call
 * @var TcpClientVars::dial
 *                                 what an active OPEN dials
 * @var TcpClientVars::io
 *                                 the bytes a send or a read moves
 * @var TcpClientVars::ok
 *                                 a call's true/false outcome
 * @var TcpClientVars::i32
 *                                 the cid an open took, or < 0 when none is free
 * @var TcpClientVars::n
 *                                 a byte count a call reports
 * @var TcpClientNs::open
 *                              take a connection and send the connect; cid >= 0, or < 0 when none is free
 * @var TcpClientNs::connected
 *                              step the open along, and report whether the handshake completed
 * @var TcpClientNs::opened
 *                              step the open along, and report whether the handshake completed, also after a close
 * @var TcpClientNs::is_closed
 *                              step the open along, and report a close, an error, or the timeout
 * @var TcpClientNs::send
 *                              queue wire bytes for transmission: all of them, or none when ok is false
 * @var TcpClientNs::sndbuf
 *                              the bytes that a send takes now, in n; ok is false when the socket takes no more bytes
 * @var TcpClientNs::available
 *                              wire bytes buffered and ready to read
 * @var TcpClientNs::read
 *                              drain buffered wire bytes
 * @var TcpClientNs::ended
 *                              whether the peer ended its data in order: with a FIN, or with the close_notify of TLS.
 *                              A TLS connection that closes with no close_notify can lack octets (RFC 8446 sec 6.1)
 * @var TcpClientNs::secure
 *                              start TLS on a connection that is up, for the name in @c dial.secure_name, as STARTTLS
 *                              does (RFC 3207 sec 4). When ok is true, connected() reports the end of the handshake.
 *                              It refuses a connection whose peer already sent more octets: they came in the clear
 * @var TcpClientNs::close
 *                              close the connection and free its entry
 *
 * open() returns before the connection exists. The caller polls connected() until it is true, or is_closed() is,
 * and closes the connection on either failure.
 */
typedef struct
{
    int cid;            ///< the connection that every call names
    TcpDialArgs dial;   ///< what an active OPEN dials (RFC 9293 sec 3.9.1.1)
    TcpClientIoArgs io; ///< the bytes a send or a read moves
    embed_bool ok;
    embed_i32 i32;
    embed_word n;
} TcpClientVars;

/** @brief The operands and the outcome. */
extern TcpClientVars TcpClientV;

/** @brief The entries. */
typedef struct
{
    void (*const open)(embed_u8 *work);
    void (*const connected)(embed_u8 *work);
    void (*const opened)(embed_u8 *work);
    void (*const is_closed)(embed_u8 *work);
    void (*const send)(embed_u8 *work);
    void (*const sndbuf)(embed_u8 *work);
    void (*const available)(embed_u8 *work);
    void (*const read)(embed_u8 *work);
    void (*const ended)(embed_u8 *work);
    void (*const secure)(embed_u8 *work);
    void (*const close)(embed_u8 *work);
} TcpClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TcpClientV, or a region of the borrow at a fixed offset.
void protocore_tcp_client_open(embed_u8 *work);
void protocore_tcp_client_connected(embed_u8 *work);
void protocore_tcp_client_opened(embed_u8 *work);
void protocore_tcp_client_is_closed(embed_u8 *work);
void protocore_tcp_client_send(embed_u8 *work);
void protocore_tcp_client_sndbuf(embed_u8 *work);
void protocore_tcp_client_available(embed_u8 *work);
void protocore_tcp_client_read(embed_u8 *work);
void protocore_tcp_client_ended(embed_u8 *work);
void protocore_tcp_client_secure(embed_u8 *work);
void protocore_tcp_client_close(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TcpClient.open(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const TcpClientNs TcpClient __attribute__((unused)) = {
    .open = protocore_tcp_client_open,
    .connected = protocore_tcp_client_connected,
    .opened = protocore_tcp_client_opened,
    .is_closed = protocore_tcp_client_is_closed,
    .send = protocore_tcp_client_send,
    .sndbuf = protocore_tcp_client_sndbuf,
    .available = protocore_tcp_client_available,
    .read = protocore_tcp_client_read,
    .ended = protocore_tcp_client_ended,
    .secure = protocore_tcp_client_secure,
    .close = protocore_tcp_client_close,
};

#if PROTOCORE_ENABLE_TLS_CLIENT
/**
 * @brief The calls of the security layer of the outbound side, as TLS (RFC 8446) is one.
 *
 * The layer is above the transport. It installs this record in ::protocore_tcp_client_layer, and the transport does
 * not name it. The transport calls it only for a connection that an open secured. Each call takes the connection.
 */
typedef struct
{
    embed_bool (*const begin)(int cid, const char *name); ///< take the connection. False refuses it
    int (*const step)(int cid);                           ///< 1 when it is up, 0 to call again, below zero on a failure
    embed_bool (*const failed)(int cid);                  ///< the layer ended the connection
    embed_bool (*const ended)(int cid);                   ///< the peer ended its data in order
    embed_bool (*const send)(int cid, const embed_u8 *data, embed_word len); ///< all of the octets, or none
    embed_word (*const room)(embed_word wire);                        ///< the octets that go into the wire octets
    embed_word (*const available)(int cid);                           ///< the octets that a read gives now
    embed_word (*const read)(int cid, embed_u8 *buf, embed_word cap); ///< the count of the octets that it gave
    void (*const end)(int cid);                                       ///< send the last record, and give the state back
} TcpClientSecureLayer;

/** @brief The security layer, or EMBED_NULL until one installs itself. Defined in client.c. */
extern const TcpClientSecureLayer *protocore_tcp_client_layer;

/** @brief For the security layer: drain up to @p cap wire octets of @p cid into @p buf. The result is their count. */
embed_word protocore_tcp_client_wire_read(int cid, embed_u8 *buf, embed_word cap);

/** @brief For the security layer: queue @p len wire octets of @p cid. False when none went out. */
embed_bool protocore_tcp_client_wire_send(int cid, const embed_u8 *data, embed_word len);

/** @brief For the security layer: the wire octets that a send of @p cid takes now. */
embed_word protocore_tcp_client_wire_room(int cid);
#endif

/**
 * @brief The PROTOCORE_TCP_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_tcp_client_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TCP_CLIENT

#endif // PROTOCORE_TCP_CLIENT_H
