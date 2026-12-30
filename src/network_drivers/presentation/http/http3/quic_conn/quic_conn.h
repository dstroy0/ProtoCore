// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_conn.h
 * @brief Stateful QUIC v1 server connection engine (RFC 9000 / RFC 9001).
 *
 * A connection takes UDP datagrams and gives UDP datagrams. It opens the packets of a datagram with the keys of their
 * encryption level, and it acts on their frames. The CRYPTO frames go to the TLS handshake that the connection runs.
 * The application streams go to the callbacks below. Thus the engine knows nothing of HTTP.
 *
 * The engine does no input or output. @ref QuicConnNs::recv takes a datagram, and @ref QuicConnNs::send gives the next
 * one. protocore_quic_server connects them to protocore_udp.
 *
 * The engine acknowledges the packets that it processed, and no other (RFC 9000 sec 13.1). It has no buffer for data
 * with a gap before it. Such a packet gets no ACK, and the peer sends its content again. The engine sends the content
 * of a lost packet again (RFC 9002). An ACK of a later packet or a Probe Timeout shows the loss.
 *
 * The stream limits come from the table of streams. An entry is free when the two sides of a stream ended, and the peer
 * can then open one more stream. The engine obeys the data limits of the peer, and it closes the connection of a peer
 * that goes past its own.
 *
 * The engine speaks QUIC v1. It does not support Retry, 0-RTT, a key update, connection migration or a new connection
 * ID. A fatal error sends a CONNECTION_CLOSE (RFC 9000 sec 19.19). The engine uses no heap.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_QUIC_CONN_H
#define PROTOCORE_QUIC_CONN_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "shared/ip/ip.h"     // PROTOCORE_IP_STR_MAX: the text of an address of the client
#include "src/crypto/random_octets.h"

#if PROTOCORE_ENABLE_HTTP3

EMBED_BEGIN_DECLS

#ifndef PROTOCORE_QUIC_MAX_DATAGRAM
#endif
#ifndef PROTOCORE_QUIC_STREAM_RX
#define PROTOCORE_QUIC_STREAM_RX 2048 ///< largest run of new in-order stream bytes delivered in one call
#endif
/** @brief The octets of a datagram with an Initial packet, at least (RFC 9000 sec 14.1). */
#define PROTOCORE_QUIC_INITIAL_MIN 1200u

// A connection uses two spans of the caller. protocore_config.h has the size of each, and adds it to an arena. The
// context takes PROTOCORE_QUIC_CONN_CTX_BORROW secure bytes, because the TLS handshake in it is key material. The
// stream data and the CRYPTO windows take PROTOCORE_QUIC_CONN_BORROW plaintext bytes. Only this module knows how it
// divides them.

/** @brief The TLS server configuration of a connection; see quic_tls.h. */
struct QuicTlsConfig;

/** @brief The two spans one connection runs out of. */
typedef struct
{
    embed_u8 *b; ///< PROTOCORE_QUIC_CONN_BORROW plaintext bytes; stream TX and CRYPTO RX
} QuicConnBind;

/** @brief HTTP/3 (or test) hooks the engine drives. All nullable. */
typedef struct
{
    /** @brief In-order stream bytes arrived on @p stream_id (@p fin marks the final bytes). */
    void (*on_stream_data)(void *app, embed_u8 *qc, embed_u64 stream_id, const embed_u8 *data, embed_word len,
                           embed_bool fin);
    /** @brief The handshake completed (client Finished verified), and the 1-RTT keys work. */
    void (*on_handshake_done)(void *app, embed_u8 *qc);
    void *app; ///< opaque, passed back to the callbacks
    /** @brief The stream @p stream_id of the client ended on both sides, or the client reset it. Its entry is free. */
    void (*on_stream_closed)(void *app, embed_u8 *qc, embed_u64 stream_id);
} QuicConnCallbacks;

/** @brief An address of the client. The engine compares it and gives it back. */
typedef struct
{
    char ip[PROTOCORE_IP_STR_MAX]; ///< the address as text, with a NUL
    embed_u16 port;                ///< the UDP port
} QuicPeer;

/** @brief The client's first Initial packet, which opens a connection. */
typedef struct
{
    const struct QuicTlsConfig *cfg; ///< cert / key / transport params; the engine fills the two connection ids
    const embed_u8 *odcid;           ///< the Destination Connection ID from that Initial (Initial keys)
    embed_u8 odcid_len;              ///< its length
    const embed_u8 *peer_scid;       ///< the client's Source Connection ID (our DCID toward it)
    embed_u8 peer_scid_len;          ///< its length
    const embed_u8 *our_scid;        ///< the connection ID we choose for ourselves (its DCID toward us)
    embed_u8 our_scid_len;           ///< its length
    const QuicPeer *peer;            ///< the address that the packet came from
    RandomOctets draw;               ///< the generator that the data of a path test comes from
} QuicConnInitArgs;

/** @brief One received datagram (one or more coalesced QUIC packets). */
typedef struct
{
    const embed_u8 *datagram; ///< the bytes as they arrived
    embed_word len;           ///< how many
    const QuicPeer *peer;     ///< the address that it came from
} QuicConnRecvArgs;

/** @brief Where the next outbound datagram lands. */
typedef struct
{
    embed_u8 *out;  ///< the buffer
    embed_word cap; ///< its capacity
} QuicConnSendArgs;

/** @brief The caller's monotonic clock, read for loss recovery. */
typedef struct
{
    embed_u32 now_ms; ///< milliseconds; this engine keeps no clock of its own
} QuicConnTimeoutArgs;

/** @brief A stream of the client that must end. */
typedef struct
{
    embed_u64 stream_id;  ///< the stream
    embed_u64 error_code; ///< the application error code of the STOP_SENDING frame
} QuicConnStreamStopArgs;

/** @brief Bytes queued to send on one stream. */
typedef struct
{
    embed_u64 stream_id;  ///< the stream
    const embed_u8 *data; ///< the bytes
    embed_word len;       ///< how many
    embed_bool fin;       ///< finish the stream after these bytes
} QuicConnStreamSendArgs;

/** @brief A received Destination Connection ID, asked of a connection. */
typedef struct
{
    const embed_u8 *dcid; ///< the DCID the datagram carries
    embed_u8 dcid_len;    ///< its length; a short header's is the server's own SCID length
} QuicConnOwnsArgs;

/** @brief The error a close reports. */
typedef struct
{
    embed_u64 error_code; ///< RFC 9000 sec 20.1, or the application's own space for close_app
} QuicConnCloseArgs;

/**
 * @brief QUIC v1 server connection (RFC 9000 / RFC 9001).
 *
 * A caller binds the two spans once, sets the members a call takes, invokes it through ::QuicConn,
 * and reads the outcome off the same handle.
 *
 * @code{.c}
 *   QuicConn.init(ctx_span;
 *   QuicConn.bind.b = byte_span;
 *   QuicConn.init_args.cfg = cfg;
 *   QuicConn.init(QuicConn.internal);
 *   QuicConn.recv_args.datagram = pkt;
 *   QuicConn.recv_args.len = pkt_len;
 *   QuicConn.recv(QuicConn.internal);
 * @endcode
 *
 * @var QuicConnVars::bind
 *                                      the two spans one connection runs out of
 * @var QuicConnVars::cb
 *                                      the hooks the engine drives
 * @var QuicConnVars::init_args
 *                                      the client's first Initial, which opens the connection
 * @var QuicConnVars::recv_args
 *                                      one received datagram
 * @var QuicConnVars::send_args
 *                                      where the next outbound datagram lands
 * @var QuicConnVars::timeout_args
 *                                      the caller's monotonic clock
 * @var QuicConnVars::stream_send_args
 *                                      bytes queued to send on one stream
 * @var QuicConnVars::stream_stop_args
 *                                      a stream of the client that must end, and the error code for it
 * @var QuicConnVars::close_args
 *                                      the error a close reports
 * @var QuicConnVars::ok
 *                                      a call's true/false outcome
 * @var QuicConnVars::n
 *                                      bytes the last send or stream_send produced
 * @var QuicConnVars::peer
 *                                      the address that the datagram of the last send goes to
 * @var QuicConnVars::established
 *                                      whether the handshake completed (client Finished verified)
 * @var QuicConnVars::closed
 *                                      whether the connection closed on this side or on the other
 * @var QuicConnVars::idle
 *                                      after on_timeout: the idle time passed, and the connection ends with no packet
 * @var QuicConnVars::pto_ms
 *                                      after on_timeout: the Probe Timeout of the path (RFC 9002 sec 6.2.1)
 * @var QuicConnNs::init
 *                                    open a server connection from the client's first Initial
 * @var QuicConnNs::callbacks
 *                                    install @ref QuicConnVars::cb on the bound connection
 * @var QuicConnNs::recv
 *                                    process one datagram: frames drive the handshake, ACKs and streams
 * @var QuicConnNs::send
 *                                    build the next outbound datagram; @ref QuicConnVars::n is 0 when idle
 * @var QuicConnNs::on_timeout
 *                                    drive loss recovery; call once per poll before @ref QuicConnNs::send
 * @var QuicConnNs::stream_send
 *                                    queue bytes on a stream
 * @var QuicConnNs::stream_room
 *                                 the bytes that a stream_send can take now. FALSE: our side of the stream ended
 * @var QuicConnNs::stream_reset
 *                                 end our side of the stream with a RESET_STREAM, which has the code of
 * stream_stop_args
 * @var QuicConnNs::stream_stop
 *                                    ask the client to end its side of a stream (RFC 9000 sec 3.5)
 * @var QuicConnNs::owns
 *                                    whether this connection answers to a received DCID
 * @var QuicConnVars::owns_args
 *                                      a received Destination Connection ID, asked of a connection
 * @var QuicConnNs::close
 *                                    queue a transport CONNECTION_CLOSE (RFC 9000 sec 19.19)
 * @var QuicConnNs::close_app
 *                                    queue the application variant (0x1d), error code in the app's space
 * @var QuicConnNs::is_established
 *                                    read the handshake state into @ref QuicConnVars::established
 * @var QuicConnNs::is_closed
 *                                    read the close state into @ref QuicConnVars::closed
 *
 * Call @ref QuicConnNs::send until @ref QuicConnVars::n is 0. It obeys the limit of three times the received bytes
 * before the address of the client is valid (RFC 9000 sec 8.1).
 *
 * The caller takes the spans, and the caller releases them. Each pool wipes a span on release. The context span is the
 * connection. Thus two connections have two spans, and they do not collide.
 */
typedef struct
{
    QuicConnBind bind;
    QuicConnCallbacks cb;
    QuicConnInitArgs init_args;
    QuicConnRecvArgs recv_args;
    QuicConnSendArgs send_args;
    QuicConnTimeoutArgs timeout_args;
    QuicConnStreamSendArgs stream_send_args;
    QuicConnStreamStopArgs stream_stop_args;
    QuicConnOwnsArgs owns_args;
    QuicConnCloseArgs close_args;
    embed_bool ok;
    embed_word n;
    const QuicPeer *peer;
    embed_bool established;
    embed_bool closed;
    embed_bool idle;
    embed_u32 pto_ms;
} QuicConnVars;

/** @brief The operands and the outcome. */
extern QuicConnVars QuicConnV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const callbacks)(embed_u8 *work);
    void (*const recv)(embed_u8 *work);
    void (*const send)(embed_u8 *work);
    void (*const on_timeout)(embed_u8 *work);
    void (*const stream_send)(embed_u8 *work);
    void (*const stream_room)(embed_u8 *work);
    void (*const stream_reset)(embed_u8 *work);
    void (*const stream_stop)(embed_u8 *work);
    void (*const owns)(embed_u8 *work);
    void (*const close)(embed_u8 *work);
    void (*const close_app)(embed_u8 *work);
    void (*const is_established)(embed_u8 *work);
    void (*const is_closed)(embed_u8 *work);
} QuicConnNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in QuicConnV, or a region of the borrow at a fixed offset.
void protocore_quic_conn_init(embed_u8 *work);
void protocore_quic_conn_callbacks(embed_u8 *work);
void protocore_quic_conn_recv(embed_u8 *work);
void protocore_quic_conn_send(embed_u8 *work);
void protocore_quic_conn_on_timeout(embed_u8 *work);
void protocore_quic_conn_stream_send(embed_u8 *work);
void protocore_quic_conn_stream_room(embed_u8 *work);
void protocore_quic_conn_stream_reset(embed_u8 *work);
void protocore_quic_conn_stream_stop(embed_u8 *work);
void protocore_quic_conn_owns(embed_u8 *work);
void protocore_quic_conn_close(embed_u8 *work);
void protocore_quic_conn_close_app(embed_u8 *work);
void protocore_quic_conn_is_established(embed_u8 *work);
void protocore_quic_conn_is_closed(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `QuicConn.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const QuicConnNs QuicConn __attribute__((unused)) = {
    .init = protocore_quic_conn_init,
    .callbacks = protocore_quic_conn_callbacks,
    .recv = protocore_quic_conn_recv,
    .send = protocore_quic_conn_send,
    .on_timeout = protocore_quic_conn_on_timeout,
    .stream_send = protocore_quic_conn_stream_send,
    .stream_room = protocore_quic_conn_stream_room,
    .stream_reset = protocore_quic_conn_stream_reset,
    .stream_stop = protocore_quic_conn_stream_stop,
    .owns = protocore_quic_conn_owns,
    .close = protocore_quic_conn_close,
    .close_app = protocore_quic_conn_close_app,
    .is_established = protocore_quic_conn_is_established,
    .is_closed = protocore_quic_conn_is_closed,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_QUIC_CONN_H
