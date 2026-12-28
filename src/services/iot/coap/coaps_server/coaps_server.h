// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coaps_server.h
 * @brief The CoAP-over-DTLS server: a bound UDP port, a pool of DTLS connections, and the bridge.
 *
 * The socket half of @ref Coaps. It owns a fixed pool of DTLS 1.3 connections, binds the secured
 * CoAP port (RFC 7252 sec 12.7 registers 5684 and the service name "coaps"; sec 6.2 gives it the
 * "coaps" URI scheme), routes each inbound datagram to the connection for its peer, drives the
 * handshake and its retransmission timer (RFC 9147 sec 5.8), and hands established application
 * records to @ref Coaps. Resources are registered once through @ref Coap. Thus a plaintext server on
 * 5683 and this secured one serve the same table.
 *
 * The receive side and the connections run in different contexts: the transport delivers datagrams
 * as they arrive. Thus the receive path only copies each into a single-producer ingest ring, and the
 * poll drains that ring, runs the bridge, fires the retransmission timer, and reclaims connections
 * that failed or went quiet. The handshake engines therefore only ever run where the poll runs.
 * Where the build has no network stack there is no receive path: datagrams go in through @c ingest
 * and replies come out through the sink, which is what makes the whole server host-testable by
 * shuttling buffers to an in-test DTLS client.
 *
 * Raise @ref PROTOCORE_COAPS_MAX_CONNS for more simultaneous peers; each slot is one handshake
 * engine plus its per-connection key material.
 *
 * The module exports one symbol, @ref CoapsServer. Everything in coaps_server.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_COAPS_SERVER_H
#define PROTOCORE_COAPS_SERVER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP

EMBED_BEGIN_DECLS

#ifndef PROTOCORE_COAPS_MAX_CONNS
#define PROTOCORE_COAPS_MAX_CONNS 2 ///< simultaneous connections; each slot is one handshake engine
#endif
#ifndef PROTOCORE_COAPS_INGEST_RING
#define PROTOCORE_COAPS_INGEST_RING 7 ///< datagrams buffered from the receive path until a poll drains them
#endif
#ifndef PROTOCORE_COAPS_PORT
#define PROTOCORE_COAPS_PORT 5684 ///< the port a bind takes by default (RFC 7252 sec 12.7)
#endif
#ifndef PROTOCORE_COAPS_IDLE_MS
#define PROTOCORE_COAPS_IDLE_MS 60000 ///< a connection with no inbound datagram for this long is reclaimed
#endif

/**
 * @brief The server's long-lived identity and the randomness each handshake draws from.
 *
 * @c cert_der and @c ed25519_seed are the certificate and the signing key that matches it.
 * @c cookie_key is the server-wide secret keying the HelloRetryRequest cookie's MAC (RFC 9147
 * sec 5.1). @c rng must be a CSPRNG: it is called per handshake for the X25519 ephemeral private key
 * and the ServerHello random. The certificate octets are referenced by pointer and must outlive the
 * server; the seeds are copied into storage.
 */
typedef struct
{
    const embed_u8 *cert_der;                   ///< the leaf certificate, DER, referenced and not copied
    embed_word cert_len;                        ///< its length
    embed_u8 ed25519_seed[32];                  ///< the signing seed that matches @c cert_der
    embed_u8 cookie_key[32];                    ///< the HelloRetryRequest cookie secret (RFC 9147 sec 5.1)
    void (*rng)(embed_u8 *out, embed_word len); ///< the CSPRNG each handshake draws its ephemeral and random from
} CoapsServerIdentityArgs;

/** @brief The UDP endpoint the server receives on (RFC 7252 sec 12.7: port 5684, service "coaps"). */
typedef struct
{
    embed_u16 port; ///< the port a begin binds, or 0 for @ref PROTOCORE_COAPS_PORT
} CoapsServerBindArgs;

#if !PROTOCORE_HAS_NET_STACK
/** @brief Where an outbound datagram goes where the build has no network stack. */
typedef void (*CoapsServerOutFn)(void *ctx, const embed_u8 *datagram, embed_word len, const char *ip, embed_u16 port);

/** @brief The outbound sink and the context it is handed back. */
typedef struct
{
    CoapsServerOutFn fn; ///< what every outbound datagram is given to
    void *ctx;           ///< the opaque context that sink is given back
} CoapsServerSinkArgs;

/** @brief One datagram injected in place of a receive, and the peer it is attributed to. */
typedef struct
{
    const embed_u8 *data; ///< the datagram's octets
    embed_word len;       ///< how many
    const char *ip;       ///< the peer's address, as text
    embed_u16 port;       ///< its port
} CoapsServerIngestArgs;
#endif

/**
 * @brief The CoAP-over-DTLS server.
 *
 * A caller sets the members a call takes, invokes it through ::CoapsServer, and reads the outcome off
 * the same handle.
 *
 * No slot member: one server owns the pool, and a call that names an endpoint names it inside its own
 * argument group and not at the top.
 *
 * @var CoapsServerVars::identity
 *                                 the certificate, keys and CSPRNG a begin installs
 * @var CoapsServerVars::bind
 *                                 the port a begin binds
 * @var CoapsServerVars::sink
 *                                 where an outbound datagram goes with no network stack
 * @var CoapsServerVars::dgram
 *                                 one datagram injected in place of a receive
 * @var CoapsServerVars::ok
 *                                 a call's true/false outcome
 * @var CoapsServerVars::u8
 *                                 the pool slots in use
 * @var CoapsServerNs::begin
 *                                   install @c identity, bind @c bind.port, and route its datagrams into the pool
 * @var CoapsServerNs::poll
 *                                   drain the ingest ring through the bridge, fire the retransmission timer
 *                                   (RFC 9147 sec 5.8), and reclaim failed or quiet connections
 * @var CoapsServerNs::active_conns
 *                                   report the pool slots in use
 * @var CoapsServerNs::stop
 *                                   stop polling, release every slot, and empty the ingest ring
 * @var CoapsServerNs::set_out_sink
 *                                   install @c sink
 * @var CoapsServerNs::ingest
 *                                   queue @c dgram as though it had been received
 */
typedef struct
{
    CoapsServerIdentityArgs identity; ///< what the handshakes are run with
    CoapsServerBindArgs bind;         ///< what binding the receive port takes
#if !PROTOCORE_HAS_NET_STACK
    CoapsServerSinkArgs sink;    ///< where the replies go
    CoapsServerIngestArgs dgram; ///< what an injected datagram carries
#endif
    embed_bool ok;
    embed_u8 u8;
#if !PROTOCORE_HAS_NET_STACK
#endif
} CoapsServerVars;

/** @brief The operands and the outcome. */
extern CoapsServerVars CoapsServerV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
    void (*const poll)(embed_u8 *work);
    void (*const active_conns)(embed_u8 *work);
    void (*const stop)(embed_u8 *work);
    void (*const set_out_sink)(embed_u8 *work);
    void (*const ingest)(embed_u8 *work);
} CoapsServerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CoapsServerV, or a region of the borrow at a fixed offset.
void protocore_coaps_server_begin(embed_u8 *work);
void protocore_coaps_server_poll(embed_u8 *work);
void protocore_coaps_server_active_conns(embed_u8 *work);
void protocore_coaps_server_stop(embed_u8 *work);
#if !PROTOCORE_HAS_NET_STACK
void protocore_coaps_server_set_out_sink(embed_u8 *work);
void protocore_coaps_server_ingest(embed_u8 *work);
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `CoapsServer.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const CoapsServerNs CoapsServer __attribute__((unused)) = {
    .begin = protocore_coaps_server_begin,
    .poll = protocore_coaps_server_poll,
    .active_conns = protocore_coaps_server_active_conns,
    .stop = protocore_coaps_server_stop,
#if !PROTOCORE_HAS_NET_STACK
    .set_out_sink = protocore_coaps_server_set_out_sink,
    .ingest = protocore_coaps_server_ingest,
#else
    .set_out_sink = EMBED_NULL,
    .ingest = EMBED_NULL,
#endif
};

/**
 * @brief The PROTOCORE_COAPS_SERVER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_coaps_server_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP

#endif // PROTOCORE_COAPS_SERVER_H
