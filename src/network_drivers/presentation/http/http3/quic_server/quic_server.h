// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_server.h
 * @brief HTTP/3 server glue - binds UDP to a pool of QUIC + HTTP/3 connections (RFC 9000/9114).
 *
 * The server has a fixed pool of QuicConn and H3Conn engines, and it binds the UDP port of HTTP/3. The Destination
 * Connection ID of a datagram selects its connection, and the first Initial of a client opens one. The server runs the
 * handshake and the streams, and sends the datagrams of the engines. A whole request goes to one callback. The
 * application answers on the span of protocore_quic_server_h3().
 *
 * On an ESP32 the datagrams come on the task of the network stack, and the requests run on the loop of the server. Thus
 * the UDP handler only copies each datagram into a lock-free ring. ::QuicServerNs::poll empties the ring, runs the
 * engines and sends the answers. Thus the engines run in one task only.
 *
 * The pool and the ring are large. Thus the feature is for a board with PSRAM, as HTTP/2 is. The server uses no heap.
 * The request leaves through a plain callback. Thus the bridge to the route table is in another module,
 * http3/h3_server.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_QUIC_SERVER_H
#define PROTOCORE_QUIC_SERVER_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

EMBED_BEGIN_DECLS

#include "network_drivers/presentation/http/http3/h3_conn/h3_conn.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.h"

#ifndef PROTOCORE_HTTP3_PORT
#define PROTOCORE_HTTP3_PORT 443 ///< default UDP port the HTTP/3 server binds (QUIC)
#endif
#ifndef PROTOCORE_QUIC_SCID_LEN
#define PROTOCORE_QUIC_SCID_LEN 8 ///< length of the connection ID the server chooses for itself
#endif
#ifndef PROTOCORE_QUIC_IDLE_MS
#define PROTOCORE_QUIC_IDLE_MS 30000 ///< reclaim a connection idle this long (also advertised as max_idle_timeout)
#endif

/**
 * @brief One field of an HTTP/3 request, given to the application on the poll thread before the request itself.
 *
 * The texts have no NUL, and are valid only during the call.
 */
typedef void (*QuicServerFieldFn)(void *app, embed_u32 conn_id, embed_u64 stream_id, const char *name,
                                  embed_word name_len, const char *value, embed_word value_len);

/**
 * @brief A completed HTTP/3 request handed to the application on the poll thread.
 *
 * The response goes out through ::H3Conn on the span of protocore_quic_server_h3(). It can go out in this call, or
 * later on the same thread. @p body and @p body_len are valid only during the call.
 */
typedef void (*QuicServerRequestFn)(void *app, embed_u32 conn_id, embed_u64 stream_id, const embed_u8 *body,
                                    embed_word body_len);

/** @brief Whether the application takes a request now. On a FALSE the server keeps it, and asks again at each poll. */
typedef embed_bool (*QuicServerReadyFn)(void);

/** @brief Server configuration: the Ed25519 leaf certificate + its key, and a randomness source. */
typedef struct
{
    const embed_u8 *cert_der; ///< DER X.509 leaf certificate (Ed25519 public key)
    embed_word cert_len;
    embed_u8 ed25519_seed[32];                  ///< Ed25519 private seed matching the certificate
    void (*rng)(embed_u8 *out, embed_word len); ///< fills @p out with @p len random bytes (ephemeral keys, SCIDs)
} QuicServerConfig;

/** @brief What binding the server takes: the port, its keys, and where requests go. */
typedef struct
{
    embed_u16 port;                 ///< the UDP port a begin binds
    const QuicServerConfig *cfg;    ///< the certificate, its key, and the randomness source
    QuicServerFieldFn on_field;     ///< what each field of a request goes to, on the poll thread
    QuicServerRequestFn on_request; ///< the function that takes a whole request, on the poll thread
    QuicServerReadyFn ready;        ///< asked before each request; EMBED_NULL is an application that is always ready
    void *app;                      ///< the opaque pointer that each callback gets
} QuicBeginArgs;

/**
 * @brief The HTTP/3 server: a QUIC connection pool over one bound UDP port.
 *
 * A caller sets the members a call takes, invokes it through ::QuicServer, and reads the outcome off
 * the same handle.
 *
 * @var QuicServerNs::begin_args
 *                                  what binding the server takes
 * @var QuicServerNs::now_ms
 *                                  the caller's monotonic clock. Thus this module stays platform-agnostic
 * @var QuicServerNs::ok
 *                                  a call's true/false outcome
 * @var QuicServerNs::u8
 *                                  the pool entries in use now
 * @var QuicServerNs::begin
 *                                  install begin_args.cfg, bind its port over UDP, route datagrams into the pool
 * @var QuicServerNs::poll
 *                                  run the server one time: empty the ring, run the engines, send. A closed
 *                                  connection, or one idle for PROTOCORE_QUIC_IDLE_MS, gives its entry back
 * @var QuicServerNs::active_conns
 *                                  open connections, for diagnostics and tests
 * @var QuicServerNs::stop
 *                                  close the UDP binding and release every pool slot
 */
typedef struct
{
    embed_u32 now_ms; ///< the caller's monotonic clock. Thus this module stays platform-agnostic

    QuicBeginArgs begin_args; ///< what binding the server takes

    embed_bool ok;
    embed_u8 u8;

    void (*const begin)(embed_u8 *work);
    void (*const poll)(embed_u8 *work);
    void (*const active_conns)(embed_u8 *work);
    void (*const stop)(embed_u8 *work);

} QuicServerNs;

/** @brief The one symbol this module exports. */
extern QuicServerNs QuicServer;

/**
 * @brief The PROTOCORE_QUIC_SERVER_BORROW bytes this server runs out of.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the server lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_quic_server_span(void);
/**
 * @brief The HTTP/3 connection @p conn_id, for the steps of a response through ::H3Conn.
 *
 * @return its span, with its QUIC connection in ::H3ConnVars::bind, or EMBED_NULL for a connection that ended.
 */
embed_u8 *protocore_quic_server_h3(embed_u32 conn_id);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_QUIC_SERVER_H
