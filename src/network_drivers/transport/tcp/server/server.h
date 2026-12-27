// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.h
 * @brief Layer 4 (Transport) - the passive OPEN: bound ports and their accept-time gates.
 *
 * RFC 9293 sec 3.9.1.1: "If the active/passive flag is set to passive, then this is a call to
 * LISTEN for an incoming connection." This file is
 * that side of OPEN. The dial side is client.h.
 *
 * Each active listener owns one listen control block and one event queue. When a new client
 * connects, `listener_accept_cb` claims an entry from the shared `conn_pool`. It wires the standard
 * callbacks of a connection, and posts `EVT_CONNECT` to the queue of the listener.
 *
 * The session layer drains all active listener queues on each `Session.tick()`. It routes each
 * event to the correct protocol handler through `TcpConn::proto`.
 *
 * **Single accept callback**
 * `protocore_net_arg(listen_pcb, (void*)(embed_address)idx)` puts the listener index in the user data
 * of the control block. Thus one static `listener_accept_cb` handles all ports.
 *
 * **Event post**
 * The queue belongs to the listener. Thus the connection callbacks in protocol/protocol.c post to it
 * through the enqueue of ::TcpListener. They do not write a queue that they do not own.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TCP_SERVER_H
#define PROTOCORE_TCP_SERVER_H

#include "config/platform/platform.h" // the target's queues and TCP, under our names
#include "network_drivers/transport/tcp/evt/evt.h" // TcpEvt: the event an enqueue posts. The listener rows themselves are common.h's.
#include "shared/ip/ip.h"                          // protocore_ip: the peer address an allowlist matches

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Accept callback from the lower-level module - single handler for all listener ports.
 *
 * It is not static. Thus the host unit tests can call it directly with a fabricated control block.
 * protocol.c uses the same convention for lowlevel_recv_cb / lowlevel_sent_cb / lowlevel_err_cb.
 * Production code never calls it directly. The add binds it to the listen block.
 */
protocore_net_err listener_accept_cb(void *arg, protocore_pcb *newpcb, protocore_net_err err);

/** @brief RFC 9293 sec 3.9.1.1 passive OPEN: what a bound port is. */
typedef struct
{
    embed_u16 port;           ///< the port it binds, or the one a lookup names
    ProtoConn proto;          ///< the application protocol its connections take
    embed_bool tls;           ///< connections accepted here begin a handshake
    embed_u8 dscp;            ///< the code point a port marks with
    embed_u32 idle_ms;        ///< the idle limit of each connection accepted here; 0 takes conn_timeout_ms of the pool
    const protocore_ip *addr; ///< the one address that add_dynamic binds, or EMBED_NULL for each address
} TcpBindArgs;

/** @brief The accept-time gates: what a throttle or an allowlist judges. Nothing a bind reads. */
typedef struct
{
    embed_u32 now_ms;         ///< the clock a throttle window measures against
    const protocore_ip *addr; ///< the source address a gate judges
    embed_u8 prefix_len;      ///< its CIDR prefix length (RFC 4632)
    const char *cidr;         ///< the same rule as text
} TcpGateArgs;

/** @brief Event routing: whose queue an event goes to, and what it names. */
typedef struct
{
    int worker_id;      ///< the worker of the queue that a call names
    const TcpEvt *evt;  ///< the event an enqueue posts
    embed_u8 conn_slot; ///< the connection that event names
} TcpQueueArgs;

/**
 * @brief The accept side of TCP: bound ports, their worker queues, and the accept-time gates.
 *
 * RFC 9293 sec 3.9.1.1: a passive OPEN is a call to LISTEN for an incoming connection. A caller
 * sets the members that a call takes, and calls it through ::TcpListener. The caller then reads the
 * outcome off the same handle.
 *
 * @var TcpListenerVars::idx
 *                                   the listener row a call acts on
 * @var TcpBindArgs::port
 *                                 the port it binds, or the one a lookup names
 * @var TcpBindArgs::proto
 *                                 the application protocol its connections take
 * @var TcpBindArgs::tls
 *                                 connections accepted here begin a handshake
 * @var TcpBindArgs::dscp
 *                                 the code point a port marks with
 * @var TcpGateArgs::now_ms
 *                                 the clock a throttle window measures against
 * @var TcpGateArgs::addr
 *                                 the source address a gate judges
 * @var TcpGateArgs::prefix_len
 *                                 its CIDR prefix length (RFC 4632)
 * @var TcpGateArgs::cidr
 *                                 the same rule as text
 * @var TcpQueueArgs::worker_id
 *                                 the worker of the queue that a call names
 * @var TcpQueueArgs::evt
 *                                 the event an enqueue posts
 * @var TcpQueueArgs::conn_slot
 *                                 the connection that event names
 * @var TcpListenerVars::ok
 *                                   a call's true/false outcome
 * @var TcpListenerVars::i32
 *                                   a call's signed outcome
 * @var TcpListenerVars::queue
 *                                   the queue a lookup reports
 * @var TcpListenerNs::add
 *                                          bind a port and start the accept on it
 * @var TcpListenerNs::add_dynamic
 *                                          the same from a running task, for ssh -R
 * @var TcpListenerNs::stop
 *                                          tear one listener down
 * @var TcpListenerNs::stop_all
 *                                          tear every listener down
 * @var TcpListenerNs::stop_dynamic
 *                                          tear down only the dynamically started listeners
 * @var TcpListenerNs::enqueue
 *                                          post an event to the queue of the worker that owns it
 * @var TcpListenerNs::set_dscp
 *                                          the mark every connection accepted on a port takes
 * @var TcpListenerNs::set_idle
 *                                          the idle limit every connection accepted on a port takes
 * @var TcpListenerNs::worker_queues_init
 *                                          create the per-worker queues
 * @var TcpListenerNs::worker_queue
 *                                          the queue a worker drains
 * @var TcpListenerNs::accept_allowed
 *                                          the global fixed-window accept throttle
 * @var TcpListenerNs::accept_throttle_reset
 *                                            clear the global window
 * @var TcpListenerNs::accept_allowed_ip
 *                                          the per-source-address throttle bucket
 * @var TcpListenerNs::per_ip_throttle_reset
 *                                            clear every per-address bucket
 * @var TcpListenerNs::ip_allow_add
 *                                          add one address to the allowlist
 * @var TcpListenerNs::ip_allow_add_cidr
 *                                          add one CIDR rule to the allowlist
 * @var TcpListenerNs::ip_allowed
 *                                          the allowlist verdict for an address
 * @var TcpListenerNs::ip_allowlist_reset
 *                                          clear every allowlist rule
 */
typedef struct
{
    embed_u8 idx;     ///< the listener row every call names
    TcpBindArgs bind; ///< what a passive OPEN binds (RFC 9293 sec 3.9.1.1)
    TcpGateArgs gate; ///< what an accept-time gate judges
    TcpQueueArgs q;   ///< where an event goes
    embed_bool ok;
    embed_i32 i32;
    protocore_platform_queue queue;
#if PROTOCORE_WORKER_COUNT > 1
    // Above one worker, an event goes to the queue of the worker that owns its connection. Thus a
    // listener row has no queue of its own.
#else
    // One worker owns every connection at N=1. Thus there are no queues for each worker to name.
#endif
} TcpListenerVars;

/** @brief The operands and the outcome. */
extern TcpListenerVars TcpListenerV;

/** @brief The entries. */
typedef struct
{
    void (*const stop)(const embed_u8 *work);
    void (*const stop_all)(const embed_u8 *work);
    void (*const stop_dynamic)(const embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const add_dynamic)(embed_u8 *work);
    void (*const enqueue)(const embed_u8 *work);
    void (*const set_dscp)(const embed_u8 *work);
    void (*const set_idle)(const embed_u8 *work);
    void (*const worker_queues_init)(embed_u8 *work);
    void (*const worker_queue)(embed_u8 *work);
    void (*const listener_queue)(const embed_u8 *work);
    void (*const accept_allowed)(embed_u8 *work);
    void (*const accept_throttle_reset)(embed_u8 *work);
    void (*const accept_allowed_ip)(embed_u8 *work);
    void (*const per_ip_throttle_reset)(embed_u8 *work);
    void (*const ip_allow_add)(embed_u8 *work);
    void (*const ip_allow_add_cidr)(embed_u8 *work);
    void (*const ip_allowed)(const embed_u8 *work);
    void (*const ip_allowlist_reset)(embed_u8 *work);
} TcpListenerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TcpListenerV, or a region of the borrow at a fixed offset.
void protocore_tcp_listener_stop(const embed_u8 *work);
void protocore_tcp_listener_stop_all(const embed_u8 *work);
void protocore_tcp_listener_stop_dynamic(const embed_u8 *work);
void protocore_tcp_listener_add(embed_u8 *work);
void protocore_tcp_listener_add_dynamic(embed_u8 *work);
void protocore_tcp_listener_enqueue(const embed_u8 *work);

/**
 * @brief Post @p evt to the queue that drains its connection, from any task. With one worker that is the queue of
 *        listener @p listener_idx, and with more it is the queue of the owner of the connection.
 * @note The stack task posts from its callbacks while the worker writes TcpListenerV. Thus the call takes its operands
 *       as parameters and touches no member of TcpListenerV.
 * @return EMBED_TRUE where the queue took the event
 */
embed_bool protocore_tcp_listener_post(embed_u8 listener_idx, const TcpEvt *evt);
void protocore_tcp_listener_set_dscp(const embed_u8 *work);
void protocore_tcp_listener_set_idle(const embed_u8 *work);
#if PROTOCORE_WORKER_COUNT > 1
void protocore_tcp_listener_worker_queues_init(embed_u8 *work);
void protocore_tcp_listener_worker_queue(embed_u8 *work);
#else
void protocore_tcp_listener_listener_queue(const embed_u8 *work);
#endif
void protocore_tcp_listener_accept_allowed(embed_u8 *work);
void protocore_tcp_listener_accept_throttle_reset(embed_u8 *work);
void protocore_tcp_listener_accept_allowed_ip(embed_u8 *work);
void protocore_tcp_listener_per_ip_throttle_reset(embed_u8 *work);
void protocore_tcp_listener_ip_allow_add(embed_u8 *work);
void protocore_tcp_listener_ip_allow_add_cidr(embed_u8 *work);
void protocore_tcp_listener_ip_allowed(const embed_u8 *work);
void protocore_tcp_listener_ip_allowlist_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TcpListener.stop(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TcpListenerNs TcpListener __attribute__((unused)) = {
    .stop = protocore_tcp_listener_stop,
    .stop_all = protocore_tcp_listener_stop_all,
    .stop_dynamic = protocore_tcp_listener_stop_dynamic,
    .add = protocore_tcp_listener_add,
    .add_dynamic = protocore_tcp_listener_add_dynamic,
    .enqueue = protocore_tcp_listener_enqueue,
    .set_dscp = protocore_tcp_listener_set_dscp,
    .set_idle = protocore_tcp_listener_set_idle,
#if PROTOCORE_WORKER_COUNT > 1
    .worker_queues_init = protocore_tcp_listener_worker_queues_init,
    .worker_queue = protocore_tcp_listener_worker_queue,
    .listener_queue = EMBED_NULL,
#else
    .worker_queues_init = EMBED_NULL,
    .worker_queue = EMBED_NULL,
    .listener_queue = protocore_tcp_listener_listener_queue,
#endif
    .accept_allowed = protocore_tcp_listener_accept_allowed,
    .accept_throttle_reset = protocore_tcp_listener_accept_throttle_reset,
    .accept_allowed_ip = protocore_tcp_listener_accept_allowed_ip,
    .per_ip_throttle_reset = protocore_tcp_listener_per_ip_throttle_reset,
    .ip_allow_add = protocore_tcp_listener_ip_allow_add,
    .ip_allow_add_cidr = protocore_tcp_listener_ip_allow_add_cidr,
    .ip_allowed = protocore_tcp_listener_ip_allowed,
    .ip_allowlist_reset = protocore_tcp_listener_ip_allowlist_reset,
};

/**
 * @brief The PROTOCORE_TCP_LISTENER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_tcp_listener_span(void);

EMBED_END_DECLS

#endif
