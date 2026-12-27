// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocol.h
 * @brief Layer 4 (Transport) - the user/TCP interface, and the `Event Processing` behind it.
 *
 * RFC 9293 sec 3.9.1 names the calls that a TCP implementation owes its user. They are Open, Send, Receive, Close,
 * Status, Abort, Flush, Asynchronous Reports, and Set Differentiated Services Field. ::ConnPoolNs is that set for an
 * accepted connection. The pool holds what the server accepted. Every layer above gets to a connection through this
 * table, and not through the stack.
 *
 * Behind the calls is sec 3.10 `Event Processing`. It is the three stack callbacks (sec 3.10.7 SEGMENT ARRIVES), and
 * the close sequence and its drain dwell (sec 3.6). It is also the window management that opens again on consume (sec
 * 3.8.6), and the timeouts (sec 3.10.8).
 *
 * Calls INTO the stack are not here - those are lower.h (sec 3.9.2). This module decides what to
 * do; that one performs it in the context where it is safe.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TCP_PROTOCOL_H
#define PROTOCORE_TCP_PROTOCOL_H

#include "config/platform/platform.h"              // protocore_pcb, protocore_net_err: the types a call names
#include "network_drivers/transport/tcp/evt/evt.h" // ConnState, TcpEvt, and the observability hook
#include "shared/ip/ip.h"                          // The type protocore_ip: the destination of a peer address.

#include "protocore_config.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// `Event Processing` - the callbacks of the stack (RFC 9293 sec 3.10.7 SEGMENT ARRIVES)
// ---------------------------------------------------------------------------
// The stack calls these directly. Thus the stack sets their shapes, and this module does not. They are not static, for
// two reasons. The accept path of the server takes their address. A host test drives them, because on native there is
// no real stack event to fire them.

protocore_net_err lowlevel_recv_cb(void *arg, protocore_pcb *tpcb, protocore_pbuf *p, protocore_net_err err);
protocore_net_err lowlevel_sent_cb(void *arg, protocore_pcb *tpcb, embed_u16 len);
void lowlevel_err_cb(void *arg, protocore_net_err err);

/**
 * @brief The calls of a security layer that runs over a TCP connection, as TLS (RFC 8446) does.
 *
 * The security layer is above the transport. It installs this record through ConnPool.secure_install, and the transport
 * does not name it. The transport calls it only for a connection that has tls set. Each call takes the index of the
 * connection.
 */
typedef struct
{
    int (*const write)(embed_u8 slot, const void *data,
                       embed_word len);        ///< At a send: seal the bytes. Below zero is a fail.
    embed_word (*const room)(embed_word wire); ///< At a read of the room: the bytes that go into the wire octets.
    void (*const conn_end)(embed_u8 slot);     ///< At a graceful close: send close_notify, and release the context.
    void (*const conn_free)(embed_u8 slot);    ///< At an abort: release the context, with no close_notify.
} TcpSecureLayer;

/**
 * @brief The security layer that ConnPool.secure_install put in. Defined in protocol.c.
 *
 * EMBED_NULL until an install. Then a connection with tls set sends nothing, and no plaintext goes out in its place.
 */
extern const TcpSecureLayer *protocore_tcp_secure_layer;

/** @brief RFC 9293 sec 3.9.1 SEND / RECEIVE: the bytes a call moves, and the room they move into. */
typedef struct
{
    const void *data; ///< bytes for a send
    embed_u16 len;    ///< how many
    embed_u8 *buf;    ///< where a read or a peek lands
    embed_word cap;   ///< how much room it has
    embed_word off;   ///< a peek's offset from the tail
    embed_word count; ///< bytes a peek copies, or a consume drops
} ConnIoArgs;

/** @brief What a pool lifecycle call reads: the idle deadline of the sweep, and the owner of the connections. */
typedef struct
{
    embed_u32 conn_timeout_ms; ///< milliseconds of inactivity before the sweep closes a connection
    int worker_id;             ///< the owner of the connections that the sweep reaps
} ConnLifeArgs;

#if PROTOCORE_ENABLE_OBSERVABILITY
/** @brief What an observability call records; nothing on the byte path reads these. */
typedef struct
{
    protocore_conn_event_cb event_cb_in; ///< the observer on_event installs
    protocore_conn_reason reason;        ///< why a transition or notice fired
    ConnState olds;                      ///< the state a transition left
    ConnState news;                      ///< the state it entered
    protocore_conn_counters counters;    ///< where counters_get reports
} ConnObsArgs;
#endif

/**
 * @brief The pool of accepted connections: the user/TCP interface for one connection.
 *
 * Named for the pool, and not for the connection. Its index names a connection, and the transport alone sets its
 * layout.
 *
 * A caller sets the members that a call takes, invokes it through ::ConnPool, and reads the result off the same handle.
 * The own state of the pool is internal, and this file does not describe it. It is the idle bound, the counters, the
 * reset template of a connection, and the calls themselves.
 *
 * @var ConnPoolVars::slot
 *                               the connection a call acts on
 * @var ConnPoolVars::st
 *                               the state a write installs
 * @var ConnIoArgs::data
 *                             bytes for a send
 * @var ConnIoArgs::len
 *                             how many
 * @var ConnPoolVars::pcb
 *                               the control block a raw call acts on
 * @var ConnLifeArgs::conn_timeout_ms
 *                                   the idle deadline init loads
 * @var ConnLifeArgs::worker_id
 *                             the owner of the connections that the sweep reaps
 * @var ConnPoolVars::out
 *                               the destination of the peer address
 * @var ConnIoArgs::buf
 *                             where a read or a peek lands
 * @var ConnIoArgs::cap
 *                             how much room it has
 * @var ConnIoArgs::off
 *                             a peek's offset from the tail
 * @var ConnIoArgs::count
 *                             bytes a peek copies, or a consume drops
 * @var ConnPoolVars::ok
 *                               a call's true/false outcome
 * @var ConnPoolVars::u16
 *                               a call's 16-bit outcome
 * @var ConnPoolVars::u32
 *                               a call's 32-bit outcome
 * @var ConnPoolVars::u8
 *                               a call's 8-bit outcome
 * @var ConnPoolVars::i32
 *                               a call's signed outcome
 * @var ConnPoolVars::n
 *                               a byte count a call reports
 * @var ConnPoolVars::if_kind
 *                               the interface of the arrival of a connection
 * @var ConnPoolVars::proto
 *                               the application protocol of a connection
 * @var ConnPoolNs::set_state
 *                                    install the state in st on the connection
 * @var ConnPoolNs::alloc_free
 *                                    claim the lowest free connection entry
 * @var ConnPoolNs::timeout_ms
 *                                    the idle deadline the sweep measures against
 * @var ConnPoolNs::send
 *                                    queue bytes for transmission (RFC 9293 sec 3.9.1 SEND)
 * @var ConnPoolNs::send_flush
 *                                    the same, pushed on the way out
 * @var ConnPoolNs::sndbuf
 *                                    room the send buffer left
 * @var ConnPoolNs::flush
 *                                    push the queued bytes (RFC 9293 sec 3.9.1 PUSH)
 * @var ConnPoolNs::ack_consumed
 *                                    open the receive window again by the drained count
 * @var ConnPoolNs::raw_send
 *                                    write already-encrypted bytes, no TLS re-entry
 * @var ConnPoolNs::secure_install
 *                                    put in the security layer in secure, for the connections with tls set
 * @var ConnPoolNs::close
 *                                    tear the connection down (RFC 9293 sec 3.9.1 CLOSE). The caller releases what
 *                                    the protocol of the connection holds, because no event follows
 * @var ConnPoolNs::hang_up
 *                                    tear the connection down for a caller outside its protocol. The connection ends
 *                                    with EVT_DISCONNECT. Its protocol hears of it on a later pass, and releases what
 *                                    it holds
 * @var ConnPoolNs::ended
 *                                    report in u8 how the connection ended: EVT_DISCONNECT or EVT_ERROR. The report is
 *                                    0 while it did not end, and for a connection that life.worker_id does not own
 * @var ConnPoolNs::end
 *                                    free the entry of an ended connection, after its protocol heard of the end and no
 *                                    event of it waits
 * @var ConnPoolNs::abort_slot
 *                                    reset it (RFC 9293 sec 3.9.1 ABORT)
 * @var ConnPoolNs::begin_refuse
 *                         the close of a connection whose request the application refused. As begin_close, but the
 *                         connection reads and drops the rest of the request until the peer closes (RFC 9112 sec 9.6).
 *                         PROTOCORE_CLOSING_TIMEOUT_MS bounds it
 * @var ConnPoolNs::begin_close
 *                                    enter the dwell that precedes the close
 * @var ConnPoolNs::init
 *                                    bring the pool up on the idle deadline of the argument
 * @var ConnPoolNs::stop
 *                                    take every connection down
 * @var ConnPoolNs::active_count
 *                                    the count of live connections
 * @var ConnPoolNs::remote_ip
 *                                    the peer address of a connection
 * @var ConnPoolNs::remote_addr
 *                                    the same as an address of either version, and the peer port in u16
 * @var ConnPoolNs::touch_active
 *                                    start the idle timer of a connection again
 * @var ConnPoolNs::check_timeouts
 *                                    reap the connections whose deadline passed
 * @var ConnPoolNs::on_event
 *                                    install the observer in event_cb_in
 * @var ConnPoolNs::counters_get
 *                                    read the counters out
 * @var ConnPoolNs::counters_reset
 *                                    zero them
 * @var ConnPoolNs::obs_bump
 *                                    count one reason
 * @var ConnPoolNs::obs_transition
 *                                    record a state change
 * @var ConnPoolNs::obs_notice
 *                                    record a notice against the current state
 * @var ConnPoolNs::available
 *                                    bytes in the receive ring of the connection
 * @var ConnPoolNs::read_byte
 *                                    pop one byte into u8
 * @var ConnPoolNs::peek
 *                                    copy count bytes at off into buf, and consume none
 * @var ConnPoolNs::consume
 *                                    drop count bytes from the tail
 * @var ConnPoolNs::read
 *                                    pop up to cap bytes into buf
 * @var ConnPoolNs::active
 *                                    the entry holds a live connection that can take a send
 * @var ConnPoolNs::iface
 *                                    the interface it arrived on
 * @var ConnPoolNs::listener_id
 *                                    the listener that accepted it
 * @var ConnPoolNs::tls
 *                                    the connection began a TLS handshake
 * @var ConnPoolNs::owner
 *                                    the worker that owns the connection
 * @var ConnPoolNs::proto_of
 *                                    the application protocol it carries
 * @var ConnPoolNs::pcb_of
 *                                    its control block
 */
typedef struct
{
    embed_u8 slot;      ///< the connection every call names
    ConnState st;       ///< the state a write installs
    protocore_pcb *pcb; ///< the control block a raw call acts on, or the one pcb_of reports
    ConnIoArgs io;      ///< the bytes a send or a receive moves (RFC 9293 sec 3.9.1)
    ConnLifeArgs life;  ///< what a pool lifecycle call reads
#if PROTOCORE_ENABLE_OBSERVABILITY
    ConnObsArgs obs; ///< what an observability call records
#endif
    embed_bool ok;
    embed_u16 u16;
    embed_u32 u32;
    embed_u8 u8;
    embed_i32 i32;
    embed_word n;
    protocore_if_kind if_kind;
    ProtoConn proto;
    protocore_ip *out;            ///< the destination of a peer address
    const TcpSecureLayer *secure; ///< the security layer that secure_install puts in
#if PROTOCORE_ENABLE_OBSERVABILITY
#endif
    // The receive ring, and what a connection is. Transport owns the ring. A layer above drains it only through these,
    // and never indexes the buffer or advances the tail itself.
} ConnPoolVars;

/** @brief The operands and the outcome. */
extern ConnPoolVars ConnPoolV;

/** @brief The entries. */
typedef struct
{
    void (*const set_state)(const embed_u8 *work);
    void (*const alloc_free)(const embed_u8 *work);
    void (*const timeout_ms)(embed_u8 *work);
    void (*const send)(const embed_u8 *work);
    void (*const send_flush)(const embed_u8 *work);
    void (*const sndbuf)(const embed_u8 *work);
    void (*const flush)(const embed_u8 *work);
    void (*const ack_consumed)(const embed_u8 *work);
    void (*const raw_send)(const embed_u8 *work);
    void (*const secure_install)(const embed_u8 *work);
    void (*const close)(const embed_u8 *work);
    void (*const hang_up)(const embed_u8 *work);
    void (*const ended)(const embed_u8 *work);
    void (*const end)(const embed_u8 *work);
    void (*const abort_slot)(const embed_u8 *work);
    void (*const begin_close)(const embed_u8 *work);
    void (*const begin_refuse)(const embed_u8 *work);
    void (*const init)(embed_u8 *work);
    void (*const stop)(const embed_u8 *work);
    void (*const active_count)(const embed_u8 *work);
    void (*const remote_ip)(const embed_u8 *work);
    void (*const remote_addr)(const embed_u8 *work);
    void (*const touch_active)(const embed_u8 *work);
    void (*const check_timeouts)(embed_u8 *work);
    void (*const on_event)(embed_u8 *work);
    void (*const counters_get)(embed_u8 *work);
    void (*const counters_reset)(embed_u8 *work);
    void (*const obs_bump)(embed_u8 *work);
    void (*const obs_transition)(embed_u8 *work);
    void (*const obs_notice)(embed_u8 *work);
    void (*const available)(const embed_u8 *work);
    void (*const read_byte)(const embed_u8 *work);
    void (*const peek)(const embed_u8 *work);
    void (*const consume)(const embed_u8 *work);
    void (*const read)(const embed_u8 *work);
    void (*const active)(const embed_u8 *work);
    void (*const iface)(const embed_u8 *work);
    void (*const listener_id)(const embed_u8 *work);
    void (*const tls)(const embed_u8 *work);
    void (*const owner)(const embed_u8 *work);
    void (*const proto_of)(const embed_u8 *work);
    void (*const pcb_of)(const embed_u8 *work);
} ConnPoolNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ConnPoolV, or a region of the borrow at a fixed offset.
void protocore_conn_pool_set_state(const embed_u8 *work);
void protocore_conn_pool_alloc_free(const embed_u8 *work);
void protocore_conn_pool_timeout_ms(embed_u8 *work);
void protocore_conn_pool_send(const embed_u8 *work);
void protocore_conn_pool_send_flush(const embed_u8 *work);
void protocore_conn_pool_sndbuf(const embed_u8 *work);
void protocore_conn_pool_flush(const embed_u8 *work);
void protocore_conn_pool_ack_consumed(const embed_u8 *work);
void protocore_conn_pool_raw_send(const embed_u8 *work);
void protocore_conn_pool_secure_install(const embed_u8 *work);
void protocore_conn_pool_close(const embed_u8 *work);
void protocore_conn_pool_hang_up(const embed_u8 *work);
void protocore_conn_pool_ended(const embed_u8 *work);
void protocore_conn_pool_end(const embed_u8 *work);
void protocore_conn_pool_abort_slot(const embed_u8 *work);
void protocore_conn_pool_begin_close(const embed_u8 *work);
void protocore_conn_pool_begin_refuse(const embed_u8 *work);
void protocore_conn_pool_init(embed_u8 *work);

/**
 * @name The calls of the stack task
 * The stack task runs the accept and segment callbacks while the worker writes ConnPoolV for its own calls. A member
 * that both tasks write carries the operands of the other task at random. Thus each call that the stack task makes
 * takes its operands as parameters, and reads and writes no member of ConnPoolV.
 * @{
 */
/** @brief The first free entry of the accept pool, or -1 when the pool is full. */
embed_i32 protocore_conn_pool_free_slot(void);
/** @brief Set entry @p slot to @p st, and claim or free its bit in the pool. */
void protocore_conn_pool_set_state_at(embed_u8 slot, ConnState st);
/**
 * @brief Finalize entry @p slot, below MAX_CONNS, now if it is in the dwell and the transmit queue of @p pcb drained.
 */
void protocore_conn_pool_closing_check_at(embed_u8 slot, protocore_pcb *pcb);
/** @} */
void protocore_conn_pool_stop(const embed_u8 *work);
void protocore_conn_pool_active_count(const embed_u8 *work);
void protocore_conn_pool_remote_ip(const embed_u8 *work);
void protocore_conn_pool_remote_addr(const embed_u8 *work);
void protocore_conn_pool_touch_active(const embed_u8 *work);
void protocore_conn_pool_check_timeouts(embed_u8 *work);
#if PROTOCORE_ENABLE_OBSERVABILITY
void protocore_conn_pool_on_event(embed_u8 *work);
void protocore_conn_pool_counters_get(embed_u8 *work);
void protocore_conn_pool_counters_reset(embed_u8 *work);
void protocore_conn_pool_obs_bump(embed_u8 *work);
void protocore_conn_pool_obs_transition(embed_u8 *work);
void protocore_conn_pool_obs_notice(embed_u8 *work);
#endif
void protocore_conn_pool_available(const embed_u8 *work);
void protocore_conn_pool_read_byte(const embed_u8 *work);
void protocore_conn_pool_peek(const embed_u8 *work);
void protocore_conn_pool_consume(const embed_u8 *work);
void protocore_conn_pool_read(const embed_u8 *work);
void protocore_conn_pool_active(const embed_u8 *work);
void protocore_conn_pool_iface(const embed_u8 *work);
void protocore_conn_pool_listener_id(const embed_u8 *work);
void protocore_conn_pool_tls(const embed_u8 *work);
void protocore_conn_pool_owner(const embed_u8 *work);
void protocore_conn_pool_proto_of(const embed_u8 *work);
void protocore_conn_pool_pcb_of(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `ConnPool.set_state(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ConnPoolNs ConnPool __attribute__((unused)) = {
    .set_state = protocore_conn_pool_set_state,
    .alloc_free = protocore_conn_pool_alloc_free,
    .timeout_ms = protocore_conn_pool_timeout_ms,
    .send = protocore_conn_pool_send,
    .send_flush = protocore_conn_pool_send_flush,
    .sndbuf = protocore_conn_pool_sndbuf,
    .flush = protocore_conn_pool_flush,
    .ack_consumed = protocore_conn_pool_ack_consumed,
    .raw_send = protocore_conn_pool_raw_send,
    .secure_install = protocore_conn_pool_secure_install,
    .close = protocore_conn_pool_close,
    .hang_up = protocore_conn_pool_hang_up,
    .ended = protocore_conn_pool_ended,
    .end = protocore_conn_pool_end,
    .abort_slot = protocore_conn_pool_abort_slot,
    .begin_close = protocore_conn_pool_begin_close,
    .begin_refuse = protocore_conn_pool_begin_refuse,
    .init = protocore_conn_pool_init,
    .stop = protocore_conn_pool_stop,
    .active_count = protocore_conn_pool_active_count,
    .remote_ip = protocore_conn_pool_remote_ip,
    .remote_addr = protocore_conn_pool_remote_addr,
    .touch_active = protocore_conn_pool_touch_active,
    .check_timeouts = protocore_conn_pool_check_timeouts,
#if PROTOCORE_ENABLE_OBSERVABILITY
    .on_event = protocore_conn_pool_on_event,
    .counters_get = protocore_conn_pool_counters_get,
    .counters_reset = protocore_conn_pool_counters_reset,
    .obs_bump = protocore_conn_pool_obs_bump,
    .obs_transition = protocore_conn_pool_obs_transition,
    .obs_notice = protocore_conn_pool_obs_notice,
#else
    .on_event = EMBED_NULL,
    .counters_get = EMBED_NULL,
    .counters_reset = EMBED_NULL,
    .obs_bump = EMBED_NULL,
    .obs_transition = EMBED_NULL,
    .obs_notice = EMBED_NULL,
#endif
    .available = protocore_conn_pool_available,
    .read_byte = protocore_conn_pool_read_byte,
    .peek = protocore_conn_pool_peek,
    .consume = protocore_conn_pool_consume,
    .read = protocore_conn_pool_read,
    .active = protocore_conn_pool_active,
    .iface = protocore_conn_pool_iface,
    .listener_id = protocore_conn_pool_listener_id,
    .tls = protocore_conn_pool_tls,
    .owner = protocore_conn_pool_owner,
    .proto_of = protocore_conn_pool_proto_of,
    .pcb_of = protocore_conn_pool_pcb_of,
};

/**
 * @brief The PROTOCORE_CONN_POOL_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_conn_pool_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_TCP_PROTOCOL_H
