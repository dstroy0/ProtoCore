// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file evt.h
 * @brief What the stack callbacks post to a listener's queue: the event type and the record.
 *
 * This header is separate from common.h, because it is all that the layers above the transport need. A listener sizes
 * its queue storage on ::TcpEvt, the session layer switches on ::EvtType, and the presentation layer names EVT_CONNECT.
 * No layer above touches the fields of a connection entry. The file common.h carries those fields and their atomic
 * words, and the sketches do not need them.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TCP_EVT_H
#define PROTOCORE_TCP_EVT_H

#include "protocore_config.h" // the entry point: the widths, EMBED_ENUM_BYTE, static_assert

EMBED_BEGIN_DECLS

/**
 * @brief Lifecycle state of a connection pool entry.
 *
 * NOT the RFC 9293 sec 3.3.2 connection state machine. The stack under this layer owns that machine. Its states are
 * LISTEN, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2, CLOSE-WAIT, CLOSING, LAST-ACK and TIME-WAIT. These three name only
 * whether the pool entry is available. A test that maps CONN_* to RFC state names 1:1 tests the wrong thing.
 *
 * Transitions, as the code performs them:
 * - `CONN_FREE -> CONN_ACTIVE`     accept callback fires.
 * - `CONN_ACTIVE -> CONN_CLOSING`  the dwell that precedes a close begins.
 * - `CONN_CLOSING -> CONN_FREE`    the peer ACKed the outbound data (snd_queuelen == 0), the dwell
 *                                  timed out, or data arrived that the stack could no longer deliver.
 * - `CONN_ACTIVE -> CONN_FREE`     local close, or the worker took the end of the connection (remote FIN, stack error,
 *                                  hang-up, or the idle sweep).
 *
 * Every terminal edge detaches the control block before it gives the control block to the stack. From that point, the
 * FIN and its retransmission belong to the stack (RFC 9293 sec 3.6). The stack task posts no event for a detached
 * block.
 *
 * A connection ends one time: with EVT_DISCONNECT or EVT_ERROR. TcpConn::end holds that end, and no queue holds it. The
 * worker drains its queue, and then takes the end (ConnPool.ended, ConnPool.end). The entry goes free there. A local
 * close of a connection that did not end frees the entry at once.
 *
 * The events name a connection by its entry. Thus an entry that a new connection took while an event of the old one
 * waited would give that event to the new connection.
 *
 * This enum is here and not in common.h, because `server/signaling` reads the state of an entry. It reaches this layer
 * through protocore.h. The enum is one packed byte.
 */
EMBED_ENUM_BYTE(ConnState,
                CONN_FREE,   ///< The entry is available; it has no control block.
                CONN_ACTIVE, ///< Live connection; the control block is valid.
                CONN_CLOSING ///< Transmit-drain dwell: the entry stays until the peer ACKs the sent data. No FIN
                             ///< goes out yet. The FIN goes out when the entry becomes free.
);
EMBED_STATIC_ASSERT(EMBED_SIZEOF(ConnState) == 1,
                    "ConnState must stay one byte (EMBED_ENUM_BYTE); TcpConn and conn_pool[] size themselves on it");

/**
 * @brief Type of connection event posted to a listener's event queue.
 *
 * EVT_CONNECT and EVT_DATA go through the queue of the worker. EVT_DISCONNECT and EVT_ERROR are the two ends of a
 * connection, and TcpConn::end holds them. They are distinct, because RFC 9293 sec 3.6 MUST-12 requires that the layer
 * above knows how a connection closed. The connection closed normally, or the stack aborted it.
 */
EMBED_ENUM_BYTE(EvtType,
                EVT_CONNECT,    ///< New connection accepted.
                EVT_DATA,       ///< Data received; bytes are already in the ring buffer.
                EVT_DISCONNECT, ///< Remote peer closed the connection gracefully.
                EVT_ERROR       ///< The stack reported an error (the stack can free the control block first).
);
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(EvtType) == 1,
    "EvtType must stay one byte (EMBED_ENUM_BYTE); every listener's queue storage sizes itself on TcpEvt");

/**
 * @brief Event record posted from the stack callbacks to the session layer.
 *
 * Copied into the queue by value. Thus nothing in it points at an entry whose life ends before the queue drains the
 * record.
 */
typedef struct TcpEvt
{
    EvtType type;        ///< What happened.
    embed_u8 slot_id;    ///< The connection entry that the event concerns.
    embed_word data_len; ///< Bytes copied (EVT_DATA only); 0 for other types.
} TcpEvt;

// ---------------------------------------------------------------------------
// Observability (PROTOCORE_ENABLE_OBSERVABILITY) - connection event hook + counters
// ---------------------------------------------------------------------------
#if PROTOCORE_ENABLE_OBSERVABILITY

/** @brief Why a connection event fired (the reason for a transition or notice). */
EMBED_ENUM_BYTE(protocore_conn_reason,
                PROTOCORE_CONN_R_ACCEPT,       ///< New connection accepted (CONN_FREE -> CONN_ACTIVE).
                PROTOCORE_CONN_R_CLOSE_REMOTE, ///< Peer closed gracefully (FIN received).
                PROTOCORE_CONN_R_CLOSE_LOCAL,  ///< Application initiated the close.
                PROTOCORE_CONN_R_ERROR,        ///< The stack reported a fatal error on the connection.
                PROTOCORE_CONN_R_TIMEOUT,      ///< The idle-timeout sweep reaped the entry.
                PROTOCORE_CONN_R_ABORT,        ///< Forced abort (server stop / pool reset / data after close).
                PROTOCORE_CONN_R_DRAINED,      ///< A CONN_CLOSING entry drained, then closed.
                PROTOCORE_CONN_R_BACKPRESSURE, ///< RX segment refused (ring full); no state change.
                PROTOCORE_CONN_R_DEFER_DROP    ///< Event queue full; the event did not go in (no state change).
);
EMBED_STATIC_ASSERT(EMBED_SIZEOF(protocore_conn_reason) == 1,
                    "protocore_conn_reason must stay one byte (EMBED_ENUM_BYTE)");

/** @brief Snapshot of the transport's lifetime counters (plus a live gauge). */
typedef struct protocore_conn_counters
{
    embed_u32 accepts;        ///< Connections accepted.
    embed_u32 closes_remote;  ///< Closed by peer FIN.
    embed_u32 closes_local;   ///< Closed by the application.
    embed_u32 closes_error;   ///< Closed by a stack error.
    embed_u32 closes_timeout; ///< Reaped by the idle-timeout sweep.
    embed_u32 closes_abort;   ///< Force-aborted (stop / reset / data after close).
    embed_u32 backpressure;   ///< RX segments refused for lack of ring space.
    embed_u32 defer_drops;    ///< Deferred events dropped because the queue was full.
    embed_u32 closing_gauge;  ///< Entries in CONN_CLOSING now (live, not cumulative).
} protocore_conn_counters;

/**
 * @brief Callback fired on every connection state transition.
 *
 * Runs in whichever task drove the transition (the stack's callback context for accept / recv / error, a worker for
 * close / timeout). Thus keep it short, do not block in it, and do not call back into the server from it. For the
 * non-transition notices (backpressure, defer-drop), @p old_state == @p new_state.
 */
typedef void (*protocore_conn_event_cb)(embed_u8 slot, ConnState old_state, ConnState new_state,
                                        protocore_conn_reason reason);

// Internal notify points (protocol/protocol.c), reached via the macros below so the protocol
// engine and the server's accept path both record through one path.
void protocore_obs_transition(embed_u8 slot, ConnState olds, ConnState news, protocore_conn_reason reason);
void protocore_obs_notice(embed_u8 slot, ConnState st, protocore_conn_reason reason);
#define PROTOCORE_OBS_TRANSITION(slot, olds, news, reason) protocore_obs_transition((slot), (olds), (news), (reason))
#define PROTOCORE_OBS_NOTICE(slot, st, reason) protocore_obs_notice((slot), (st), (reason))

#else // !PROTOCORE_ENABLE_OBSERVABILITY

// Compile to nothing. The preprocessor drops the arguments unparsed, with the protocore_conn_reason names, which exist
// only when the feature is on.
#define PROTOCORE_OBS_TRANSITION(slot, olds, news, reason) ((void)0)
#define PROTOCORE_OBS_NOTICE(slot, st, reason) ((void)0)

#endif // PROTOCORE_ENABLE_OBSERVABILITY

EMBED_END_DECLS

#endif // PROTOCORE_TCP_EVT_H
