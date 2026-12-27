// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file signaling.h
 * @brief The application layer `signaling` module. It holds the bucket of the server state, and the only way to kill
 *        a connection that the application layer owns.
 *
 * The `signaling` of the control plane: what the server knows about itself, apart from the data that it moves.
 *
 * **This module owns no state, and it never collects any.** It originates nothing. The active function in the server
 * loop already knows each fact at the instant that it becomes true. Thus it deposits the fact here then, and only when
 * there is a fact to deposit. ::SignalingNs::know gives the bucket back. It does not compose, poll, or ask an owner for
 * a value.
 *
 * Both halves of that are important. A bucket that collects on read computes again what the loop already knows. It also
 * mixes reads of owners that move under it. A bucket that owns its fields is a second count beside the real one. It
 * drifts the first time that an owner changes without a signal to it.
 *
 * A deposit at the point of truth is neither. The code that has the fact writes it one time.
 *
 * It gives the state a single place to read it from. Without it, protocore_stats(), protocore_metrics(), and
 * protocore_diag() each walk a different set of owners, and assemble their own picture. Then the same question has
 * three answers, and a fourth reader writes a fourth.
 *
 * **Kill, for applications that do not talk transport.** An application at this layer has no transport dependency, and
 * must not get one only to hang up. A call to Tcp.conn->close() puts an L4 include in L7 code. Every such application
 * then knows about connection indexes and PCBs. This is the seam for that. The application owns the decision, and the
 * transport owns the close.
 *
 * It also lets a remote kill its own connection, and only its own. A remote request arrives on its own connection, and
 * never supplies a connection number. Thus it cannot name another. That is structural, and not a check. Thus there is
 * no permission test here, and no way to forge past one.
 *
 * A module that already speaks transport continues to call transport directly. This does not replace Tcp.conn->close().
 * With it, an application never needs that call.
 *
 * This is not the signal message of SSH. The RFC 4254 signal message delivers a POSIX signal to a remote process over a
 * channel. ssh_flow_control implements it. The two share only a word.
 *
 * Single-accessor, as the rest of the server is. Use it from the worker that owns the connection.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SIGNALING_H
#define PROTOCORE_SIGNALING_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief The server's state, as the loop deposited it.
 *
 * A struct, and not a set of getters. Thus a reader takes one consistent picture in one call. It does not mix reads
 * while the loop runs between them.
 */
typedef struct
{
    embed_u32 uptime_ms;      ///< Milliseconds since the server started.
    embed_u32 requests_total; ///< Responses sent.
    embed_u32 responses_2xx;
    embed_u32 responses_4xx;
    embed_u32 responses_5xx;

    // Bit masks, and not counts. The pools already hold the identity of each connection and each listener, and a count
    // discards it. `__builtin_popcount` recovers the count from the mask in one instruction. Nothing recovers the
    // identity from a count.
    //
    // The pools allocate with the same shape (ConnPool.alloc_free in tcp/protocol/protocol.c, the SFTP handle table).
    // Thus a reader that compares the bucket against the pool compares like with like.
    embed_u32 conns_active; ///< One bit per connection in use.
    embed_u32 listeners_up; ///< One bit per bound listener.
} protocore_signal_snapshot;

EMBED_STATIC_ASSERT(CONN_POOL_SLOTS <= 32,
                    "protocore_signal_snapshot::conns_active is one 32-bit word, one bit per slot");
EMBED_STATIC_ASSERT(MAX_LISTENERS <= 32,
                    "protocore_signal_snapshot::listeners_up is one 32-bit word, one bit per listener");

/** @brief What one deposit carries: a response's status, or the loop's own figures. */
typedef struct
{
    int code;               ///< the sent status, which selects the class count
    embed_u32 uptime_ms;    ///< the time since the server started
    embed_u32 conns_active; ///< one bit per connection in use
    embed_u32 listeners_up; ///< one bit per listener that is bound
} SignalPutArgs;

/**
 * @brief The `signaling` bucket of the server.
 *
 * A caller sets the members a call takes, invokes it through ::Signal, and reads the outcome off the
 * same handle. The bucket itself is internal.
 *
 * @var SignalVars::put
 *                                 what one deposit carries
 * @var SignalVars::slot
 *                                 the connection a kill names
 * @var SignalVars::out
 *                                 where a read copies the bucket
 * @var SignalingNs::know
 *                                 copy the bucket out; no collection, only the deposits of the loop
 * @var SignalingNs::reset
 *                                 empty the bucket
 * @var SignalingNs::put_response
 *                                 deposit a response, from the send path, as the status goes out
 * @var SignalingNs::put_tick
 *                                 deposit what the loop iteration already established
 * @var SignalingNs::kill
 *                                 end a connection, for an application that does not talk transport
 *
 * know copies, and does not give out a pointer. A reader formats several fields, and the loop deposits between its
 * reads. Thus a loan of the storage lets one report mix two server states.
 *
 * put_tick is one call, and not three, because these arrive together. On every iteration, the loop reads the clock for
 * the idle-timeout sweep, and walks the connections to service them. It also touches the listener pool all the time.
 * Every value is ready at the moment of the call. Thus the deposit costs only the stores.
 *
 * kill hangs the connection up. The socket closes at once, and the protocol of the connection hears of the end on a
 * later pass. Thus a handler can kill its own connection.
 *
 * kill has no liveness test and no result. The transport owns the lifetime of the connection, and its idle sweep reaps
 * a stale one in all cases. Thus a check here answers a question that the transport already answered. The answer can be
 * stale before the caller reads it.
 */
typedef struct
{
    SignalPutArgs put;
    embed_u8 slot;
    protocore_signal_snapshot *out;
} SignalVars;

/** @brief The operands and the outcome. */
extern SignalVars SignalV;

/** @brief The entries. */
typedef struct
{
    void (*const know)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
    void (*const put_response)(embed_u8 *work);
    void (*const put_tick)(embed_u8 *work);
    void (*const kill)(const embed_u8 *work);
} SignalingNs;

// What the table binds, defined one time in the .c, with one parameter each. All other data of an entry is an operand
// in SignalV, or a region of the borrow at a fixed offset.
void protocore_signal_know(embed_u8 *work);
void protocore_signal_reset(embed_u8 *work);
void protocore_signal_put_response(embed_u8 *work);
void protocore_signal_put_tick(embed_u8 *work);
void protocore_signal_kill(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Signal.know(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SignalingNs Signal __attribute__((unused)) = {
    .know = protocore_signal_know,
    .reset = protocore_signal_reset,
    .put_response = protocore_signal_put_response,
    .put_tick = protocore_signal_put_tick,
    .kill = protocore_signal_kill,
};

/**
 * @brief The PROTOCORE_SIGNALING_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_signaling_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_SIGNALING_H
