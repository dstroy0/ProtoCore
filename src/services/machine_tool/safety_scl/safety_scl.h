// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file safety_scl.h
 * @brief IEC 61784-3 black-channel Safety Communication Layer - the shared primitives
 *        (PROTOCORE_ENABLE_SAFETY_SCL).
 *
 * The functional-safety profiles all work the same way: PROFIsafe / IEC 61784-3-3, CIP Safety / -3-2, FSoE / -3-12,
 * IO-Link Safety. They treat the fieldbus below them as an untrusted "black channel", and put their own end-to-end
 * checks on top. Thus the transport can corrupt, lose, duplicate, delay or reorder frames, and the safety function
 * still works. Three mechanisms do that work, and every profile has them:
 *
 *   1. a **CRC signature** over the safety payload, with a size that makes the residual error
 *      rate meet SIL 3;
 *   2. a **consecutive counter**, which turns lost, repeated, inserted and reordered frames into
 *      a mismatch that the layer detects;
 *   3. a **receive watchdog**. Thus a silent channel is itself a fault, and not an old value that
 *      looks correct.
 *
 * This module gives (2) and (3), plus the fail-safe state machine that combines all three. Thus the codec of each
 * profile composes them, and does not implement them again.
 *
 * **This module does not compute the CRC.** Every profile defines its own polynomial, width and
 * seed. It also defines the order in which the payload, the counter and the connection identifier
 * go into the CRC. Those constants are in paid standards. A guess here looks correct, but does not
 * detect the corruptions that it exists to catch, and gives no report. For a safety layer, that is
 * the worst possible result.
 *
 * Thus the caller computes the CRC of its profile, and passes the verdict in as @p signature_ok.
 * This module owns the *consequence* of that verdict, which really is the same for each profile.
 *
 * **Fail-safe latches.** When a check fails, the connection enters @ref SCL_STATE_FAILSAFE, and
 * stays there until an explicit @ref protocore_scl_reset. A safety layer must never recover by
 * itself with no report. A recovery by itself lets an intermittent fault look like a working
 * connection. A SIL level exists to exclude exactly that failure. The operator or the application
 * decides on the restart of the connection.
 *
 * Pure, with an explicit @p now (the `services/hotswap` pattern - it decides, the binding acts). Thus
 * the whole machine is host-testable against a synthetic clock. Every elapsed-time test is an
 * unsigned difference. Thus it is wrap-safe across a `millis()` rollover. No heap, no stdlib.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SAFETY_SCL_H
#define PROTOCORE_SAFETY_SCL_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SAFETY_SCL

EMBED_BEGIN_DECLS

/** @brief Where a safety connection stands. */
EMBED_ENUM_BYTE(SclState,
                SCL_STATE_INIT = 0,     ///< initialized, no valid frame accepted yet.
                SCL_STATE_RUNNING = 1,  ///< at least one frame accepted and no fault since.
                SCL_STATE_FAILSAFE = 2, ///< a check failed; latched until protocore_scl_reset().
);

/** @brief Why a connection went fail-safe. */
EMBED_ENUM_BYTE(SclFault,
                SCL_FAULT_PROTOCORE_NONE = 0, ///< no fault.
                SCL_FAULT_SIGNATURE = 1,      ///< the caller's CRC check rejected the frame (corruption).
                SCL_FAULT_COUNTER = 2,        ///< the consecutive counter was not the expected next value.
                SCL_FAULT_TIMEOUT = 3,        ///< no valid frame arrived within the watchdog.
);

/**
 * @brief One safety connection's receive state.
 *
 * @ref counter_mod is the wrap modulus of the consecutive counter. Profiles use narrow counters, and an 8-bit
 * consecutive number is common. Thus the expected value must wrap as the value of the sender does, or the two go out of
 * step after the first wrap. 0 means the full 32-bit range.
 */
typedef struct
{
    SclState state;        ///< current state.
    SclFault fault;        ///< why it went fail-safe (PROTOCORE_NONE unless FAILSAFE).
    embed_u32 expected;    ///< consecutive counter value that the next frame must carry.
    embed_u32 counter_mod; ///< counter wrap modulus (0 = full 32-bit range).
    embed_u32 watchdog_ms; ///< maximum gap between accepted frames (0 disables the watchdog).
    embed_u32 last_ok_ms;  ///< when the layer accepted the last frame.
    embed_u32 accepted;    ///< frames accepted since init.
    embed_u32 rejected;    ///< frames rejected since init.
} SclConn;

/**
 * @brief Initialize a connection to @ref SCL_STATE_INIT at @p now.
 *
 * @param c             the state of the safety connection.
 * @param first_counter the consecutive counter value that the first frame must carry.
 * @param counter_mod   counter wrap modulus; 0 for the full 32-bit range.
 * @param watchdog_ms   maximum gap between accepted frames; 0 disables the watchdog.
 * @param now           the current time, in milliseconds.
 */
void protocore_scl_init(SclConn *c, embed_u32 first_counter, embed_u32 counter_mod, embed_u32 watchdog_ms,
                        embed_u32 now);

/**
 * @brief Offer one received frame to the connection.
 *
 * @param c            the state of the safety connection.
 * @param signature_ok the profile's CRC verdict for this frame - see the file comment on why this
 *                     module does not compute it.
 * @param counter      the consecutive counter that the frame carries.
 * @param now          the current time, in milliseconds.
 *
 * The layer accepts a frame only when the signature is good AND the counter equals the expected next value. Every fault
 * of the black channel shows here. A lost frame or an inserted one makes the counter run ahead. A duplicate makes it
 * repeat, and a reordered pair makes it go backwards. All of them are "not the expected value". Thus one comparison is
 * sufficient.
 *
 * Each failure latches @ref SCL_STATE_FAILSAFE.
 *
 * The layer refuses a frame for a connection that is already fail-safe, and does not change the recorded fault. The
 * first fault is the important one for a diagnosis.
 *
 * @return true if the layer accepted the frame (the caller can use its safety payload).
 */
embed_bool protocore_scl_on_frame(SclConn *c, embed_bool signature_ok, embed_u32 counter, embed_u32 now);

/**
 * @brief Check the receive watchdog at @p now. Call it every cycle, also on cycles with no frame, because it detects a
 *        silent channel.
 *
 * The watchdog runs only when a connection is @ref SCL_STATE_RUNNING "SCL_STATE_RUNNING". A connection that did not yet
 * get its first frame has no timeout yet. It is still in its start.
 *
 * @return true if the connection is still usable (not fail-safe).
 */
embed_bool protocore_scl_poll(SclConn *c, embed_u32 now);

/**
 * @brief Re-establish a fail-safe connection, and arm it for @p first_counter at @p now.
 *
 * This call is explicit, and the file comment tells why the layer never recovers by itself. The counters stay. Thus the
 * accepted/rejected counts cover the whole session.
 */
void protocore_scl_reset(SclConn *c, embed_u32 first_counter, embed_u32 now);

/** @brief True while the connection is usable (not fail-safe). */
embed_bool protocore_scl_ok(const SclConn *c);

/** @brief The connection's state. */
SclState protocore_scl_state(const SclConn *c);

/** @brief Why the connection went fail-safe (@ref SCL_FAULT_PROTOCORE_NONE unless it did). */
SclFault protocore_scl_fault(const SclConn *c);

/**
 * @brief Advance the consecutive counter of a *sender*, with the same wrap modulus.
 *
 * This exists so that a sender and its peer receiver cannot disagree about the wrap. That disagreement is the most
 * usual cause of a consecutive number, written by hand, that goes out of step after its first wrap.
 *
 * @return the next counter value to put on the wire.
 */
embed_u32 protocore_scl_next_counter(embed_u32 counter, embed_u32 counter_mod);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SAFETY_SCL

#endif // PROTOCORE_SAFETY_SCL_H
