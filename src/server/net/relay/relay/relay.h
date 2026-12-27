// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file relay.h
 * @brief TCP port forwarding / DNAT (PROTOCORE_ENABLE_RELAY): a bidirectional byte pump.
 *
 * Publishes an internal `host:port` through the server. The pump forwards an inbound (accepted) connection to an
 * origin, which is an outbound connection to the internal service. Bytes move in both directions. The engine is pure,
 * and touches the two sockets only through send/recv seams. Thus it is host-testable, and uses `protocore_client` on
 * the device.
 *
 * The app drives it. On each poll tick, or when a socket is readable or writable, it calls protocore_relay_step(). When
 * the pump reports DONE, the app closes both sockets.
 *
 * Correctness details:
 *  - **Backpressure**: a `send` seam may accept fewer bytes than offered. A per-direction buffer
 *    keeps the bytes that the seam did not accept. The next step tries them again, before it reads
 *    more.
 *  - **Independent half-close**: each direction finishes when its source signals EOF and its buffer
 *    drains. When a direction finishes, the pump calls the optional `shutdown` seam of the other
 *    peer once. That call carries the half-close forward, and the origin sees the client's FIN. The
 *    pump reports DONE only when both directions finished.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_RELAY_H
#define PROTOCORE_RELAY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_RELAY

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief protocore_relay_step() outcome. */
EMBED_ENUM_BYTE(protocore_relay_status,
                PROTOCORE_RELAY_ERROR = -1,  ///< a send/recv seam reported an error; the caller should close both sides
                PROTOCORE_RELAY_RUNNING = 0, ///< the pump still runs (step again)
                PROTOCORE_RELAY_DONE = 1,    ///< both directions finished (EOF + drained); the caller closes both sides
);

/**
 * @brief Read up to @p cap bytes from the peer into @p buf.
 * @return bytes read (> 0), 0 if none are available now, or < 0 once the peer closed its send
 *         side (EOF) or errored.
 */
typedef int (*protocore_relay_recv_fn)(void *ctx, embed_u8 *buf, embed_word cap);

/**
 * @brief Write up to @p len bytes to the peer.
 * @return bytes accepted (> 0, may be < @p len under backpressure), 0 if the seam can accept none now, or < 0 on error.
 */
typedef int (*protocore_relay_send_fn)(void *ctx, const embed_u8 *buf, embed_word len);

/** @brief Optional: signal the peer that no more data comes (a write-side half-close). */
typedef void (*protocore_relay_shutdown_fn)(void *ctx);

/** @brief One end of the pump (a socket, behind seams). @p shutdown may be null. */
typedef struct
{
    protocore_relay_recv_fn recv;
    protocore_relay_send_fn send;
    protocore_relay_shutdown_fn shutdown;
    void *ctx;
} protocore_relay_end;

/** @brief The pump between two ends. Owns the per-direction carry buffers; zero heap. */
typedef struct
{
    protocore_relay_end a;
    protocore_relay_end b;
    embed_u8 buf_a2b[PROTOCORE_RELAY_BUF];
    embed_u8 buf_b2a[PROTOCORE_RELAY_BUF];
    embed_u16 a2b_len; ///< bytes read from a pending send to b
    embed_u16 a2b_off; ///< how many of those already sent
    embed_u16 b2a_len;
    embed_u16 b2a_off;
    embed_bool a_eof;       ///< the recv side of a saw EOF
    embed_bool b_eof;       ///< the recv side of b saw EOF
    embed_bool a2b_done;    ///< the a->b direction finished (EOF + drained)
    embed_bool b2a_done;    ///< the b->a direction finished (EOF + drained)
    embed_bool a_shut_sent; ///< the pump called the shutdown seam of a
    embed_bool b_shut_sent; ///< the pump called the shutdown seam of b
    embed_u32 bytes_a2b;    ///< bytes forwarded a->b (observability)
    embed_u32 bytes_b2a;    ///< bytes forwarded b->a (observability)
} protocore_relay;

/** @brief What init takes: r, client, origin. */
typedef struct
{
    protocore_relay *r;
    const protocore_relay_end *client;
    const protocore_relay_end *origin;
} RelayInitArgs;

/** @brief What step takes: r. */
typedef struct
{
    protocore_relay *r;
} RelayStepArgs;

/** @brief What note_eof takes: r, origin. */
typedef struct
{
    protocore_relay *r;
    embed_bool origin; ///< false for the client (inbound) side, true for the origin (outbound) side
} RelayNoteEofArgs;

/**
 * @brief TCP port forwarding / DNAT (PROTOCORE_ENABLE_RELAY): a bidirectional byte pump. Publishes an internal
 * ...
 *
 * A caller sets the members a call takes, and invokes it through @ref Relay with the bytes it runs out of. It reads the
 * outcome off the same handle.
 *
 * ```c
 *   Relay.init_args.r = ...;
 *   Relay.init_args.client = ...;
 *   Relay.init_args.origin = ...;
 *   Relay.init(work);
 * ```
 *
 * @var RelayVars::init_args
 *                            what init takes: r, client, origin
 * @var RelayVars::step_args
 *                            what step takes: r
 * @var RelayVars::note_eof_args
 *                                what note_eof takes: r, origin
 * @var RelayVars::ok
 *                     a call's true/false outcome
 * @var RelayVars::status
 *                         a ::protocore_relay_status. Call repeatedly (per poll tick) until ...
 * @var RelayNs::init
 *                     initialize a pump between client (the inbound connection) and ...
 * @var RelayNs::step
 *                     do one pass that does not block: flush any pending bytes and read more, in ...
 * @var RelayNs::note_eof
 *                         signal that a peer's send side closed, when the transport ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    RelayInitArgs init_args;
    RelayStepArgs step_args;
    RelayNoteEofArgs note_eof_args;
    embed_bool ok;
    protocore_relay_status status;
} RelayVars;

/** @brief The operands and the outcome. */
extern RelayVars RelayV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
    void (*const step)(const embed_u8 *work);
    void (*const note_eof)(const embed_u8 *work);
} RelayNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in RelayV, or a region of the borrow at a fixed offset.
void protocore_relay_init(const embed_u8 *work);
void protocore_relay_step(const embed_u8 *work);
void protocore_relay_note_eof(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Relay.init(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const RelayNs Relay __attribute__((unused)) = {
    .init = protocore_relay_init,
    .step = protocore_relay_step,
    .note_eof = protocore_relay_note_eof,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RELAY

#endif // PROTOCORE_RELAY_H
