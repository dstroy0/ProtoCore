// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sockpool.h
 * @brief Dynamic socket reuse: an LRU pool of connection entries (PROTOCORE_ENABLE_SOCKPOOL).
 *
 * A device serves a bounded number of concurrent connections. When the pool saturates, the right move is not to drop
 * the new connection. The right move is to *reuse* the least recently active entry, which is most likely a dead or idle
 * keep-alive. The pool gives it to the new peer, and returns the evicted id. Thus the transport can close it cleanly.
 * This is the transport-pool half that `services/netadapt` leaves open.
 *
 * This is that pure policy: a fixed table of connection entries, each an id + last-used tick. Its calls are acquire (a
 * free entry, else an LRU reuse), touch (mark active), release, and find. The app owns the real sockets. This file owns
 * *which* entry a connection lives in, and which to reclaim under pressure. No heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_SOCKPOOL_H
#define PROTOCORE_SOCKPOOL_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SOCKPOOL

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief One connection entry. */
typedef struct
{
    embed_bool in_use;
    embed_u32 id;        ///< application connection id (e.g. a socket fd / handle).
    embed_u32 last_used; ///< tick of the last acquire/touch (for LRU).
} SockSlot;

/** @brief A fixed pool of connection entries (the caller owns the storage). */
typedef struct
{
    SockSlot *slots;
    embed_word n;
} SockPool;

/** @brief Acquire outcome (the sole return of protocore_sockpool_acquire). */
EMBED_ENUM_BYTE(SockAcq,
                SOCK_ACQ_FREE = 0,     ///< the call used a free entry.
                SOCK_ACQ_RECYCLED = 1, ///< the pool was full; the call reused the LRU entry (refer to evicted_id).
                SOCK_ACQ_FAIL = 2      ///< the pool has zero entries / bad args.
);

/** @brief What init takes: p, `slots`, n. */
typedef struct
{
    SockPool *p;
    SockSlot *slots;
    embed_word n;
} SockpoolInitArgs;

/** @brief What acquire takes: p, id, now, idx, evicted_id. */
typedef struct
{
    SockPool *p;
    embed_u32 id;
    embed_u32 now;
    embed_word *idx; ///< (may be null) receives the chosen entry index
    embed_u32 *evicted_id;
} SockpoolAcquireArgs;

/** @brief What touch takes: p, idx, now. */
typedef struct
{
    SockPool *p;
    embed_word idx;
    embed_u32 now;
} SockpoolTouchArgs;

/** @brief What release takes: p, idx. */
typedef struct
{
    SockPool *p;
    embed_word idx;
} SockpoolReleaseArgs;

/** @brief What find takes: p, id, idx. */
typedef struct
{
    const SockPool *p;
    embed_u32 id;
    embed_word *idx;
} SockpoolFindArgs;

/** @brief What in_use takes: p. */
typedef struct
{
    const SockPool *p;
} SockpoolInUseArgs;

/**
 * @brief Dynamic socket reuse: an LRU pool of connection entries (PROTOCORE_ENABLE_SOCKPOOL). A device serves a bounded
 * ...
 *
 * A caller sets the members a call takes, and invokes it through ::Sockpool with the bytes it runs out of. It reads the
 * outcome off the same handle.
 *
 * ```c
 *   Sockpool.init_args.p = ...;
 *   Sockpool.init_args.slots = ...;
 *   Sockpool.init_args.n = ...;
 *   Sockpool.init(work);
 * ```
 *
 * @var SockpoolVars::init_args
 *                               what init takes: p, `slots`, n
 * @var SockpoolVars::acquire_args
 *                                  what acquire takes: p, id, now, idx, evicted_id
 * @var SockpoolVars::touch_args
 *                                what touch takes: p, idx, now
 * @var SockpoolVars::release_args
 *                                  what release takes: p, idx
 * @var SockpoolVars::find_args
 *                               what find takes: p, id, idx
 * @var SockpoolVars::in_use_args
 *                                 what in_use takes: p
 * @var SockpoolVars::ok
 *                        a call's true/false outcome
 * @var SockpoolVars::acq
 *                         SOCK_ACQ_FREE / SOCK_ACQ_RECYCLED / SOCK_ACQ_FAIL
 * @var SockpoolVars::n
 *                       the count a call reports
 * @var SockpoolNs::init
 *                        initialize a pool over caller storage; all entries start free
 * @var SockpoolNs::acquire
 *                           acquire an entry for connection id at tick now. Uses a free entry if ...
 * @var SockpoolNs::touch
 *                         mark entry idx active at tick now (refreshes its LRU position)
 * @var SockpoolNs::release
 *                           free entry idx. true if it was a valid, in-use entry
 * @var SockpoolNs::find
 *                        find the entry for connection id. idx (may be null) gets the ...
 * @var SockpoolNs::in_use
 *                          count of in-use entries
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    SockpoolInitArgs init_args;
    SockpoolAcquireArgs acquire_args;
    SockpoolTouchArgs touch_args;
    SockpoolReleaseArgs release_args;
    SockpoolFindArgs find_args;
    SockpoolInUseArgs in_use_args;
    embed_bool ok;
    SockAcq acq;
    embed_word n;
} SockpoolVars;

/** @brief The operands and the outcome. */
extern SockpoolVars SockpoolV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
    void (*const acquire)(const embed_u8 *work);
    void (*const touch)(const embed_u8 *work);
    void (*const release)(const embed_u8 *work);
    void (*const find)(const embed_u8 *work);
    void (*const in_use)(const embed_u8 *work);
} SockpoolNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SockpoolV, or a region of the borrow at a fixed offset.
void protocore_sockpool_init(const embed_u8 *work);
void protocore_sockpool_acquire(const embed_u8 *work);
void protocore_sockpool_touch(const embed_u8 *work);
void protocore_sockpool_release(const embed_u8 *work);
void protocore_sockpool_find(const embed_u8 *work);
void protocore_sockpool_in_use(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Sockpool.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SockpoolNs Sockpool __attribute__((unused)) = {
    .init = protocore_sockpool_init,
    .acquire = protocore_sockpool_acquire,
    .touch = protocore_sockpool_touch,
    .release = protocore_sockpool_release,
    .find = protocore_sockpool_find,
    .in_use = protocore_sockpool_in_use,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SOCKPOOL

#endif // PROTOCORE_SOCKPOOL_H
