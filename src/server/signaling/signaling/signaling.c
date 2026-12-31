// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file signaling.c
 * @brief The bucket: the loop puts its facts in, a reader gets one copy, and kill hangs a connection up.
 *
 * Every function is a store, a copy, or one call of the transport. This module makes no fact of its own. The loop
 * establishes each fact and deposits it. See signaling.h.
 */

#include "server/signaling/signaling/signaling.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the entry of the connection
#include "network_drivers/transport/tcp/tcp.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

/**
 * @brief The bucket's compile-time storage: the one snapshot every deposit lands in.
 */
struct SignalingStorage
{
    protocore_signal_snapshot state;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SIGNALING_OFF_CTX 0u
EMBED_STATIC_ASSERT(SIGNALING_OFF_CTX + EMBED_SIZEOF(struct SignalingStorage) <= PROTOCORE_SIGNALING_BORROW,
                    "PROTOCORE_SIGNALING_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SIGNALING_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SignalingStorage *)(const void *)((w) + SIGNALING_OFF_CTX),                    \
        default: (struct SignalingStorage *)(void *)((w) + SIGNALING_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SIGNALING_BORROW persistent bytes
} SignalOwnCtx;
static SignalOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(signaling_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SIGNALING_BORROW));
LocusCarcerum(signaling_span_site, MMGR_MINIMUM_SECURITY(signaling_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_signaling_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&signaling_span_site.signaling_span_cells,
                                                                PROTOCORE_SIGNALING_BORROW);
    }
    return s_own.borrow;
}

void protocore_signal_put_response(embed_u8 *work)
{
    const int code = SignalV.put.code;

    SIGNALING_CTX(work)->state.requests_total++;
    if (code >= 200 && code < 300)
    {
        SIGNALING_CTX(work)->state.responses_2xx++;
    }
    else if (code >= 400 && code < 500)
    {
        SIGNALING_CTX(work)->state.responses_4xx++;
    }
    else if (code >= 500 && code < 600)
    {
        SIGNALING_CTX(work)->state.responses_5xx++;
    }
}

void protocore_signal_put_tick(embed_u8 *work)
{
    SIGNALING_CTX(work)->state.uptime_ms = SignalV.put.uptime_ms;
    SIGNALING_CTX(work)->state.conns_active = SignalV.put.conns_active;
    SIGNALING_CTX(work)->state.listeners_up = SignalV.put.listeners_up;
}

void protocore_signal_know(embed_u8 *work)
{
    if (SignalV.out == EMBED_NULL)
    {
        return;
    }
    // The reader gets a copy, and no pointer into the bucket. It formats several fields, and the loop deposits between
    // its reads. Thus a loan of the storage lets one report mix two server states.
    *SignalV.out = SIGNALING_CTX(work)->state;
}

void protocore_signal_reset(embed_u8 *work)
{
    // The tallies are per-run: a server that started over answered no requests. Zero is the
    // bucket's initial state. Thus the reset is the same store the static initialization performs.
    static const struct SignalingStorage blank = {0};
    *SIGNALING_CTX(work) = blank;
}

void protocore_signal_kill(const embed_u8 *work)
{
    (void)work;
    // The call has no liveness test and no result. The transport owns the lifetime of the entry, and its idle sweep
    // ends a stale one. Thus a check here answers a question that the transport already answered. The protocol of the
    // connection holds state of its own, as the keys of an SSH session. Thus it must hear of the end. The event also
    // permits a call from the handler of the connection itself.
    ConnPoolV.slot = SignalV.slot;
    ConnPool.hang_up(protocore_conn_pool_span());
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SignalVars SignalV;
