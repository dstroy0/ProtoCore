// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file signaling.c
 * @brief The bucket: deposits in from the loop, one copy out to a reader, and the kill forward.
 *
 * Every function is a store, a copy, or a forward. Signaling originates nothing - the loop
 * establishes each fact and deposits it. See signaling.h.
 */

#include "server/signaling/signaling/signaling.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the slot a close names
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
static_assert(SIGNALING_OFF_CTX + sizeof(struct SignalingStorage) <= PROTOCORE_SIGNALING_BORROW,
              "PROTOCORE_SIGNALING_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SIGNALING_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct SignalingStorage *)(const void *)((w) + SIGNALING_OFF_CTX),                     \
        default: (struct SignalingStorage *)(void *)((w) + SIGNALING_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SIGNALING_BORROW persistent bytes
} SignalOwnCtx;
static SignalOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(signaling_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SIGNALING_BORROW));
LocusCarcerum(signaling_span_site, MMGR_MINIMUM_SECURITY(signaling_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_signaling_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&signaling_span_site.signaling_span_cells,
                                                             PROTOCORE_SIGNALING_BORROW);
    }
    return s_own.span;
}

void protocore_signal_put_response(uint8_t *work)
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

void protocore_signal_put_tick(uint8_t *work)
{
    SIGNALING_CTX(work)->state.uptime_ms = SignalV.put.uptime_ms;
    SIGNALING_CTX(work)->state.conns_active = SignalV.put.conns_active;
    SIGNALING_CTX(work)->state.listeners_up = SignalV.put.listeners_up;
}

void protocore_signal_know(uint8_t *work)
{
    if (SignalV.out == NULL)
    {
        return;
    }
    // A copy, not a pointer into the bucket. A reader formats several fields and the loop deposits
    // between its reads. Thus handing out the storage would let one report mix two server states.
    *SignalV.out = SIGNALING_CTX(work)->state;
}

void protocore_signal_reset(uint8_t *work)
{
    // The tallies are per-run: a server that started over answered no requests. Zero is the
    // bucket's initial state. Thus the reset is the same store the static initialization performs.
    static const struct SignalingStorage blank = {0};
    *SIGNALING_CTX(work) = blank;
}

void protocore_signal_kill(const uint8_t *work)
{
    (void)work;
    // A plain forward: no liveness test, no result. Transport owns the slot's lifetime and its idle
    // sweep reaps a stale one regardless. Thus a check here would answer a question transport has
    // already answered, and the answer could be stale before the caller read it.
    ConnPoolV.slot = SignalV.slot;
    ConnPool.close(protocore_conn_pool_span());
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SignalVars SignalV;
