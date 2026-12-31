// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mdns_adaptive.c
 * @brief Adaptive mDNS beacon scheduling (see mdns_adaptive.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MDNS_ADAPTIVE

#include "network_drivers/application/mdns_adaptive/mdns_adaptive.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "shared/pcap/pcap.h"

#include "network_drivers/application/mdns_service/mdns_service.h" // protocore_mdns_txt
#include "network_drivers/datalink/promisc/promisc.h"              // protocore_promisc_*
#include "network_drivers/physical/physical/physical.h"            // Physical.wifi_channel
#include "server/clock/clock.h"                                    // protocore_millis
EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.
void protocore_mdns_adaptive_beacon_adapt(const embed_u8 *work);
void protocore_mdns_adaptive_beacon_due(const embed_u8 *work);
void protocore_mdns_adaptive_beacon_init(const embed_u8 *work);
void protocore_mdns_adaptive_contention_init(const embed_u8 *work);
void protocore_mdns_adaptive_contention_sample(const embed_u8 *work);
void protocore_mdns_adaptive_refresh_interval(const embed_u8 *work);

void protocore_mdns_adaptive_refresh_interval(const embed_u8 *work)
{
    (void)work;
    embed_u32 ttl_s = MdnsAdaptiveV.refresh_interval_args.ttl_s;

    // Half the TTL, in ms; guard the *1000 against overflow.
    embed_u64 half_ms = (embed_u64)ttl_s * 1000 / 2;
    MdnsAdaptiveV.ms = 0xFFFFFFFFu; // a half TTL past 32 bits saturates
    if (half_ms <= 0xFFFFFFFFu)
    {
        MdnsAdaptiveV.ms = (embed_u32)half_ms; // Explicit cast narrows half_ms, which the test above holds in 32 bits
    }
}

void protocore_mdns_adaptive_beacon_init(const embed_u8 *work)
{
    (void)work;
    MdnsBeacon *b = MdnsAdaptiveV.beacon_init_args.b;
    embed_u32 base_ms = MdnsAdaptiveV.beacon_init_args.base_ms;
    embed_u32 max_ms = MdnsAdaptiveV.beacon_init_args.max_ms;
    embed_u16 hi_thresh = MdnsAdaptiveV.beacon_init_args.hi_thresh;

    if (!b)
    {
        return;
    }
    b->base_ms = base_ms;
    b->max_ms = max_ms;
    if (max_ms < base_ms)
    {
        b->max_ms = base_ms; // the ceiling is never below the floor
    }
    b->cur_ms = base_ms;
    b->hi_thresh = 1u; // a threshold of zero takes 1
    if (hi_thresh != 0u)
    {
        b->hi_thresh = hi_thresh;
    }
}

void protocore_mdns_adaptive_beacon_adapt(const embed_u8 *work)
{
    (void)work;
    MdnsBeacon *b = MdnsAdaptiveV.beacon_adapt_args.b;
    embed_u16 contention = MdnsAdaptiveV.beacon_adapt_args.contention;

    if (!b)
    {
        MdnsAdaptiveV.ms = 0;
        return;
    }
    if (contention >= b->hi_thresh)
    {
        embed_u32 up = b->cur_ms << 1;
        if (up < b->cur_ms || up > b->max_ms) // overflow or past ceiling
        {
            up = b->max_ms;
        }
        b->cur_ms = up;
    }
    else if (contention == 0)
    {
        embed_u32 down = b->cur_ms >> 1;
        if (down < b->base_ms)
        {
            down = b->base_ms;
        }
        b->cur_ms = down;
    }
    MdnsAdaptiveV.ms = b->cur_ms;
}

void protocore_mdns_adaptive_beacon_due(const embed_u8 *work)
{
    (void)work;
    const MdnsBeacon *b = MdnsAdaptiveV.beacon_due_args.b;
    embed_u32 last_ms = MdnsAdaptiveV.beacon_due_args.last_ms;
    embed_u32 now_ms = MdnsAdaptiveV.beacon_due_args.now_ms;

    if (!b)
    {
        MdnsAdaptiveV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 elapsed = now_ms - last_ms; // wrap-safe modular subtraction
    MdnsAdaptiveV.ok = elapsed >= b->cur_ms;
}

void protocore_mdns_adaptive_beacon_presleep_due(const embed_u8 *work)
{
    (void)work;
    const MdnsBeacon *b = MdnsAdaptiveV.beacon_presleep_due_args.b;
    embed_u32 last_ms = MdnsAdaptiveV.beacon_presleep_due_args.last_ms;
    embed_u32 now_ms = MdnsAdaptiveV.beacon_presleep_due_args.now_ms;
    embed_u32 sleep_ms = MdnsAdaptiveV.beacon_presleep_due_args.sleep_ms;

    if (!b)
    {
        MdnsAdaptiveV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 elapsed = now_ms - last_ms;
    // Would the record lapse during the sleep? Compute in 64-bit so elapsed + sleep_ms cannot wrap.
    embed_u64 after = (embed_u64)elapsed + sleep_ms;
    MdnsAdaptiveV.ok = after >= b->cur_ms;
}

// ---------------------------------------------------------------------------
// Contention sampling
// ---------------------------------------------------------------------------

void protocore_mdns_adaptive_contention_init(const embed_u8 *work)
{
    (void)work;
    MdnsContentionWindow *w = MdnsAdaptiveV.contention_init_args.w;
    embed_u32 window_ms = MdnsAdaptiveV.contention_init_args.window_ms;
    embed_u32 frames_now = MdnsAdaptiveV.contention_init_args.frames_now;
    embed_u32 now_ms = MdnsAdaptiveV.contention_init_args.now_ms;

    if (!w)
    {
        return;
    }
    w->last_count = frames_now;
    w->last_ms = now_ms;
    w->window_ms = 1000u; // a window of zero takes the 1000 ms default
    if (window_ms != 0u)
    {
        w->window_ms = window_ms;
    }
}

void protocore_mdns_adaptive_contention_sample(const embed_u8 *work)
{
    (void)work;
    MdnsContentionWindow *w = MdnsAdaptiveV.contention_sample_args.w;
    embed_u32 frames_now = MdnsAdaptiveV.contention_sample_args.frames_now;
    embed_u32 now_ms = MdnsAdaptiveV.contention_sample_args.now_ms;
    embed_u16 *out = MdnsAdaptiveV.contention_sample_args.out;

    if (!w || !out)
    {
        MdnsAdaptiveV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 elapsed = now_ms - w->last_ms; // wrap-safe modular subtraction
    if (elapsed < w->window_ms)
    {
        MdnsAdaptiveV.ok = EMBED_FALSE;
        return;
    }
    // Modular difference. Thus a frame counter that wraps still gives the true count, if fewer than 2^32
    // frames pass in one window. No radio sends that many frames in a second.
    embed_u32 delta = frames_now - w->last_count;
    *out = 0xFFFFu; // a count past 16 bits saturates
    if (delta <= 0xFFFFu)
    {
        *out = (embed_u16)delta; // Explicit cast narrows delta, which the test above holds in 16 bits
    }
    w->last_count = frames_now;
    w->last_ms = now_ms;
    MdnsAdaptiveV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Device binding
// ---------------------------------------------------------------------------

/** @brief Owned state for the live adaptive announcer. */
typedef struct
{
    MdnsAdaptiveCfg cfg;
    MdnsBeacon beacon;
    MdnsContentionWindow window;
    volatile embed_u32 frames; ///< running frame total, bumped in the capture callback.
    embed_u32 last_announce_ms;
    embed_u16 last_contention;
    embed_u32 announces;
    embed_u8 channel; ///< the channel capture is currently pinned to.
    embed_bool running;
} MdnsAdaptiveCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MDNS_ADAPTIVE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    MDNS_ADAPTIVE_OFF_CTX + EMBED_SIZEOF(MdnsAdaptiveCtx) <= PROTOCORE_MDNS_ADAPTIVE_BORROW,
    "PROTOCORE_MDNS_ADAPTIVE_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    MDNS_ADAPTIVE_OFF_CTX % EMBED_ALIGNOF(MdnsAdaptiveCtx) == 0,
    "MDNS_ADAPTIVE_OFF_CTX is not a multiple of alignof(MdnsAdaptiveCtx) - MDNS_ADAPTIVE_CTX() would return "
    "a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define MDNS_ADAPTIVE_CTX(w)                                                                                           \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const MdnsAdaptiveCtx *)(const void *)((w) + MDNS_ADAPTIVE_OFF_CTX),                        \
        default: (MdnsAdaptiveCtx *)(void *)((w) + MDNS_ADAPTIVE_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_MDNS_ADAPTIVE_BORROW persistent bytes
} MdnsAdaptiveOwnCtx;
static MdnsAdaptiveOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mdns_adaptive_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_ADAPTIVE_BORROW));
LocusCarcerum(mdns_adaptive_span_site, MMGR_MINIMUM_SECURITY(mdns_adaptive_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_mdns_adaptive_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&mdns_adaptive_span_site.mdns_adaptive_span_cells,
                                                                PROTOCORE_MDNS_ADAPTIVE_BORROW);
    }
    return s_own.borrow;
}

// Promiscuous sink: it only counts. It runs in the callback context of the WiFi driver. Thus it
// only changes the running total. It does not parse, allocate or block.
static void adaptive_sink(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 channel)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_mdns_adaptive_span();

    (void)frame;
    (void)len;
    (void)rssi;
    (void)channel;
    MDNS_ADAPTIVE_CTX(work)->frames++;
}

void protocore_mdns_adaptive_begin(embed_u8 *work)
{
    const MdnsAdaptiveCfg *cfg = MdnsAdaptiveV.begin_args.cfg;

    if (!cfg || MDNS_ADAPTIVE_CTX(work)->running)
    {
        MdnsAdaptiveV.ok = EMBED_FALSE;
        return;
    }
    Physical.wifi_channel(protocore_physical_span());
    embed_u8 ch = PhysicalV.u8;
    if (ch == 0)
    {
        MdnsAdaptiveV.ok = EMBED_FALSE; // not associated: there is no channel to pin capture to
        return;
    }

    MDNS_ADAPTIVE_CTX(work)->cfg = *cfg;
    Clock.millis(Clock.internal);
    embed_u32 now = Clock.ms;
    MdnsAdaptiveV.refresh_interval_args.ttl_s = cfg->ttl_s;
    protocore_mdns_adaptive_refresh_interval(work);
    embed_u32 base = MdnsAdaptiveV.ms;

    // The backoff never moves the refresh past the TTL, because a cache removes the record at its TTL. A
    // slower announce makes the device silently undiscoverable. Thus the ceiling stops at 7/8 of the TTL,
    // with a margin for propagation. A longer TTL gives a wider adaptive range. The range is always
    // in [TTL/2, ~TTL).
    embed_u64 ttl_ms = (embed_u64)cfg->ttl_s * 1000;
    const embed_u64 seven_eighths = ttl_ms - ttl_ms / 8;
    embed_u32 safe_ceiling = 0xFFFFFFFFu; // 7/8 of a TTL past 32 bits saturates
    if (seven_eighths <= 0xFFFFFFFFu)
    {
        safe_ceiling = (embed_u32)seven_eighths; // Explicit cast narrows seven_eighths, which the test keeps in 32 bits
    }
    embed_u32 ceiling = safe_ceiling;
    if (cfg->max_interval_ms < safe_ceiling)
    {
        ceiling = cfg->max_interval_ms;
    }
    MdnsAdaptiveV.beacon_init_args.b = &MDNS_ADAPTIVE_CTX(work)->beacon;
    MdnsAdaptiveV.beacon_init_args.base_ms = base;
    MdnsAdaptiveV.beacon_init_args.max_ms = ceiling;
    MdnsAdaptiveV.beacon_init_args.hi_thresh = cfg->hi_contention;
    protocore_mdns_adaptive_beacon_init(work);
    MDNS_ADAPTIVE_CTX(work)->frames = 0;
    MdnsAdaptiveV.contention_init_args.w = &MDNS_ADAPTIVE_CTX(work)->window;
    MdnsAdaptiveV.contention_init_args.window_ms = cfg->window_ms;
    MdnsAdaptiveV.contention_init_args.frames_now = 0;
    MdnsAdaptiveV.contention_init_args.now_ms = now;
    protocore_mdns_adaptive_contention_init(work);
    MDNS_ADAPTIVE_CTX(work)->last_announce_ms = now;
    MDNS_ADAPTIVE_CTX(work)->last_contention = 0;
    MDNS_ADAPTIVE_CTX(work)->announces = 0;
    MDNS_ADAPTIVE_CTX(work)->channel = ch;

    // Pin capture to the station's OWN channel and never hop, or the association drops.
    embed_bool promisc_ok = Promisc.begin(protocore_promisc_span(), ch, adaptive_sink);
    MDNS_ADAPTIVE_CTX(work)->running = promisc_ok;
    MdnsAdaptiveV.ok = MDNS_ADAPTIVE_CTX(work)->running;
}

void protocore_mdns_adaptive_tick(embed_u8 *work)
{
    if (!MDNS_ADAPTIVE_CTX(work)->running)
    {
        return;
    }
    Clock.millis(Clock.internal);
    embed_u32 now = Clock.ms;

    // Follow the station if it roamed to another channel. Thus capture stays on the live link.
    Physical.wifi_channel(protocore_physical_span());
    embed_u8 ch = PhysicalV.u8;
    if (ch != 0 && ch != MDNS_ADAPTIVE_CTX(work)->channel)
    {
        Promisc.set_channel(protocore_promisc_span(), ch);
        MDNS_ADAPTIVE_CTX(work)->channel = ch;
    }

    // Close a contention window if one elapsed, and let it move the interval.
    embed_u16 c;
    MdnsAdaptiveV.contention_sample_args.w = &MDNS_ADAPTIVE_CTX(work)->window;
    MdnsAdaptiveV.contention_sample_args.frames_now = MDNS_ADAPTIVE_CTX(work)->frames;
    MdnsAdaptiveV.contention_sample_args.now_ms = now;
    MdnsAdaptiveV.contention_sample_args.out = &c;
    protocore_mdns_adaptive_contention_sample(work);
    MdnsAdaptiveV.contention_sample_args.out = EMBED_NULL;
    if (MdnsAdaptiveV.ok)
    {
        MDNS_ADAPTIVE_CTX(work)->last_contention = c;
        MdnsAdaptiveV.beacon_adapt_args.b = &MDNS_ADAPTIVE_CTX(work)->beacon;
        MdnsAdaptiveV.beacon_adapt_args.contention = c;
        protocore_mdns_adaptive_beacon_adapt(work);
    }

    // Announce again when the (adaptive) interval elapsed. The TXT, set again at its current value,
    // announces again on each PCB with no goodbye. This is a refresh, and the record stays.
    MdnsAdaptiveV.beacon_due_args.b = &MDNS_ADAPTIVE_CTX(work)->beacon;
    MdnsAdaptiveV.beacon_due_args.last_ms = MDNS_ADAPTIVE_CTX(work)->last_announce_ms;
    MdnsAdaptiveV.beacon_due_args.now_ms = now;
    protocore_mdns_adaptive_beacon_due(work);
    if (MdnsAdaptiveV.ok)
    {
        MdnsServiceV.txt_args.key = MDNS_ADAPTIVE_CTX(work)->cfg.key;
        MdnsServiceV.txt_args.value = MDNS_ADAPTIVE_CTX(work)->cfg.value;
        MdnsService.txt(protocore_mdns_service_span());
        MDNS_ADAPTIVE_CTX(work)->last_announce_ms = now;
        MDNS_ADAPTIVE_CTX(work)->announces++;
    }
}

void protocore_mdns_adaptive_end(embed_u8 *work)
{
    if (!MDNS_ADAPTIVE_CTX(work)->running)
    {
        return;
    }
    Promisc.end(protocore_promisc_span());
    MDNS_ADAPTIVE_CTX(work)->running = EMBED_FALSE;
}

void protocore_mdns_adaptive_interval_ms(embed_u8 *work)
{
    MdnsAdaptiveV.ms = MDNS_ADAPTIVE_CTX(work)->beacon.cur_ms;
}

void protocore_mdns_adaptive_contention(embed_u8 *work)
{
    MdnsAdaptiveV.value = MDNS_ADAPTIVE_CTX(work)->last_contention;
}

void protocore_mdns_adaptive_announces(embed_u8 *work)
{
    MdnsAdaptiveV.ms = MDNS_ADAPTIVE_CTX(work)->announces;
}

/** @brief The operands and the outcome. */
MdnsAdaptiveVars MdnsAdaptiveV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MDNS_ADAPTIVE
