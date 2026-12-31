// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rcwl0516.c
 * @brief One-GPIO presence facade - implementation. See rcwl0516.h.
 *
 * Three steps per sample: track how long the raw level has been steady, promote it to the believed
 * level once it outlasts the debounce, then extend presence for the hold past the last believed
 * HIGH. Every elapsed-time test is an unsigned difference (`now - stamp >= limit`), which is exactly
 * what makes it wrap-safe: at a Clock.ms rollover the subtraction wraps with it and still yields the
 * true elapsed interval.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_RCWL0516

#include "server/clock/clock.h"        // Clock.millis
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/rcwl0516/rcwl0516.h"

#if !PROTOCORE_HAS_GPIO
#error "ProtoCore: PROTOCORE_ENABLE_RCWL0516 needs a GPIO seam. Provide one in ports/<port>, or turn the driver\
 off - there is no software stand-in for a part on the other end of a wire."
#endif

// Elapsed-time test, wrap-safe across a Clock.ms rollover (unsigned arithmetic is modulo 2^32).
// A limit of 0 is always satisfied, which is what disables debounce / hold.
static inline embed_bool elapsed(embed_u32 now, embed_u32 since, embed_u32 limit)
{
    return (now - since) >= limit;
}

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_RCWL0516_BORROW persistent bytes
} Rcwl0516OwnCtx;
static Rcwl0516OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(rcwl0516_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_RCWL0516_BORROW));
LocusCarcerum(rcwl0516_span_site, MMGR_MINIMUM_SECURITY(rcwl0516_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_rcwl0516_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&rcwl0516_span_site.rcwl0516_span_cells,
                                                                PROTOCORE_RCWL0516_BORROW);
    }
    return s_own.borrow;
}

void protocore_rcwl0516_presence_init(const embed_u8 *work, PresenceCore *c, embed_u32 debounce_ms, embed_u32 hold_ms,
                                      embed_u32 now)
{
    (void)work;

    if (!c)
    {
        return;
    }
    c->debounce_ms = debounce_ms;
    c->hold_ms = hold_ms;
    c->raw_since_ms = now;
    c->last_high_ms = now;
    c->raw = 0;
    c->stable = 0;
    c->present = 0; // fail-safe: absent until observed
    c->changed = 0;
}

embed_bool protocore_rcwl0516_presence_update(const embed_u8 *work, PresenceCore *c, embed_bool pin_high, embed_u32 now)
{
    (void)work;

    if (!c)
    {
        return EMBED_FALSE;
    }
    const embed_u8 lvl = pin_high ? 1u : 0u;

    // 1) restart the debounce whenever the raw level moves
    if (lvl != c->raw)
    {
        c->raw = lvl;
        c->raw_since_ms = now;
    }

    // 2) believe the raw level once it outlasted the debounce
    if (elapsed(now, c->raw_since_ms, c->debounce_ms))
    {
        c->stable = c->raw;
    }

    // 3) presence follows the believed level, but decays only after the hold
    const embed_u8 was = c->present;
    if (c->stable)
    {
        c->last_high_ms = now;
        c->present = 1;
    }
    else if (c->present && elapsed(now, c->last_high_ms, c->hold_ms))
    {
        c->present = 0;
    }

    if (c->present != was)
    {
        c->changed = 1;
    }
    return c->present != 0;
}

embed_bool protocore_rcwl0516_presence_get(const embed_u8 *work, const PresenceCore *c)
{
    (void)work;

    return c && c->present != 0;
}

embed_bool protocore_rcwl0516_presence_take_event(const embed_u8 *work, PresenceCore *c)
{
    (void)work;

    if (!c || !c->changed)
    {
        return EMBED_FALSE;
    }
    c->changed = 0;
    return EMBED_TRUE;
}

void protocore_rcwl0516_core_init(const embed_u8 *work, PresenceCore *c, embed_u32 now)
{

    Rcwl0516.presence_init(work, c, PROTOCORE_RCWL0516_DEBOUNCE_MS, PROTOCORE_RCWL0516_HOLD_MS, now);
}

// ---------------------------------------------------------------------------
// Binding
// ---------------------------------------------------------------------------

// All RCWL-0516 binding state, owned by one instance (internal linkage): the presence core and the
// pin it samples, grouped so it is one named owner unreachable from any other translation unit.
typedef struct
{
    PresenceCore core;
    int pin;
    embed_bool begun; ///< begin() ran; until it has, the pin reports -1
} Rcwl0516Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define RCWL0516_OFF_CTX 0u
EMBED_STATIC_ASSERT(RCWL0516_OFF_CTX + EMBED_SIZEOF(Rcwl0516Ctx) <= PROTOCORE_RCWL0516_BORROW,
                    "PROTOCORE_RCWL0516_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    RCWL0516_OFF_CTX % EMBED_ALIGNOF(Rcwl0516Ctx) == 0,
    "RCWL0516_OFF_CTX is not a multiple of alignof(Rcwl0516Ctx) - RCWL0516_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define RCWL0516_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Rcwl0516Ctx *)(const void *)((w) + RCWL0516_OFF_CTX),                                 \
        default: (Rcwl0516Ctx *)(void *)((w) + RCWL0516_OFF_CTX))

// The pin, or -1 before begin(). Pin 0 is a real pin. Thus a zeroed borrow needs the flag to say that it has no pin.
static int dev_pin(embed_u8 *work)
{
    return RCWL0516_CTX(work)->begun ? RCWL0516_CTX(work)->pin : -1;
}

embed_bool protocore_rcwl0516_begin(embed_u8 *work, int out_pin)
{
    if (out_pin < 0)
    {
        return EMBED_FALSE;
    }
    RCWL0516_CTX(work)->pin = out_pin;
    RCWL0516_CTX(work)->begun = EMBED_TRUE;
    // The module drives its OUT line. Thus the pin needs no pull. The cast narrows a pin number that is not negative.
    protocore_platform_gpio_mode((embed_u8)out_pin, PROTOCORE_GPIO_IN);
    Clock.millis(Clock.internal); // a sketch with no server loop takes no reading of its own
    Rcwl0516.core_init(work, &RCWL0516_CTX(work)->core, Clock.ms);
    return EMBED_TRUE;
}

embed_bool protocore_rcwl0516_poll(embed_u8 *work)
{
    const int pin = dev_pin(work);
    if (pin < 0)
    {
        return EMBED_FALSE;
    }
    const embed_bool high = protocore_platform_gpio_read((embed_u8)pin) == PROTOCORE_GPIO_HIGH; // not negative
    Clock.millis(Clock.internal);
    Rcwl0516.presence_update(work, &RCWL0516_CTX(work)->core, high, Clock.ms);
    return Rcwl0516.presence_take_event(work, &RCWL0516_CTX(work)->core);
}

embed_bool protocore_rcwl0516_present(embed_u8 *work)
{
    return Rcwl0516.presence_get(work, &RCWL0516_CTX(work)->core);
}

#endif // PROTOCORE_ENABLE_RCWL0516
