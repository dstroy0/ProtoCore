// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hotswap.c
 * @brief Removable-storage state machine + its binding (see hotswap.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HOTSWAP

#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/storage/hotswap/hotswap.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

#include "server/clock/clock.h" // protocore_millis

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Pure core
// ---------------------------------------------------------------------------

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_HOTSWAP_BORROW persistent bytes
} HotswapOwnCtx;
static HotswapOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(hotswap_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HOTSWAP_BORROW));
LocusCarcerum(hotswap_span_site, MMGR_MINIMUM_SECURITY(hotswap_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_hotswap_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&hotswap_span_site.hotswap_span_cells, PROTOCORE_HOTSWAP_BORROW);
    }
    return s_own.borrow;
}

void protocore_hotswap_core_init(const embed_u8 *work);
void protocore_hotswap_core_io(const embed_u8 *work);
void protocore_hotswap_core_probe(const embed_u8 *work);
void protocore_hotswap_poll_at(embed_u8 *work);
void protocore_hotswap_state_name(const embed_u8 *work);

void protocore_hotswap_core_init(const embed_u8 *work)
{
    (void)work;
    HotswapCore *c = HotswapV.core_init_args.c;
    embed_u8 fail_threshold = HotswapV.core_init_args.fail_threshold;
    embed_u32 probe_interval_ms = HotswapV.core_init_args.probe_interval_ms;
    embed_u32 now = HotswapV.core_init_args.now;

    if (!c)
    {
        return;
    }
    c->state = STORAGE_STATE_ABSENT;
    c->fail_run = 0;
    // A zero threshold faults the volume before the first failure.
    c->fail_threshold = fail_threshold ? fail_threshold : 1;
    c->probe_interval_ms = probe_interval_ms;
    // Set the first probe one interval back. Thus the first mount attempt is now and not one interval late.
    c->last_probe_ms = now - probe_interval_ms;
    c->mounts = 0;
    c->faults = 0;
}

void protocore_hotswap_core_io(const embed_u8 *work)
{
    (void)work;
    HotswapCore *c = HotswapV.core_io_args.c;
    embed_bool ok = HotswapV.core_io_args.ok;

    if (!c || c->state != STORAGE_STATE_READY)
    {
        HotswapV.ok = EMBED_FALSE;
        return; // not mounted: the caller has no use for this volume
    }
    if (ok)
    {
        c->fail_run = 0; // any success proves the medium is still there
        HotswapV.ok = EMBED_FALSE;
        return;
    }
    if (c->fail_run < 0xFF)
    {
        c->fail_run++;
    }
    // Zero is "not initialized yet", and it acts as 1. core_init applies the same clamp. A core that arrives
    // zeroed thus does not fault the volume before the first failure.
    const embed_u8 threshold = c->fail_threshold ? c->fail_threshold : 1u;
    if (c->fail_run < threshold)
    {
        HotswapV.ok = EMBED_FALSE;
        return; // one bad write is not a removal
    }
    c->state = STORAGE_STATE_FAULTED;
    c->faults++;
    HotswapV.ok = EMBED_TRUE;
}

void protocore_hotswap_core_due(const embed_u8 *work)
{
    (void)work;
    const HotswapCore *c = HotswapV.core_due_args.c;
    embed_u32 now = HotswapV.core_due_args.now;

    if (!c || c->state == STORAGE_STATE_READY)
    {
        HotswapV.ok = EMBED_FALSE;
        return;
    }
    // Unsigned delta. Thus this is correct across a millis() rollover.
    HotswapV.ok = (now - c->last_probe_ms) >= c->probe_interval_ms;
}

void protocore_hotswap_core_probe(const embed_u8 *work)
{
    (void)work;
    HotswapCore *c = HotswapV.core_probe_args.c;
    embed_bool present = HotswapV.core_probe_args.present;
    embed_bool mounted = HotswapV.core_probe_args.mounted;
    embed_u32 now = HotswapV.core_probe_args.now;

    if (!c)
    {
        HotswapV.ok = EMBED_FALSE;
        return;
    }
    c->last_probe_ms = now;
    StorageState was = c->state;
    if (present && mounted)
    {
        c->state = STORAGE_STATE_READY;
        c->fail_run = 0;
        if (was != STORAGE_STATE_READY)
        {
            c->mounts++;
        }
    }
    else
    {
        // Present but unmountable is not storage. Thus it reads the same as absent.
        c->state = STORAGE_STATE_ABSENT;
        c->fail_run = 0;
    }
    HotswapV.ok = c->state != was;
}

// ---------------------------------------------------------------------------
// Binding
// ---------------------------------------------------------------------------

/** @brief Owned state: the core plus the app's callbacks. */
typedef struct
{
    HotswapCore core;
    protocore_hotswap_mount mount;
    protocore_hotswap_unmount unmount;
    protocore_hotswap_present present;
    protocore_hotswap_event event;
    void *ctx;
    embed_bool begun;
} HotswapCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HOTSWAP_OFF_CTX 0u
EMBED_STATIC_ASSERT(HOTSWAP_OFF_CTX + EMBED_SIZEOF(HotswapCtx) <= PROTOCORE_HOTSWAP_BORROW,
                    "PROTOCORE_HOTSWAP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    HOTSWAP_OFF_CTX % EMBED_ALIGNOF(HotswapCtx) == 0,
    "HOTSWAP_OFF_CTX is not a multiple of alignof(HotswapCtx) - HOTSWAP_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define HOTSWAP_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const HotswapCtx *)(const void *)((w) + HOTSWAP_OFF_CTX),                                   \
        default: (HotswapCtx *)(void *)((w) + HOTSWAP_OFF_CTX))

static void hs_notify(embed_u8 *work, StorageState from, StorageState to)
{
    // Both callers, poll_at and io, call this only after protocore_hotswap_core_probe or
    // protocore_hotswap_core_io reports a change of state. Thus from and to always differ here.
    if (HOTSWAP_CTX(work)->event)
    {
        HOTSWAP_CTX(work)->event(from, to, HOTSWAP_CTX(work)->ctx);
    }
}

void protocore_hotswap_begin(embed_u8 *work)
{
    protocore_hotswap_mount mount = HotswapV.begin_args.mount;
    protocore_hotswap_unmount unmount = HotswapV.begin_args.unmount;
    protocore_hotswap_present present = HotswapV.begin_args.present;
    void *ctx = HotswapV.begin_args.ctx;

    HOTSWAP_CTX(work)->mount = mount;
    HOTSWAP_CTX(work)->unmount = unmount;
    HOTSWAP_CTX(work)->present = present;
    HOTSWAP_CTX(work)->ctx = ctx;
    HOTSWAP_CTX(work)->begun = EMBED_TRUE;
    HotswapV.core_init_args.c = &HOTSWAP_CTX(work)->core;
    HotswapV.core_init_args.fail_threshold = PROTOCORE_HOTSWAP_FAIL_THRESHOLD;
    HotswapV.core_init_args.probe_interval_ms = PROTOCORE_HOTSWAP_PROBE_MS;
    Clock.millis(Clock.internal);
    HotswapV.core_init_args.now = Clock.ms;
    protocore_hotswap_core_init(work);
}

void protocore_hotswap_set_event_cb(embed_u8 *work)
{
    protocore_hotswap_event cb = HotswapV.set_event_cb_args.cb;

    HOTSWAP_CTX(work)->event = cb;
}

void protocore_hotswap_poll_at(embed_u8 *work)
{
    embed_u32 now = HotswapV.poll_at_args.now;

    // The two tests stay separate: staged above the flag, the due check would run on a core that
    // begin() has not initialized yet.
    if (!HOTSWAP_CTX(work)->begun)
    {
        return;
    }
    HotswapV.core_due_args.c = &HOTSWAP_CTX(work)->core;
    HotswapV.core_due_args.now = now;
    protocore_hotswap_core_due(work);
    if (!HotswapV.ok)
    {
        return;
    }

    // For the driver, a volume that faulted is still mounted. Drop it before the next attempt. Thus the remount
    // starts clean, and it does not use the handles of a card that left.
    if (HOTSWAP_CTX(work)->core.state == STORAGE_STATE_FAULTED && HOTSWAP_CTX(work)->unmount)
    {
        HOTSWAP_CTX(work)->unmount(HOTSWAP_CTX(work)->ctx);
    }

    embed_bool present = HOTSWAP_CTX(work)->present ? HOTSWAP_CTX(work)->present(HOTSWAP_CTX(work)->ctx) : EMBED_TRUE;
    embed_bool mounted = EMBED_FALSE;
    if (present && HOTSWAP_CTX(work)->mount)
    {
        mounted = HOTSWAP_CTX(work)->mount(HOTSWAP_CTX(work)->ctx);
    }

    StorageState was = HOTSWAP_CTX(work)->core.state;
    HotswapV.core_probe_args.c = &HOTSWAP_CTX(work)->core;
    HotswapV.core_probe_args.present = present;
    HotswapV.core_probe_args.mounted = mounted;
    HotswapV.core_probe_args.now = now;
    protocore_hotswap_core_probe(work);
    if (HotswapV.ok)
    {
        hs_notify(work, was, HOTSWAP_CTX(work)->core.state);
    }
}

void protocore_hotswap_poll(embed_u8 *work)
{
    Clock.millis(Clock.internal);
    HotswapV.poll_at_args.now = Clock.ms;
    protocore_hotswap_poll_at(work);
}

void protocore_hotswap_ready(embed_u8 *work)
{

    HotswapV.ok = HOTSWAP_CTX(work)->core.state == STORAGE_STATE_READY;
}

void protocore_hotswap_io(embed_u8 *work)
{
    embed_bool ok = HotswapV.io_args.ok;

    StorageState was = HOTSWAP_CTX(work)->core.state;
    HotswapV.core_io_args.c = &HOTSWAP_CTX(work)->core;
    HotswapV.core_io_args.ok = ok;
    protocore_hotswap_core_io(work);
    if (!HotswapV.ok)
    {
        return;
    }
    // Just faulted: drop the mount now and not at the next poll. Thus nothing else can write
    // through a handle to a card that is no longer there.
    if (HOTSWAP_CTX(work)->unmount)
    {
        HOTSWAP_CTX(work)->unmount(HOTSWAP_CTX(work)->ctx);
    }
    hs_notify(work, was, HOTSWAP_CTX(work)->core.state);
}

void protocore_hotswap_state(embed_u8 *work)
{

    HotswapV.value = HOTSWAP_CTX(work)->core.state;
}

void protocore_hotswap_state_name(const embed_u8 *work)
{
    (void)work;
    StorageState s = HotswapV.state_name_args.s;

    switch (s)
    {
    case STORAGE_STATE_READY:
        HotswapV.text = "ready";
        return;
    case STORAGE_STATE_FAULTED:
        HotswapV.text = "faulted";
        return;
    case STORAGE_STATE_ABSENT:
    default:
        HotswapV.text = "absent";
        return;
    }
}

void protocore_hotswap_json(embed_u8 *work)
{
    char *out = HotswapV.json_args.out;
    embed_word cap = HotswapV.json_args.cap;

    if (!out || cap == 0)
    {
        HotswapV.n = 0;
        return;
    }
    embed_word sb_out = 0;
    sb_out =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "{\"storage\":\"");
    HotswapV.state_name_args.s = HOTSWAP_CTX(work)->core.state;
    protocore_hotswap_state_name(work);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = HotswapV.text);
    sb_out =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "\",\"mounts\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u32)((unsigned)HOTSWAP_CTX(work)->core.mounts));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = ",\"faults\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u32)((unsigned)HOTSWAP_CTX(work)->core.faults));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "}");
    int n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
    // The writer stops at cap. Thus the only failure here is an object that does not fit.
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = sb_out))
    {
        out[0] = '\0';
        HotswapV.n = 0;
        return; // fail closed and not emit a truncated object
    }
    HotswapV.n = (embed_word)n;
}

/** @brief The operands and the outcome. */
HotswapVars HotswapV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HOTSWAP
