// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file power_mgmt.c
 * @brief The power governor's decision + its device binding (see power_mgmt.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_POWER_MGMT

#include "server/core/power_mgmt/power_mgmt.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

// ---------------------------------------------------------------------------
// Pure decision
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

/**
 * @brief The governor's compile-time storage: what it latched about this boot.
 */
struct PowerMgmtStorage
{
    embed_bool brownout_latched;
    embed_bool boot_checked;
    embed_bool bt_released;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define POWER_MGMT_OFF_CTX 0u
EMBED_STATIC_ASSERT(POWER_MGMT_OFF_CTX + EMBED_SIZEOF(struct PowerMgmtStorage) <= PROTOCORE_POWER_MGMT_BORROW,
                    "PROTOCORE_POWER_MGMT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define POWER_MGMT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct PowerMgmtStorage *)(const void *)((w) + POWER_MGMT_OFF_CTX),                   \
        default: (struct PowerMgmtStorage *)(void *)((w) + POWER_MGMT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_POWER_MGMT_BORROW persistent bytes
} PowerOwnCtx;
static PowerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(power_mgmt_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_POWER_MGMT_BORROW));
LocusCarcerum(power_mgmt_span_site, MMGR_MINIMUM_SECURITY(power_mgmt_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_power_mgmt_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&power_mgmt_span_site.power_mgmt_span_cells,
                                                                PROTOCORE_POWER_MGMT_BORROW);
    }
    return s_own.borrow;
}

void protocore_power_defaults(const embed_u8 *work)
{
    (void)work;
    PowerCfg *cfg = PowerV.cfg_out;
    if (!cfg)
    {
        return;
    }
    cfg->mhz_max = PROTOCORE_POWER_MHZ_MAX;
    cfg->mhz_min = PROTOCORE_POWER_MHZ_MIN;
    cfg->busy_pct = PROTOCORE_POWER_BUSY_PCT;
    cfg->temp_hot_c = PROTOCORE_POWER_TEMP_HOT_C;
    cfg->temp_cool_c = PROTOCORE_POWER_TEMP_COOL_C;
    cfg->recover_ms = PROTOCORE_POWER_RECOVER_MS;
}

void protocore_power_decide(const embed_u8 *work)
{
    (void)work;
    const PowerCfg *cfg = PowerV.plan_args.cfg;
    embed_u8 load_pct = PowerV.plan_args.load_pct;
    const embed_i16 temp_c = PowerV.plan_args.temp_c;
    const embed_bool brownout_boot = PowerV.plan_args.brownout_boot;
    const embed_u32 since_boot_ms = PowerV.plan_args.since_boot_ms;
    const embed_bool was_throttled = PowerV.plan_args.was_throttled;

    PowerPlan p;
    p.cpu_mhz = 0;
    p.throttled = EMBED_FALSE;
    p.recovering = EMBED_FALSE;
    if (!cfg)
    {
        PowerV.plan = p;
        return;
    }

    // Hysteresis: once throttled, hold it until the die drops to the *cool* threshold. With one
    // threshold a part sitting at the limit would flap between ceiling and floor every tick.
    // The value -32768 shows that the part has no sensor. It must not read as cold and stop the throttle.
    embed_bool have_temp = temp_c != (-32767 - 1);
    if (have_temp)
    {
        p.throttled = was_throttled ? (temp_c > cfg->temp_cool_c) : (temp_c >= cfg->temp_hot_c);
    }
    else
    {
        p.throttled = was_throttled; // no reading crosses no threshold. Thus the held state stands
    }

    // A supply that just failed under load gets a gentle restart and not an immediate return to
    // the clock that browned it out.
    p.recovering = brownout_boot && since_boot_ms < cfg->recover_ms;

    if (p.recovering || p.throttled)
    {
        p.cpu_mhz = cfg->mhz_min;
        PowerV.plan = p;
        return;
    }
    if (load_pct > 100)
    {
        load_pct = 100;
    }
    p.cpu_mhz = (load_pct >= cfg->busy_pct) ? cfg->mhz_max : cfg->mhz_min;
    PowerV.plan = p;
}

void protocore_power_json(const embed_u8 *work)
{
    (void)work;
    const PowerPlan *plan = PowerV.out_args.plan;
    const embed_i16 temp_c = PowerV.out_args.temp_c;
    char *out = PowerV.out_args.out;
    const embed_word cap = PowerV.out_args.cap;

    PowerV.n = 0;
    if (!plan || !out || cap == 0)
    {
        return;
    }
    // The two forms differ by one field. Thus one builder emits both and not two copies that can
    // drift apart.
    embed_word sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = "{\"cpu_mhz\":");
    sb = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb,
                    .val = (embed_u32)plan->cpu_mhz);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = ",\"throttled\":");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb,
                    .text = plan->throttled ? "true" : "false");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = ",\"recovering\":");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb,
                    .text = plan->recovering ? "true" : "false");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = ",\"temp_c\":");
    if (temp_c == (-32767 - 1)) // no sensor: report null and not a sentinel that reads as a reading
    {
        sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = "null");
    }
    else
    {
        sb =
            EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb, .sval = (embed_i64)temp_c);
    }
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = "}");
    embed_word n = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb);
    if (n == 0)
    {
        // Fail closed: the builder writes the pieces that fit before it latches. Thus without this
        // the caller would be handed a partial object like `{"cpu_mhz":` and no way to know.
        out[0] = '\0';
        return;
    }
    PowerV.n = n;
}

// ---------------------------------------------------------------------------
// Device binding
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_VENDOR_PM

void protocore_power_brownout(embed_u8 *work)
{
    // Read once and latch: the reset reason describes this boot. Thus it must not change under a
    // caller polling it every tick through the recovery window.
    if (!POWER_MGMT_CTX(work)->boot_checked)
    {
        POWER_MGMT_CTX(work)->brownout_latched = protocore_platform_reset_was_brownout() ? EMBED_TRUE : EMBED_FALSE;
        POWER_MGMT_CTX(work)->boot_checked = EMBED_TRUE;
    }
    PowerV.ok = POWER_MGMT_CTX(work)->brownout_latched;
}

void protocore_power_die_temp(const embed_u8 *work)
{
    (void)work;
    PowerV.temp_c = protocore_platform_die_temp_c();
}

void protocore_power_cpu_mhz(const embed_u8 *work)
{
    (void)work;
    PowerV.mhz = protocore_platform_cpu_mhz();
}

void protocore_power_apply(const embed_u8 *work)
{
    (void)work;
    const PowerPlan *plan = PowerV.out_args.plan;

    PowerV.ok = EMBED_FALSE;
    if (!plan || plan->cpu_mhz == 0)
    {
        return;
    }
    if (protocore_platform_cpu_mhz() == plan->cpu_mhz)
    {
        return; // already there; re-setting the clock is not free
    }
    PowerV.ok = protocore_platform_set_cpu_mhz((embed_u32)plan->cpu_mhz) ? EMBED_TRUE : EMBED_FALSE;
}

#endif // PROTOCORE_HAS_VENDOR_PM

#if PROTOCORE_HAS_VENDOR_BT
void protocore_power_gate_bt(embed_u8 *work)
{
    PowerV.ok = EMBED_FALSE;
    if (POWER_MGMT_CTX(work)->bt_released)
    {
        return; // already handed back. Thus this call released nothing
    }
    embed_bool ok = protocore_platform_bt_release() ? EMBED_TRUE : EMBED_FALSE;
    POWER_MGMT_CTX(work)->bt_released = ok;
    PowerV.ok = ok;
}
#endif // PROTOCORE_HAS_VENDOR_BT

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
PowerVars PowerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_POWER_MGMT
