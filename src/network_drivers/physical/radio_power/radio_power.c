// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file radio_power.c
 * @brief 802.11 power management mode names (pure) + the phy apply/readback. See radio_power.h.
 *
 * IEEE Std 802.11-2020 11.2 (Power management), 11.7 (TPC procedures) and 6.3.2.2
 * (MLME-POWERMGT.request) are the normative source; no IETF RFC governs these calls.
 *
 * Every function here has internal linkage. The module reaches callers through @ref Radio, which is
 * the only symbol it exports. Thus nothing in this file can collide with a name anywhere else.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_RADIO_POWER

#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/physical/radio_power/radio_power.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

EMBED_BEGIN_DECLS

/**
 * @brief The module's compile-time storage: the keep-awake count.
 *
 * @var RadioStorage::held  outstanding busy_hold calls; zero puts PROTOCORE_RADIO_WIFI_PS back
 */
struct RadioStorage
{
    int held;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define RADIO_POWER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    RADIO_POWER_OFF_CTX + EMBED_SIZEOF(struct RadioStorage) <= PROTOCORE_RADIO_POWER_BORROW,
    "PROTOCORE_RADIO_POWER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define RADIO_POWER_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct RadioStorage *)(const void *)((w) + RADIO_POWER_OFF_CTX),                      \
        default: (struct RadioStorage *)(void *)((w) + RADIO_POWER_OFF_CTX))

// Renders an 802.11-2020 11.2.3.2 power management mode as text.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_RADIO_POWER_BORROW persistent bytes
} RadioOwnCtx;
static RadioOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(radio_power_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_RADIO_POWER_BORROW));
LocusCarcerum(radio_power_span_site, MMGR_MINIMUM_SECURITY(radio_power_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_radio_power_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&radio_power_span_site.radio_power_span_cells,
                                                                PROTOCORE_RADIO_POWER_BORROW);
    }
    return s_own.borrow;
}

static void radio_ps_name(const embed_u8 *work)
{
    (void)work;
    switch (Radio.ps.mode)
    {
    case PROTOCORE_PHY_PS_MIN_MODEM:
        Radio.text = "min_modem";
        break;
    case PROTOCORE_PHY_PS_MAX_MODEM:
        Radio.text = "max_modem";
        break;
    case PROTOCORE_PHY_PS_NONE:
    default:
        Radio.text = "none";
        break;
    }
}

static void radio_power(const embed_u8 *work)
{
    (void)work;
    protocore_phy_ps_set((protocore_phy_ps)PROTOCORE_RADIO_WIFI_PS);
#if PROTOCORE_RADIO_MAX_TX_DBM > 0
    protocore_phy_tx_power_set((embed_i8)PROTOCORE_RADIO_MAX_TX_DBM); // whole dBm; the backend owns the unit
#endif
}

static void radio_busy_hold(embed_u8 *work)
{
    if (RADIO_POWER_CTX(work)->held == 0)
    {
        protocore_phy_ps_set(PROTOCORE_PHY_PS_NONE); // active mode for the length of the transfer
    }
    RADIO_POWER_CTX(work)->held++;
}

static void radio_busy_release(embed_u8 *work)
{
    if (RADIO_POWER_CTX(work)->held > 0)
    {
        RADIO_POWER_CTX(work)->held--;
        if (RADIO_POWER_CTX(work)->held == 0)
        {
            radio_power(work); // last transfer done: the configured mode goes back on
        }
    }
}

// 802.11-2020 6.3.2.2 MLME-POWERMGT.request: select active mode or PS mode.
static void radio_ps_set(const embed_u8 *work)
{
    (void)work;
    Radio.ok = protocore_phy_ps_set(Radio.ps.mode);
}

static void radio_ps_mode(const embed_u8 *work)
{
    (void)work;
    Radio.mode = protocore_phy_ps_get();
}

// 802.11-2020 11.7.6 transmit power selection, bounded by 11.7.5.
static void radio_tx_power_set(const embed_u8 *work)
{
    (void)work;
    Radio.ok = protocore_phy_tx_power_set(Radio.tx.dbm);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
RadioNs Radio = {.power = radio_power,
                 .ps_name = radio_ps_name,
                 .busy_hold = radio_busy_hold,
                 .busy_release = radio_busy_release,
                 .ps_set = radio_ps_set,
                 .ps_mode = radio_ps_mode,
                 .tx_power_set = radio_tx_power_set};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RADIO_POWER
