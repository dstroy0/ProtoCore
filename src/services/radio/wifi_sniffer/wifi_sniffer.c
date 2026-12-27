// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wifi_sniffer.c
 * @brief 802.11 frame decode + traffic tally + RSSI roaming decision (see wifi_sniffer.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WIFI_SNIFFER

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/radio/wifi_sniffer/wifi_sniffer.h"
#include "shared/pcap/pcap.h"

#include "server/clock/clock.h" // Clock.ms - the monotonic source the dwell schedule is stamped from

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_PROMISC
#include "network_drivers/datalink/promisc/promisc.h" // the promiscuous-capture owner
#endif

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_WIFI_SNIFFER_BORROW persistent bytes
} WifiSnifferOwnCtx;
static WifiSnifferOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(wifi_sniffer_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WIFI_SNIFFER_BORROW));
LocusCarcerum(wifi_sniffer_span_site, MMGR_MINIMUM_SECURITY(wifi_sniffer_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_wifi_sniffer_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&wifi_sniffer_span_site.wifi_sniffer_span_cells,
                                                             PROTOCORE_WIFI_SNIFFER_BORROW);
    }
    return s_own.span;
}

void protocore_wifi_sniffer_scan_due(const uint8_t *work);
void protocore_wifi_sniffer_scan_init(const uint8_t *work);
void protocore_wifi_sniffer_scan_next(const uint8_t *work);
void protocore_wifi_sniffer_stats_reset(const uint8_t *work);
void protocore_wifi_sniffer_survey_reset(const uint8_t *work);

void protocore_wifi_sniffer_parse(const uint8_t *work)
{
    (void)work;
    const uint8_t *frame = WifiSnifferV.parse_args.frame;
    embed_word len = WifiSnifferV.parse_args.len;
    WifiFrame *out = WifiSnifferV.parse_args.out;

    if (!frame || !out || len < 10) // FrameControl(2) + Duration(2) + Address1(6)
    {
        WifiSnifferV.ok = EMBED_FALSE;
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = sizeof(*out));

    uint8_t fc0 = frame[0];
    uint8_t fc1 = frame[1];
    out->version = fc0 & 0x03;
    out->type = (fc0 >> 2) & 0x03;
    out->subtype = (fc0 >> 4) & 0x0F;
    out->to_ds = (fc1 & 0x01) != 0;
    out->from_ds = (fc1 & 0x02) != 0;
    out->retry = (fc1 & 0x08) != 0;
    out->protected_frame = (fc1 & 0x40) != 0;

    // Address1 always present at this length (offset 4).
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->addr1, .src = frame + 4, .bytes = 6);
    out->naddr = 1;
    if (len >= 16)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->addr2, .src = frame + 10, .bytes = 6);
        out->naddr = 2;
    }
    if (len >= 24)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->addr3, .src = frame + 16, .bytes = 6);
        out->naddr = 3;
    }
    WifiSnifferV.ok = EMBED_TRUE;
}

void protocore_wifi_sniffer_stats_reset(const uint8_t *work)
{
    (void)work;
    WifiStats *s = WifiSnifferV.stats_reset_args.s;

    if (s)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = sizeof(*s));
    }
}

void protocore_wifi_sniffer_stats_add(const uint8_t *work)
{
    (void)work;
    WifiStats *s = WifiSnifferV.stats_add_args.s;
    const WifiFrame *f = WifiSnifferV.stats_add_args.f;

    if (!s || !f)
    {
        return;
    }
    switch (f->type)
    {
    case WIFI_TYPE_MGMT:
        s->mgmt++;
        break;
    case WIFI_TYPE_CTRL:
        s->ctrl++;
        break;
    case WIFI_TYPE_DATA:
        s->data++;
        break;
    default:
        s->other++;
        break;
    }
    s->total++;
}

void protocore_wifi_sniffer_should_roam(const uint8_t *work)
{
    (void)work;
    int8_t cur_rssi = WifiSnifferV.should_roam_args.cur_rssi;
    int8_t cand_rssi = WifiSnifferV.should_roam_args.cand_rssi;
    uint8_t hysteresis_db = WifiSnifferV.should_roam_args.hysteresis_db;

    // Both are negative dBm (stronger = closer to 0). Roam only if the candidate clears the current
    // by more than the hysteresis, computed in a wide signed type to avoid int8 overflow.
    int32_t margin = (int32_t)cand_rssi - (int32_t)cur_rssi;
    WifiSnifferV.ok = margin > (int32_t)hysteresis_db;
}

// --- Channel-hop scan schedule ----------------------------------------------------------

static uint8_t clamp_channel(uint8_t c)
{
    if (c < 1)
    {
        return 1;
    }
    if (c > 14)
    {
        return 14;
    }
    return c;
}

void protocore_wifi_sniffer_scan_init(const uint8_t *work)
{
    (void)work;
    WifiScan *s = WifiSnifferV.scan_init_args.s;
    uint8_t first = WifiSnifferV.scan_init_args.first;
    uint8_t last = WifiSnifferV.scan_init_args.last;
    uint16_t dwell_ms = WifiSnifferV.scan_init_args.dwell_ms;
    uint32_t now_ms = WifiSnifferV.scan_init_args.now_ms;

    if (!s)
    {
        return;
    }
    s->chan_first = clamp_channel(first);
    s->chan_last = clamp_channel(last);
    if (s->chan_last < s->chan_first)
    {
        s->chan_last = s->chan_first;
    }
    s->channel = s->chan_first;
    s->dwell_ms = dwell_ms;
    s->last_hop_ms = now_ms;
    s->sweeps = 0;
}

void protocore_wifi_sniffer_scan_due(const uint8_t *work)
{
    (void)work;
    const WifiScan *s = WifiSnifferV.scan_due_args.s;
    uint32_t now_ms = WifiSnifferV.scan_due_args.now_ms;

    if (!s)
    {
        WifiSnifferV.ok = EMBED_FALSE;
        return;
    }
    // Unsigned subtraction is correct across a millis() rollover.
    WifiSnifferV.ok = (now_ms - s->last_hop_ms) >= s->dwell_ms;
}

void protocore_wifi_sniffer_scan_next(const uint8_t *work)
{
    (void)work;
    WifiScan *s = WifiSnifferV.scan_next_args.s;
    uint32_t now_ms = WifiSnifferV.scan_next_args.now_ms;

    if (!s)
    {
        WifiSnifferV.value = 0;
        return;
    }
    if (s->channel >= s->chan_last)
    {
        s->channel = s->chan_first;
        s->sweeps++;
    }
    else
    {
        s->channel++;
    }
    s->last_hop_ms = now_ms;
    WifiSnifferV.value = s->channel;
}

// --- Per-channel RSSI survey ------------------------------------------------------------

void protocore_wifi_sniffer_survey_reset(const uint8_t *work)
{
    (void)work;
    WifiSurvey *s = WifiSnifferV.survey_reset_args.s;
    uint8_t first = WifiSnifferV.survey_reset_args.first;
    uint8_t count = WifiSnifferV.survey_reset_args.count;

    if (!s)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = sizeof(*s));
    s->first = clamp_channel(first);
    s->count = count;
    if (count > PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS)
    {
        s->count = (uint8_t)PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS; // the table holds no more channels
    }
    for (uint8_t i = 0; i < PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS; i++)
    {
        s->ch[i].best_rssi = PROTOCORE_WIFI_RSSI_NONE;
    }
}

// Index of `channel` in the survey table, or -1 if outside the tracked range.
static int survey_index(const WifiSurvey *s, uint8_t channel)
{
    if (!s || channel < s->first)
    {
        return -1;
    }
    int idx = (int)channel - (int)s->first;
    if (idx >= (int)s->count)
    {
        return -1;
    }
    return idx;
}

void protocore_wifi_sniffer_survey_add(const uint8_t *work)
{
    (void)work;
    WifiSurvey *s = WifiSnifferV.survey_add_args.s;
    uint8_t channel = WifiSnifferV.survey_add_args.channel;
    int8_t rssi = WifiSnifferV.survey_add_args.rssi;
    const WifiFrame *f = WifiSnifferV.survey_add_args.f;

    int idx = survey_index(s, channel);
    if (idx < 0)
    {
        return;
    }
    WifiChannelSurvey *e = &s->ch[idx];
    e->frames++;
    if (e->best_rssi == PROTOCORE_WIFI_RSSI_NONE || rssi > e->best_rssi)
    {
        e->best_rssi = rssi;
        // The transmitter address is the AP for a beacon; only present once addr2 was decoded.
        if (f && f->naddr >= 2)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->best_bssid, .src = f->addr2, .bytes = 6);
        }
    }
}

void protocore_wifi_sniffer_survey_get(const uint8_t *work)
{
    (void)work;
    const WifiSurvey *s = WifiSnifferV.survey_get_args.s;
    uint8_t channel = WifiSnifferV.survey_get_args.channel;

    int idx = survey_index(s, channel);
    WifiSnifferV.ptr = NULL;
    if (idx >= 0)
    {
        WifiSnifferV.ptr = &s->ch[idx];
    }
}

void protocore_wifi_sniffer_survey_best(const uint8_t *work)
{
    (void)work;
    const WifiSurvey *s = WifiSnifferV.survey_best_args.s;
    uint8_t exclude_channel = WifiSnifferV.survey_best_args.exclude_channel;
    uint8_t *out_channel = WifiSnifferV.survey_best_args.out_channel;
    int8_t *out_rssi = WifiSnifferV.survey_best_args.out_rssi;

    if (!s)
    {
        WifiSnifferV.ok = EMBED_FALSE;
        return;
    }
    embed_bool found = EMBED_FALSE;
    uint8_t best_ch = 0;
    int8_t best = PROTOCORE_WIFI_RSSI_NONE;
    for (uint8_t i = 0; i < s->count; i++)
    {
        uint8_t ch = (uint8_t)(s->first + i);
        if (ch == exclude_channel || s->ch[i].best_rssi == PROTOCORE_WIFI_RSSI_NONE)
        {
            continue;
        }
        if (!found || s->ch[i].best_rssi > best)
        {
            found = EMBED_TRUE;
            best = s->ch[i].best_rssi;
            best_ch = ch;
        }
    }
    if (found)
    {
        if (out_channel)
        {
            *out_channel = best_ch;
        }
        if (out_rssi)
        {
            *out_rssi = best;
        }
    }
    WifiSnifferV.ok = found;
}

/** @brief Owned state for the live channel-hopping sniff. */
typedef struct
{
    WifiStats stats;
    WifiSurvey survey;
    WifiScan scan;
    embed_bool running;
} WifiSnifferCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WIFI_SNIFFER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    WIFI_SNIFFER_OFF_CTX + sizeof(WifiSnifferCtx) <= PROTOCORE_WIFI_SNIFFER_BORROW,
    "PROTOCORE_WIFI_SNIFFER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    WIFI_SNIFFER_OFF_CTX % _Alignof(WifiSnifferCtx) == 0,
    "WIFI_SNIFFER_OFF_CTX is not a multiple of alignof(WifiSnifferCtx) - WIFI_SNIFFER_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define WIFI_SNIFFER_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const WifiSnifferCtx *)(const void *)((w) + WIFI_SNIFFER_OFF_CTX),                           \
        default: (WifiSnifferCtx *)(void *)((w) + WIFI_SNIFFER_OFF_CTX))

#if PROTOCORE_ENABLE_PROMISC

// The promisc sink: decode, tally, survey. Runs in the WiFi driver's callback context. Thus it only
// touches the owned context - no allocation, no blocking.
static void sniffer_sink(const uint8_t *frame, uint16_t len, int8_t rssi, uint8_t channel)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    uint8_t *work = protocore_wifi_sniffer_span();

    WifiFrame f;
    WifiSnifferV.parse_args.frame = frame;
    WifiSnifferV.parse_args.len = len;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(work);
    if (!WifiSnifferV.ok)
    {
        return;
    }
    WifiSnifferV.stats_add_args.s = &WIFI_SNIFFER_CTX(work)->stats;
    WifiSnifferV.stats_add_args.f = &f;
    WifiSniffer.stats_add(work);
    WifiSnifferV.survey_add_args.s = &WIFI_SNIFFER_CTX(work)->survey;
    WifiSnifferV.survey_add_args.channel = channel;
    WifiSnifferV.survey_add_args.rssi = rssi;
    WifiSnifferV.survey_add_args.f = &f;
    WifiSniffer.survey_add(work);
}

void protocore_wifi_sniffer_begin(uint8_t *work)
{
    uint8_t first_chan = WifiSnifferV.begin_args.first_chan;
    uint8_t last_chan = WifiSnifferV.begin_args.last_chan;
    uint16_t dwell_ms = WifiSnifferV.begin_args.dwell_ms;

    Clock.millis(Clock.internal);
    uint32_t now = Clock.ms;
    WifiSnifferV.stats_reset_args.s = &WIFI_SNIFFER_CTX(work)->stats;
    protocore_wifi_sniffer_stats_reset(work);
    WifiSnifferV.scan_init_args.s = &WIFI_SNIFFER_CTX(work)->scan;
    WifiSnifferV.scan_init_args.first = first_chan;
    WifiSnifferV.scan_init_args.last = last_chan;
    WifiSnifferV.scan_init_args.dwell_ms = dwell_ms;
    WifiSnifferV.scan_init_args.now_ms = now;
    protocore_wifi_sniffer_scan_init(work);
    WifiSnifferV.survey_reset_args.s = &WIFI_SNIFFER_CTX(work)->survey;
    WifiSnifferV.survey_reset_args.first = WIFI_SNIFFER_CTX(work)->scan.chan_first;
    WifiSnifferV.survey_reset_args.count =
        (uint8_t)(WIFI_SNIFFER_CTX(work)->scan.chan_last - WIFI_SNIFFER_CTX(work)->scan.chan_first + 1);
    protocore_wifi_sniffer_survey_reset(work);
    embed_bool promisc_ok = Promisc.begin(protocore_promisc_span(), WIFI_SNIFFER_CTX(work)->scan.channel, sniffer_sink);
    WIFI_SNIFFER_CTX(work)->running = promisc_ok;
    WifiSnifferV.ok = WIFI_SNIFFER_CTX(work)->running;
}

void protocore_wifi_sniffer_tick(uint8_t *work)
{
    if (!WIFI_SNIFFER_CTX(work)->running)
    {
        return;
    }
    Clock.millis(Clock.internal);
    uint32_t now = Clock.ms;
    WifiSnifferV.scan_due_args.s = &WIFI_SNIFFER_CTX(work)->scan;
    WifiSnifferV.scan_due_args.now_ms = now;
    protocore_wifi_sniffer_scan_due(work);
    if (!WifiSnifferV.ok)
    {
        return;
    }
    WifiSnifferV.scan_next_args.s = &WIFI_SNIFFER_CTX(work)->scan;
    WifiSnifferV.scan_next_args.now_ms = now;
    protocore_wifi_sniffer_scan_next(work);
    Promisc.set_channel(protocore_promisc_span(), WifiSnifferV.value);
}

void protocore_wifi_sniffer_end(uint8_t *work)
{
    if (!WIFI_SNIFFER_CTX(work)->running)
    {
        return;
    }
    Promisc.end(protocore_promisc_span());
    WIFI_SNIFFER_CTX(work)->running = EMBED_FALSE;
}

void protocore_wifi_sniffer_stats(uint8_t *work)
{
    WifiSnifferV.stats_out = &WIFI_SNIFFER_CTX(work)->stats;
}

void protocore_wifi_sniffer_survey(uint8_t *work)
{
    WifiSnifferV.survey_out = &WIFI_SNIFFER_CTX(work)->survey;
}

void protocore_wifi_sniffer_scan(uint8_t *work)
{
    WifiSnifferV.scan_out = &WIFI_SNIFFER_CTX(work)->scan;
}

#else // no promiscuous capture: the tables are here, nothing feeds them

// The schedule and the tables are set up the same way. Thus a caller reads the same shape either
// way. There is no source to put in promiscuous mode. Thus the sniff does not start.
void protocore_wifi_sniffer_begin(uint8_t *work)
{
    uint8_t first_chan = WifiSnifferV.begin_args.first_chan;
    uint8_t last_chan = WifiSnifferV.begin_args.last_chan;
    uint16_t dwell_ms = WifiSnifferV.begin_args.dwell_ms;

    Clock.millis(Clock.internal);
    const uint32_t now = Clock.ms;
    WifiSnifferV.stats_reset_args.s = &WIFI_SNIFFER_CTX(work)->stats;
    protocore_wifi_sniffer_stats_reset(work);
    WifiSnifferV.scan_init_args.s = &WIFI_SNIFFER_CTX(work)->scan;
    WifiSnifferV.scan_init_args.first = first_chan;
    WifiSnifferV.scan_init_args.last = last_chan;
    WifiSnifferV.scan_init_args.dwell_ms = dwell_ms;
    WifiSnifferV.scan_init_args.now_ms = now;
    protocore_wifi_sniffer_scan_init(work);
    WifiSnifferV.survey_reset_args.s = &WIFI_SNIFFER_CTX(work)->survey;
    WifiSnifferV.survey_reset_args.first = WIFI_SNIFFER_CTX(work)->scan.chan_first;
    WifiSnifferV.survey_reset_args.count =
        (uint8_t)(WIFI_SNIFFER_CTX(work)->scan.chan_last - WIFI_SNIFFER_CTX(work)->scan.chan_first + 1);
    protocore_wifi_sniffer_survey_reset(work);
    WIFI_SNIFFER_CTX(work)->running = EMBED_FALSE;
    WifiSnifferV.ok = EMBED_FALSE;
}

// Hopping moves a capture that is not running. Thus the dwell schedule stands still.
void protocore_wifi_sniffer_tick(uint8_t *work)
{
    (void)work;
}

void protocore_wifi_sniffer_end(uint8_t *work)
{
    WIFI_SNIFFER_CTX(work)->running = EMBED_FALSE;
}

void protocore_wifi_sniffer_stats(uint8_t *work)
{
    WifiSnifferV.stats_out = &WIFI_SNIFFER_CTX(work)->stats;
}

void protocore_wifi_sniffer_survey(uint8_t *work)
{
    WifiSnifferV.survey_out = &WIFI_SNIFFER_CTX(work)->survey;
}

void protocore_wifi_sniffer_scan(uint8_t *work)
{
    WifiSnifferV.scan_out = &WIFI_SNIFFER_CTX(work)->scan;
}

#endif // PROTOCORE_ENABLE_PROMISC

/** @brief The operands and the outcome. */
WifiSnifferVars WifiSnifferV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WIFI_SNIFFER
