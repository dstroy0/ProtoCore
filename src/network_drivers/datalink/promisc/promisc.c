// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file promisc.c
 * @brief promisc implementation: the pure 802.11 header parser + PCAP framing, and the ESP32
 *        esp_wifi promiscuous binding. The parser / PCAP builders are host-identical.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_PROMISC

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/datalink/promisc/promisc.h"
#include "network_drivers/physical/physical/physical.h" // protocore_phy_monitor_*: the L1 seam this drives
#include "server/core/worker/worker.h"                  // The persistent end that holds the state of this module.
#include "shared/pcap/pcap.h"

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_PROMISC_BORROW persistent bytes
} PromiscOwnCtx;
static PromiscOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(promisc_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_PROMISC_BORROW));
LocusCarcerum(promisc_span_site, MMGR_MINIMUM_SECURITY(promisc_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_promisc_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&promisc_span_site.promisc_span_cells, PROTOCORE_PROMISC_BORROW);
    }
    return s_own.borrow;
}

embed_bool protocore_promisc_wifi_frame_parse(const embed_u8 *work, const embed_u8 *frame, embed_u16 len,
                                              WifiFrameInfo *out)
{
    (void)work;

    if (!frame || !out || len < 10) // FC(2) + Duration(2) + Addr1(6) - the shortest control frame
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));

    const embed_u8 fc0 = frame[0];
    const embed_u8 fc1 = frame[1];
    out->type = (WifiFrameType)((fc0 >> 2) & 0x3);
    out->subtype = (embed_u8)((fc0 >> 4) & 0xF);
    out->to_ds = (fc1 & 0x01) != 0;
    out->from_ds = (fc1 & 0x02) != 0;
    out->protected_frame = (fc1 & 0x40) != 0;

    if (out->type == WIFI_FT_CTRL)
    {
        // Control frames carry only Addr1 (the receiver); the rest vary by subtype.
        out->dst = frame + 4;
        out->hdr_len = 10;
        return EMBED_TRUE;
    }

    // Management / data / extension frames carry the full 3-address header + sequence control.
    if (len < 24)
    {
        return EMBED_FALSE;
    }
    out->seq = (embed_u16)(((embed_u16)frame[22] | ((embed_u16)frame[23] << 8)) >> 4);
    out->is_qos = (out->type == WIFI_FT_DATA) && (out->subtype & 0x08) != 0;

    const embed_bool has_addr4 = out->to_ds && out->from_ds; // WDS
    embed_u16 hlen = 24;
    if (has_addr4)
    {
        hlen += 6;
    }
    if (out->is_qos)
    {
        hlen += 2;
    }
    if (out->is_qos && (fc1 & 0x80)) // Order bit on a QoS data frame -> HT Control field
    {
        hlen += 4;
    }
    if (len < hlen)
    {
        return EMBED_FALSE;
    }
    out->hdr_len = hlen;

    const embed_u8 *a1 = frame + 4;
    const embed_u8 *a2 = frame + 10;
    const embed_u8 *a3 = frame + 16;
    if (!out->to_ds && !out->from_ds) // IBSS / management
    {
        out->dst = a1;
        out->src = a2;
        out->bssid = a3;
    }
    // !to_ds && !from_ds is unreachable below: the `if` above already caught that combination.
    else if (!out->to_ds && out->from_ds)
    {
        out->dst = a1;
        out->bssid = a2;
        out->src = a3;
    }
    // to_ds == false is unreachable below: ruled out by the two branches above.
    else if (out->to_ds && !out->from_ds)
    {
        out->bssid = a1;
        out->src = a2;
        out->dst = a3;
    }
    else // WDS (4-address): A1=RA, A2=TA, A3=DA, A4=SA
    {
        out->dst = a3;
        out->src = frame + 24;
        out->bssid = EMBED_NULL;
    }
    return EMBED_TRUE;
}

// libpcap framing (Pcap.global_header / Pcap.record_header) is in shared/pcap/pcap.h - shared with
// the other capture features.

// --- radio binding -----------------------------------------------------------------------

// All promiscuous-capture state, owned by one instance (internal linkage): the frame sink.
// One named owner, unreachable from any other translation unit.
typedef struct
{
    protocore_promisc_sink_fn sink;
} PromiscCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define PROMISC_OFF_CTX 0u
EMBED_STATIC_ASSERT(PROMISC_OFF_CTX + EMBED_SIZEOF(PromiscCtx) <= PROTOCORE_PROMISC_BORROW,
                    "PROTOCORE_PROMISC_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    PROMISC_OFF_CTX % EMBED_ALIGNOF(PromiscCtx) == 0,
    "PROMISC_OFF_CTX is not a multiple of alignof(PromiscCtx) - PROMISC_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define PROMISC_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const PromiscCtx *)(const void *)((w) + PROMISC_OFF_CTX),                                   \
        default: (PromiscCtx *)(void *)((w) + PROMISC_OFF_CTX))

embed_bool protocore_promisc_begin(embed_u8 *work, embed_u8 channel, protocore_promisc_sink_fn sink)
{
    if (!sink)
    {
        return EMBED_FALSE;
    }
    PROMISC_CTX(work)->sink = sink;
    // protocore_promisc_sink_fn and protocore_phy_frame_fn are the same neutral shape. Thus the sink goes
    // straight down; the platform's received-packet struct is unwrapped in the backend.
    if (!protocore_phy_monitor_begin(channel, sink))
    {
        PROMISC_CTX(work)->sink = EMBED_NULL;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

void protocore_promisc_set_channel(const embed_u8 *work, embed_u8 channel)
{
    (void)work;

    protocore_phy_monitor_set_channel(channel);
}

void protocore_promisc_end(embed_u8 *work)
{

    protocore_phy_monitor_end();
    PROMISC_CTX(work)->sink = EMBED_NULL;
}

#endif // PROTOCORE_ENABLE_PROMISC
