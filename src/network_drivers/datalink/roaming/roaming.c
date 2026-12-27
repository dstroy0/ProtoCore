// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file roaming.c
 * @brief Layer 2 (Data Link) - the roam decision and the two IEEE 802.11 decodes it feeds on - see roaming.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_ROAMING

#include "memoria_operor/memoria_operor.h" // memor.cmp / memor.cpy / memor.set
#include "network_drivers/datalink/roaming/roaming.h"

EMBED_BEGIN_DECLS

/** @brief A BSSID is six octets, and every compare and copy below moves exactly that. */
#define PROTOCORE_ROAM_BSSID_LEN 6u

/** @brief Fixed fields of a BTM Request: Category | Action | Dialog Token | Request Mode |
 *  Disassociation Timer(2) | Validity Interval(1). */
#define PROTOCORE_ROAM_BTM_FIXED_LEN 7u

/** @brief BSS Termination Duration subelement length in octets. */
#define PROTOCORE_ROAM_BTM_TERM_LEN 12u

/** @brief Neighbor Report element body: BSSID(6) | BSSID Information(4) | Operating Class(1) |
 *  Channel Number(1) | PHY Type(1), then optional subelements. */
#define PROTOCORE_ROAM_NR_BODY_MIN 13u

/** @brief Offset of Channel Number inside a Neighbor Report element body. */
#define PROTOCORE_ROAM_NR_CHANNEL_OFF 11u

static embed_bool mac_eq(const embed_u8 *a, const embed_u8 *b)
{
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = a, .other = b, .bytes = PROTOCORE_ROAM_BSSID_LEN) == 0;
}

// Index of the strongest candidate that is not the serving BSS, or -1 if there is none.
static int best_other(const embed_u8 *current, const protocore_roam_neighbor *nb, embed_u8 n)
{
    int best = -1;
    for (embed_u8 i = 0; i < n; i++)
    {
        if (mac_eq(nb[i].bssid, current))
        {
            continue;
        }
        if (best < 0 || nb[i].rssi_dbm > nb[best].rssi_dbm)
        {
            best = (int)i;
        }
    }
    return best;
}

// Index of the candidate whose BSSID equals target, or -1.
static int find_bssid(const embed_u8 *target, const protocore_roam_neighbor *nb, embed_u8 n)
{
    for (embed_u8 i = 0; i < n; i++)
    {
        if (mac_eq(nb[i].bssid, target))
        {
            return (int)i;
        }
    }
    return -1;
}

// Write candidate idx into the decision with the reason that chose it.
static void pick(const embed_u8 *work, int idx, protocore_roam_reason reason)
{
    (void)work;
    const protocore_roam_neighbor *nb = RoamV.cand.list;

    RoamV.decision.roam = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = RoamV.decision.target_bssid, .src = nb[idx].bssid,
               .bytes = PROTOCORE_ROAM_BSSID_LEN);
    RoamV.decision.target_channel = nb[idx].channel;
    RoamV.decision.reason = reason;
}

void protocore_roam_decide(const embed_u8 *work)
{
    const embed_u8 *serving = RoamV.link.bssid;
    const embed_i8 serving_rssi = RoamV.link.rssi_dbm;
    const protocore_roam_neighbor *nb = RoamV.cand.list;
    const embed_u8 n = RoamV.cand.n;
    const protocore_roam_btm *btm = RoamV.rules.request;
    const protocore_roam_policy *policy = RoamV.rules.policy;

    RoamV.decision.roam = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = RoamV.decision.target_bssid, .val = 0, .bytes = PROTOCORE_ROAM_BSSID_LEN);
    RoamV.decision.target_channel = 0;
    RoamV.decision.reason = PROTOCORE_ROAM_NONE;
    if (!serving || (n && !nb))
    {
        return;
    }

    // The thresholds a null policy takes.
    const embed_i8 threshold = policy ? policy->roam_rssi_threshold_dbm : (embed_i8)-75;
    const embed_u8 hysteresis = policy ? policy->hysteresis_db : (embed_u8)8;

    const int best = best_other(serving, nb, n);

    // 1. Request Mode bit 2 (Disassociation Imminent): transition to the preferred candidate when the
    //    list holds it, else to the strongest. An empty candidate list stays.
    if (btm && btm->present && btm->disassoc_imminent)
    {
        int target = -1;
        if (btm->has_preferred)
        {
            target = find_bssid(btm->preferred_bssid, nb, n);
        }
        if (target < 0)
        {
            target = best;
        }
        if (target >= 0)
        {
            pick(work, target, PROTOCORE_ROAM_BTM_IMMINENT);
        }
        return;
    }

    // 2. A BTM Request naming a Preferred Candidate: transition when that candidate is in the list and
    //    is not weaker than the serving BSS.
    if (btm && btm->present && btm->has_preferred)
    {
        const int target = find_bssid(btm->preferred_bssid, nb, n);
        if (target >= 0 && nb[target].rssi_dbm >= serving_rssi)
        {
            pick(work, target, PROTOCORE_ROAM_BTM_SUGGESTED);
            return;
        }
    }

    // 3. Signal-driven: the serving BSS at or below the threshold, and the strongest candidate beating it
    //    by at least the hysteresis margin.
    if (best >= 0 && serving_rssi <= threshold && (int)nb[best].rssi_dbm >= (int)serving_rssi + (int)hysteresis)
    {
        pick(work, best, PROTOCORE_ROAM_LOW_RSSI);
        return;
    }

    // 4. Otherwise stay put.
}

void protocore_roam_parse_neighbor_report(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *elems = RoamV.nr.elems;
    const embed_word len = RoamV.nr.len;
    protocore_roam_neighbor *out = RoamV.nr.out;
    const embed_u8 max = RoamV.nr.max;

    RoamV.n = 0;
    if (!elems || !out)
    {
        return;
    }
    embed_u8 count = 0;
    embed_word off = 0;
    while (off + 2 <= len && count < max) // element header: Element ID + Length
    {
        const embed_u8 id = elems[off];
        const embed_u8 elen = elems[off + 1];
        if (off + 2 + elen > len) // a truncated element ends the walk
        {
            break;
        }
        if (id == PROTOCORE_ROAM_NR_ELEM_ID && elen >= PROTOCORE_ROAM_NR_BODY_MIN)
        {
            const embed_u8 *body = elems + off + 2;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out[count].bssid, .src = body, .bytes = PROTOCORE_ROAM_BSSID_LEN);
            out[count].channel = body[PROTOCORE_ROAM_NR_CHANNEL_OFF];
            out[count].rssi_dbm = PROTOCORE_ROAM_RSSI_UNKNOWN;
            count++;
        }
        off += (embed_word)2 + elen; // step over this element, matched or not
    }
    RoamV.n = count;
}

void protocore_roam_parse_btm_request(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *frame = RoamV.btm.frame;
    const embed_word len = RoamV.btm.len;
    protocore_roam_btm *out = &RoamV.hint;

    RoamV.ok = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    if (!frame || len < PROTOCORE_ROAM_BTM_FIXED_LEN || frame[0] != PROTOCORE_ROAM_WNM_CATEGORY ||
        frame[1] != PROTOCORE_ROAM_BTM_REQ_ACTION)
    {
        return;
    }
    const embed_u8 mode = frame[3]; // Request Mode
    out->present = EMBED_TRUE;
    out->disassoc_imminent = (mode & PROTOCORE_ROAM_BTM_DISASSOC) != 0;
    RoamV.ok = EMBED_TRUE;

    // Step past the optional fields to the BSS Transition Candidate List Entries.
    embed_word off = PROTOCORE_ROAM_BTM_FIXED_LEN;
    if (mode & PROTOCORE_ROAM_BTM_TERM_INCL) // BSS Termination Duration
    {
        off += PROTOCORE_ROAM_BTM_TERM_LEN;
    }
    if (mode & PROTOCORE_ROAM_BTM_ESS_DISASSOC) // Session Information URL: 1-octet length, then the URL
    {
        if (off >= len)
        {
            return; // a truncated tail leaves the Request Mode flags above standing
        }
        off += (embed_word)1 + frame[off];
    }
    // The first Neighbor Report element of the Preferred Candidate List is the highest-preference target.
    if ((mode & PROTOCORE_ROAM_BTM_PREF_LIST) && off + 2 + PROTOCORE_ROAM_BSSID_LEN <= len &&
        frame[off] == PROTOCORE_ROAM_NR_ELEM_ID && frame[off + 1] >= PROTOCORE_ROAM_NR_BODY_MIN)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->preferred_bssid, .src = frame + off + 2,
                   .bytes = PROTOCORE_ROAM_BSSID_LEN);
        out->has_preferred = EMBED_TRUE;
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
RoamVars RoamV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ROAMING
