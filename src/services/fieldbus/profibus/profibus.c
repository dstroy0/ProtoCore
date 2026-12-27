// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file profibus.c
 * @brief PROFIBUS-DP FDL telegram codec (see profibus.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PROFIBUS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/profibus/profibus.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// The entries that this file calls before their definitions.
void protocore_profibus_fcs(const embed_u8 *work);

void protocore_profibus_fcs(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *bytes = ProfibusV.fcs_args.bytes;
    embed_word len = ProfibusV.fcs_args.len;

    embed_u8 sum = 0;
    for (embed_word i = 0; i < len; i++)
    {
        sum = (embed_u8)(sum + bytes[i]);
    }
    ProfibusV.value = sum;
}

void protocore_profibus_build_sd1(const embed_u8 *work)
{
    embed_u8 da = ProfibusV.build_sd1_args.da;
    embed_u8 sa = ProfibusV.build_sd1_args.sa;
    embed_u8 fc = ProfibusV.build_sd1_args.fc;
    embed_u8 *out = ProfibusV.build_sd1_args.out;
    embed_word cap = ProfibusV.build_sd1_args.cap;

    if (!out || cap < 6)
    {
        ProfibusV.n = 0;
        return;
    }
    out[0] = PB_SD1;
    out[1] = da;
    out[2] = sa;
    out[3] = fc;
    embed_u8 body[3] = {da, sa, fc};
    ProfibusV.fcs_args.bytes = body;
    ProfibusV.fcs_args.len = 3;
    protocore_profibus_fcs(work);
    out[4] = ProfibusV.value;
    out[5] = PB_ED;
    ProfibusV.n = 6;
}

void protocore_profibus_build_sd2(const embed_u8 *work)
{
    embed_u8 da = ProfibusV.build_sd2_args.da;
    embed_u8 sa = ProfibusV.build_sd2_args.sa;
    embed_u8 fc = ProfibusV.build_sd2_args.fc;
    const embed_u8 *data = ProfibusV.build_sd2_args.data;
    embed_word data_len = ProfibusV.build_sd2_args.data_len;
    embed_u8 *out = ProfibusV.build_sd2_args.out;
    embed_word cap = ProfibusV.build_sd2_args.cap;

    // LE counts DA + SA + FC + the PDU and ranges 4 to 249. Thus the PDU is 1 to 246 octets. A
    // zero-octet data unit would make LE 3; SD1 is the format for a telegram with no data field.
    if (!out || (data_len && !data) || data_len == 0 || data_len > 246)
    {
        ProfibusV.n = 0;
        return;
    }
    // SD2 LE LEr SD2 DA SA FC [data] FCS ED
    embed_word n = 4 + 3 + data_len + 2; // (SD2,LE,LEr,SD2) + (DA,SA,FC) + data + (FCS,ED)
    if (n > cap)
    {
        ProfibusV.n = 0;
        return;
    }
    embed_u8 le = (embed_u8)(3 + data_len); // length of DA+SA+FC+data
    embed_word i = 0;
    out[i++] = PB_SD2;
    out[i++] = le;
    out[i++] = le; // LEr (redundant length)
    out[i++] = PB_SD2;
    out[i++] = da;
    out[i++] = sa;
    out[i++] = fc;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = data, .bytes = data_len);
    i += data_len;
    // FCS over DA+SA+FC+data (out[4 .. 4+le-1]).
    ProfibusV.fcs_args.bytes = out + 4;
    ProfibusV.fcs_args.len = le;
    protocore_profibus_fcs(work);
    out[i++] = ProfibusV.value;
    out[i++] = PB_ED;
    ProfibusV.n = i;
}

void protocore_profibus_build_sd3(const embed_u8 *work)
{
    embed_u8 da = ProfibusV.build_sd3_args.da;
    embed_u8 sa = ProfibusV.build_sd3_args.sa;
    embed_u8 fc = ProfibusV.build_sd3_args.fc;
    const embed_u8 *data = ProfibusV.build_sd3_args.data;
    embed_u8 *out = ProfibusV.build_sd3_args.out;
    embed_word cap = ProfibusV.build_sd3_args.cap;

    if (!out || !data || cap < 14) // SD3 DA SA FC data[8] FCS ED
    {
        ProfibusV.n = 0;
        return;
    }
    out[0] = PB_SD3;
    out[1] = da;
    out[2] = sa;
    out[3] = fc;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = data, .bytes = 8);
    ProfibusV.fcs_args.bytes = out + 1;
    ProfibusV.fcs_args.len = 11;
    protocore_profibus_fcs(work);
    out[12] = ProfibusV.value; // FCS over DA+SA+FC+data(8)
    out[13] = PB_ED;
    ProfibusV.n = 14;
}

// SD3 fixed-length telegram: SD3 DA SA FC data[8] FCS ED (14 octets).
static void pb_parse_sd3(const embed_u8 *work)
{
    const embed_u8 *frame = ProfibusV.parse_args.frame;
    embed_word len = ProfibusV.parse_args.len;
    PbTelegram *out = ProfibusV.parse_args.out;

    if (len < 14)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    ProfibusV.fcs_args.bytes = frame + 1;
    ProfibusV.fcs_args.len = 11;
    protocore_profibus_fcs(work);
    if (ProfibusV.value != frame[12] || frame[13] != PB_ED)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    out->sd = PB_SD3;
    out->da = frame[1];
    out->sa = frame[2];
    out->fc = frame[3];
    out->data = frame + 4;
    out->data_len = 8;
    ProfibusV.ok = EMBED_TRUE;
}

// SD1 no-data telegram: SD1 DA SA FC FCS ED (6 octets).
static void pb_parse_sd1(const embed_u8 *work)
{
    const embed_u8 *frame = ProfibusV.parse_args.frame;
    PbTelegram *out = ProfibusV.parse_args.out;

    embed_u8 body[3] = {frame[1], frame[2], frame[3]}; // len >= 6 already guaranteed by Profibus.parse
    ProfibusV.fcs_args.bytes = body;
    ProfibusV.fcs_args.len = 3;
    protocore_profibus_fcs(work);
    ProfibusV.fcs_args.bytes = EMBED_NULL;
    if (ProfibusV.value != frame[4] || frame[5] != PB_ED)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    out->sd = PB_SD1;
    out->da = frame[1];
    out->sa = frame[2];
    out->fc = frame[3];
    out->data = EMBED_NULL;
    out->data_len = 0;
    ProfibusV.ok = EMBED_TRUE;
}

// SD2 variable-length telegram: SD2 LE LEr SD2 DA SA FC [data] FCS ED.
static void pb_parse_sd2(const embed_u8 *work)
{
    const embed_u8 *frame = ProfibusV.parse_args.frame;
    embed_word len = ProfibusV.parse_args.len;
    PbTelegram *out = ProfibusV.parse_args.out;

    if (len < 9)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 le = frame[1];
    if (frame[2] != le || frame[3] != PB_SD2)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    if (le < 4) // LE counts DA + SA + FC + the PDU, and the PDU is at least one octet
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    embed_word total = 4 + le + 2; // header(4) + le body + FCS + ED
    if (len < total)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    ProfibusV.fcs_args.bytes = frame + 4;
    ProfibusV.fcs_args.len = le;
    protocore_profibus_fcs(work);
    if (ProfibusV.value != frame[4 + le] || frame[4 + le + 1] != PB_ED)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    out->sd = PB_SD2;
    out->da = frame[4];
    out->sa = frame[5];
    out->fc = frame[6];
    // The check above holds le at 4 or more. Thus the PDU has 1 octet or more, and the widening keeps the value.
    out->data = frame + 7;
    out->data_len = (embed_word)le - 3u;

    ProfibusV.ok = EMBED_TRUE;
}

void protocore_profibus_parse(const embed_u8 *work)
{
    const embed_u8 *frame = ProfibusV.parse_args.frame;
    embed_word len = ProfibusV.parse_args.len;
    const PbTelegram *out = ProfibusV.parse_args.out;

    if (!frame || !out || len < 6)
    {
        ProfibusV.ok = EMBED_FALSE;
        return;
    }
    if (frame[0] == PB_SD3)
    {
        pb_parse_sd3(work);
        return;
    }
    if (frame[0] == PB_SD1)
    {
        pb_parse_sd1(work);
        return;
    }
    if (frame[0] == PB_SD2)
    {
        pb_parse_sd2(work);
        return;
    }
    ProfibusV.ok = EMBED_FALSE;
}

/** @brief The operands and the outcome. */
ProfibusVars ProfibusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROFIBUS
