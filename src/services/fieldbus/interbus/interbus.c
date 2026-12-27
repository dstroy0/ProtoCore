// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file interbus.c
 * @brief INTERBUS summation-frame codec (see interbus.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_INTERBUS

#include "services/fieldbus/interbus/interbus.h"

#include "shared/crc/crc.h" // PROTOCORE_CRC16_IBM_3740

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_interbus_fcs(const embed_u8 *work);

void protocore_interbus_fcs(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *bytes = InterbusV.fcs_args.bytes;
    embed_word len = InterbusV.fcs_args.len;

    // CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, xorout 0 - cataloged as CRC-16/IBM-3740.
    CrcV.args.params = &PROTOCORE_CRC16_IBM_3740;
    CrcV.args.data = bytes;
    CrcV.args.len = len;
    Crc.compute(work);
    InterbusV.value = (embed_u16)CrcV.value;
}

void protocore_interbus_build(const embed_u8 *work)
{
    const embed_u16 *words = InterbusV.build_args.words;
    embed_word word_count = InterbusV.build_args.word_count;
    embed_u8 *out = InterbusV.build_args.out;
    embed_word cap = InterbusV.build_args.cap;

    if (!out || (word_count && !words))
    {
        InterbusV.n = 0;
        return;
    }
    embed_word n = 2 + word_count * 2 + 2; // loopback + words + FCS
    if (n > cap)
    {
        InterbusV.n = 0;
        return;
    }
    embed_word i = 0;
    out[i++] = (embed_u8)(PROTOCORE_INTERBUS_LOOPBACK >> 8);
    out[i++] = (embed_u8)PROTOCORE_INTERBUS_LOOPBACK;
    for (embed_word w = 0; w < word_count; w++)
    {
        out[i++] = (embed_u8)(words[w] >> 8); // big-endian
        out[i++] = (embed_u8)words[w];
    }
    InterbusV.fcs_args.bytes = out;
    InterbusV.fcs_args.len = i;
    protocore_interbus_fcs(work);
    embed_u16 crc = InterbusV.value; // FCS over loopback + words
    out[i++] = (embed_u8)(crc >> 8);
    out[i++] = (embed_u8)crc;
    InterbusV.n = i;
}

void protocore_interbus_parse(const embed_u8 *work)
{
    const embed_u8 *frame = InterbusV.parse_args.frame;
    embed_word len = InterbusV.parse_args.len;
    embed_u16 *out_words = InterbusV.parse_args.out_words;
    embed_word max_words = InterbusV.parse_args.max_words;
    embed_word *out_count = InterbusV.parse_args.out_count;

    if (!frame || !out_words || !out_count || len < 4) // loopback + FCS minimum
    {
        InterbusV.ok = EMBED_FALSE;
        return;
    }
    if (((frame[0] << 8) | frame[1]) != PROTOCORE_INTERBUS_LOOPBACK)
    {
        InterbusV.ok = EMBED_FALSE;
        return;
    }
    if ((len - 4) % 2 != 0) // the words region must be whole 16-bit words
    {
        InterbusV.ok = EMBED_FALSE;
        return;
    }
    embed_word word_count = (len - 4) / 2;
    if (word_count > max_words)
    {
        InterbusV.ok = EMBED_FALSE;
        return;
    }
    InterbusV.fcs_args.bytes = frame;
    InterbusV.fcs_args.len = len - 2;
    protocore_interbus_fcs(work);
    embed_u16 want = InterbusV.value;
    embed_u16 got = (embed_u16)((frame[len - 2] << 8) | frame[len - 1]);
    if (want != got)
    {
        InterbusV.ok = EMBED_FALSE;
        return;
    }
    for (embed_word w = 0; w < word_count; w++)
    {
        out_words[w] = (embed_u16)((frame[2 + w * 2] << 8) | frame[2 + w * 2 + 1]);
    }
    *out_count = word_count;
    InterbusV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
InterbusVars InterbusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_INTERBUS
