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

void protocore_interbus_fcs(const uint8_t *work);

void protocore_interbus_fcs(const uint8_t *work)
{
    (void)work;
    const uint8_t *bytes = InterbusV.fcs_args.bytes;
    embed_word len = InterbusV.fcs_args.len;

    // CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, xorout 0 - cataloged as CRC-16/IBM-3740.
    CrcV.args.params = &PROTOCORE_CRC16_IBM_3740;
    CrcV.args.data = bytes;
    CrcV.args.len = len;
    Crc.compute(work);
    InterbusV.value = (uint16_t)CrcV.value;
}

void protocore_interbus_build(const uint8_t *work)
{
    const uint16_t *words = InterbusV.build_args.words;
    embed_word word_count = InterbusV.build_args.word_count;
    uint8_t *out = InterbusV.build_args.out;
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
    out[i++] = (uint8_t)(PROTOCORE_INTERBUS_LOOPBACK >> 8);
    out[i++] = (uint8_t)PROTOCORE_INTERBUS_LOOPBACK;
    for (embed_word w = 0; w < word_count; w++)
    {
        out[i++] = (uint8_t)(words[w] >> 8); // big-endian
        out[i++] = (uint8_t)words[w];
    }
    InterbusV.fcs_args.bytes = out;
    InterbusV.fcs_args.len = i;
    protocore_interbus_fcs(work);
    uint16_t crc = InterbusV.value; // FCS over loopback + words
    out[i++] = (uint8_t)(crc >> 8);
    out[i++] = (uint8_t)crc;
    InterbusV.n = i;
}

void protocore_interbus_parse(const uint8_t *work)
{
    const uint8_t *frame = InterbusV.parse_args.frame;
    embed_word len = InterbusV.parse_args.len;
    uint16_t *out_words = InterbusV.parse_args.out_words;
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
    uint16_t want = InterbusV.value;
    uint16_t got = (uint16_t)((frame[len - 2] << 8) | frame[len - 1]);
    if (want != got)
    {
        InterbusV.ok = EMBED_FALSE;
        return;
    }
    for (embed_word w = 0; w < word_count; w++)
    {
        out_words[w] = (uint16_t)((frame[2 + w * 2] << 8) | frame[2 + w * 2 + 1]);
    }
    *out_count = word_count;
    InterbusV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
InterbusVars InterbusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_INTERBUS
