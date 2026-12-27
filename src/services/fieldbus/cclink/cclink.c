// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cclink.c
 * @brief CC-Link cyclic fieldbus frame codec (see cclink.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CCLINK

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/cclink/cclink.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_cclink_sum(const uint8_t *work);

void protocore_cclink_sum(const uint8_t *work)
{
    (void)work;
    const uint8_t *bytes = CclinkV.sum_args.bytes;
    embed_word len = CclinkV.sum_args.len;

    uint8_t sum = 0;
    for (embed_word i = 0; i < len; i++)
    {
        sum = (uint8_t)(sum + bytes[i]);
    }
    CclinkV.value = sum;
}

void protocore_cclink_build(const uint8_t *work)
{
    uint8_t station = CclinkV.build_args.station;
    uint8_t command = CclinkV.build_args.command;
    const uint8_t *bits = CclinkV.build_args.bits;
    embed_word bit_len = CclinkV.build_args.bit_len;
    const uint8_t *words = CclinkV.build_args.words;
    embed_word word_len = CclinkV.build_args.word_len;
    uint8_t *out = CclinkV.build_args.out;
    embed_word cap = CclinkV.build_args.cap;

    if (!out || (bit_len && !bits) || (word_len && !words) || station > 63)
    {
        CclinkV.n = 0;
        return;
    }
    embed_word n = 2 + bit_len + word_len + 1;
    if (n > cap)
    {
        CclinkV.n = 0;
        return;
    }
    embed_word i = 0;
    out[i++] = station;
    out[i++] = command;
    if (bit_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = bits, .bytes = bit_len);
        i += bit_len;
    }
    if (word_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = words, .bytes = word_len);
        i += word_len;
    }
    CclinkV.sum_args.bytes = out;
    CclinkV.sum_args.len = i;
    protocore_cclink_sum(work);
    out[i] = CclinkV.value; // checksum over station..last data
    i++;
    CclinkV.n = i;
}

void protocore_cclink_parse(const uint8_t *work)
{
    const uint8_t *frame = CclinkV.parse_args.frame;
    embed_word len = CclinkV.parse_args.len;
    CcLinkFrame *out = CclinkV.parse_args.out;

    if (!frame || !out || len < 3) // station + command + checksum
    {
        CclinkV.ok = EMBED_FALSE;
        return;
    }
    embed_word body = len - 1;
    CclinkV.sum_args.bytes = frame;
    CclinkV.sum_args.len = body;
    protocore_cclink_sum(work);
    if (CclinkV.value != frame[body])
    {
        CclinkV.ok = EMBED_FALSE;
        return;
    }
    out->station = frame[0];
    out->command = frame[1];
    out->payload = (body > 2) ? (frame + 2) : NULL;
    out->payload_len = body - 2;
    CclinkV.ok = EMBED_TRUE;
}

void protocore_cclink_get_bit(const uint8_t *work)
{
    (void)work;
    const uint8_t *bits = CclinkV.get_bit_args.bits;
    embed_word bit_len = CclinkV.get_bit_args.bit_len;
    embed_word index = CclinkV.get_bit_args.index;

    if (!bits || index / 8 >= bit_len)
    {
        CclinkV.ok = EMBED_FALSE;
        return;
    }
    CclinkV.ok = (bits[index / 8] >> (index % 8)) & 1u;
}

void protocore_cclink_set_bit(const uint8_t *work)
{
    (void)work;
    uint8_t *bits = CclinkV.set_bit_args.bits;
    embed_word bit_len = CclinkV.set_bit_args.bit_len;
    embed_word index = CclinkV.set_bit_args.index;
    embed_bool value = CclinkV.set_bit_args.value;

    if (!bits || index / 8 >= bit_len)
    {
        return;
    }
    uint8_t bit_mask = (uint8_t)(1u << (index % 8));
    if (value)
    {
        bits[index / 8] |= bit_mask;
    }
    else
    {
        bits[index / 8] &= (uint8_t)~bit_mask;
    }
}

void protocore_cclink_get_word(const uint8_t *work)
{
    (void)work;
    const uint8_t *words = CclinkV.get_word_args.words;
    embed_word word_len = CclinkV.get_word_args.word_len;
    embed_word index = CclinkV.get_word_args.index;

    embed_word off = index * 2;
    if (!words || off + 1 >= word_len)
    {
        CclinkV.u16 = 0;
        return;
    }
    CclinkV.u16 = (uint16_t)(words[off] | (words[off + 1] << 8)); // little-endian
}

/** @brief The operands and the outcome. */
CclinkVars CclinkV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CCLINK
