// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sercos.c
 * @brief SERCOS III telegram + IDN codec (see sercos.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SERCOS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/sercos/sercos.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_sercos_idn(const embed_u8 *work)
{
    (void)work;
    embed_bool is_product = SercosV.idn_args.is_product;
    embed_u8 param_set = SercosV.idn_args.param_set;
    embed_u16 data_block = SercosV.idn_args.data_block;

    SercosV.value =
        (embed_u16)(((is_product ? 1u : 0u) << 15) | ((embed_u32)(param_set & 0x7) << 12) | (data_block & 0x0FFF));
}

void protocore_sercos_idn_parse(const embed_u8 *work)
{
    (void)work;
    embed_u16 idn = SercosV.idn_parse_args.idn;
    embed_bool *is_product = SercosV.idn_parse_args.is_product;
    embed_u8 *param_set = SercosV.idn_parse_args.param_set;
    embed_u16 *data_block = SercosV.idn_parse_args.data_block;

    if (is_product)
    {
        *is_product = (idn & 0x8000) != 0;
    }
    if (param_set)
    {
        *param_set = (embed_u8)((idn >> 12) & 0x7);
    }
    if (data_block)
    {
        *data_block = (embed_u16)(idn & 0x0FFF);
    }
}

void protocore_sercos_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 type = SercosV.build_args.type;
    embed_u8 phase = SercosV.build_args.phase;
    embed_u16 cycle = SercosV.build_args.cycle;
    const embed_u8 *data = SercosV.build_args.data;
    embed_word data_len = SercosV.build_args.data_len;
    embed_u8 *out = SercosV.build_args.out;
    embed_word cap = SercosV.build_args.cap;

    if (!out || (data_len && !data) || (type != SERCOS_TEL_MDT && type != SERCOS_TEL_AT))
    {
        SercosV.n = 0;
        return;
    }
    embed_word n = SERCOS_HDR_LEN + data_len;
    if (n > cap)
    {
        SercosV.n = 0;
        return;
    }
    out[0] = type;
    out[1] = phase;
    out[2] = (embed_u8)cycle; // little-endian cycle count
    out[3] = (embed_u8)(cycle >> 8);
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + SERCOS_HDR_LEN, .src = data, .bytes = data_len);
    }
    SercosV.n = n;
}

void protocore_sercos_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *frame = SercosV.parse_args.frame;
    embed_word len = SercosV.parse_args.len;
    SercosTelegram *out = SercosV.parse_args.out;

    if (!frame || !out || len < SERCOS_HDR_LEN)
    {
        SercosV.ok = EMBED_FALSE;
        return;
    }
    if (frame[0] != SERCOS_TEL_MDT && frame[0] != SERCOS_TEL_AT)
    {
        SercosV.ok = EMBED_FALSE;
        return;
    }
    out->type = frame[0];
    out->phase = frame[1];
    out->cycle = (embed_u16)(frame[2] | (frame[3] << 8));
    out->data = (len > SERCOS_HDR_LEN) ? (frame + SERCOS_HDR_LEN) : EMBED_NULL;
    out->data_len = len - SERCOS_HDR_LEN;
    SercosV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
SercosVars SercosV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SERCOS
