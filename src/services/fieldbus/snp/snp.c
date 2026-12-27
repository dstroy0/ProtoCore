// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snp.c
 * @brief GE Fanuc SNP serial frame codec (see snp.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SNP

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/snp/snp.h"

EMBED_BEGIN_DECLS

// GFK-0582D p. 7-62: seed zero, then per byte XOR into the accumulator and rotate it left one bit with the top bit
// wrapping into the bottom. The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_snp_bcc(const embed_u8 *work);

void protocore_snp_bcc(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *bytes = SnpV.bcc_args.bytes;
    embed_word len = SnpV.bcc_args.len;

    embed_u8 bcc = 0;
    for (embed_word i = 0; i < len; i++)
    {
        bcc = (embed_u8)(bcc ^ bytes[i]);
        bcc = (embed_u8)((bcc << 1) | (bcc >> 7));
    }
    SnpV.value = bcc;
}

void protocore_snp_build(const embed_u8 *work)
{
    embed_u8 control = SnpV.build_args.control;
    const embed_u8 *data = SnpV.build_args.data;
    embed_word data_len = SnpV.build_args.data_len;
    embed_u8 *out = SnpV.build_args.out;
    embed_word cap = SnpV.build_args.cap;

    if (!out || (data_len && !data) || data_len > 255)
    {
        SnpV.n = 0;
        return;
    }
    embed_word n = 2 + data_len + 1; // control + length + data + BCC
    if (n > cap)
    {
        SnpV.n = 0;
        return;
    }
    out[0] = control;
    out[1] = (embed_u8)data_len;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 2, .src = data, .bytes = data_len);
    }
    SnpV.bcc_args.bytes = out;
    SnpV.bcc_args.len = 2 + data_len;
    protocore_snp_bcc(work);
    out[2 + data_len] = SnpV.value; // BCC over control..last data
    SnpV.n = n;
}

void protocore_snp_parse(const embed_u8 *work)
{
    const embed_u8 *frame = SnpV.parse_args.frame;
    embed_word len = SnpV.parse_args.len;
    SnpFrame *out = SnpV.parse_args.out;

    if (!frame || !out || len < 3) // control + length + BCC
    {
        SnpV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 data_len = frame[1];
    embed_word expect = 2 + (embed_word)data_len + 1;
    if (len < expect)
    {
        SnpV.ok = EMBED_FALSE;
        return;
    }
    SnpV.bcc_args.bytes = frame;
    SnpV.bcc_args.len = 2 + data_len;
    protocore_snp_bcc(work);
    if (SnpV.value != frame[2 + data_len])
    {
        SnpV.ok = EMBED_FALSE;
        return;
    }
    out->control = frame[0];
    out->data = data_len ? (frame + 2) : EMBED_NULL;
    out->data_len = data_len;
    SnpV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
SnpVars SnpV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNP
