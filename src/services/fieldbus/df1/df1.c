// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file df1.c
 * @brief Allen-Bradley DF1 full-duplex frame builder + parser (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DF1

#include "services/fieldbus/df1/df1.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_ARC

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_df1_bcc(const embed_u8 *work);

void protocore_df1_bcc(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = Df1V.bcc_args.data;
    embed_word len = Df1V.bcc_args.len;

    embed_u8 s = 0;
    for (embed_word i = 0; i < len; i++)
    {
        s = (embed_u8)(s + data[i]);
    }
    Df1V.value = (embed_u8)(0u - s); // 2's complement (modulo 256)
}

// DF1's block check is the reflected CRC-16 (poly 0xA001 = reflect(0x8005), init 0, no final XOR), cataloged
// as CRC-16/ARC. The data and the ETX are two runs, folded into one register.
static embed_u16 df1_crc_data_plus_etx(const embed_u8 *work, const embed_u8 *data, embed_word len, embed_u8 etx)
{
    CrcV.args.params = &PROTOCORE_CRC16_ARC;
    Crc.begin(work);
    CrcV.args.crc = CrcV.value;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.update(work);
    CrcV.args.crc = CrcV.value;
    CrcV.args.data = &etx;
    CrcV.args.len = 1;
    Crc.update(work);
    CrcV.args.crc = CrcV.value;
    Crc.final(work);
    return (embed_u16)CrcV.value;
}

void protocore_df1_crc(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = Df1V.crc_args.data;
    embed_word len = Df1V.crc_args.len;

    CrcV.args.params = &PROTOCORE_CRC16_ARC;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(work);
    Df1V.u16 = (embed_u16)CrcV.value;
}

void protocore_df1_build_frame(const embed_u8 *work)
{
    embed_u8 *buf = Df1V.build_frame_args.buf;
    embed_word cap = Df1V.build_frame_args.cap;
    const embed_u8 *data = Df1V.build_frame_args.data;
    embed_word data_len = Df1V.build_frame_args.data_len;
    Df1Check check = Df1V.build_frame_args.check;

    if (!buf || (data_len && !data))
    {
        Df1V.n = 0;
        return;
    }
    embed_word stuffed = data_len;
    for (embed_word i = 0; i < data_len; i++)
    {
        if (data[i] == DF1_DLE)
        {
            stuffed++; // a DLE data byte is doubled on the wire
        }
    }
    embed_word checklen = (check == DF1_CHECK_CRC) ? 2 : 1;
    embed_word total = 2 + stuffed + 2 + checklen; // DLE STX + data + DLE ETX + check
    if (total > cap)
    {
        Df1V.n = 0;
        return;
    }

    embed_word p = 0;
    buf[p++] = DF1_DLE;
    buf[p++] = DF1_STX;
    for (embed_word i = 0; i < data_len; i++)
    {
        buf[p++] = data[i];
        if (data[i] == DF1_DLE)
        {
            buf[p++] = DF1_DLE;
        }
    }
    buf[p++] = DF1_DLE;
    buf[p++] = DF1_ETX;

    if (check == DF1_CHECK_CRC)
    {
        embed_u16 c = df1_crc_data_plus_etx(work, data, data_len, DF1_ETX);
        buf[p++] = (embed_u8)(c & 0xFF); // low byte first
        buf[p++] = (embed_u8)(c >> 8);
    }
    else
    {
        Df1V.bcc_args.data = data;
        Df1V.bcc_args.len = data_len;
        protocore_df1_bcc(work);
        buf[p++] = Df1V.value; // BCC excludes the ETX
    }
    Df1V.n = p;
}

void protocore_df1_parse_frame(const embed_u8 *work)
{
    const embed_u8 *buf = Df1V.parse_frame_args.buf;
    embed_word len = Df1V.parse_frame_args.len;
    Df1Check check = Df1V.parse_frame_args.check;
    embed_u8 *out = Df1V.parse_frame_args.out;
    embed_word out_cap = Df1V.parse_frame_args.out_cap;
    embed_word *out_len = Df1V.parse_frame_args.out_len;

    embed_word checklen = (check == DF1_CHECK_CRC) ? 2 : 1;
    if (!buf || !out || len < 4 + checklen) // DLE STX DLE ETX + check
    {
        Df1V.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != DF1_DLE || buf[1] != DF1_STX)
    {
        Df1V.ok = EMBED_FALSE;
        return;
    }

    embed_word i = 2;
    embed_word o = 0;
    embed_bool ended = EMBED_FALSE;
    while (i < len && !ended)
    {
        // A DLE starts a pair. DLE DLE is one 0x10 data byte, and DLE ETX ends the data. Any other symbol after a DLE,
        // or a DLE at the end of the frame, is an error.
        const embed_bool dle = buf[i] == DF1_DLE;
        const embed_u8 next = (dle && i + 1u < len) ? buf[i + 1u] : 0u;
        if (dle && next != DF1_DLE && next != DF1_ETX)
        {
            Df1V.ok = EMBED_FALSE;
            return;
        }
        ended = dle && next == DF1_ETX;
        if (!ended && o >= out_cap)
        {
            Df1V.ok = EMBED_FALSE;
            return;
        }
        if (!ended)
        {
            out[o] = buf[i];
            o++;
        }
        i += dle ? 2u : 1u;
    }
    if (!ended)
    {
        Df1V.ok = EMBED_FALSE;
        return;
    }

    if (check == DF1_CHECK_CRC)
    {
        if (i + 2 > len)
        {
            Df1V.ok = EMBED_FALSE;
            return;
        }
        embed_u16 c = df1_crc_data_plus_etx(work, out, o, DF1_ETX);
        embed_u16 got = (embed_u16)(buf[i] | ((embed_u16)buf[i + 1] << 8)); // low byte first
        if (c != got)
        {
            Df1V.ok = EMBED_FALSE;
            return;
        }
    }
    else
    {
        if (i + 1 > len)
        {
            Df1V.ok = EMBED_FALSE;
            return;
        }
        Df1V.bcc_args.data = out;
        Df1V.bcc_args.len = o;
        protocore_df1_bcc(work);
        if (Df1V.value != buf[i])
        {
            Df1V.ok = EMBED_FALSE;
            return;
        }
    }
    if (out_len)
    {
        *out_len = o;
    }
    Df1V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Df1Vars Df1V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DF1
