// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file directnet.c
 * @brief AutomationDirect / Koyo DirectNET serial frame codec (see directnet.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DIRECTNET

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/directnet/directnet.h"

EMBED_BEGIN_DECLS

static char hex_digit(embed_u8 nibble)
{
    nibble &= 0x0F;
    return (char)(nibble < 10 ? ('0' + nibble) : ('A' + nibble - 10));
}
// Write @p value as @p digits ASCII-hex chars (big-endian) at p.
static void put_hex(embed_u8 *p, embed_u32 value, int digits)
{
    for (int i = 0; i < digits; i++)
    {
        p[i] = (embed_u8)hex_digit((embed_u8)(value >> (4 * (digits - 1 - i))));
    }
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_directnet_lrc(const embed_u8 *work);

void protocore_directnet_lrc(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *bytes = DirectnetV.lrc_args.bytes;
    embed_word len = DirectnetV.lrc_args.len;

    embed_u8 lrc = 0;
    for (embed_word i = 0; i < len; i++)
    {
        lrc ^= bytes[i];
    }
    DirectnetV.value = lrc;
}

void protocore_directnet_header(const embed_u8 *work)
{
    embed_u8 slave = DirectnetV.header_args.slave;
    embed_u8 type = DirectnetV.header_args.type;
    embed_u16 address = DirectnetV.header_args.address;
    embed_u8 blocks = DirectnetV.header_args.blocks;
    embed_u8 *out = DirectnetV.header_args.out;
    embed_word cap = DirectnetV.header_args.cap;

    // SOH + slave(2) + type(1) + addr(4) + blocks(2) + ETB + LRC = 11 bytes.
    const embed_word n = 1 + 2 + 1 + 4 + 2 + 1 + 1;
    if (!out || cap < n)
    {
        DirectnetV.n = 0;
        return;
    }
    embed_word i = 0;
    out[i++] = DNET_SOH;
    put_hex(out + i, slave, 2);
    i += 2;
    out[i++] = type;
    put_hex(out + i, address, 4);
    i += 4;
    put_hex(out + i, blocks, 2);
    i += 2;
    out[i++] = DNET_ETB;
    // LRC over the framed body (slave..ETB), i.e. everything after SOH up to and including ETB.
    DirectnetV.lrc_args.bytes = out + 1;
    DirectnetV.lrc_args.len = i - 1;
    protocore_directnet_lrc(work);
    out[i] = DirectnetV.value;
    i++;
    DirectnetV.n = i;
}

void protocore_directnet_data(const embed_u8 *work)
{
    const embed_u8 *data = DirectnetV.data_args.data;
    embed_word data_len = DirectnetV.data_args.data_len;
    embed_u8 *out = DirectnetV.data_args.out;
    embed_word cap = DirectnetV.data_args.cap;

    if (!out || (data_len && !data))
    {
        DirectnetV.n = 0;
        return;
    }
    embed_word n = 1 + data_len + 1 + 1; // STX + data + ETX + LRC
    if (n > cap)
    {
        DirectnetV.n = 0;
        return;
    }
    embed_word i = 0;
    out[i++] = DNET_STX;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = data, .bytes = data_len);
        i += data_len;
    }
    out[i++] = DNET_ETX;
    // LRC over data..ETX (everything after STX up to and including ETX).
    DirectnetV.lrc_args.bytes = out + 1;
    DirectnetV.lrc_args.len = i - 1;
    protocore_directnet_lrc(work);
    out[i] = DirectnetV.value;
    i++;
    DirectnetV.n = i;
}

void protocore_directnet_data_parse(const embed_u8 *work)
{
    const embed_u8 *frame = DirectnetV.data_parse_args.frame;
    embed_word len = DirectnetV.data_parse_args.len;
    const embed_u8 **data = DirectnetV.data_parse_args.data;
    embed_word *data_len = DirectnetV.data_parse_args.data_len;

    if (!frame || len < 3) // STX + ETX + LRC minimum
    {
        DirectnetV.ok = EMBED_FALSE;
        return;
    }
    if (frame[0] != DNET_STX)
    {
        DirectnetV.ok = EMBED_FALSE;
        return;
    }
    // The byte before the LRC must be ETX.
    embed_word etx_idx = len - 2;
    if (frame[etx_idx] != DNET_ETX)
    {
        DirectnetV.ok = EMBED_FALSE;
        return;
    }
    DirectnetV.lrc_args.bytes = frame + 1;
    DirectnetV.lrc_args.len = len - 2;
    protocore_directnet_lrc(work);
    if (DirectnetV.value != frame[len - 1]) // over data..ETX
    {
        DirectnetV.ok = EMBED_FALSE;
        return;
    }
    if (data)
    {
        *data = (etx_idx > 1) ? (frame + 1) : EMBED_NULL;
    }
    if (data_len)
    {
        *data_len = etx_idx - 1;
    }
    DirectnetV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
DirectnetVars DirectnetV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DIRECTNET
