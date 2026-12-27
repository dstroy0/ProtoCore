// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pn532.c
 * @brief PN532 NFC frame codec - implementation.
 *
 * Normal information frame: 00 | 00 FF | LEN | LCS | TFI | PData | DCS | 00, where
 * (LEN + LCS) & 0xFF == 0 and (TFI + sum(PData) + DCS) & 0xFF == 0 (PN532 User Manual).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PN532

#include "server/peripherals/pn532/pn532.h"

EMBED_BEGIN_DECLS

static const embed_u8 ACK[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_pn532_build_frame(const embed_u8 *work)
{
    (void)work;
    embed_u8 tfi = Pn532V.build_frame_args.tfi;
    const embed_u8 *data = Pn532V.build_frame_args.data;
    embed_u8 len = Pn532V.build_frame_args.len;
    embed_u8 *out = Pn532V.build_frame_args.out;
    embed_u16 cap = Pn532V.build_frame_args.cap;

    if (!out || len > PROTOCORE_PN532_MAX_DATA || (data == EMBED_NULL && len > 0))
    {
        Pn532V.len = 0;
        return;
    }
    embed_u16 total = (embed_u16)(8 + len); // preamble+start(3) + LEN+LCS(2) + TFI + data + DCS + postamble
    if (total > cap)
    {
        Pn532V.len = 0;
        return;
    }
    embed_u8 frame_len = (embed_u8)(1 + len); // TFI + PData
    out[0] = 0x00;
    out[1] = 0x00;
    out[2] = 0xFF;
    out[3] = frame_len;
    out[4] = (embed_u8)(0x100 - frame_len); // LCS: LEN + LCS == 0
    out[5] = tfi;
    embed_u8 sum = tfi;
    for (embed_u8 i = 0; i < len; i++)
    {
        out[6 + i] = data[i];
        sum = (embed_u8)(sum + data[i]);
    }
    out[6 + len] = (embed_u8)(0x100 - sum); // DCS: TFI + sum(PData) + DCS == 0
    out[7 + len] = 0x00;                    // postamble
    Pn532V.len = total;
}

void protocore_pn532_parse_frame(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *raw = Pn532V.parse_frame_args.raw;
    embed_u16 len = Pn532V.parse_frame_args.len;
    embed_u8 *tfi = Pn532V.parse_frame_args.tfi;
    const embed_u8 **pdata = Pn532V.parse_frame_args.pdata;
    embed_u8 *pdata_len = Pn532V.parse_frame_args.pdata_len;

    if (!raw || len < 1)
    {
        Pn532V.n = 0;
        return;
    }
    if (raw[0] != 0x00)
    {
        Pn532V.n = -1;
        return; // preamble
    }
    if (len < 5)
    {
        Pn532V.n = 0;
        return; // need 00 00 FF LEN LCS
    }
    if (raw[1] != 0x00 || raw[2] != 0xFF)
    {
        Pn532V.n = -1;
        return; // start code
    }
    embed_u8 frame_len = raw[3];
    if ((embed_u8)(frame_len + raw[4]) != 0)
    {
        Pn532V.n = -1;
        return; // length checksum
    }
    if (frame_len == 0 || frame_len > PROTOCORE_PN532_MAX_DATA + 1)
    {
        Pn532V.n = -1;
        return; // no TFI, or implausible length
    }
    embed_u16 total = (embed_u16)(7 + frame_len);
    if (len < total)
    {
        Pn532V.n = 0;
        return; // wait for TFI + PData + DCS + postamble
    }
    embed_u8 sum = 0;
    for (embed_u8 i = 0; i < frame_len; i++)
    {
        sum = (embed_u8)(sum + raw[5 + i]); // TFI + PData
    }
    if ((embed_u8)(sum + raw[5 + frame_len]) != 0)
    {
        Pn532V.n = -1;
        return; // data checksum
    }
    if (tfi)
    {
        *tfi = raw[5];
    }
    if (pdata)
    {
        *pdata = &raw[6];
    }
    if (pdata_len)
    {
        *pdata_len = (embed_u8)(frame_len - 1);
    }
    Pn532V.n = (int)total;
}

void protocore_pn532_is_ack(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *raw = Pn532V.is_ack_args.raw;
    embed_u16 len = Pn532V.is_ack_args.len;

    if (!raw || len < 6)
    {
        Pn532V.ok = EMBED_FALSE;
        return;
    }
    for (embed_u8 i = 0; i < 6; i++)
    {
        if (raw[i] != ACK[i])
        {
            Pn532V.ok = EMBED_FALSE;
            return;
        }
    }
    Pn532V.ok = EMBED_TRUE;
}

void protocore_pn532_build_ack(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Pn532V.build_ack_args.out;
    embed_u16 cap = Pn532V.build_ack_args.cap;

    if (!out || cap < 6)
    {
        Pn532V.len = 0;
        return;
    }
    for (embed_u8 i = 0; i < 6; i++)
    {
        out[i] = ACK[i];
    }
    Pn532V.len = 6;
}

/** @brief The operands and the outcome. */
Pn532Vars Pn532V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PN532
