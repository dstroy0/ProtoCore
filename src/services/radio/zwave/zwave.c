// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file zwave.c
 * @brief Z-Wave Serial API frame codec - implementation.
 *
 * Data frame: SOF | LEN | Type | Command | Data | Checksum, where LEN counts Type..Checksum
 * and Checksum = 0xFF XOR-folded over LEN..last-data (Silicon Labs Serial API spec).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_ZWAVE

#include "services/radio/zwave/zwave.h"

// Checksum: 0xFF XORed with every byte from LEN through the last data byte.
static embed_u8 checksum(const embed_u8 *from_len, embed_u16 n)
{
    embed_u8 c = 0xFF;
    for (embed_u16 i = 0; i < n; i++)
    {
        c = (embed_u8)(c ^ from_len[i]);
    }
    return c;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_u16 protocore_zwave_build_frame(const embed_u8 *work, protocore_zwave_type type, embed_u8 cmd,
                                      const embed_u8 *data, embed_u8 data_len, embed_u8 *out, embed_u16 cap)
{
    (void)work;

    if (!out || data_len > PROTOCORE_ZWAVE_MAX_DATA || (data == EMBED_NULL && data_len > 0))
    {
        return 0;
    }
    embed_u8 frame_len = (embed_u8)(data_len + 3); // Type + Command + Data + Checksum
    embed_u16 total = (embed_u16)(2 + frame_len);  // SOF + LEN + frame_len bytes
    if (total > cap)
    {
        return 0;
    }
    out[0] = ZWAVE_SOF;
    out[1] = frame_len;
    out[2] = (embed_u8)type;
    out[3] = cmd;
    for (embed_u8 i = 0; i < data_len; i++)
    {
        out[4 + i] = data[i];
    }
    // Checksum folds LEN..last-data = out[1 .. 1+frame_len-1] = out[1..frame_len].
    out[1 + frame_len] = checksum(&out[1], frame_len);
    return total;
}

int protocore_zwave_parse_frame(const embed_u8 *work, const embed_u8 *raw, embed_u16 len, embed_u8 *type, embed_u8 *cmd,
                                const embed_u8 **pdata, embed_u8 *pdata_len)
{
    int n = 0;
    (void)work;

    if (!raw || len < 1)
    {
        return 0;
    }
    if (raw[0] != ZWAVE_SOF)
    {
        n = -1; // not a data frame (could be a control byte - test those first)
        return n;
    }
    if (len < 2)
    {
        return 0;
    }
    embed_u8 frame_len = raw[1];
    if (frame_len < 3 || frame_len > PROTOCORE_ZWAVE_MAX_DATA + 3)
    {
        n = -1; // too short for Type+Cmd+Checksum, or implausibly long
        return n;
    }
    embed_u16 total = (embed_u16)(2 + frame_len);
    if (len < total)
    {
        n = 0; // wait for the rest
        return n;
    }
    if (checksum(&raw[1], frame_len) != raw[1 + frame_len])
    {
        n = -1; // checksum mismatch
        return n;
    }
    if (type)
    {
        *type = raw[2];
    }
    if (cmd)
    {
        *cmd = raw[3];
    }
    if (pdata)
    {
        *pdata = &raw[4];
    }
    if (pdata_len)
    {
        *pdata_len = (embed_u8)(frame_len - 3);
    }
    return (int)total;
}

embed_bool protocore_zwave_is_ack(const embed_u8 *work, embed_u8 b)
{
    (void)work;

    return b == ZWAVE_ACK;
}
embed_bool protocore_zwave_is_nak(const embed_u8 *work, embed_u8 b)
{
    (void)work;

    return b == ZWAVE_NAK;
}
embed_bool protocore_zwave_is_can(const embed_u8 *work, embed_u8 b)
{
    (void)work;

    return b == ZWAVE_CAN;
}

embed_u16 protocore_zwave_build_ack(const embed_u8 *work, embed_u8 *out, embed_u16 cap)
{
    (void)work;

    if (!out || cap < 1)
    {
        return 0;
    }
    out[0] = ZWAVE_ACK;
    return 1;
}

#endif // PROTOCORE_ENABLE_ZWAVE
