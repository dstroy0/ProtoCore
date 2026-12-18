// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static uint8_t checksum(const uint8_t *from_len, uint16_t n)
{
    uint8_t c = 0xFF;
    for (uint16_t i = 0; i < n; i++)
    {
        c = (uint8_t)(c ^ from_len[i]);
    }
    return c;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

uint16_t protocore_zwave_build_frame(const uint8_t *work, protocore_zwave_type type, uint8_t cmd, const uint8_t *data,
                                     uint8_t data_len, uint8_t *out, uint16_t cap)
{
    (void)work;

    if (!out || data_len > PROTOCORE_ZWAVE_MAX_DATA || (data == NULL && data_len > 0))
    {
        return 0;
    }
    uint8_t frame_len = (uint8_t)(data_len + 3); // Type + Command + Data + Checksum
    uint16_t total = (uint16_t)(2 + frame_len);  // SOF + LEN + frame_len bytes
    if (total > cap)
    {
        return 0;
    }
    out[0] = ZWAVE_SOF;
    out[1] = frame_len;
    out[2] = (uint8_t)type;
    out[3] = cmd;
    for (uint8_t i = 0; i < data_len; i++)
    {
        out[4 + i] = data[i];
    }
    // Checksum folds LEN..last-data = out[1 .. 1+frame_len-1] = out[1..frame_len].
    out[1 + frame_len] = checksum(&out[1], frame_len);
    return total;
}

int protocore_zwave_parse_frame(const uint8_t *work, const uint8_t *raw, uint16_t len, uint8_t *type, uint8_t *cmd,
                                const uint8_t **pdata, uint8_t *pdata_len)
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
    uint8_t frame_len = raw[1];
    if (frame_len < 3 || frame_len > PROTOCORE_ZWAVE_MAX_DATA + 3)
    {
        n = -1; // too short for Type+Cmd+Checksum, or implausibly long
        return n;
    }
    uint16_t total = (uint16_t)(2 + frame_len);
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
        *pdata_len = (uint8_t)(frame_len - 3);
    }
    return (int)total;
}

embed_bool protocore_zwave_is_ack(const uint8_t *work, uint8_t b)
{
    (void)work;

    return b == ZWAVE_ACK;
}
embed_bool protocore_zwave_is_nak(const uint8_t *work, uint8_t b)
{
    (void)work;

    return b == ZWAVE_NAK;
}
embed_bool protocore_zwave_is_can(const uint8_t *work, uint8_t b)
{
    (void)work;

    return b == ZWAVE_CAN;
}

uint16_t protocore_zwave_build_ack(const uint8_t *work, uint8_t *out, uint16_t cap)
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
