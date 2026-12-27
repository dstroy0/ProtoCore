// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file zigbee.c
 * @brief Zigbee EZSP / ASH framing codec - implementation.
 *
 * ASH (UG101): [control | payload | CRC16] byte-stuffed and Flag-terminated. The CRC is
 * CRC-16/CCITT (poly 0x1021, init 0xFFFF); the reserved bytes 0x7E / 0x7D / 0x11 / 0x13 /
 * 0x18 / 0x1A are escaped as 0x7D, (byte XOR 0x20).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_ZIGBEE

#include "memoria_operor/memoria_operor.h" // memor.cpy: the payload out of the frame
#include "services/radio/zigbee/zigbee.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_IBM_3740

static embed_bool is_reserved(embed_u8 b)
{
    return b == 0x7E || b == 0x7D || b == 0x11 || b == 0x13 || b == 0x18 || b == 0x1A;
}

// Append a byte to out with ASH stuffing; return false if it would overflow cap.
static embed_bool put_stuffed(embed_u8 *out, embed_u16 *p, embed_u16 cap, embed_u8 b)
{
    if (is_reserved(b))
    {
        if (*p + 2 > cap)
        {
            return EMBED_FALSE;
        }
        out[(*p)++] = ASH_ESCAPE;
        out[(*p)++] = (embed_u8)(b ^ 0x20);
    }
    else
    {
        if (*p + 1 > cap)
        {
            return EMBED_FALSE;
        }
        out[(*p)++] = b;
    }
    return EMBED_TRUE;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_u16 protocore_zigbee_ash_crc16(const embed_u8 *work, const embed_u8 *buf, embed_u16 len)
{
    // ASH uses CRC-CCITT (poly 0x1021, init 0xFFFF, unreflected), cataloged as CRC-16/IBM-3740.
    CrcV.args.params = &PROTOCORE_CRC16_IBM_3740;
    CrcV.args.data = buf;
    CrcV.args.len = len;
    Crc.compute(work);
    return (embed_u16)CrcV.value;
}

embed_u16 protocore_zigbee_ash_frame_encode(const embed_u8 *work, embed_u8 control, const embed_u8 *payload,
                                            embed_u16 len, embed_u8 *out, embed_u16 cap)
{
    if (!out || len > PROTOCORE_ZIGBEE_MAX_DATA || (payload == EMBED_NULL && len > 0))
    {
        return 0;
    }
    // CRC over control + payload. They are not contiguous in memory, which is what the engine's
    // begin/update/final split is for - no scratch buffer to assemble them into.
    CrcV.args.params = &PROTOCORE_CRC16_IBM_3740;
    Crc.begin(work);
    CrcV.args.crc = CrcV.value;
    CrcV.args.data = &control;
    CrcV.args.len = 1;
    Crc.update(work);
    CrcV.args.crc = CrcV.value;
    CrcV.args.data = payload;
    CrcV.args.len = len;
    Crc.update(work);
    CrcV.args.crc = CrcV.value;
    Crc.final(work);
    const embed_u16 crc = (embed_u16)CrcV.value;

    embed_u16 p = 0;
    if (!put_stuffed(out, &p, cap, control))
    {
        return 0;
    }
    for (embed_u16 i = 0; i < len; i++)
    {
        if (!put_stuffed(out, &p, cap, payload[i]))
        {
            return 0;
        }
    }
    if (!put_stuffed(out, &p, cap, (embed_u8)(crc >> 8)) || !put_stuffed(out, &p, cap, (embed_u8)(crc & 0xFF)))
    {
        return 0;
    }
    if (p + 1 > cap)
    {
        return 0;
    }
    out[p++] = ASH_FLAG; // the delimiter is never stuffed
    return p;
}

int protocore_zigbee_ash_frame_decode(const embed_u8 *work, const embed_u8 *raw, embed_u16 len, embed_u8 *control,
                                      embed_u8 *payload, embed_u16 pay_cap, embed_u16 *pay_len)
{
    int n_result = 0;
    if (!raw)
    {
        return 0;
    }
    // Find the frame delimiter.
    embed_u16 flag = 0;
    while (flag < len && raw[flag] != ASH_FLAG)
    {
        flag++;
    }
    if (flag >= len)
    {
        n_result = 0; // no complete frame yet
        return n_result;
    }

    // Remove the byte-stuffing from raw[0, flag) into a fixed scratch: control + payload + CRC(2).
    embed_u8 un[PROTOCORE_ZIGBEE_MAX_DATA + 3];
    embed_u16 n = 0;
    embed_u16 i = 0;
    while (i < flag)
    {
        embed_u8 b = raw[i];
        if (b == ASH_ESCAPE)
        {
            if (++i >= flag)
            {
                n_result = -1; // dangling escape
                return n_result;
            }
            b = (embed_u8)(raw[i] ^ 0x20);
        }
        if (n >= EMBED_SIZEOF(un))
        {
            n_result = -1; // frame longer than we accept
            return n_result;
        }
        un[n++] = b;
        i++;
    }
    if (n < 3)
    {
        n_result = -1; // need at least control + CRC(2)
        return n_result;
    }
    embed_u16 body = (embed_u16)(n - 2);
    embed_u16 zigbee_value = Zigbee.ash_crc16(work, un, body);
    embed_u16 crc = zigbee_value;
    if ((embed_u16)((un[n - 2] << 8) | un[n - 1]) != crc)
    {
        n_result = -1; // CRC mismatch
        return n_result;
    }

    embed_u16 plen = (embed_u16)(body - 1); // minus the control byte
    if (plen > pay_cap)
    {
        n_result = -1; // caller buffer too small
        return n_result;
    }
    if (control)
    {
        *control = un[0];
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload, .src = un + 1, .bytes = plen);
    if (pay_len)
    {
        *pay_len = plen;
    }
    n_result = (flag + 1); // consume up to and including the flag
    return n_result;
}

#endif // PROTOCORE_ENABLE_ZIGBEE
