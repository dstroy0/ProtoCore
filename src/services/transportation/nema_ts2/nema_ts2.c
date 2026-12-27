// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nema_ts2.c
 * @brief NEMA TS 2 SDLC frame codec (see nema_ts2.h).
 */

#include "services/transportation/nema_ts2/nema_ts2.h"
#include "memoria_operor/memoria_operor.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_X25

#if PROTOCORE_ENABLE_NEMA_TS2

static embed_u8 crc_work[16]; // the borrow an entry takes; Crc never reads it

EMBED_BEGIN_DECLS

embed_u16 protocore_nema_ts2_crc(const embed_u8 *bytes, embed_word len)
{
    // CRC-16/X-25: reflected poly 0x8408 (reverse of 0x1021), init 0xFFFF, xorout 0xFFFF.
    CrcV.args.params = &PROTOCORE_CRC16_X25;
    CrcV.args.data = bytes;
    CrcV.args.len = len;
    Crc.compute(crc_work);
    return (embed_u16)CrcV.value;
}

embed_word protocore_nema_ts2_build(embed_u8 address, embed_u8 control, embed_u8 frame_type, const embed_u8 *data,
                                    embed_word data_len, embed_u8 *out, embed_word cap)
{
    if (!out || (data_len && !data))
    {
        return 0;
    }
    embed_word n = 3 + data_len + 2;
    if (n > cap)
    {
        return 0;
    }
    out[0] = address;
    out[1] = control;
    out[2] = frame_type;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 3, .src = data, .bytes = data_len);
    }
    embed_u16 crc = protocore_nema_ts2_crc(out, 3 + data_len);
    out[3 + data_len] = (embed_u8)crc; // FCS low byte first
    out[3 + data_len + 1] = (embed_u8)(crc >> 8);
    return n;
}

embed_bool protocore_nema_ts2_parse(const embed_u8 *frame, embed_word len, NemaTs2Frame *out)
{
    if (!frame || !out || len < 5) // address + control + frame_type + 2-byte FCS
    {
        return EMBED_FALSE;
    }
    embed_word body = len - 2;
    embed_u16 want = protocore_nema_ts2_crc(frame, body);
    embed_u16 got = (embed_u16)(frame[body] | (frame[body + 1] << 8));
    if (want != got)
    {
        return EMBED_FALSE;
    }
    out->address = frame[0];
    out->control = frame[1];
    out->frame_type = frame[2];
    out->data = (body > 3) ? (frame + 3) : EMBED_NULL;
    out->data_len = body - 3;
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NEMA_TS2
