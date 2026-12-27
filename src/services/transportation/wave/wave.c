// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wave.c
 * @brief IEEE 1609 WAVE codec (see wave.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WAVE

#include "memoria_operor/memoria_operor.h"
#include "services/transportation/wave/wave.h"

EMBED_BEGIN_DECLS

embed_word protocore_wave_encode_psid(embed_u32 psid, embed_u8 *out, embed_word cap)
{
    // P-encoding: the number of leading 1 bits in the first octet gives the length. The 4-octet form
    // spends its top four bits on that tag. Thus it carries 28 value bits and no more.
    if (psid > 0x0FFFFFFFu)
    {
        return 0;
    }
    if (psid < 0x80)
    {
        if (cap < 1)
        {
            return 0;
        }
        out[0] = (embed_u8)psid;
        return 1;
    }
    if (psid < 0x4000)
    {
        if (cap < 2)
        {
            return 0;
        }
        out[0] = (embed_u8)(0x80 | (psid >> 8));
        out[1] = (embed_u8)psid;
        return 2;
    }
    if (psid < 0x200000)
    {
        if (cap < 3)
        {
            return 0;
        }
        out[0] = (embed_u8)(0xC0 | (psid >> 16));
        out[1] = (embed_u8)(psid >> 8);
        out[2] = (embed_u8)psid;
        return 3;
    }
    if (cap < 4)
    {
        return 0;
    }
    out[0] = (embed_u8)(0xE0 | (psid >> 24));
    out[1] = (embed_u8)(psid >> 16);
    out[2] = (embed_u8)(psid >> 8);
    out[3] = (embed_u8)psid;
    return 4;
}

embed_word protocore_wave_decode_psid(const embed_u8 *in, embed_word len, embed_u32 *psid)
{
    if (!in || len < 1 || !psid)
    {
        return 0;
    }
    embed_u8 b0 = in[0];
    if ((b0 & 0x80) == 0)
    {
        *psid = b0;
        return 1;
    }
    if ((b0 & 0xC0) == 0x80)
    {
        if (len < 2)
        {
            return 0;
        }
        *psid = (embed_u32)((b0 & 0x3F) << 8) | in[1];
        return 2;
    }
    if ((b0 & 0xE0) == 0xC0)
    {
        if (len < 3)
        {
            return 0;
        }
        *psid = (embed_u32)((b0 & 0x1F) << 16) | ((embed_u32)in[1] << 8) | in[2];
        return 3;
    }
    if ((b0 & 0xF0) == 0xE0)
    {
        if (len < 4)
        {
            return 0;
        }
        *psid = (embed_u32)((b0 & 0x0F) << 24) | ((embed_u32)in[1] << 16) | ((embed_u32)in[2] << 8) | in[3];
        return 4;
    }
    return 0;
}

embed_word protocore_wsmp_build(embed_u32 psid, const embed_u8 *payload, embed_word payload_len, embed_u8 *out,
                                embed_word cap)
{
    if (!out || (payload_len && !payload) || payload_len > 255)
    {
        return 0;
    }
    if (cap < 1)
    {
        return 0;
    }
    embed_word i = 0;
    out[i++] = WSMP_VERSION; // version/subtype (low nibble = version)
    embed_word p = protocore_wave_encode_psid(psid, out + i, cap - i);
    if (!p)
    {
        return 0;
    }
    i += p;
    if (i + 1 + payload_len > cap)
    {
        return 0;
    }
    out[i++] = (embed_u8)payload_len; // WSM length
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = payload, .bytes = payload_len);
        i += payload_len;
    }
    return i;
}

embed_bool protocore_wsmp_parse(const embed_u8 *frame, embed_word len, WsmpFrame *out)
{
    if (!frame || !out || len < 3)
    {
        return EMBED_FALSE;
    }
    if ((frame[0] & 0x0F) != WSMP_VERSION)
    {
        return EMBED_FALSE;
    }
    embed_u32 psid = 0;
    embed_word p = protocore_wave_decode_psid(frame + 1, len - 1, &psid);
    if (!p)
    {
        return EMBED_FALSE;
    }
    embed_word off = 1 + p;
    if (off + 1 > len)
    {
        return EMBED_FALSE;
    }
    embed_u8 wlen = frame[off++];
    if (off + wlen > len)
    {
        return EMBED_FALSE;
    }
    out->psid = psid;
    out->payload = wlen ? (frame + off) : EMBED_NULL;
    out->payload_len = wlen;
    return EMBED_TRUE;
}

embed_word protocore_wave_1609dot2_wrap(embed_u8 content_type, const embed_u8 *payload, embed_word payload_len,
                                        embed_u8 *out, embed_word cap)
{
    if (!out || (payload_len && !payload))
    {
        return 0;
    }
    embed_word n = 2 + payload_len;
    if (n > cap)
    {
        return 0;
    }
    out[0] = WAVE_16092_VERSION;
    out[1] = content_type;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 2, .src = payload, .bytes = payload_len);
    }
    return n;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WAVE
