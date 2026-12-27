// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rtcm3.c
 * @brief RTCM 3.x framing + 1005/1006 codec - implementation. See rtcm3.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NTRIP_CASTER

#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/gnss/rtcm3/rtcm3.h"

// ---------------------------------------------------------------------------------------------
// CRC-24Q (poly 0x1864CFB, init 0). Computed over the preamble + header + payload of a frame.
// ---------------------------------------------------------------------------------------------

EMBED_BEGIN_DECLS

embed_u32 protocore_rtcm3_crc24q(const embed_u8 *data, embed_word len)
{
    embed_u32 crc = 0;
    for (embed_word i = 0; i < len; i++)
    {
        crc ^= (embed_u32)data[i] << 16;
        for (int b = 0; b < 8; b++)
        {
            crc <<= 1;
            if (crc & 0x1000000u)
            {
                crc ^= 0x1864CFBu;
            }
        }
    }
    return crc & 0xFFFFFFu;
}

// ---------------------------------------------------------------------------------------------
// MSB-first bit I/O.
// ---------------------------------------------------------------------------------------------

void protocore_rtcm_bw_init(RtcmBitWriter *w, embed_u8 *buf, embed_word cap)
{
    w->buf = buf;
    w->cap_bits = cap * 8;
    w->pos = 0;
    w->ok = EMBED_TRUE;
}

void protocore_rtcm_bw_u(RtcmBitWriter *w, embed_u64 val, embed_u8 nbits)
{
    if (!w->ok)
    {
        return;
    }
    if (nbits == 0 || nbits > 64 || w->pos + nbits > w->cap_bits)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    for (int i = (int)nbits - 1; i >= 0; i--)
    {
        if ((val >> i) & 1u) // buffer is pre-zeroed. Thus only set the 1 bits
        {
            embed_word bp = w->pos;
            w->buf[bp >> 3] |= (embed_u8)(0x80u >> (bp & 7u));
        }
        w->pos++;
    }
}

void protocore_rtcm_bw_s(RtcmBitWriter *w, embed_i64 val, embed_u8 nbits)
{
    embed_u64 field_mask = (nbits >= 64) ? ~0ULL : ((1ULL << nbits) - 1ULL);
    protocore_rtcm_bw_u(w, (embed_u64)val & field_mask, nbits);
}

embed_u64 protocore_rtcm_br_u(const embed_u8 *buf, embed_word *pos, embed_u8 nbits)
{
    embed_u64 v = 0;
    for (embed_u8 i = 0; i < nbits; i++)
    {
        embed_word bp = (*pos)++;
        embed_u64 bit = (buf[bp >> 3] >> (7u - (bp & 7u))) & 1u;
        v = (v << 1) | bit;
    }
    return v;
}

embed_i64 protocore_rtcm_br_s(const embed_u8 *buf, embed_word *pos, embed_u8 nbits)
{
    embed_u64 v = protocore_rtcm_br_u(buf, pos, nbits);
    if (nbits < 64 && (v & (1ULL << (nbits - 1))))
    {
        v |= ~((1ULL << nbits) - 1ULL); // sign-extend the two's-complement value
    }
    return (embed_i64)v;
}

// ---------------------------------------------------------------------------------------------
// Transport frame.
// ---------------------------------------------------------------------------------------------

embed_word protocore_rtcm3_sync(const embed_u8 *buf, embed_word len)
{
    for (embed_word i = 0; i < len; i++)
    {
        if (buf[i] == RTCM3_PREAMBLE)
        {
            return i;
        }
    }
    return len;
}

embed_word protocore_rtcm3_frame_parse(const embed_u8 *buf, embed_word len, Rtcm3Frame *out)
{
    if (len < RTCM3_HDR_LEN || buf[0] != RTCM3_PREAMBLE)
    {
        return 0; // not aligned to a preamble (caller runs protocore_rtcm3_sync first)
    }
    embed_u16 payload_len = (embed_u16)(((buf[1] & 0x03u) << 8) | buf[2]);
    embed_word frame_len = (embed_word)RTCM3_HDR_LEN + payload_len + RTCM3_CRC_LEN;
    if (len < frame_len)
    {
        return 0; // whole frame not buffered yet
    }
    const embed_u8 *payload = buf + RTCM3_HDR_LEN;
    embed_u32 crc_calc = protocore_rtcm3_crc24q(buf, (embed_word)RTCM3_HDR_LEN + payload_len);
    embed_u32 crc_frame =
        ((embed_u32)payload[payload_len] << 16) | ((embed_u32)payload[payload_len + 1] << 8) | payload[payload_len + 2];
    if (out)
    {
        out->payload = payload;
        out->payload_len = payload_len;
        out->crc_ok = (crc_calc == crc_frame);
        embed_word p = 0;
        out->msg_type = (payload_len >= 2) ? (embed_u16)protocore_rtcm_br_u(payload, &p, 12) : 0;
    }
    return frame_len;
}

embed_word protocore_rtcm3_frame_build(embed_u8 *out, embed_word cap, const embed_u8 *payload, embed_u16 payload_len)
{
    if (payload_len > RTCM3_MAX_PAYLOAD)
    {
        return 0;
    }
    embed_word frame_len = (embed_word)RTCM3_HDR_LEN + payload_len + RTCM3_CRC_LEN;
    if (!out || cap < frame_len)
    {
        return 0;
    }
    out[0] = RTCM3_PREAMBLE;
    out[1] = (embed_u8)((payload_len >> 8) & 0x03u); // top 6 bits reserved = 0
    out[2] = (embed_u8)(payload_len & 0xFFu);
    if (payload_len && payload)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + RTCM3_HDR_LEN, .src = payload, .bytes = payload_len);
    }
    embed_u32 crc = protocore_rtcm3_crc24q(out, (embed_word)RTCM3_HDR_LEN + payload_len);
    out[RTCM3_HDR_LEN + payload_len] = (embed_u8)((crc >> 16) & 0xFFu);
    out[RTCM3_HDR_LEN + payload_len + 1] = (embed_u8)((crc >> 8) & 0xFFu);
    out[RTCM3_HDR_LEN + payload_len + 2] = (embed_u8)(crc & 0xFFu);
    return frame_len;
}

// ---------------------------------------------------------------------------------------------
// Message 1005 / 1006 - Stationary Antenna Reference Point (fields per RTCM 10403.x).
// ---------------------------------------------------------------------------------------------

static embed_word build_arp(embed_u8 *out, embed_word cap, embed_u16 msg, embed_u16 station_id, embed_i64 x,
                            embed_i64 y, embed_i64 z, embed_bool with_h, embed_u16 h)
{
    embed_u8 payload[21];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = payload, .val = 0, .bytes = EMBED_SIZEOF(payload));
    RtcmBitWriter w;
    protocore_rtcm_bw_init(&w, payload, EMBED_SIZEOF(payload));
    protocore_rtcm_bw_u(&w, msg, 12);                // DF002 message number
    protocore_rtcm_bw_u(&w, station_id & 0xFFF, 12); // DF003 reference station id
    protocore_rtcm_bw_u(&w, 0, 6);                   // DF021 ITRF realization year (unspecified)
    protocore_rtcm_bw_u(&w, 1, 1);                   // DF022 GPS indicator
    protocore_rtcm_bw_u(&w, 0, 1);                   // DF023 GLONASS indicator
    protocore_rtcm_bw_u(&w, 0, 1);                   // DF024 Galileo indicator
    protocore_rtcm_bw_u(&w, 0, 1);                   // DF141 reference-station indicator (0 = real/physical)
    protocore_rtcm_bw_s(&w, x, 38);                  // DF025 ECEF-X
    protocore_rtcm_bw_u(&w, 0, 1);                   // DF142 single receiver oscillator indicator
    protocore_rtcm_bw_u(&w, 0, 1);                   // reserved
    protocore_rtcm_bw_s(&w, y, 38);                  // DF026 ECEF-Y
    protocore_rtcm_bw_u(&w, 0, 2);                   // DF364 quarter cycle indicator
    protocore_rtcm_bw_s(&w, z, 38);                  // DF027 ECEF-Z
    embed_u16 body_bytes = 19;
    if (with_h)
    {
        protocore_rtcm_bw_u(&w, h, 16); // DF028 antenna height (1006)
        body_bytes = 21;
    }
    // Every field width above is a constant; they total 152 bits (1005) or 168 (1006), and
    // EMBED_SIZEOF(payload) * 8 is 168 - so the writer can never have failed by this point.
    if (!w.ok)
    {
        return 0;
    }
    return protocore_rtcm3_frame_build(out, cap, payload, body_bytes);
}

embed_word protocore_rtcm3_build_1005(embed_u8 *out, embed_word cap, embed_u16 station_id, embed_i64 ecef_x_01mm,
                                      embed_i64 ecef_y_01mm, embed_i64 ecef_z_01mm)
{
    return build_arp(out, cap, 1005, station_id, ecef_x_01mm, ecef_y_01mm, ecef_z_01mm, EMBED_FALSE, 0);
}

embed_word protocore_rtcm3_build_1006(embed_u8 *out, embed_word cap, embed_u16 station_id, embed_i64 ecef_x_01mm,
                                      embed_i64 ecef_y_01mm, embed_i64 ecef_z_01mm, embed_u16 antenna_height_01mm)
{
    return build_arp(out, cap, 1006, station_id, ecef_x_01mm, ecef_y_01mm, ecef_z_01mm, EMBED_TRUE,
                     antenna_height_01mm);
}

embed_bool protocore_rtcm3_parse_1005(const embed_u8 *payload, embed_u16 payload_len, Rtcm3StationArp *out)
{
    if (!payload || !out || payload_len < 19)
    {
        return EMBED_FALSE;
    }
    embed_word p = 0;
    embed_u16 msg = (embed_u16)protocore_rtcm_br_u(payload, &p, 12);
    if (msg != 1005 && msg != 1006)
    {
        return EMBED_FALSE;
    }
    if (msg == 1006 && payload_len < 21)
    {
        return EMBED_FALSE;
    }
    out->station_id = (embed_u16)protocore_rtcm_br_u(payload, &p, 12);
    protocore_rtcm_br_u(payload, &p, 6); // DF021
    protocore_rtcm_br_u(payload, &p, 1); // DF022
    protocore_rtcm_br_u(payload, &p, 1); // DF023
    protocore_rtcm_br_u(payload, &p, 1); // DF024
    protocore_rtcm_br_u(payload, &p, 1); // DF141
    out->ecef_x_01mm = protocore_rtcm_br_s(payload, &p, 38);
    protocore_rtcm_br_u(payload, &p, 1); // DF142
    protocore_rtcm_br_u(payload, &p, 1); // reserved
    out->ecef_y_01mm = protocore_rtcm_br_s(payload, &p, 38);
    protocore_rtcm_br_u(payload, &p, 2); // DF364
    out->ecef_z_01mm = protocore_rtcm_br_s(payload, &p, 38);
    if (msg == 1006)
    {
        out->antenna_height_01mm = (embed_u16)protocore_rtcm_br_u(payload, &p, 16);
        out->has_height = EMBED_TRUE;
    }
    else
    {
        out->antenna_height_01mm = 0;
        out->has_height = EMBED_FALSE;
    }
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTRIP_CASTER
