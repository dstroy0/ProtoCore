// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ubx.c
 * @brief u-blox UBX binary protocol codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_UBX

#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/ubx/ubx.h"

EMBED_BEGIN_DECLS

void protocore_ubx_checksum(const embed_u8 *body, embed_word len, embed_u8 *ck_a, embed_u8 *ck_b)
{
    embed_u8 a = 0;
    embed_u8 b = 0;
    for (embed_word i = 0; i < len; i++)
    {
        a = (embed_u8)(a + body[i]);
        b = (embed_u8)(b + a);
    }
    if (ck_a)
    {
        *ck_a = a;
    }
    if (ck_b)
    {
        *ck_b = b;
    }
}

embed_word protocore_ubx_build(embed_u8 *buf, embed_word cap, embed_u8 cls, embed_u8 id, const embed_u8 *payload,
                               embed_u16 len)
{
    if (!buf || (len && !payload))
    {
        return 0;
    }
    embed_word total = 8u + (embed_word)len; // 2 sync + cls + id + 2 len + payload + 2 checksum
    if (cap < total)
    {
        return 0;
    }
    embed_word p = 0;
    buf[p++] = PROTOCORE_UBX_SYNC1;
    buf[p++] = PROTOCORE_UBX_SYNC2;
    buf[p++] = cls;
    buf[p++] = id;
    buf[p++] = (embed_u8)(len & 0xFFu);
    buf[p++] = (embed_u8)(len >> 8);
    for (embed_u16 i = 0; i < len; i++)
    {
        buf[p++] = payload[i];
    }
    embed_u8 a = 0;
    embed_u8 b = 0;
    protocore_ubx_checksum(buf + 2, (embed_word)len + 4u, &a, &b); // class..payload end
    buf[p++] = a;
    buf[p++] = b;
    return p;
}

embed_word protocore_ubx_build_poll(embed_u8 *buf, embed_word cap, embed_u8 cls, embed_u8 id)
{
    return protocore_ubx_build(buf, cap, cls, id, EMBED_NULL, 0);
}

embed_bool protocore_ubx_parse(const embed_u8 *s, embed_word len, protocore_ubx *out)
{
    if (!s || !out || len < 8)
    {
        return EMBED_FALSE;
    }
    if (s[0] != PROTOCORE_UBX_SYNC1 || s[1] != PROTOCORE_UBX_SYNC2)
    {
        return EMBED_FALSE;
    }
    embed_u16 plen = (embed_u16)(s[4] | ((embed_u16)s[5] << 8));
    if (len < 8u + (embed_word)plen)
    {
        return EMBED_FALSE;
    }
    embed_u8 a = 0;
    embed_u8 b = 0;
    protocore_ubx_checksum(s + 2, (embed_word)plen + 4u, &a, &b);
    if (a != s[6 + plen] || b != s[7 + plen])
    {
        return EMBED_FALSE;
    }
    out->cls = s[2];
    out->id = s[3];
    out->len = plen;
    out->payload = s + 6;
    return EMBED_TRUE;
}

int protocore_ubx_ack(const protocore_ubx *m, embed_u8 *acked_cls, embed_u8 *acked_id)
{
    if (!m || m->cls != 0x05u || m->len < 2 || !m->payload)
    {
        return -1;
    }
    if (m->id != 0x00u && m->id != 0x01u)
    {
        return -1;
    }
    if (acked_cls)
    {
        *acked_cls = m->payload[0];
    }
    if (acked_id)
    {
        *acked_id = m->payload[1];
    }
    return m->id == 0x01u ? 1 : 0; // ACK-ACK id 0x01, ACK-NAK id 0x00
}

embed_u16 protocore_ubx_u16(const embed_u8 *p, embed_word off)
{
    return (embed_u16)(p[off] | ((embed_u16)p[off + 1] << 8));
}

embed_u32 protocore_ubx_u32(const embed_u8 *p, embed_word off)
{
    return (embed_u32)p[off] | ((embed_u32)p[off + 1] << 8) | ((embed_u32)p[off + 2] << 16) |
           ((embed_u32)p[off + 3] << 24);
}

embed_i16 protocore_ubx_i16(const embed_u8 *p, embed_word off)
{
    return (embed_i16)protocore_ubx_u16(p, off);
}

embed_i32 protocore_ubx_i32(const embed_u8 *p, embed_word off)
{
    return (embed_i32)protocore_ubx_u32(p, off);
}

embed_bool protocore_ubx_parse_nav_pvt(const protocore_ubx *m, protocore_ubx_nav_pvt *out)
{
    if (!m || !out || !m->payload)
    {
        return EMBED_FALSE;
    }
    if (m->cls != PROTOCORE_UBX_CLASS_NAV || m->id != PROTOCORE_UBX_NAV_PVT || m->len < PROTOCORE_UBX_NAV_PVT_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *p = m->payload;
    out->itow_ms = protocore_ubx_u32(p, 0);
    out->year = protocore_ubx_u16(p, 4);
    out->month = p[6];
    out->day = p[7];
    out->hour = p[8];
    out->minute = p[9];
    out->second = p[10];
    out->valid = p[11];
    out->time_acc_ns = protocore_ubx_u32(p, 12);
    out->nano = protocore_ubx_i32(p, 16);
    out->fix_type = p[20];
    out->flags = p[21];
    out->num_sv = p[23];
    out->lon_1e7 = protocore_ubx_i32(p, 24);
    out->lat_1e7 = protocore_ubx_i32(p, 28);
    out->height_mm = protocore_ubx_i32(p, 32);
    out->hmsl_mm = protocore_ubx_i32(p, 36);
    out->h_acc_mm = protocore_ubx_u32(p, 40);
    out->v_acc_mm = protocore_ubx_u32(p, 44);
    out->vel_n_mm_s = protocore_ubx_i32(p, 48);
    out->vel_e_mm_s = protocore_ubx_i32(p, 52);
    out->vel_d_mm_s = protocore_ubx_i32(p, 56);
    out->gspeed_mm_s = protocore_ubx_i32(p, 60);
    out->head_mot_1e5 = protocore_ubx_i32(p, 64);
    out->s_acc_mm_s = protocore_ubx_u32(p, 68);
    out->head_acc_1e5 = protocore_ubx_u32(p, 72);
    out->pdop_1e2 = protocore_ubx_u16(p, 76);
    return EMBED_TRUE;
}

// True iff m is a NAV-SAT frame whose declared length holds the fixed header + numSvs blocks.
static embed_bool ubx_nav_sat_ok(const protocore_ubx *m, embed_u8 *num_svs_out)
{
    if (!m || !m->payload || m->cls != PROTOCORE_UBX_CLASS_NAV || m->id != PROTOCORE_UBX_NAV_SAT)
    {
        return EMBED_FALSE;
    }
    if (m->len < PROTOCORE_UBX_NAV_SAT_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    embed_u8 num = m->payload[5]; // numSvs
    if ((embed_word)m->len <
        (embed_word)PROTOCORE_UBX_NAV_SAT_HDR_LEN + (embed_word)num * PROTOCORE_UBX_NAV_SAT_ENTRY_LEN)
    {
        return EMBED_FALSE;
    }
    *num_svs_out = num;
    return EMBED_TRUE;
}

embed_bool protocore_ubx_parse_nav_sat(const protocore_ubx *m, protocore_ubx_nav_sat_hdr *out)
{
    embed_u8 num = 0;
    if (!out || !ubx_nav_sat_ok(m, &num))
    {
        return EMBED_FALSE;
    }
    out->itow_ms = protocore_ubx_u32(m->payload, 0);
    out->version = m->payload[4];
    out->num_svs = num;
    return EMBED_TRUE;
}

embed_bool protocore_ubx_nav_sat_get(const protocore_ubx *m, embed_u8 index, protocore_ubx_sat *out)
{
    embed_u8 num = 0;
    if (!out || !ubx_nav_sat_ok(m, &num) || index >= num)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *p =
        m->payload + PROTOCORE_UBX_NAV_SAT_HDR_LEN + (embed_word)index * PROTOCORE_UBX_NAV_SAT_ENTRY_LEN;
    out->gnss_id = p[0];
    out->sv_id = p[1];
    out->cno_dbhz = p[2];
    out->elev_deg = (embed_i8)p[3];
    out->azim_deg = protocore_ubx_i16(p, 4);
    out->pr_res_01m = protocore_ubx_i16(p, 6);
    out->flags = protocore_ubx_u32(p, 8);
    return EMBED_TRUE;
}

embed_bool protocore_ubx_parse_nav_timeutc(const protocore_ubx *m, protocore_ubx_nav_time_utc *out)
{
    if (!m || !out || !m->payload)
    {
        return EMBED_FALSE;
    }
    if (m->cls != PROTOCORE_UBX_CLASS_NAV || m->id != PROTOCORE_UBX_NAV_TIMEUTC ||
        m->len < PROTOCORE_UBX_NAV_TIMEUTC_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *p = m->payload;
    out->itow_ms = protocore_ubx_u32(p, 0);
    out->time_acc_ns = protocore_ubx_u32(p, 4);
    out->nano = protocore_ubx_i32(p, 8);
    out->year = protocore_ubx_u16(p, 12);
    out->month = p[14];
    out->day = p[15];
    out->hour = p[16];
    out->minute = p[17];
    out->second = p[18];
    out->valid = p[19];
    out->utc_valid = (p[19] & PROTOCORE_UBX_TIMEUTC_VALID_UTC) != 0;
    return EMBED_TRUE;
}

embed_word protocore_ubx_build_cfg_msg(embed_u8 *buf, embed_word cap, embed_u8 cls, embed_u8 id, embed_u8 rate)
{
    const embed_u8 pl[3] = {cls, id, rate}; // msgClass, msgID, rate (on the current port)
    return protocore_ubx_build(buf, cap, PROTOCORE_UBX_CLASS_CFG, PROTOCORE_UBX_CFG_MSG, pl, EMBED_SIZEOF(pl));
}

embed_word protocore_ubx_build_cfg_rate(embed_u8 *buf, embed_word cap, embed_u16 meas_rate_ms, embed_u16 nav_rate,
                                        embed_u16 time_ref)
{
    // measRate(U2) | navRate(U2) | timeRef(U2), all little-endian.
    const embed_u8 pl[6] = {(embed_u8)meas_rate_ms, (embed_u8)(meas_rate_ms >> 8),
                            (embed_u8)nav_rate,     (embed_u8)(nav_rate >> 8),
                            (embed_u8)time_ref,     (embed_u8)(time_ref >> 8)};
    return protocore_ubx_build(buf, cap, PROTOCORE_UBX_CLASS_CFG, PROTOCORE_UBX_CFG_RATE, pl, EMBED_SIZEOF(pl));
}

// -- streaming demultiplexer --

enum
{
    S_SYNC1 = 0,
    S_SYNC2,
    S_CLASS,
    S_ID,
    S_LEN_LO,
    S_LEN_HI,
    S_PAYLOAD,
    S_CK_A,
    S_CK_B,
    S_SKIP
};

void protocore_ubx_stream_init(protocore_ubx_stream *st)
{
    if (st)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = st, .val = 0, .bytes = EMBED_SIZEOF(*st)); // state = S_SYNC1
    }
}

static void ck_add(protocore_ubx_stream *st, embed_u8 b)
{
    st->ck_a = (embed_u8)(st->ck_a + b);
    st->ck_b = (embed_u8)(st->ck_b + st->ck_a);
}

// The search for a frame (S_SYNC1 / S_SYNC2). It finds the frame start 0xB5 0x62, and gives each other byte
// to the caller with no change. Returns the result of the feed, and advances st->state on a match.
static int ubx_feed_sync(protocore_ubx_stream *st, embed_u8 b, embed_u8 *passthrough)
{
    if (st->state == S_SYNC1)
    {
        if (b == PROTOCORE_UBX_SYNC1)
        {
            st->state = S_SYNC2;
            return PROTOCORE_UBX_NONE;
        }
        if (passthrough)
        {
            *passthrough = b;
        }
        return PROTOCORE_UBX_PASSTHROUGH;
    }
    // S_SYNC2
    if (b == PROTOCORE_UBX_SYNC2)
    {
        st->state = S_CLASS;
        return PROTOCORE_UBX_NONE;
    }
    st->state = S_SYNC1;
    if (b == PROTOCORE_UBX_SYNC1) // a fresh sync1; the previous one was a false start
    {
        st->state = S_SYNC2;
        return PROTOCORE_UBX_NONE;
    }
    if (passthrough)
    {
        *passthrough = b;
    }
    return PROTOCORE_UBX_PASSTHROUGH;
}

int protocore_ubx_stream_feed(protocore_ubx_stream *st, embed_u8 b, protocore_ubx *out, embed_u8 *passthrough)
{
    if (!st)
    {
        return PROTOCORE_UBX_NONE;
    }
    if (st->state == S_SYNC1 || st->state == S_SYNC2)
    {
        return ubx_feed_sync(st, b, passthrough);
    }
    switch (st->state)
    {
    case S_CLASS:
        st->cls = b;
        st->ck_a = b; // Fletcher seed: first byte of the checksummed span
        st->ck_b = b;
        st->state = S_ID;
        return PROTOCORE_UBX_NONE;
    case S_ID:
        st->id = b;
        ck_add(st, b);
        st->state = S_LEN_LO;
        return PROTOCORE_UBX_NONE;
    case S_LEN_LO:
        st->len = b;
        ck_add(st, b);
        st->state = S_LEN_HI;
        return PROTOCORE_UBX_NONE;
    case S_LEN_HI:
        st->len = (embed_u16)(st->len | ((embed_u16)b << 8));
        ck_add(st, b);
        st->idx = 0;
        if (st->len > PROTOCORE_UBX_MAX_PAYLOAD)
        {
            st->skip = (embed_u32)st->len + 2u; // payload + 2 checksum octets to discard
            st->state = S_SKIP;
            return PROTOCORE_UBX_NONE;
        }
        st->state = (st->len == 0) ? S_CK_A : S_PAYLOAD;
        return PROTOCORE_UBX_NONE;
    case S_PAYLOAD:
        st->buf[st->idx++] = b;
        ck_add(st, b);
        if (st->idx >= st->len)
        {
            st->state = S_CK_A;
        }
        return PROTOCORE_UBX_NONE;
    case S_CK_A:
        st->rx_ck_a = b;
        st->state = S_CK_B;
        return PROTOCORE_UBX_NONE;
    case S_CK_B:
        st->state = S_SYNC1;
        if (st->rx_ck_a == st->ck_a && b == st->ck_b)
        {
            if (out)
            {
                out->cls = st->cls;
                out->id = st->id;
                out->len = st->len;
                out->payload = st->buf;
            }
            return PROTOCORE_UBX_FRAME;
        }
        return PROTOCORE_UBX_NONE; // bad checksum: drop the frame, and look for the next sync
    case S_SKIP:
        st->skip--;
        if (st->skip == 0)
        {
            st->state = S_SYNC1;
            return PROTOCORE_UBX_OVERFLOW;
        }
        return PROTOCORE_UBX_NONE;
    default:
        st->state = S_SYNC1;       //
        return PROTOCORE_UBX_NONE; //
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UBX
