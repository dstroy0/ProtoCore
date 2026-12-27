// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file j2735.c
 * @brief SAE J2735 V2X UPER codec + BSMcore (see j2735.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_J2735

#include "services/transportation/j2735/j2735.h"

EMBED_BEGIN_DECLS

void protocore_uper_writer_init(UperWriter *w, embed_u8 *buf, embed_word cap)
{
    w->buf = buf;
    w->cap = cap;
    w->bit_pos = 0;
    w->ok = (buf != EMBED_NULL && cap > 0);
    // Zero the buffer so we can OR bits in - only when it is a real buffer (a null buf leaves ok=false).
    if (buf)
    {
        for (embed_word i = 0; i < cap; i++)
        {
            buf[i] = 0;
        }
    }
}

embed_word protocore_uper_writer_finish(const UperWriter *w)
{
    if (!w->ok)
    {
        return 0;
    }
    return (w->bit_pos + 7) / 8;
}

void protocore_uper_put_bits(UperWriter *w, embed_u32 value, unsigned nbits)
{
    if (!w->ok || nbits == 0)
    {
        return;
    }
    if (w->bit_pos + nbits > w->cap * 8)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    for (unsigned i = 0; i < nbits; i++)
    {
        unsigned bit = (value >> (nbits - 1 - i)) & 1u;
        if (bit)
        {
            embed_word p = w->bit_pos + i;
            w->buf[p / 8] |= (embed_u8)(0x80u >> (p % 8));
        }
    }
    w->bit_pos += nbits;
}

void protocore_uper_put_bool(UperWriter *w, embed_bool v)
{
    protocore_uper_put_bits(w, v ? 1 : 0, 1);
}

unsigned protocore_uper_cint_bits(embed_i64 lo, embed_i64 hi)
{
    if (hi <= lo)
    {
        return 0; // single value: encoded in zero bits
    }
    // The casts take the difference with no sign, because the widest range does not fit an embed_i64.
    const embed_u64 range = (embed_u64)hi - (embed_u64)lo; // number of steps above lo is 0..range
    unsigned bits = 0;
    while (bits < 64u && (range >> bits) != 0u)
    {
        bits++;
    }
    return bits;
}

void protocore_uper_put_cint(UperWriter *w, embed_i64 value, embed_i64 lo, embed_i64 hi)
{
    unsigned bits = protocore_uper_cint_bits(lo, hi);
    if (bits == 0)
    {
        return;
    }
    embed_u64 off = (embed_u64)(value - lo);
    // Values wider than 32 bits are not used by the J2735 fields here, but support up to 32.
    protocore_uper_put_bits(w, (embed_u32)off, bits);
}

void protocore_uper_reader_init(UperReader *r, const embed_u8 *buf, embed_word nbits)
{
    r->buf = buf;
    r->nbits = nbits;
    r->bit_pos = 0;
    r->ok = (buf != EMBED_NULL);
}

embed_u32 protocore_uper_get_bits(UperReader *r, unsigned nbits)
{
    if (!r->ok || nbits == 0)
    {
        return 0;
    }
    if (r->bit_pos + nbits > r->nbits)
    {
        r->ok = EMBED_FALSE;
        return 0;
    }
    embed_u32 v = 0;
    for (unsigned i = 0; i < nbits; i++)
    {
        embed_word p = r->bit_pos + i;
        unsigned bit = (r->buf[p / 8] >> (7 - (p % 8))) & 1u;
        v = (v << 1) | bit;
    }
    r->bit_pos += nbits;
    return v;
}

embed_bool protocore_uper_get_bool(UperReader *r)
{
    return protocore_uper_get_bits(r, 1) != 0;
}

embed_i64 protocore_uper_get_cint(UperReader *r, embed_i64 lo, embed_i64 hi)
{
    unsigned bits = protocore_uper_cint_bits(lo, hi);
    if (bits == 0)
    {
        return lo;
    }
    embed_u32 off = protocore_uper_get_bits(r, bits);
    return lo + (embed_i64)off;
}

embed_word protocore_j2735_bsm_core_encode(const J2735BsmCore *c, embed_u8 *out, embed_word cap)
{
    if (!c || !out)
    {
        return 0;
    }
    UperWriter w;
    protocore_uper_writer_init(&w, out, cap);
    protocore_uper_put_cint(&w, c->msg_count, 0, 127);
    protocore_uper_put_bits(&w, c->id, 32);
    protocore_uper_put_cint(&w, c->sec_mark, 0, 65535);
    protocore_uper_put_cint(&w, c->lat, -900000000, 900000001);
    protocore_uper_put_cint(&w, c->lon, -1799999999, 1800000001);
    protocore_uper_put_cint(&w, c->elev, -4096, 61439);
    protocore_uper_put_cint(&w, c->speed, 0, 8191);
    protocore_uper_put_cint(&w, c->heading, 0, 28800);
    return protocore_uper_writer_finish(&w);
}

embed_bool protocore_j2735_bsm_core_decode(const embed_u8 *in, embed_word len, J2735BsmCore *c)
{
    if (!in || !c)
    {
        return EMBED_FALSE;
    }
    UperReader r;
    protocore_uper_reader_init(&r, in, len * 8);
    c->msg_count = (embed_u8)protocore_uper_get_cint(&r, 0, 127);
    c->id = protocore_uper_get_bits(&r, 32);
    c->sec_mark = (embed_u16)protocore_uper_get_cint(&r, 0, 65535);
    c->lat = (embed_i32)protocore_uper_get_cint(&r, -900000000, 900000001);
    c->lon = (embed_i32)protocore_uper_get_cint(&r, -1799999999, 1800000001);
    c->elev = (embed_i32)protocore_uper_get_cint(&r, -4096, 61439);
    c->speed = (embed_u16)protocore_uper_get_cint(&r, 0, 8191);
    c->heading = (embed_u16)protocore_uper_get_cint(&r, 0, 28800);
    return r.ok;
}

embed_word protocore_j2735_spat_encode(const J2735MovementState *states, embed_word count, embed_u8 *out,
                                       embed_word cap)
{
    if (!out || (count && !states) || count > 31)
    {
        return 0;
    }
    UperWriter w;
    protocore_uper_writer_init(&w, out, cap);
    protocore_uper_put_cint(&w, (embed_i64)count, 0, 31);
    for (embed_word i = 0; i < count; i++)
    {
        protocore_uper_put_cint(&w, states[i].signal_group, 0, 255);
        protocore_uper_put_cint(&w, states[i].phase, 0, 9);
        protocore_uper_put_cint(&w, states[i].min_end_time, 0, 36000);
        protocore_uper_put_cint(&w, states[i].max_end_time, 0, 36000);
    }
    return protocore_uper_writer_finish(&w);
}

embed_bool protocore_j2735_spat_decode(const embed_u8 *in, embed_word len, J2735MovementState *out_states,
                                       embed_word max_states, embed_word *out_count)
{
    if (!in || !out_states || !out_count)
    {
        return EMBED_FALSE;
    }
    UperReader r;
    protocore_uper_reader_init(&r, in, len * 8);
    embed_word count = (embed_word)protocore_uper_get_cint(&r, 0, 31);
    if (!r.ok || count > max_states)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < count; i++)
    {
        out_states[i].signal_group = (embed_u8)protocore_uper_get_cint(&r, 0, 255);
        out_states[i].phase = (embed_u8)protocore_uper_get_cint(&r, 0, 9);
        out_states[i].min_end_time = (embed_u16)protocore_uper_get_cint(&r, 0, 36000);
        out_states[i].max_end_time = (embed_u16)protocore_uper_get_cint(&r, 0, 36000);
    }
    if (!r.ok)
    {
        return EMBED_FALSE;
    }
    *out_count = count;
    return EMBED_TRUE;
}

embed_word protocore_j2735_map_encode(const J2735MapIntersection *isect, const J2735Lane *lanes, embed_word count,
                                      embed_u8 *out, embed_word cap)
{
    if (!isect || !out || (count && !lanes) || count > 31)
    {
        return 0;
    }
    UperWriter w;
    protocore_uper_writer_init(&w, out, cap);
    protocore_uper_put_cint(&w, isect->intersection_id, 0, 65535);
    protocore_uper_put_cint(&w, isect->ref_lat, 0, 65535);
    protocore_uper_put_cint(&w, isect->ref_lon, 0, 65535);
    protocore_uper_put_cint(&w, (embed_i64)count, 0, 31);
    for (embed_word i = 0; i < count; i++)
    {
        protocore_uper_put_cint(&w, lanes[i].lane_id, 0, 255);
        protocore_uper_put_bool(&w, lanes[i].is_ingress);
        protocore_uper_put_cint(&w, lanes[i].node_x, -2048, 2047);
        protocore_uper_put_cint(&w, lanes[i].node_y, -2048, 2047);
    }
    return protocore_uper_writer_finish(&w);
}

embed_bool protocore_j2735_map_decode(const embed_u8 *in, embed_word len, J2735MapIntersection *isect,
                                      J2735Lane *out_lanes, embed_word max_lanes, embed_word *out_count)
{
    if (!in || !isect || !out_lanes || !out_count)
    {
        return EMBED_FALSE;
    }
    UperReader r;
    protocore_uper_reader_init(&r, in, len * 8);
    isect->intersection_id = (embed_u16)protocore_uper_get_cint(&r, 0, 65535);
    isect->ref_lat = (embed_u16)protocore_uper_get_cint(&r, 0, 65535);
    isect->ref_lon = (embed_u16)protocore_uper_get_cint(&r, 0, 65535);
    embed_word count = (embed_word)protocore_uper_get_cint(&r, 0, 31);
    if (!r.ok || count > max_lanes)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < count; i++)
    {
        out_lanes[i].lane_id = (embed_u8)protocore_uper_get_cint(&r, 0, 255);
        out_lanes[i].is_ingress = protocore_uper_get_bool(&r);
        out_lanes[i].node_x = (embed_i16)protocore_uper_get_cint(&r, -2048, 2047);
        out_lanes[i].node_y = (embed_i16)protocore_uper_get_cint(&r, -2048, 2047);
    }
    if (!r.ok)
    {
        return EMBED_FALSE;
    }
    *out_count = count;
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_J2735
