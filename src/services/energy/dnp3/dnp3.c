// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dnp3.c
 * @brief DNP3 (IEEE 1815) data-link frame builder + parser (pure, host-tested).
 */

#include "services/energy/dnp3/dnp3.h"
#include "endian/endian.h" // parva_extremitas.rd / parva_extremitas.rd
#include "memoria_operor/memoria_operor.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_DNP

#if PROTOCORE_ENABLE_DNP3

static uint8_t crc_work[16]; // the borrow an entry takes; Crc never reads it

EMBED_BEGIN_DECLS

uint16_t protocore_dnp3_crc(const uint8_t *data, embed_word len)
{
    // The DNP3 link-layer block check: reflected poly 0xA6BC = reflect(0x3D65), init 0, final XOR 0xFFFF -
    // cataloged as CRC-16/DNP.
    CrcV.args.params = &PROTOCORE_CRC16_DNP;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(crc_work);
    return (uint16_t)CrcV.value;
}

// Append a CRC over [data, data+n) low octet first.
static embed_word put_crc(uint8_t *p, const uint8_t *data, embed_word n)
{
    uint16_t crc = protocore_dnp3_crc(data, n);
    p[0] = (uint8_t)(crc & 0xFF);
    p[1] = (uint8_t)(crc >> 8);
    return DNP3_CRC_LEN;
}

embed_word protocore_dnp3_build_frame(uint8_t *buf, embed_word cap, uint8_t control, uint16_t dest, uint16_t src,
                                      const uint8_t *user_data, embed_word user_data_len)
{
    if (!buf || (user_data_len && !user_data) || user_data_len > DNP3_MAX_USER_DATA)
    {
        return 0;
    }
    embed_word nblocks = (user_data_len + DNP3_BLOCK_LEN - 1) / DNP3_BLOCK_LEN;
    embed_word total = DNP3_HEADER_BLOCK_LEN + user_data_len + nblocks * DNP3_CRC_LEN;
    if (total > cap)
    {
        return 0;
    }

    embed_word p = 0;
    buf[p++] = DNP3_START0;
    buf[p++] = DNP3_START1;
    buf[p++] = (uint8_t)(DNP3_LEN_OVERHEAD + user_data_len); // LEN counts CTRL + DEST + SRC + data
    buf[p++] = control;
    buf[p++] = (uint8_t)(dest & 0xFF); // LE
    buf[p++] = (uint8_t)(dest >> 8);
    buf[p++] = (uint8_t)(src & 0xFF);
    buf[p++] = (uint8_t)(src >> 8);
    p += put_crc(buf + p, buf, DNP3_HEADER_LEN); // header CRC over the header octets

    embed_word off = 0;
    while (off < user_data_len)
    {
        embed_word blk = user_data_len - off;
        if (blk > DNP3_BLOCK_LEN)
        {
            blk = DNP3_BLOCK_LEN;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = user_data + off, .bytes = blk);
        put_crc(buf + p + blk, buf + p, blk); // CRC over this block's data
        p += blk + DNP3_CRC_LEN;
        off += blk;
    }
    return total;
}

embed_bool protocore_dnp3_parse_frame(const uint8_t *buf, embed_word len, Dnp3Frame *out, uint8_t *out_user,
                                      embed_word out_cap, embed_word *out_user_len)
{
    if (!buf || !out || len < DNP3_HEADER_BLOCK_LEN)
    {
        return EMBED_FALSE;
    }
    if (buf[0] != DNP3_START0 || buf[1] != DNP3_START1)
    {
        return EMBED_FALSE;
    }
    uint8_t length = buf[2];
    if (length < DNP3_LEN_OVERHEAD) // LEN must at least cover CTRL + DEST + SRC
    {
        return EMBED_FALSE;
    }
    // LEN is a uint8_t, and the check above keeps it at DNP3_LEN_OVERHEAD or more. Thus the subtraction cannot wrap,
    // and user_len is at most UINT8_MAX - DNP3_LEN_OVERHEAD. The assert proves at build time that this fits
    // DNP3_MAX_USER_DATA.
    EMBED_STATIC_ASSERT(UINT8_MAX - DNP3_LEN_OVERHEAD <= DNP3_MAX_USER_DATA,
                        "a LEN of 255 must fit DNP3_MAX_USER_DATA");
    const embed_word user_len = (embed_word)length - DNP3_LEN_OVERHEAD;

    uint16_t hcrc = protocore_dnp3_crc(buf, DNP3_HEADER_LEN);
    if ((uint16_t)(buf[DNP3_HEADER_LEN] | (buf[DNP3_HEADER_LEN + 1] << 8)) != hcrc)
    {
        return EMBED_FALSE; // header CRC mismatch
    }

    embed_word nblocks = (user_len + DNP3_BLOCK_LEN - 1) / DNP3_BLOCK_LEN;
    embed_word total = DNP3_HEADER_BLOCK_LEN + user_len + nblocks * DNP3_CRC_LEN;
    if (total > len)
    {
        return EMBED_FALSE; // frame not fully buffered
    }

    if (user_len && (!out_user || user_len > out_cap))
    {
        return EMBED_FALSE;
    }

    embed_word p = DNP3_HEADER_BLOCK_LEN;
    embed_word off = 0;
    while (off < user_len)
    {
        embed_word blk = user_len - off;
        if (blk > DNP3_BLOCK_LEN)
        {
            blk = DNP3_BLOCK_LEN;
        }
        uint16_t bcrc = protocore_dnp3_crc(buf + p, blk);
        if ((uint16_t)(buf[p + blk] | (buf[p + blk + 1] << 8)) != bcrc)
        {
            return EMBED_FALSE; // block CRC mismatch
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out_user + off, .src = buf + p, .bytes = blk);
        p += blk + DNP3_CRC_LEN;
        off += blk;
    }

    out->length = length;
    out->control = buf[3];
    out->dest = (uint16_t)(buf[4] | (buf[5] << 8));
    out->src = (uint16_t)(buf[6] | (buf[7] << 8));
    if (out_user_len)
    {
        *out_user_len = user_len;
    }
    return EMBED_TRUE;
}

// --- transport function (IEEE 1815 §8.2) ---

uint8_t protocore_dnp3_transport_header(embed_bool fir, embed_bool fin, uint8_t seq)
{
    return (uint8_t)((fin ? DNP3_TR_FIN : 0u) | (fir ? DNP3_TR_FIR : 0u) | (seq & DNP3_TR_SEQ_MASK));
}

embed_word protocore_dnp3_build_transport_segment(uint8_t *out, embed_word cap, embed_bool fir, embed_bool fin,
                                                  uint8_t seq, const uint8_t *app_data, embed_word app_len)
{
    if (!out || (app_len && !app_data) || app_len > DNP3_TR_MAX_APP)
    {
        return 0;
    }
    if (cap < 1 + app_len)
    {
        return 0;
    }
    out[0] = protocore_dnp3_transport_header(fir, fin, seq);
    if (app_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = app_data, .bytes = app_len);
    }
    return 1 + app_len;
}

void protocore_dnp3_transport_rx_init(Dnp3TransportRx *r, uint8_t *buf, embed_word cap)
{
    if (!r)
    {
        return;
    }
    r->buf = buf;
    r->cap = cap;
    r->len = 0;
    r->expect_seq = 0;
    r->active = EMBED_FALSE;
    r->done = EMBED_FALSE;
}

int protocore_dnp3_transport_feed(Dnp3TransportRx *r, const uint8_t *user, embed_word user_len)
{
    if (!r || !r->buf || !user || user_len < 1)
    {
        return DNP3_TR_IGNORED;
    }
    uint8_t hdr = user[0];
    embed_bool fir = (hdr & DNP3_TR_FIR) != 0;
    embed_bool fin = (hdr & DNP3_TR_FIN) != 0;
    uint8_t seq = (uint8_t)(hdr & DNP3_TR_SEQ_MASK);
    const uint8_t *app = user + 1;
    embed_word app_len = user_len - 1;

    if (fir) // a first segment starts (or restarts) the fragment
    {
        r->len = 0;
        r->active = EMBED_TRUE;
        r->done = EMBED_FALSE;
        r->expect_seq = seq;
    }
    else
    {
        if (!r->active) // a continuation with no fragment in progress
        {
            return DNP3_TR_IGNORED;
        }
        if (seq != r->expect_seq) // out of sequence: abandon and discard
        {
            r->active = EMBED_FALSE;
            return DNP3_TR_IGNORED;
        }
    }

    if (app_len > r->cap - r->len) // would overflow the fragment buffer
    {
        r->active = EMBED_FALSE;
        return DNP3_TR_ERROR;
    }
    if (app_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r->buf + r->len, .src = app, .bytes = app_len);
    }
    r->len += app_len;
    r->expect_seq = (uint8_t)((r->expect_seq + 1) & DNP3_TR_SEQ_MASK);
    if (fin)
    {
        r->active = EMBED_FALSE;
        r->done = EMBED_TRUE;
        return DNP3_TR_COMPLETE;
    }
    return DNP3_TR_PROGRESS;
}

uint8_t protocore_dnp3_app_control(embed_bool fir, embed_bool fin, embed_bool con, embed_bool uns, uint8_t seq)
{
    return (uint8_t)((fir ? DNP3_AC_FIR : 0u) | (fin ? DNP3_AC_FIN : 0u) | (con ? DNP3_AC_CON : 0u) |
                     (uns ? DNP3_AC_UNS : 0u) | (seq & DNP3_AC_SEQ_MASK));
}

embed_word protocore_dnp3_build_app_request(uint8_t *out, embed_word cap, uint8_t app_control, uint8_t fc,
                                            const uint8_t *objects, embed_word obj_len)
{
    // A sum with the length of the caller can wrap, and the difference cannot.
    if (!out || (obj_len && !objects) || cap < 2u || obj_len > cap - 2u)
    {
        return 0;
    }
    out[0] = app_control;
    out[1] = fc;
    if (obj_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 2, .src = objects, .bytes = obj_len);
    }
    return 2 + obj_len;
}

embed_word protocore_dnp3_build_app_response(uint8_t *out, embed_word cap, uint8_t app_control, uint8_t fc,
                                             uint16_t iin, const uint8_t *objects, embed_word obj_len)
{
    if (!out || (obj_len && !objects) || cap < 4u || obj_len > cap - 4u)
    {
        return 0;
    }
    out[0] = app_control;
    out[1] = fc;
    out[2] = (uint8_t)iin;        // IIN1, little-endian
    out[3] = (uint8_t)(iin >> 8); // IIN2
    if (obj_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = objects, .bytes = obj_len);
    }
    return 4 + obj_len;
}

embed_bool protocore_dnp3_parse_app_header(const uint8_t *frag, embed_word len, Dnp3AppHeader *out)
{
    if (!frag || !out || len < 2)
    {
        return EMBED_FALSE;
    }
    uint8_t ac = frag[0];
    uint8_t fc = frag[1];
    embed_bool is_response = (fc == DNP3_FC_RESPONSE || fc == DNP3_FC_UNSOLICITED_RESPONSE);
    embed_word hdr_len = is_response ? 4u : 2u;
    if (len < hdr_len) // a response needs the two IIN octets
    {
        return EMBED_FALSE;
    }
    out->app_control = ac;
    out->fir = (ac & DNP3_AC_FIR) != 0;
    out->fin = (ac & DNP3_AC_FIN) != 0;
    out->con = (ac & DNP3_AC_CON) != 0;
    out->uns = (ac & DNP3_AC_UNS) != 0;
    out->seq = (uint8_t)(ac & DNP3_AC_SEQ_MASK);
    out->fc = fc;
    out->is_response = is_response;
    out->iin = is_response ? (uint16_t)(frag[2] | (frag[3] << 8)) : 0u;
    out->obj_len = len - hdr_len;
    out->objects = out->obj_len ? frag + hdr_len : NULL;
    return EMBED_TRUE;
}

embed_word protocore_dnp3_build_object_header_range(uint8_t *buf, embed_word cap, uint8_t group, uint8_t variation,
                                                    uint32_t start, uint32_t stop)
{
    if (!buf || stop < start)
    {
        return 0;
    }
    uint8_t range_code = 0;
    embed_word range_len = 0;
    if (stop <= 0xFFu) // stop is the larger index. Thus it decides the width
    {
        range_code = DNP3_RANGE_START_STOP_1;
        range_len = 2;
    }
    else if (stop <= 0xFFFFu)
    {
        range_code = DNP3_RANGE_START_STOP_2;
        range_len = 4;
    }
    else
    {
        range_code = DNP3_RANGE_START_STOP_4;
        range_len = 8;
    }
    embed_word total = 3 + range_len;
    if (cap < total)
    {
        return 0;
    }
    buf[0] = group;
    buf[1] = variation;
    buf[2] = range_code; // prefix code 0 (no per-object index prefix) | range specifier
    if (range_code == DNP3_RANGE_START_STOP_1)
    {
        buf[3] = (uint8_t)start;
        buf[4] = (uint8_t)stop;
    }
    else if (range_code == DNP3_RANGE_START_STOP_2)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 3, .val = (uint16_t)start, .width = MMGR_ENDIAN_16);
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 5, .val = (uint16_t)stop, .width = MMGR_ENDIAN_16);
    }
    else
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 3, .val = start, .width = MMGR_ENDIAN_32);
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 7, .val = stop, .width = MMGR_ENDIAN_32);
    }
    return total;
}

embed_word protocore_dnp3_build_object_header_all(uint8_t *buf, embed_word cap, uint8_t group, uint8_t variation)
{
    if (!buf || cap < 3)
    {
        return 0;
    }
    buf[0] = group;
    buf[1] = variation;
    buf[2] = DNP3_RANGE_NO_RANGE; // qualifier 0x06: all objects, no range field
    return 3;
}

embed_word protocore_dnp3_build_crob(uint8_t *buf, embed_word cap, uint8_t op_type, uint8_t tcc, embed_bool clear,
                                     uint8_t count, uint32_t on_time_ms, uint32_t off_time_ms)
{
    if (!buf || op_type > 0x0Fu || tcc > 0x03u || cap < DNP3_CROB_LEN)
    {
        return 0;
    }
    // Control code: op-type (bits 0-3) | clear (bit 5) | trip-close (bits 6-7). The queue bit (0x10) is obsolete.
    buf[0] = (uint8_t)((op_type & 0x0Fu) | (clear ? 0x20u : 0x00u) | (uint8_t)((tcc & 0x03u) << 6));
    buf[1] = count;
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 2, .val = on_time_ms, .width = MMGR_ENDIAN_32);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 6, .val = off_time_ms, .width = MMGR_ENDIAN_32);
    buf[10] = 0x00; // status: 0 in a request (the outstation reports the result in its response)
    return DNP3_CROB_LEN;
}

embed_word protocore_dnp3_build_aob32(uint8_t *buf, embed_word cap, int32_t value)
{
    if (!buf || cap < DNP3_AOB_LEN)
    {
        return 0;
    }
    // 32-bit signed setpoint, little-endian (two's complement)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf, .val = (uint32_t)value, .width = MMGR_ENDIAN_32);
    buf[4] = 0x00; // control status: 0 in a request (the outstation reports the result)
    return DNP3_AOB_LEN;
}

embed_word protocore_dnp3_build_aob_float(uint8_t *buf, embed_word cap, float value)
{
    if (!buf || cap < DNP3_AOB_LEN)
    {
        return 0;
    }
    uint32_t bits;
    // the IEEE-754 bit pattern, written little-endian (endian-safe)
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &value, .bytes = 4);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf, .val = bits, .width = MMGR_ENDIAN_32);
    buf[4] = 0x00; // control status: 0 in a request
    return DNP3_AOB_LEN;
}

embed_bool protocore_dnp3_parse_object_header(const uint8_t *buf, embed_word len, Dnp3ObjectHeader *out)
{
    if (!buf || !out || len < 3) // group + variation + qualifier
    {
        return EMBED_FALSE;
    }
    uint8_t range_code = (uint8_t)(buf[2] & DNP3_QUAL_RANGE_MASK);
    embed_word p = 3;
    uint32_t start = 0;
    uint32_t stop = 0;
    uint32_t count = 0;
    embed_bool is_count = EMBED_FALSE;
    switch (range_code)
    {
    case DNP3_RANGE_START_STOP_1:
        if (len < p + 2)
        {
            return EMBED_FALSE;
        }
        start = buf[p];
        stop = buf[p + 1];
        p += 2;
        break;
    case DNP3_RANGE_START_STOP_2:
        if (len < p + 4)
        {
            return EMBED_FALSE;
        }
        start = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + p, .width = MMGR_ENDIAN_16);
        stop = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + p + 2, .width = MMGR_ENDIAN_16);
        p += 4;
        break;
    case DNP3_RANGE_START_STOP_4:
        if (len < p + 8)
        {
            return EMBED_FALSE;
        }
        start = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + p, .width = MMGR_ENDIAN_32);
        stop = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + p + 4, .width = MMGR_ENDIAN_32);
        p += 8;
        break;
    case DNP3_RANGE_NO_RANGE:
        break; // all objects; no range field follows
    case DNP3_RANGE_COUNT_1:
        if (len < p + 1)
        {
            return EMBED_FALSE;
        }
        count = buf[p];
        p += 1;
        is_count = EMBED_TRUE;
        break;
    case DNP3_RANGE_COUNT_2:
        if (len < p + 2)
        {
            return EMBED_FALSE;
        }
        count = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + p, .width = MMGR_ENDIAN_16);
        p += 2;
        is_count = EMBED_TRUE;
        break;
    case DNP3_RANGE_COUNT_4:
        if (len < p + 4)
        {
            return EMBED_FALSE;
        }
        count = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + p, .width = MMGR_ENDIAN_32);
        p += 4;
        is_count = EMBED_TRUE;
        break;
    default:
        return EMBED_FALSE; // an unsupported qualifier range form
    }
    if (range_code <= DNP3_RANGE_START_STOP_4) // the three forms with a start and a stop have the codes 0, 1 and 2
    {
        // A range that ends before its start has no object. The count of the full range of 32 bits does not fit.
        if (stop < start || stop - start == UINT32_MAX)
        {
            return EMBED_FALSE;
        }
        count = stop - start + 1u;
    }
    out->group = buf[0];
    out->variation = buf[1];
    out->qualifier = buf[2];
    out->prefix_code = (uint8_t)((buf[2] & DNP3_QUAL_PREFIX_MASK) >> DNP3_QUAL_PREFIX_SHIFT);
    out->range_code = range_code;
    out->is_count = is_count;
    out->start = start;
    out->stop = stop;
    out->count = count;
    out->objects = (p < len) ? buf + p : NULL;
    out->objects_len = len - p;
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNP3
