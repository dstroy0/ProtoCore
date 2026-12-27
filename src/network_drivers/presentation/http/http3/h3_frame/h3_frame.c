// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_frame.c
 * @brief HTTP/3 framing - implementation. See h3_frame.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/h3_frame/h3_frame.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_bool protocore_h3_frame_parse_header(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                           H3FrameHeader *out)
{
    embed_word c1 = 0;
    embed_word c2 = 0;
    embed_u64 type = 0;
    embed_u64 length = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(work, buf, len, &type, &c1);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    quic_varint_ok = QuicVarint.decode(work, buf + c1, len - c1, &length, &c2);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    out->type = type;
    out->length = length;
    out->header_len = c1 + c2;
    return EMBED_TRUE;
}

embed_word protocore_h3_frame_write_header(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 type,
                                           embed_u64 length)
{
    embed_word quic_varint_n = QuicVarint.encode(work, out, cap, type);
    embed_word n = quic_varint_n;
    if (!n)
    {
        return 0;
    }
    quic_varint_n = QuicVarint.encode(work, out + n, cap - n, length);
    embed_word m = quic_varint_n;
    if (!m)
    {
        return 0;
    }
    return n + m;
}

embed_bool protocore_h3_frame_type_reserved(const embed_u8 *work, embed_u64 type)
{
    (void)work;

    // The HTTP/2 frame types that have no HTTP/3 meaning (RFC 9114 sec 11.2.1).
    return type == 0x02 || type == 0x06 || type == 0x08 || type == 0x09;
}

void protocore_h3_frame_settings_defaults(const embed_u8 *work, H3Settings *s)
{
    (void)work;

    s->qpack_max_table_capacity = 0;
    s->max_field_section_size = 0xFFFFFFFFFFFFFFFFULL; // unlimited
    s->qpack_blocked_streams = 0;
}

embed_bool protocore_h3_frame_parse_settings(const embed_u8 *work, const embed_u8 *payload, embed_word len,
                                             H3Settings *s)
{
    embed_bool ok = EMBED_FALSE;

    embed_word off = 0;
    while (off < len)
    {
        embed_word c1 = 0;
        embed_word c2 = 0;
        embed_u64 id = 0;
        embed_u64 val = 0;
        embed_bool quic_varint_ok = QuicVarint.decode(work, payload + off, len - off, &id, &c1);
        if (!quic_varint_ok)
        {
            return EMBED_FALSE;
        }
        off += c1;
        quic_varint_ok = QuicVarint.decode(work, payload + off, len - off, &val, &c2);
        if (!quic_varint_ok)
        {
            return EMBED_FALSE;
        }
        off += c2;
        switch (id)
        {
        case H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY:
            s->qpack_max_table_capacity = val;
            break;
        case H3_SETTINGS_MAX_FIELD_SECTION_SIZE:
            s->max_field_section_size = val;
            break;
        case H3_SETTINGS_QPACK_BLOCKED_STREAMS:
            s->qpack_blocked_streams = val;
            break;
        case 0x02:
        case 0x03:
        case 0x04:
        case 0x05:
            ok = EMBED_FALSE; // reserved HTTP/2 settings identifiers (RFC 9114 sec 7.2.4.1)
            return ok;
        default:
            break; // unknown / greased settings are ignored
        }
    }
    return EMBED_TRUE;
}

embed_word protocore_h3_frame_build_data(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *data,
                                         embed_word len)
{
    embed_word h3_frame_n = H3Frame.write_header(work, out, cap, H3_DATA, len);
    embed_word hn = h3_frame_n;
    if (!hn || hn + len > cap)
    {
        return 0;
    }
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + hn, .src = data, .bytes = len);
    }
    return hn + len;
}

embed_word protocore_h3_frame_build_headers(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *block,
                                            embed_word len)
{
    embed_word h3_frame_n = H3Frame.write_header(work, out, cap, H3_HEADERS, len);
    embed_word hn = h3_frame_n;
    if (!hn || hn + len > cap)
    {
        return 0;
    }
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + hn, .src = block, .bytes = len);
    }
    return hn + len;
}

embed_word protocore_h3_frame_build_settings(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u64 *ids,
                                             const embed_u64 *vals, embed_word n)
{
    embed_word plen = 0;
    for (embed_word i = 0; i < n; i++)
    {
        embed_word quic_varint_n = QuicVarint.len(work, ids[i]);
        embed_word idn = quic_varint_n;
        quic_varint_n = QuicVarint.len(work, vals[i]);
        plen += idn + quic_varint_n;
    }
    embed_word h3_frame_n = H3Frame.write_header(work, out, cap, H3_SETTINGS, plen);
    embed_word o = h3_frame_n;
    if (!o)
    {
        return 0;
    }
    for (embed_word i = 0; i < n; i++)
    {
        embed_word quic_varint_n = QuicVarint.encode(work, out + o, cap - o, ids[i]);
        embed_word a = quic_varint_n;
        if (!a)
        {
            return 0;
        }
        o += a;
        quic_varint_n = QuicVarint.encode(work, out + o, cap - o, vals[i]);
        embed_word b = quic_varint_n;
        if (!b)
        {
            return 0;
        }
        o += b;
    }
    return o;
}

embed_word protocore_h3_frame_build_goaway(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 stream_id)
{
    embed_word quic_varint_n = QuicVarint.len(work, stream_id);
    embed_word plen = quic_varint_n;
    embed_word h3_frame_n = H3Frame.write_header(work, out, cap, H3_GOAWAY, plen);
    embed_word o = h3_frame_n;
    if (!o)
    {
        return 0;
    }
    quic_varint_n = QuicVarint.encode(work, out + o, cap - o, stream_id);
    embed_word a = quic_varint_n;
    if (!a)
    {
        return 0;
    }
    return o + a;
}

#endif // PROTOCORE_ENABLE_HTTP3
