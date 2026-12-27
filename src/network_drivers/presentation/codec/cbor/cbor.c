// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cbor.c
 * @brief Zero-heap CBOR (RFC 8949) encoder implementation.
 */

#include "cbor.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_CBOR

#include "octetus_introitus_exitus/octetus_introitus_exitus.h"

EMBED_BEGIN_DECLS

static void put(mmgr_span *w, embed_u8 b)
{
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = w, .byte = b);
}

// Write a CBOR head: the major type (top 3 bits) plus the argument, choosing the
// shortest of the 1/2/3/5/9-byte forms (RFC 8949 section 3). The argument after
// the lead byte is big-endian, the same network order as MessagePack.
static void head(mmgr_span *w, embed_u8 major, embed_u64 val)
{
    embed_u8 m = (embed_u8)(major << 5);
    if (val < 24)
    {
        put(w, (embed_u8)(m | val));
    }
    else if (val < 0x100ULL)
    {
        put(w, (embed_u8)(m | 24));
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = val, .bytes = 1);
    }
    else if (val < 0x10000ULL)
    {
        put(w, (embed_u8)(m | 25));
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = val, .bytes = 2);
    }
    else if (val < 0x100000000ULL)
    {
        put(w, (embed_u8)(m | 26));
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = val, .bytes = 4);
    }
    else
    {
        put(w, (embed_u8)(m | 27));
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = val, .bytes = 8);
    }
}

static void protocore_cbor_uint(mmgr_span *w, embed_u64 v)
{
    head(w, 0, v);
}

static void protocore_cbor_int(mmgr_span *w, embed_i64 v)
{
    if (v >= 0)
    {
        head(w, 0, (embed_u64)v);
    }
    else
    {
        head(w, 1, (embed_u64)(-1 - v)); // major 1 encodes -1 - n
    }
}

static void protocore_cbor_bytes(mmgr_span *w, const embed_u8 *data, embed_word len)
{
    head(w, 2, (embed_u64)len);
    for (embed_word i = 0; i < len; i++)
    {
        put(w, data[i]);
    }
}

static void protocore_cbor_str_n(mmgr_span *w, const char *s, embed_word len)
{
    head(w, 3, (embed_u64)len);
    for (embed_word i = 0; i < len; i++)
    {
        put(w, (embed_u8)s[i]);
    }
}

static void protocore_cbor_str(mmgr_span *w, const char *s)
{
    protocore_cbor_str_n(w, s, s ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = w->cap + 1) : 0);
}

static void protocore_cbor_bool(mmgr_span *w, embed_bool b)
{
    put(w, b ? 0xf5 : 0xf4);
}

static void protocore_cbor_null(mmgr_span *w)
{
    put(w, 0xf6);
}

static void protocore_cbor_float(mmgr_span *w, float f)
{
    embed_u32 bits;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &f, .bytes = EMBED_SIZEOF(bits));
    put(w, 0xfa); // major 7, single-precision
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = bits, .bytes = 4);
}

static void protocore_cbor_double(mmgr_span *w, double d)
{
    embed_u64 bits;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &d, .bytes = EMBED_SIZEOF(bits));
    put(w, 0xfb); // major 7, double-precision
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = bits, .bytes = 8);
}

static void protocore_cbor_array(mmgr_span *w, embed_word count)
{
    head(w, 4, (embed_u64)count);
}

static void protocore_cbor_map(mmgr_span *w, embed_word count)
{
    head(w, 5, (embed_u64)count);
}

static void protocore_cbor_label(mmgr_span *w, const char *name, embed_i64 num)
{
    (void)name; // CBOR carries the integer label form (RFC 8428 sec 6)
    protocore_cbor_int(w, num);
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

// Read a CBOR head at r->pos: major type + argument, advancing pos. Sets err and
// returns false on out-of-bounds or a reserved/indefinite additional-info value.
static embed_bool read_head(mmgr_cspan *r, embed_u8 *major, embed_u64 *val)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    embed_u8 info = (embed_u8)(b & 0x1f);
    *major = (embed_u8)(b >> 5);
    if (info < 24)
    {
        *val = info;
        r->pos += 1;
        return EMBED_TRUE;
    }
    embed_word need;
    switch (info)
    {
    case 24:
        need = 1;
        break;
    case 25:
        need = 2;
        break;
    case 26:
        need = 4;
        break;
    case 27:
        need = 8;
        break;
    default:
        r->err = EMBED_TRUE; // 28-31: reserved / indefinite-length, unsupported
        return EMBED_FALSE;
    }
    // The argument is the `need` big-endian bytes after this head byte. Thus step over the head first.
    r->pos += 1;
    return EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .bytes = need, .out = val);
}

static protocore_codec_type protocore_cbor_peek(mmgr_cspan *r) // NOSONAR(c:S995): the codec table fixes it
{
    if (r->err || r->pos >= r->len)
    {
        return PROTOCORE_CODEC_INVALID;
    }
    embed_u8 b = r->buf[r->pos];
    switch (b >> 5)
    {
    case 0:
        return PROTOCORE_CODEC_UINT;
    case 1:
        return PROTOCORE_CODEC_INT;
    case 2:
        return PROTOCORE_CODEC_BYTES;
    case 3:
        return PROTOCORE_CODEC_STR;
    case 4:
        return PROTOCORE_CODEC_ARRAY;
    case 5:
        return PROTOCORE_CODEC_MAP;
    case 7: {
        embed_u8 info = (embed_u8)(b & 0x1f);
        if (info == 20 || info == 21)
        {
            return PROTOCORE_CODEC_BOOL;
        }
        if (info == 22)
        {
            return PROTOCORE_CODEC_NULL;
        }
        if (info == 26 || info == 27)
        {
            return PROTOCORE_CODEC_FLOAT;
        }
        return PROTOCORE_CODEC_INVALID;
    }
    default:
        return PROTOCORE_CODEC_INVALID; // major 6 (tags) unsupported
    }
}

static embed_bool protocore_cbor_read_uint(mmgr_cspan *r, embed_u64 *out)
{
    embed_u8 m;
    embed_u64 v;
    if (!read_head(r, &m, &v))
    {
        return EMBED_FALSE;
    }
    if (m != 0)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *out = v;
    return EMBED_TRUE;
}

static embed_bool protocore_cbor_read_int(mmgr_cspan *r, embed_i64 *out)
{
    embed_u8 m;
    embed_u64 v;
    if (!read_head(r, &m, &v))
    {
        return EMBED_FALSE;
    }
    // Each major type has 64 bits of its own (RFC 8949 sec 3.1). A larger value does not fit in an embed_i64.
    if (m > 1 || v > (embed_u64)9223372036854775807ll)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    const embed_i64 value = (embed_i64)v; // cast: the test above bounds the value
    *out = m == 0 ? value : -1 - value;
    return EMBED_TRUE;
}

static embed_bool protocore_cbor_read_bool(mmgr_cspan *r, embed_bool *out)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    if (b == 0xf4)
    {
        *out = EMBED_FALSE;
    }
    else if (b == 0xf5)
    {
        *out = EMBED_TRUE;
    }
    else
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    r->pos += 1;
    return EMBED_TRUE;
}

static embed_bool protocore_cbor_read_null(mmgr_cspan *r)
{
    if (r->err || r->pos >= r->len || r->buf[r->pos] != 0xf6)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    r->pos += 1;
    return EMBED_TRUE;
}

static embed_bool protocore_cbor_read_float(mmgr_cspan *r, float *out)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    if (b == 0xfa) // single
    {
        embed_u64 v;
        r->pos += 1; // step over the head byte; the argument follows it
        if (!EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .bytes = 4, .out = &v))
        {
            return EMBED_FALSE;
        }
        embed_u32 bits = (embed_u32)v;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = &bits, .bytes = EMBED_SIZEOF(*out));
        return EMBED_TRUE;
    }
    if (b == 0xfb) // double -> narrow to float
    {
        embed_u64 bits;
        r->pos += 1; // step over the head byte; the argument follows it
        if (!EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .bytes = 8, .out = &bits))
        {
            return EMBED_FALSE;
        }
        double d;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &d, .src = &bits, .bytes = EMBED_SIZEOF(d));
        *out = (float)d;
        return EMBED_TRUE;
    }
    r->err = EMBED_TRUE;
    return EMBED_FALSE;
}

// Shared body for text (major 3) and byte (major 2) strings.
static embed_bool read_str(mmgr_cspan *r, embed_u8 want_major, const embed_u8 **out, embed_word *len)
{
    embed_u8 m;
    embed_u64 v;
    if (!read_head(r, &m, &v))
    {
        return EMBED_FALSE;
    }
    // The peer gives the length. A sum with it can wrap, and the difference cannot.
    if (m != want_major || v > r->len - r->pos)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *out = &r->buf[r->pos];
    *len = (embed_word)v;
    r->pos += (embed_word)v;
    return EMBED_TRUE;
}

static embed_bool protocore_cbor_read_str(mmgr_cspan *r, const char **out, embed_word *len)
{
    return read_str(r, 3, (const embed_u8 **)out, len);
}

static embed_bool protocore_cbor_read_bytes(mmgr_cspan *r, const embed_u8 **out, embed_word *len)
{
    return read_str(r, 2, out, len);
}

static embed_bool protocore_cbor_read_array(mmgr_cspan *r, embed_word *count)
{
    embed_u8 m;
    embed_u64 v;
    if (!read_head(r, &m, &v))
    {
        return EMBED_FALSE;
    }
    if (m != 4 || v > r->len - r->pos) // each item of an array has one octet at least
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *count = (embed_word)v;
    return EMBED_TRUE;
}

static embed_bool protocore_cbor_read_map(mmgr_cspan *r, embed_word *count)
{
    embed_u8 m;
    embed_u64 v;
    if (!read_head(r, &m, &v))
    {
        return EMBED_FALSE;
    }
    if (m != 5 || v > (r->len - r->pos) / 2u) // each pair of a map has two octets at least
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *count = (embed_word)v;
    return EMBED_TRUE;
}

/** @brief CBOR (RFC 8949) as an instance of the codec interface. */
const protocore_codec Cbor = {
    protocore_cbor_uint,      protocore_cbor_int,        protocore_cbor_bytes,    protocore_cbor_str,
    protocore_cbor_str_n,     protocore_cbor_bool,       protocore_cbor_null,     protocore_cbor_float,
    protocore_cbor_double,    protocore_cbor_array,      protocore_cbor_map,      protocore_cbor_label,
    protocore_cbor_peek,      protocore_cbor_read_uint,  protocore_cbor_read_int, protocore_cbor_read_bytes,
    protocore_cbor_read_str,  protocore_cbor_read_array, protocore_cbor_read_map, protocore_cbor_read_bool,
    protocore_cbor_read_null, protocore_cbor_read_float,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CBOR
