// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file msgpack.c
 * @brief Zero-heap MessagePack encoder and decoder implementation.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_MSGPACK

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "msgpack.h"

#include "octetus_introitus_exitus/octetus_introitus_exitus.h"

EMBED_BEGIN_DECLS

// Local names over the shared byte verbs of byteio. The rules of the cursor are in byteio, and not here.
static void put(mmgr_span *w, embed_u8 b)
{
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = w, .byte = b);
}

// Write the low @p nbytes of @p val, big-endian (MessagePack is network order).
static void put_be(mmgr_span *w, embed_u64 val, embed_word nbytes)
{
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = val, .bytes = nbytes);
}

static void protocore_msgpack_uint(mmgr_span *w, embed_u64 v)
{
    if (v <= 0x7f)
    {
        put(w, (embed_u8)v); // positive fixint
    }
    else if (v <= 0xff)
    {
        put(w, 0xcc);
        put(w, (embed_u8)v);
    }
    else if (v <= 0xffff)
    {
        put(w, 0xcd);
        put_be(w, v, 2);
    }
    else if (v <= 0xffffffffULL)
    {
        put(w, 0xce);
        put_be(w, v, 4);
    }
    else
    {
        put(w, 0xcf);
        put_be(w, v, 8);
    }
}

static void protocore_msgpack_int(mmgr_span *w, embed_i64 v)
{
    if (v >= 0)
    {
        protocore_msgpack_uint(w, (embed_u64)v);
        return;
    }
    if (v >= -32)
    {
        put(w, (embed_u8)v); // negative fixint (two's-complement byte 0xe0..0xff)
    }
    else if (v >= -128)
    {
        put(w, 0xd0);
        put(w, (embed_u8)v);
    }
    else if (v >= -32768)
    {
        put(w, 0xd1);
        put_be(w, (embed_u64)(embed_u16)v, 2);
    }
    else if (v >= -2147483648LL)
    {
        put(w, 0xd2);
        put_be(w, (embed_u64)(embed_u32)v, 4);
    }
    else
    {
        put(w, 0xd3);
        put_be(w, (embed_u64)v, 8);
    }
}

static void protocore_msgpack_str_n(mmgr_span *w, const char *s, embed_word len)
{
    if (len <= 31)
    {
        put(w, (embed_u8)(0xa0 | len)); // fixstr
    }
    else if (len <= 0xff)
    {
        put(w, 0xd9);
        put(w, (embed_u8)len);
    }
    else if (len <= 0xffff)
    {
        put(w, 0xda);
        put_be(w, len, 2);
    }
    else
    {
        put(w, 0xdb);
        put_be(w, len, 4);
    }
    EMBED_CALL(byteio.raw, OctetusCfg, .write_span = w, .src = (const embed_u8 *)s, .bytes = len);
}

static void protocore_msgpack_str(mmgr_span *w, const char *s)
{
    embed_word len = 0u; // a EMBED_NULL text is the empty string
    if (s)
    {
        len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = w->cap + 1);
    }
    protocore_msgpack_str_n(w, s, len);
}

static void protocore_msgpack_bytes(mmgr_span *w, const embed_u8 *data, embed_word len)
{
    if (len <= 0xff)
    {
        put(w, 0xc4);
        put(w, (embed_u8)len);
    }
    else if (len <= 0xffff)
    {
        put(w, 0xc5);
        put_be(w, len, 2);
    }
    else
    {
        put(w, 0xc6);
        put_be(w, len, 4);
    }
    EMBED_CALL(byteio.raw, OctetusCfg, .write_span = w, .src = data, .bytes = len);
}

static void protocore_msgpack_bool(mmgr_span *w, embed_bool b)
{
    embed_u8 format = 0xc2; // false
    if (b)
    {
        format = 0xc3; // true
    }
    put(w, format);
}

static void protocore_msgpack_null(mmgr_span *w)
{
    put(w, 0xc0);
}

static void protocore_msgpack_float(mmgr_span *w, float f)
{
    embed_u32 bits;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &f, .bytes = EMBED_SIZEOF(bits));
    put(w, 0xca); // float32
    put_be(w, bits, 4);
}

static void protocore_msgpack_double(mmgr_span *w, double d)
{
    embed_u64 bits;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &d, .bytes = EMBED_SIZEOF(bits));
    put(w, 0xcb); // float64
    put_be(w, bits, 8);
}

static void protocore_msgpack_array(mmgr_span *w, embed_word count)
{
    if (count <= 15)
    {
        put(w, (embed_u8)(0x90 | count)); // fixarray
    }
    else if (count <= 0xffff)
    {
        put(w, 0xdc);
        put_be(w, count, 2);
    }
    else
    {
        put(w, 0xdd);
        put_be(w, count, 4);
    }
}

static void protocore_msgpack_map(mmgr_span *w, embed_word count)
{
    if (count <= 15)
    {
        put(w, (embed_u8)(0x80 | count)); // fixmap
    }
    else if (count <= 0xffff)
    {
        put(w, 0xde);
        put_be(w, count, 2);
    }
    else
    {
        put(w, 0xdf);
        put_be(w, count, 4);
    }
}

static void protocore_msgpack_label(mmgr_span *w, const char *name, embed_i64 num)
{
    (void)name; // the binary packs carry the integer label form, as CBOR does
    protocore_msgpack_int(w, num);
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

// Consume the format byte at the cursor plus the @p nbytes big-endian argument that follows it.
//
// The format byte is the framing of MessagePack. Thus this codec steps over it, and byteio.take_be reads only the
// big-endian argument. A cursor at the end advances to len + 1, and byteio.take_be refuses it. Thus the step needs no
// guard of its own.
static embed_bool take_be(mmgr_cspan *r, embed_word nbytes, embed_u64 *out)
{
    r->pos += 1;
    return EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .bytes = nbytes, .out = out);
}

static protocore_codec_type protocore_msgpack_peek(mmgr_cspan *r) // NOSONAR(c:S995): the codec table fixes it
{
    if (r->err || r->pos >= r->len)
    {
        return PROTOCORE_CODEC_INVALID;
    }
    embed_u8 b = r->buf[r->pos];
    if (b <= 0x7f)
    {
        return PROTOCORE_CODEC_UINT; // positive fixint
    }
    if (b >= 0xe0)
    {
        return PROTOCORE_CODEC_INT; // negative fixint
    }
    // b is now in [0x80, 0xdf]; each fix* range's lower bound is already
    // established by the preceding checks. Thus test only the ascending upper bound.
    if (b <= 0x8f)
    {
        return PROTOCORE_CODEC_MAP; // fixmap   (0x80-0x8f)
    }
    if (b <= 0x9f)
    {
        return PROTOCORE_CODEC_ARRAY; // fixarray (0x90-0x9f)
    }
    if (b <= 0xbf)
    {
        return PROTOCORE_CODEC_STR; // fixstr   (0xa0-0xbf)
    }
    switch (b)
    {
    case 0xc0:
        return PROTOCORE_CODEC_NULL;
    case 0xc2:
    case 0xc3:
        return PROTOCORE_CODEC_BOOL;
    case 0xc4:
    case 0xc5:
    case 0xc6:
        return PROTOCORE_CODEC_BYTES;
    case 0xca:
    case 0xcb:
        return PROTOCORE_CODEC_FLOAT;
    case 0xcc:
    case 0xcd:
    case 0xce:
    case 0xcf:
        return PROTOCORE_CODEC_UINT;
    case 0xd0:
    case 0xd1:
    case 0xd2:
    case 0xd3:
        return PROTOCORE_CODEC_INT;
    case 0xd9:
    case 0xda:
    case 0xdb:
        return PROTOCORE_CODEC_STR;
    case 0xdc:
    case 0xdd:
        return PROTOCORE_CODEC_ARRAY;
    case 0xde:
    case 0xdf:
        return PROTOCORE_CODEC_MAP;
    default:
        return PROTOCORE_CODEC_INVALID; // 0xc1, ext (0xc7-0xc9, 0xd4-0xd8)
    }
}

static embed_bool protocore_msgpack_read_uint(mmgr_cspan *r, embed_u64 *out)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    if (b <= 0x7f) // positive fixint
    {
        *out = b;
        r->pos += 1;
        return EMBED_TRUE;
    }
    embed_u64 v;
    switch (b)
    {
    case 0xcc:
        if (!take_be(r, 1, &v))
        {
            return EMBED_FALSE;
        }
        break;
    case 0xcd:
        if (!take_be(r, 2, &v))
        {
            return EMBED_FALSE;
        }
        break;
    case 0xce:
        if (!take_be(r, 4, &v))
        {
            return EMBED_FALSE;
        }
        break;
    case 0xcf:
        if (!take_be(r, 8, &v))
        {
            return EMBED_FALSE;
        }
        break;
    default:
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *out = v;
    return EMBED_TRUE;
}

static embed_bool protocore_msgpack_read_int(mmgr_cspan *r, embed_i64 *out)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    if (b <= 0x7f) // positive fixint
    {
        *out = b;
        r->pos += 1;
        return EMBED_TRUE;
    }
    if (b >= 0xe0) // negative fixint (two's-complement byte)
    {
        *out = (embed_i8)b;
        r->pos += 1;
        return EMBED_TRUE;
    }
    embed_u64 v;
    switch (b)
    {
    case 0xcc: // uint8
        if (!take_be(r, 1, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i64)v;
        return EMBED_TRUE;
    case 0xcd: // uint16
        if (!take_be(r, 2, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i64)v;
        return EMBED_TRUE;
    case 0xce: // uint32
        if (!take_be(r, 4, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i64)v;
        return EMBED_TRUE;
    case 0xcf: // uint64
        if (!take_be(r, 8, &v))
        {
            return EMBED_FALSE;
        }
        if (v > (embed_u64)9223372036854775807LL) // the value does not fit in an embed_i64
        {
            r->err = EMBED_TRUE;
            return EMBED_FALSE;
        }
        *out = (embed_i64)v; // cast: the test above bounds the value
        return EMBED_TRUE;
    case 0xd3: // int64
        if (!take_be(r, 8, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i64)v;
        return EMBED_TRUE;
    case 0xd0: // int8
        if (!take_be(r, 1, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i8)(embed_u8)v;
        return EMBED_TRUE;
    case 0xd1: // int16
        if (!take_be(r, 2, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i16)(embed_u16)v;
        return EMBED_TRUE;
    case 0xd2: // int32
        if (!take_be(r, 4, &v))
        {
            return EMBED_FALSE;
        }
        *out = (embed_i32)(embed_u32)v;
        return EMBED_TRUE;
    default:
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
}

static embed_bool protocore_msgpack_read_bool(mmgr_cspan *r, embed_bool *out)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    if (b == 0xc2)
    {
        *out = EMBED_FALSE;
    }
    else if (b == 0xc3)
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

static embed_bool protocore_msgpack_read_null(mmgr_cspan *r)
{
    if (r->err || r->pos >= r->len || r->buf[r->pos] != 0xc0)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    r->pos += 1;
    return EMBED_TRUE;
}

static embed_bool protocore_msgpack_read_float(mmgr_cspan *r, float *out)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    embed_u64 v;
    if (b == 0xca) // float32
    {
        if (!take_be(r, 4, &v))
        {
            return EMBED_FALSE;
        }
        embed_u32 bits = (embed_u32)v;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = &bits, .bytes = EMBED_SIZEOF(*out));
        return EMBED_TRUE;
    }
    if (b == 0xcb) // float64 -> narrow to float
    {
        if (!take_be(r, 8, &v))
        {
            return EMBED_FALSE;
        }
        double d;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &d, .src = &v, .bytes = EMBED_SIZEOF(d));
        *out = (float)d;
        return EMBED_TRUE;
    }
    r->err = EMBED_TRUE;
    return EMBED_FALSE;
}

// The 8, 16 and 32 bit format bytes of the bin family, then of the str family. A flag selects the row.
static const embed_u8 BLOB_FORMATS[2][3] = {{0xc4, 0xc5, 0xc6}, {0xd9, 0xda, 0xdb}};

// Shared body for the str family (fixstr / str8/16/32) and bin family (bin8/16/32).
static embed_bool read_blob(mmgr_cspan *r, embed_bool want_str, const embed_u8 **out, embed_word *len)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    embed_word n;
    embed_u64 v;
    if (want_str && b >= 0xa0 && b <= 0xbf) // fixstr
    {
        n = (embed_word)(b & 0x1f);
        r->pos += 1;
    }
    else
    {
        const embed_u8 *const formats = BLOB_FORMATS[want_str != EMBED_FALSE];
        if (b == formats[0])
        {
            if (!take_be(r, 1, &v))
            {
                return EMBED_FALSE;
            }
        }
        else if (b == formats[1])
        {
            if (!take_be(r, 2, &v))
            {
                return EMBED_FALSE;
            }
        }
        else if (b == formats[2])
        {
            if (!take_be(r, 4, &v))
            {
                return EMBED_FALSE;
            }
        }
        else
        {
            r->err = EMBED_TRUE;
            return EMBED_FALSE;
        }
        n = (embed_word)v;
    }
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (n > r->len - r->pos) // payload bounds
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *out = &r->buf[r->pos];
    *len = n;
    r->pos += n;
    return EMBED_TRUE;
}

static embed_bool protocore_msgpack_read_str(mmgr_cspan *r, const char **out, embed_word *len)
{
    return read_blob(r, EMBED_TRUE, (const embed_u8 **)out, len);
}

static embed_bool protocore_msgpack_read_bytes(mmgr_cspan *r, const embed_u8 **out, embed_word *len)
{
    return read_blob(r, EMBED_FALSE, out, len);
}

// The first and last fix byte, then the 16 and 32 bit format bytes, of the array family and then of the map family.
// A flag selects the row.
static const embed_u8 COUNT_FORMATS[2][4] = {{0x90, 0x9f, 0xdc, 0xdd}, {0x80, 0x8f, 0xde, 0xdf}};

// Shared body for the array family (fixarray / array16/32) and map family.
static embed_bool read_count(mmgr_cspan *r, embed_bool want_map, embed_word *count)
{
    if (r->err || r->pos >= r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_u8 b = r->buf[r->pos];
    const embed_u8 *const formats = COUNT_FORMATS[want_map != EMBED_FALSE];
    if (b >= formats[0] && b <= formats[1])
    {
        *count = (embed_word)(b & 0x0f);
        r->pos += 1;
        return EMBED_TRUE;
    }
    embed_u64 v;
    if (b == formats[2])
    {
        if (!take_be(r, 2, &v))
        {
            return EMBED_FALSE;
        }
    }
    else if (b == formats[3])
    {
        if (!take_be(r, 4, &v))
        {
            return EMBED_FALSE;
        }
    }
    else
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    *count = (embed_word)v;
    return EMBED_TRUE;
}

static embed_bool protocore_msgpack_read_array(mmgr_cspan *r, embed_word *count)
{
    return read_count(r, EMBED_FALSE, count);
}

static embed_bool protocore_msgpack_read_map(mmgr_cspan *r, embed_word *count)
{
    return read_count(r, EMBED_TRUE, count);
}

/** @brief MessagePack as an instance of the codec interface. */
const protocore_codec MsgPack = {
    protocore_msgpack_uint,      protocore_msgpack_int,        protocore_msgpack_bytes,    protocore_msgpack_str,
    protocore_msgpack_str_n,     protocore_msgpack_bool,       protocore_msgpack_null,     protocore_msgpack_float,
    protocore_msgpack_double,    protocore_msgpack_array,      protocore_msgpack_map,      protocore_msgpack_label,
    protocore_msgpack_peek,      protocore_msgpack_read_uint,  protocore_msgpack_read_int, protocore_msgpack_read_bytes,
    protocore_msgpack_read_str,  protocore_msgpack_read_array, protocore_msgpack_read_map, protocore_msgpack_read_bool,
    protocore_msgpack_read_null, protocore_msgpack_read_float,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MSGPACK
