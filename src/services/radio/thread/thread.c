// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file thread.c
 * @brief Thread spinel / HDLC-lite framing codec - implementation.
 *
 * HDLC-lite: [payload | FCS(lo,hi)] byte-stuffed and Flag-terminated. The FCS is CRC-16/X-25
 * (poly 0x1021 reflected = 0x8408, init 0xFFFF, reflected, final XOR 0xFFFF). An escape replaces each of the reserved
 * octets 0x7E, 0x7D, 0x11 and 0x13: the octet 0x7D, then the reserved octet XOR 0x20.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_THREAD

#include "cellularum_laboro/cellularum_laboro.h" // The length of a UTF-8 value.
#include "memoria_operor/memoria_operor.h"       // The runs of a frame.
#include "server/core/worker/worker.h"           // the temporary cell of a frame decode
#include "services/radio/thread/thread.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_X25

// The octets of one frame without its stuffing: the payload and the two octets of the FCS.
#define THREAD_UNSTUFFED_CAP ((embed_u16)(PROTOCORE_THREAD_MAX_DATA + 2u))
EMBED_STATIC_ASSERT(THREAD_UNSTUFFED_CAP + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_THREAD,
                    "PROTOCORE_PLAIN_WORK_THREAD must cover one frame");

static embed_bool is_reserved(embed_u8 b)
{
    return b == 0x7E || b == 0x7D || b == 0x11 || b == 0x13;
}

// Append a byte with HDLC stuffing; return false if it would overflow cap.
static embed_bool put_stuffed(embed_u8 *out, embed_u16 *p, embed_u16 cap, embed_u8 b)
{
    if (is_reserved(b))
    {
        if (*p + 2 > cap)
        {
            return EMBED_FALSE;
        }
        out[*p] = HDLC_ESCAPE;
        out[*p + 1] = (embed_u8)(b ^ 0x20);
        *p = (embed_u16)(*p + 2u);
    }
    else
    {
        if (*p + 1 > cap)
        {
            return EMBED_FALSE;
        }
        out[*p] = b;
        *p = (embed_u16)(*p + 1u);
    }
    return EMBED_TRUE;
}

// The octets that one read of a packed integer can see: the remainder, and at most 255.
static embed_u8 uint_window(embed_u32 left)
{
    if (left > 255u)
    {
        return 255u;
    }
    return (embed_u8)left;
}

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_u8 protocore_thread_spinel_pack_uint(const embed_u8 *work, embed_u32 value, embed_u8 *out, embed_u8 cap)
{
    (void)work;

    if (!out)
    {
        return 0;
    }
    // Each group of 7 bits is a step of the encode.
    embed_u8 n = 0;
    do
    {
        if (n >= cap)
        {
            return 0;
        }
        embed_u8 byte = (embed_u8)(value & 0x7F);
        value >>= 7;
        if (value)
        {
            byte |= 0x80; // more bytes follow
        }
        out[n] = byte;
        n++;
    } while (value);
    return n;
}

int protocore_thread_spinel_unpack_uint(const embed_u8 *work, const embed_u8 *raw, embed_u8 len, embed_u32 *value)
{
    (void)work;

    if (!raw)
    {
        return 0;
    }
    // Each octet is a step of the decode: 7 bits of the value and a flag for the next octet.
    embed_u32 v = 0;
    embed_u8 shift = 0;
    for (embed_u8 n = 0; n < len; n++)
    {
        embed_u8 b = raw[n];
        v |= (embed_u32)(b & 0x7F) << shift;
        if (!(b & 0x80))
        {
            if (value)
            {
                *value = v;
            }
            return n + 1;
        }
        shift += 7;
        if (shift >= 32)
        {
            return -1; // does not fit a uint32
        }
    }
    return 0; // truncated - need more bytes
}

embed_u16 protocore_thread_spinel_command_build(const embed_u8 *work, embed_u8 header, embed_u32 cmd, embed_u32 prop,
                                                const embed_u8 *value, embed_u16 value_len, embed_u8 *out,
                                                embed_u16 cap)
{
    if (!out || cap < 1 || (value == EMBED_NULL && value_len > 0))
    {
        return 0;
    }
    out[0] = header;
    embed_u16 p = 1u;
    // Each packed integer fits in the free room. Thus p stays at or below cap.
    embed_u8 n = Thread.spinel_pack_uint(work, cmd, out + p, uint_window((embed_u32)cap - p));
    if (n == 0)
    {
        return 0;
    }
    p += n;
    n = Thread.spinel_pack_uint(work, prop, out + p, uint_window((embed_u32)cap - p));
    if (n == 0)
    {
        return 0;
    }
    p += n;
    if ((embed_u32)p + value_len > cap)
    {
        return 0;
    }
    if (value_len > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = value, .bytes = value_len);
    }
    return (embed_u16)(p + value_len);
}

int protocore_thread_spinel_command_parse(const embed_u8 *work, const embed_u8 *payload, embed_u16 len,
                                          embed_u8 *header, embed_u32 *cmd, embed_u32 *prop, const embed_u8 **value,
                                          embed_u16 *value_len)
{
    if (!payload || len < 1)
    {
        return -1;
    }
    const embed_u8 h = payload[0];
    embed_u16 p = 1u;
    embed_u32 c = 0;
    embed_u32 pr = 0;
    int n = Thread.spinel_unpack_uint(work, payload + p, uint_window((embed_u32)len - p), &c);
    if (n <= 0)
    {
        return -1;
    }
    p += (embed_u16)n;
    n = Thread.spinel_unpack_uint(work, payload + p, uint_window((embed_u32)len - p), &pr);
    if (n <= 0)
    {
        return -1;
    }
    p += (embed_u16)n;
    if (header)
    {
        *header = h;
    }
    if (cmd)
    {
        *cmd = c;
    }
    if (prop)
    {
        *prop = pr;
    }
    if (value)
    {
        *value = payload + p;
    }
    if (value_len)
    {
        *value_len = (embed_u16)(len - p);
    }
    return (int)p;
}

// --- Spinel value semantics -------------------------------------------------------------
//
// Each reader and each writer latches its error. A read or a write after an error does nothing.

void protocore_thread_spinel_reader_init(const embed_u8 *work, SpinelReader *r, const embed_u8 *value, embed_u16 len)
{
    (void)work;

    if (!r)
    {
        return;
    }
    r->buf = value;
    r->len = 0;
    if (value)
    {
        r->len = len;
    }
    r->off = 0;
    r->err = (value == EMBED_NULL && len > 0);
}

// Reserve n bytes at the cursor. Give the read pointer, or give EMBED_NULL and latch err when the value is short.
static const embed_u8 *take(SpinelReader *r, embed_u16 n)
{
    if (!r || r->err || (embed_u32)r->off + n > r->len)
    {
        if (r)
        {
            r->err = EMBED_TRUE;
        }
        return EMBED_NULL;
    }
    const embed_u8 *at = r->buf + r->off;
    r->off = (embed_u16)(r->off + n);
    return at;
}

embed_bool protocore_thread_spinel_get_bool(const embed_u8 *work, SpinelReader *r, embed_bool *out)
{
    (void)work;

    const embed_u8 *b = take(r, 1);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = (*b != 0);
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_u8(const embed_u8 *work, SpinelReader *r, embed_u8 *out)
{
    (void)work;

    const embed_u8 *b = take(r, 1);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = b[0];
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_i8(const embed_u8 *work, SpinelReader *r, embed_i8 *out)
{
    (void)work;

    const embed_u8 *b = take(r, 1);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = (embed_i8)b[0];
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_u16(const embed_u8 *work, SpinelReader *r, embed_u16 *out)
{
    (void)work;

    const embed_u8 *b = take(r, 2);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = (embed_u16)(b[0] | (b[1] << 8));
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_i16(const embed_u8 *work, SpinelReader *r, embed_i16 *out)
{
    embed_u16 v = 0;
    if (!Thread.spinel_get_u16(work, r, &v))
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = (embed_i16)v;
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_u32(const embed_u8 *work, SpinelReader *r, embed_u32 *out)
{
    (void)work;

    const embed_u8 *b = take(r, 4);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = (embed_u32)b[0] | ((embed_u32)b[1] << 8) | ((embed_u32)b[2] << 16) | ((embed_u32)b[3] << 24);
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_i32(const embed_u8 *work, SpinelReader *r, embed_i32 *out)
{
    embed_u32 v = 0;
    if (!Thread.spinel_get_u32(work, r, &v))
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = (embed_i32)v;
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_uint(const embed_u8 *work, SpinelReader *r, embed_u32 *out)
{
    if (!r || r->err)
    {
        return EMBED_FALSE;
    }
    embed_u32 v = 0;
    const int n = Thread.spinel_unpack_uint(work, r->buf + r->off, uint_window((embed_u32)r->len - r->off), &v);
    if (n <= 0)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    r->off = (embed_u16)(r->off + n);
    if (out)
    {
        *out = v;
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_eui64(const embed_u8 *work, SpinelReader *r, const embed_u8 **out8)
{
    (void)work;

    const embed_u8 *b = take(r, 8);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out8)
    {
        *out8 = b;
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_ipv6(const embed_u8 *work, SpinelReader *r, const embed_u8 **out16)
{
    (void)work;

    const embed_u8 *b = take(r, 16);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out16)
    {
        *out16 = b;
    }
    return EMBED_TRUE;
}

// A UTF-8 value ends at its NUL. A value with no NUL before its end is a read past the end.
embed_bool protocore_thread_spinel_get_utf8(const embed_u8 *work, SpinelReader *r, const char **out, embed_u16 *out_len)
{
    (void)work;

    if (!r || r->err)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *nul = EMBED_NULL;
    if (r->off < r->len)
    {
        nul = (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = r->buf + r->off,
                                           .bytes = (embed_word)(r->len - r->off), .val = 0u);
    }
    if (!nul)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    const embed_u16 end = (embed_u16)(nul - r->buf);
    if (out)
    {
        *out = (const char *)(r->buf + r->off);
    }
    if (out_len)
    {
        *out_len = (embed_u16)(end - r->off);
    }
    r->off = (embed_u16)(end + 1u); // consume the string and its NUL
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_data(const embed_u8 *work, SpinelReader *r, const embed_u8 **out,
                                            embed_u16 *out_len)
{
    (void)work;

    if (!r || r->err)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = r->buf + r->off;
    }
    if (out_len)
    {
        *out_len = (embed_u16)(r->len - r->off);
    }
    r->off = r->len;
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_get_data_wlen(const embed_u8 *work, SpinelReader *r, const embed_u8 **out,
                                                 embed_u16 *out_len)
{
    embed_u16 n = 0;
    if (!Thread.spinel_get_u16(work, r, &n))
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = take(r, n);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (out)
    {
        *out = b;
    }
    if (out_len)
    {
        *out_len = n;
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_reader_ok(const embed_u8 *work, const SpinelReader *r)
{
    (void)work;

    return r && !r->err;
}

void protocore_thread_spinel_writer_init(const embed_u8 *work, SpinelWriter *w, embed_u8 *out, embed_u16 cap)
{
    (void)work;

    if (!w)
    {
        return;
    }
    w->buf = out;
    w->cap = 0;
    if (out)
    {
        w->cap = cap;
    }
    w->off = 0;
    w->err = (out == EMBED_NULL && cap > 0);
}

// Reserve n bytes for a write. Give the write pointer, or give EMBED_NULL and latch err when no room remains.
static embed_u8 *room(SpinelWriter *w, embed_u16 n)
{
    if (!w || w->err || (embed_u32)w->off + n > w->cap)
    {
        if (w)
        {
            w->err = EMBED_TRUE;
        }
        return EMBED_NULL;
    }
    embed_u8 *at = w->buf + w->off;
    w->off = (embed_u16)(w->off + n);
    return at;
}

// Latch the error of @p w when it exists, and give false.
static embed_bool writer_refuse(SpinelWriter *w)
{
    if (w)
    {
        w->err = EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Write the @p n octets at @p src at the cursor of @p w. A EMBED_NULL @p src with octets to write is a refusal.
static embed_bool put_octets(SpinelWriter *w, const embed_u8 *src, embed_u16 n)
{
    if (src == EMBED_NULL && n > 0u)
    {
        return writer_refuse(w);
    }
    embed_u8 *const b = room(w, n);
    if (!b)
    {
        return EMBED_FALSE;
    }
    if (n > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b, .src = src, .bytes = n);
    }
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_put_bool(const embed_u8 *work, SpinelWriter *w, embed_bool v)
{
    (void)work;

    embed_u8 *b = room(w, 1);
    if (!b)
    {
        return EMBED_FALSE;
    }
    b[0] = (embed_u8)(v != EMBED_FALSE);
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_put_u8(const embed_u8 *work, SpinelWriter *w, embed_u8 v)
{
    (void)work;

    embed_u8 *b = room(w, 1);
    if (!b)
    {
        return EMBED_FALSE;
    }
    b[0] = v;
    return EMBED_TRUE;
}

void protocore_thread_spinel_put_i8(const embed_u8 *work, SpinelWriter *w, embed_i8 v)
{
    Thread.spinel_put_u8(work, w, (embed_u8)v);
}

embed_bool protocore_thread_spinel_put_u16(const embed_u8 *work, SpinelWriter *w, embed_u16 v)
{
    (void)work;

    embed_u8 *b = room(w, 2);
    if (!b)
    {
        return EMBED_FALSE;
    }
    b[0] = (embed_u8)(v & 0xFF);
    b[1] = (embed_u8)(v >> 8);
    return EMBED_TRUE;
}

void protocore_thread_spinel_put_i16(const embed_u8 *work, SpinelWriter *w, embed_i16 v)
{
    Thread.spinel_put_u16(work, w, (embed_u16)v);
}

embed_bool protocore_thread_spinel_put_u32(const embed_u8 *work, SpinelWriter *w, embed_u32 v)
{
    (void)work;

    embed_u8 *b = room(w, 4);
    if (!b)
    {
        return EMBED_FALSE;
    }
    b[0] = (embed_u8)(v & 0xFF);
    b[1] = (embed_u8)((v >> 8) & 0xFF);
    b[2] = (embed_u8)((v >> 16) & 0xFF);
    b[3] = (embed_u8)((v >> 24) & 0xFF);
    return EMBED_TRUE;
}

void protocore_thread_spinel_put_i32(const embed_u8 *work, SpinelWriter *w, embed_i32 v)
{
    Thread.spinel_put_u32(work, w, (embed_u32)v);
}

// The packed integer goes straight to the cursor, into the free room. No room is a refusal.
embed_bool protocore_thread_spinel_put_uint(const embed_u8 *work, SpinelWriter *w, embed_u32 v)
{
    if (!w || w->err)
    {
        return EMBED_FALSE;
    }
    const embed_u8 n = Thread.spinel_pack_uint(work, v, w->buf + w->off, uint_window((embed_u32)w->cap - w->off));
    if (n == 0)
    {
        return writer_refuse(w);
    }
    w->off = (embed_u16)(w->off + n);
    return EMBED_TRUE;
}

embed_bool protocore_thread_spinel_put_eui64(const embed_u8 *work, SpinelWriter *w, const embed_u8 *v8)
{
    (void)work;

    if (!v8)
    {
        return writer_refuse(w);
    }
    return put_octets(w, v8, 8u);
}

embed_bool protocore_thread_spinel_put_ipv6(const embed_u8 *work, SpinelWriter *w, const embed_u8 *v16)
{
    (void)work;

    if (!v16)
    {
        return writer_refuse(w);
    }
    return put_octets(w, v16, 16u);
}

// A UTF-8 value goes out with its NUL. A text of 0xFFFF octets or more does not fit a value, and is a refusal.
embed_bool protocore_thread_spinel_put_utf8(const embed_u8 *work, SpinelWriter *w, const char *s)
{
    (void)work;

    if (!s)
    {
        return writer_refuse(w);
    }
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = 0xFFFFu);
    if (n >= 0xFFFFu)
    {
        return writer_refuse(w);
    }
    return put_octets(w, (const embed_u8 *)s, (embed_u16)(n + 1u));
}

embed_bool protocore_thread_spinel_put_data(const embed_u8 *work, SpinelWriter *w, const embed_u8 *d, embed_u16 n)
{
    (void)work;

    return put_octets(w, d, n);
}

embed_bool protocore_thread_spinel_put_data_wlen(const embed_u8 *work, SpinelWriter *w, const embed_u8 *d, embed_u16 n)
{
    if (!Thread.spinel_put_u16(work, w, n))
    {
        return EMBED_FALSE;
    }
    return Thread.spinel_put_data(work, w, d, n);
}

embed_u16 protocore_thread_spinel_writer_len(const embed_u8 *work, const SpinelWriter *w)
{
    (void)work;

    if (!w || w->err)
    {
        return 0;
    }
    return w->off;
}

// --- Property registry ------------------------------------------------------------------
//
// The ids of the table rise from row to row. Thus a lookup is a binary search. The suite checks the order.
static const SpinelPropInfo k_props[] = {
    {SPINEL_PROP_LAST_STATUS, "LAST_STATUS", 'i'},
    {SPINEL_PROP_PROTOCOL_VERSION, "PROTOCOL_VERSION", 'i'},
    {SPINEL_PROP_NCP_VERSION, "NCP_VERSION", 'U'},
    {SPINEL_PROP_INTERFACE_TYPE, "INTERFACE_TYPE", 'i'},
    {SPINEL_PROP_VENDOR_ID, "VENDOR_ID", 'i'},
    {SPINEL_PROP_CAPS, "CAPS", 'i'},
    {SPINEL_PROP_INTERFACE_COUNT, "INTERFACE_COUNT", 'C'},
    {SPINEL_PROP_HWADDR, "HWADDR", 'E'},
    {SPINEL_PROP_LOCK, "LOCK", 'b'},
    {SPINEL_PROP_PHY_ENABLED, "PHY_ENABLED", 'b'},
    {SPINEL_PROP_PHY_CHAN, "PHY_CHAN", 'C'},
    {SPINEL_PROP_PHY_CHAN_SUPPORTED, "PHY_CHAN_SUPPORTED", 'C'},
    {SPINEL_PROP_PHY_FREQ, "PHY_FREQ", 'L'},
    {SPINEL_PROP_PHY_TX_POWER, "PHY_TX_POWER", 'c'},
    {SPINEL_PROP_PHY_RSSI, "PHY_RSSI", 'c'},
    {SPINEL_PROP_MAC_SCAN_STATE, "MAC_SCAN_STATE", 'C'},
    {SPINEL_PROP_MAC_SCAN_MASK, "MAC_SCAN_MASK", 'C'},
    {SPINEL_PROP_MAC_SCAN_PERIOD, "MAC_SCAN_PERIOD", 'S'},
    {SPINEL_PROP_MAC_15_4_LADDR, "MAC_15_4_LADDR", 'E'},
    {SPINEL_PROP_MAC_15_4_SADDR, "MAC_15_4_SADDR", 'S'},
    {SPINEL_PROP_MAC_15_4_PANID, "MAC_15_4_PANID", 'S'},
    {SPINEL_PROP_NET_SAVED, "NET_SAVED", 'b'},
    {SPINEL_PROP_NET_IF_UP, "NET_IF_UP", 'b'},
    {SPINEL_PROP_NET_STACK_UP, "NET_STACK_UP", 'b'},
    {SPINEL_PROP_NET_ROLE, "NET_ROLE", 'C'},
    {SPINEL_PROP_NET_NETWORK_NAME, "NET_NETWORK_NAME", 'U'},
    {SPINEL_PROP_NET_XPANID, "NET_XPANID", 'D'},
    {SPINEL_PROP_NET_NETWORK_KEY, "NET_NETWORK_KEY", 'D'},
    {SPINEL_PROP_IPV6_LL_ADDR, "IPV6_LL_ADDR", '6'},
    {SPINEL_PROP_IPV6_ML_ADDR, "IPV6_ML_ADDR", '6'},
    {SPINEL_PROP_STREAM_DEBUG, "STREAM_DEBUG", 'U'},
    {SPINEL_PROP_STREAM_RAW, "STREAM_RAW", 'd'},
    {SPINEL_PROP_STREAM_NET, "STREAM_NET", 'd'},
};

// The name of each LAST_STATUS code from SPINEL_STATUS_OK to SPINEL_STATUS_EMPTY. The codes are 0 to 15 with no gap.
// Thus the code is the index of its name.
static const char *const k_status[] = {
    "OK",
    "FAILURE",
    "UNIMPLEMENTED",
    "INVALID_ARGUMENT",
    "INVALID_STATE",
    "INVALID_COMMAND",
    "INVALID_INTERFACE",
    "INTERNAL_ERROR",
    "SECURITY_ERROR",
    "PARSE_ERROR",
    "IN_PROGRESS",
    "NOMEM",
    "BUSY",
    "PROP_NOT_FOUND",
    "DROPPED",
    "EMPTY",
};
EMBED_STATIC_ASSERT(EMBED_SIZEOF(k_status) / EMBED_SIZEOF(k_status[0]) == SPINEL_STATUS_EMPTY + 1,
                    "k_status must name each LAST_STATUS code from SPINEL_STATUS_OK to SPINEL_STATUS_EMPTY");

const SpinelPropInfo *protocore_thread_spinel_prop_lookup(const embed_u8 *work, embed_u32 id)
{
    (void)work;

    embed_word lo = 0u;
    embed_word hi = EMBED_SIZEOF(k_props) / EMBED_SIZEOF(k_props[0]);
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo) / 2u;
        if (k_props[mid].id < id)
        {
            lo = mid + 1u;
        }
        else
        {
            hi = mid;
        }
    }
    if (lo < EMBED_SIZEOF(k_props) / EMBED_SIZEOF(k_props[0]) && k_props[lo].id == id)
    {
        return &k_props[lo];
    }
    return EMBED_NULL;
}

const char *protocore_thread_spinel_prop_name(const embed_u8 *work, embed_u32 id)
{
    const SpinelPropInfo *const e = Thread.spinel_prop_lookup(work, id);
    if (!e)
    {
        return "UNKNOWN";
    }
    return e->name;
}

const char *protocore_thread_spinel_status_name(const embed_u8 *work, embed_u32 status)
{
    (void)work;

    if (status < EMBED_SIZEOF(k_status) / EMBED_SIZEOF(k_status[0]))
    {
        return k_status[status];
    }
    if (status >= SPINEL_STATUS_RESET_POWER_ON && status < SPINEL_STATUS_RESET_END)
    {
        return "RESET";
    }
    return "UNKNOWN";
}

embed_u16 protocore_thread_spinel_fcs(const embed_u8 *work, const embed_u8 *buf, embed_u16 len)
{
    // The HDLC-lite FCS is CRC-16/X-25 (reflected poly 0x8408, init 0xFFFF, xorout 0xFFFF).
    CrcV.args.params = &PROTOCORE_CRC16_X25;
    CrcV.args.data = buf;
    CrcV.args.len = len;
    Crc.compute(work);
    return (embed_u16)CrcV.value;
}

// Each payload octet is a step of the encode: it goes out as it is, or as an escape.
embed_u16 protocore_thread_spinel_frame_encode(const embed_u8 *work, const embed_u8 *payload, embed_u16 len,
                                               embed_u8 *out, embed_u16 cap)
{
    if (!out || len > PROTOCORE_THREAD_MAX_DATA || (payload == EMBED_NULL && len > 0))
    {
        return 0;
    }
    const embed_u16 fcs = Thread.spinel_fcs(work, payload, len);
    embed_u16 p = 0;
    for (embed_u16 i = 0; i < len; i++)
    {
        if (!put_stuffed(out, &p, cap, payload[i]))
        {
            return 0;
        }
    }
    if (!put_stuffed(out, &p, cap, (embed_u8)(fcs & 0xFF)) || // FCS low byte first
        !put_stuffed(out, &p, cap, (embed_u8)(fcs >> 8)))
    {
        return 0;
    }
    if (p + 1 > cap)
    {
        return 0;
    }
    out[p] = HDLC_FLAG;
    return (embed_u16)(p + 1u);
}

// Remove the stuffing of raw[0, flag) into @p un, check the FCS, and copy the payload out. Each step of the loop
// copies the run up to the next escape, and then the octet of that escape. Give the count of payload octets, or -1.
static int frame_unstuff(const embed_u8 *work, const embed_u8 *raw, embed_u16 flag, embed_u8 *un, embed_u8 *payload,
                         embed_u16 pay_cap)
{
    embed_u16 n = 0;
    embed_u16 i = 0;
    while (i < flag)
    {
        const embed_u8 *const esc = (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = raw + i,
                                                                 .bytes = (embed_word)(flag - i), .val = HDLC_ESCAPE);
        embed_u16 run = (embed_u16)(flag - i);
        if (esc)
        {
            run = (embed_u16)(esc - (raw + i));
        }
        if ((embed_u32)n + run > THREAD_UNSTUFFED_CAP)
        {
            return -1;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = un + n, .src = raw + i, .bytes = run);
        n = (embed_u16)(n + run);
        i = (embed_u16)(i + run);
        if (esc)
        {
            if (i + 1u >= flag || n >= THREAD_UNSTUFFED_CAP)
            {
                return -1; // an escape at the end of the frame, or no room for its octet
            }
            un[n] = (embed_u8)(raw[i + 1u] ^ 0x20);
            n++;
            i = (embed_u16)(i + 2u);
        }
    }
    if (n < 2)
    {
        return -1; // need at least the FCS
    }
    const embed_u16 plen = (embed_u16)(n - 2);
    if ((embed_u16)(un[plen] | (un[plen + 1] << 8)) != Thread.spinel_fcs(work, un, plen))
    {
        return -1; // FCS mismatch (transmitted low byte first)
    }
    if (plen > pay_cap)
    {
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload, .src = un, .bytes = plen);
    return plen;
}

// The frame ends at the first flag. The octets without their stuffing go into a temporary cell, and the call gives
// the cell back before it returns. A pool with no room drops the frame with -1, as a malformed frame does.
int protocore_thread_spinel_frame_decode(const embed_u8 *work, const embed_u8 *raw, embed_u16 len, embed_u8 *payload,
                                         embed_u16 pay_cap, embed_u16 *pay_len)
{
    if (!raw)
    {
        return 0;
    }
    const embed_u8 *const flag_at =
        (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = raw, .bytes = len, .val = HDLC_FLAG);
    if (!flag_at)
    {
        return 0; // no complete frame yet
    }
    const embed_u16 flag = (embed_u16)(flag_at - raw);
    embed_u8 *const un =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(THREAD_UNSTUFFED_CAP, protocore_plain_owner());
    if (!un)
    {
        return -1;
    }
    const int plen = frame_unstuff(work, raw, flag, un, payload, pay_cap);
    protocore_plain_guard()->buf_release(un, protocore_plain_owner());
    if (plen < 0)
    {
        return -1;
    }
    if (pay_len)
    {
        *pay_len = (embed_u16)plen;
    }
    return flag + 1;
}

#endif // PROTOCORE_ENABLE_THREAD
