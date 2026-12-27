// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file qpack.c
 * @brief QPACK (RFC 9204) - implementation. See qpack.h.
 *
 * The static table is generated verbatim from RFC 9204 Appendix A (0-indexed). The prefix-integer
 * and Huffman primitives are shared with HPACK via hpack_prim.h. No dynamic table is maintained:
 * we encode only against the static table and reject any dynamic-table reference on decode.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/hpack_prim/hpack_prim.h" // shared prefix-int + Huffman
#include "network_drivers/presentation/http/http3/qpack/qpack.h"

// QPACK static table (RFC 9204 Appendix A, 0-indexed). {name, value}. Generated from the RFC.
static const char *const QPACK_STATIC[99][2] = {
    {":authority", ""},
    {":path", "/"},
    {"age", "0"},
    {"content-disposition", ""},
    {"content-length", "0"},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"referer", ""},
    {"set-cookie", ""},
    {":method", "CONNECT"},
    {":method", "DELETE"},
    {":method", "GET"},
    {":method", "HEAD"},
    {":method", "OPTIONS"},
    {":method", "POST"},
    {":method", "PUT"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "103"},
    {":status", "200"},
    {":status", "304"},
    {":status", "404"},
    {":status", "503"},
    {"accept", "*/*"},
    {"accept", "application/dns-message"},
    {"accept-encoding", "gzip, deflate, br"},
    {"accept-ranges", "bytes"},
    {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"},
    {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"},
    {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"},
    {"cache-control", "no-cache"},
    {"cache-control", "no-store"},
    {"cache-control", "public, max-age=31536000"},
    {"content-encoding", "br"},
    {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"},
    {"content-type", "application/javascript"},
    {"content-type", "application/json"},
    {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"},
    {"content-type", "image/jpeg"},
    {"content-type", "image/png"},
    {"content-type", "text/css"},
    {"content-type", "text/html;charset=utf-8"},
    {"content-type", "text/plain"},
    {"content-type", "text/plain;charset=utf-8"},
    {"range", "bytes=0-"},
    {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000;includesubdomains"},
    {"strict-transport-security", "max-age=31536000;includesubdomains;preload"},
    {"vary", "accept-encoding"},
    {"vary", "origin"},
    {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"},
    {":status", "100"},
    {":status", "204"},
    {":status", "206"},
    {":status", "302"},
    {":status", "400"},
    {":status", "403"},
    {":status", "421"},
    {":status", "425"},
    {":status", "500"},
    {"accept-language", ""},
    {"access-control-allow-credentials", "FALSE"},
    {"access-control-allow-credentials", "TRUE"},
    {"access-control-allow-headers", "*"},
    {"access-control-allow-methods", "get"},
    {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"},
    {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"},
    {"access-control-request-method", "get"},
    {"access-control-request-method", "post"},
    {"alt-svc", "clear"},
    {"authorization", ""},
    {"content-security-policy", "script-src 'none';object-src 'none';base-uri 'none'"},
    {"early-data", "1"},
    {"expect-ct", ""},
    {"forwarded", ""},
    {"if-range", ""},
    {"origin", ""},
    {"purpose", "prefetch"},
    {"server", ""},
    {"timing-allow-origin", "*"},
    {"upgrade-insecure-requests", "1"},
    {"user-agent", ""},
    {"x-forwarded-for", ""},
    {"x-frame-options", "deny"},
    {"x-frame-options", "sameorigin"},
};

// More octets than each text of the static table has.
#define QPACK_STATIC_TEXT_MAX 64u

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_qpack_encode_prefix(const embed_u8 *work, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (cap < 2)
    {
        return 0;
    }
    out[0] = 0x00; // Required Insert Count = 0
    out[1] = 0x00; // S = 0, Delta Base = 0
    return 2;
}

embed_word protocore_qpack_encode_header(const embed_u8 *work, embed_u8 *out, embed_word cap, const char *name,
                                         embed_word name_len, const char *value, embed_word value_len)
{
    int name_idx = -1;
    int full_idx = -1;
    for (int i = 0; i < 99; i++)
    {
        if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = QPACK_STATIC[i][0], .cap = name_len + 1) == name_len &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = QPACK_STATIC[i][0], .other = name, .bytes = name_len) == 0)
        {
            if (name_idx < 0)
            {
                name_idx = i;
            }
            if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = QPACK_STATIC[i][1], .cap = value_len + 1) == value_len &&
                EMBED_CALL(memor.cmp, MemoriaCfg, .src = QPACK_STATIC[i][1], .other = value, .bytes = value_len) == 0)
            {
                full_idx = i;
                break;
            }
        }
    }
    if (full_idx >= 0) // Indexed Field Line, static: 1 T=1 i(6)
    {
        embed_word hpack_prim_n = HpackPrim.encode_int(work, out, cap, 6, 0xC0, (embed_u32)full_idx);
        return hpack_prim_n;
    }

    if (name_idx >= 0)
    { // Literal Field Line with Name Reference, static: 01 N=0 T=1 i(4)
        embed_word hpack_prim_n = HpackPrim.encode_int(work, out, cap, 4, 0x50, (embed_u32)name_idx);
        embed_word o = hpack_prim_n;
        if (!o)
        {
            return 0;
        }
        embed_word hpack_prim_n2 = HpackPrim.encode_str(work, out + o, cap - o, value, value_len);
        embed_word vs = hpack_prim_n2;
        if (!vs)
        {
            return 0;
        }
        return o + vs;
    }

    // Literal Field Line with Literal Name: 001 N=0 H NameLen(3), name string, value string.
    embed_word hpack_prim_n3 = HpackPrim.huff_len(work, name, name_len);
    embed_word hl = hpack_prim_n3;
    embed_bool huff = hl < name_len;
    embed_word nbytes = huff ? hl : name_len;
    embed_word hpack_prim_n4 =
        HpackPrim.encode_int(work, out, cap, 3, (embed_u8)(0x20 | (huff ? 0x08 : 0x00)), (embed_u32)nbytes);
    embed_word o = hpack_prim_n4;
    if (!o)
    {
        return 0;
    }
    if (huff)
    {
        embed_word hpack_prim_n = HpackPrim.huff_encode(work, out + o, cap - o, name, name_len);
        embed_word body = hpack_prim_n;
        if (body != hl)
        {
            return 0;
        }
        o += body;
    }
    else
    {
        if (name_len > cap - o)
        {
            return 0;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = name, .bytes = name_len);
        o += name_len;
    }
    embed_word hpack_prim_n5 = HpackPrim.encode_str(work, out + o, cap - o, value, value_len);
    embed_word vs = hpack_prim_n5;
    if (!vs)
    {
        return 0;
    }
    return o + vs;
}

embed_bool protocore_qpack_decode(const embed_u8 *work, const embed_u8 *block, embed_word len, char *scratch,
                                  embed_word scratch_cap, QpackEmitFn emit, void *ctx)
{
    embed_word pos = 0;
    // Encoded Field Section Prefix (RFC 9204 sec 4.5.1): Required Insert Count, then S + Delta Base.
    embed_word c = 0;
    embed_u32 ric = 0;
    embed_bool hpack_prim_ok = HpackPrim.decode_int(work, block + pos, len - pos, 8, &c, &ric);
    if (!hpack_prim_ok)
    {
        return EMBED_FALSE;
    }
    pos += c;
    if (ric != 0) // a non-zero Required Insert Count references the dynamic table (capacity 0)
    {
        return EMBED_FALSE;
    }
    embed_u32 base = 0;
    embed_bool hpack_prim_ok2 = HpackPrim.decode_int(work, block + pos, len - pos, 7, &c, &base);
    if (!hpack_prim_ok2) // S bit + Delta Base; ignored when RIC = 0
    {
        return EMBED_FALSE;
    }
    pos += c;

    while (pos < len)
    {
        embed_u8 b = block[pos];
        if (b & 0x80)
        {                    // Indexed Field Line (sec 4.5.2): 1 T i(6)
            if (!(b & 0x40)) // T = 0 -> dynamic table
            {
                return EMBED_FALSE;
            }
            embed_u32 idx = 0;
            hpack_prim_ok = HpackPrim.decode_int(work, block + pos, len - pos, 6, &c, &idx);
            if (!hpack_prim_ok || idx >= 99)
            {
                return EMBED_FALSE;
            }
            pos += c;
            const char *nm = QPACK_STATIC[idx][0];
            const char *vl = QPACK_STATIC[idx][1];
            if (!emit(ctx, nm, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = nm, .cap = QPACK_STATIC_TEXT_MAX), vl,
                      EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = vl, .cap = QPACK_STATIC_TEXT_MAX)))
            {
                return EMBED_FALSE;
            }
        }
        else if ((b & 0xC0) == 0x40)
        { // Literal Field Line with Name Reference (sec 4.5.4): 01 N T i(4)
            embed_bool is_static = (b & 0x10) != 0;
            embed_u32 idx = 0;
            hpack_prim_ok = HpackPrim.decode_int(work, block + pos, len - pos, 4, &c, &idx);
            if (!hpack_prim_ok)
            {
                return EMBED_FALSE;
            }
            pos += c;
            if (!is_static || idx >= 99) // dynamic name reference
            {
                return EMBED_FALSE;
            }
            const char *nm = QPACK_STATIC[idx][0];
            embed_word nlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = nm, .cap = QPACK_STATIC_TEXT_MAX);
            if (nlen > scratch_cap)
            {
                return EMBED_FALSE;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = scratch, .src = nm, .bytes = nlen);
            embed_word vlen = 0;
            hpack_prim_ok2 = HpackPrim.decode_str(work, block, len, &pos, scratch + nlen, scratch_cap - nlen, &vlen);
            if (!hpack_prim_ok2)
            {
                return EMBED_FALSE;
            }
            if (!emit(ctx, scratch, nlen, scratch + nlen, vlen))
            {
                return EMBED_FALSE;
            }
        }
        else if ((b & 0xE0) == 0x20)
        { // Literal Field Line with Literal Name (sec 4.5.6): 001 N H NameLen(3)
            embed_bool huff = (b & 0x08) != 0;
            embed_u32 nlen32 = 0;
            hpack_prim_ok = HpackPrim.decode_int(work, block + pos, len - pos, 3, &c, &nlen32);
            if (!hpack_prim_ok)
            {
                return EMBED_FALSE;
            }
            pos += c;
            // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference
            // cannot.
            if (nlen32 > len - pos)
            {
                return EMBED_FALSE;
            }
            // A Huffman name decodes into scratch. A plain one must fit scratch, and goes in as it is.
            embed_word nlen = nlen32;
            hpack_prim_ok = huff ? HpackPrim.huff_decode(work, block + pos, nlen32, scratch, scratch_cap, &nlen)
                                 : nlen32 <= scratch_cap;
            if (!hpack_prim_ok)
            {
                return EMBED_FALSE;
            }
            if (!huff)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = scratch, .src = block + pos, .bytes = nlen32);
            }
            pos += nlen32;
            embed_word vlen = 0;
            hpack_prim_ok2 = HpackPrim.decode_str(work, block, len, &pos, scratch + nlen, scratch_cap - nlen, &vlen);
            if (!hpack_prim_ok2)
            {
                return EMBED_FALSE;
            }
            if (!emit(ctx, scratch, nlen, scratch + nlen, vlen))
            {
                return EMBED_FALSE;
            }
        }
        else
        { // 0001 xxxx Indexed Post-Base / 0000 xxxx Literal Post-Base Name Ref: both dynamic
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_HTTP3
