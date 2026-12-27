// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file goose.c
 * @brief IEC 61850 GOOSE publisher codec (see goose.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_GOOSE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/energy/goose/goose.h"

EMBED_BEGIN_DECLS

// Number of octets to encode a BER definite length.
static embed_word len_octets(embed_word len)
{
    if (len < 0x80)
    {
        return 1;
    }
    embed_word n = 0;
    for (embed_word v = len; v; v >>= 8)
    {
        n++;
    }
    return 1 + n;
}

// Write a BER length at p; returns octets written.
static embed_word write_len(embed_u8 *p, embed_word len)
{
    if (len < 0x80)
    {
        p[0] = (embed_u8)len;
        return 1;
    }
    embed_word nb = 0;
    for (embed_word v = len; v; v >>= 8)
    {
        nb++;
    }
    p[0] = (embed_u8)(0x80 | nb);
    for (embed_word i = 0; i < nb; i++)
    {
        p[1 + i] = (embed_u8)(len >> (8 * (nb - 1 - i)));
    }
    return 1 + nb;
}

// Append a TLV. Returns false on overflow.
static embed_bool tlv(embed_u8 *out, embed_word cap, embed_word *n, embed_u8 tag, const embed_u8 *val,
                      embed_word val_len)
{
    const embed_word head = 1u + len_octets(val_len);
    // A sum with the length of the caller can wrap, and the difference cannot. The position is never past cap.
    if ((val_len && !val) || head > cap - *n || val_len > cap - *n - head)
    {
        return EMBED_FALSE;
    }
    out[(*n)++] = tag;
    *n += write_len(out + *n, val_len);
    if (val_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *n, .src = val, .bytes = val_len);
        *n += val_len;
    }
    return EMBED_TRUE;
}

// Append a BER INTEGER (unsigned value, minimal length, leading 0x00 in front of a high first bit).
static embed_bool protocore_ber_int(embed_u8 *out, embed_word cap, embed_word *n, embed_u8 tag, embed_u32 v)
{
    embed_u8 buf[5];
    embed_word k = 0;
    // big-endian minimal
    if (v == 0)
    {
        buf[k++] = 0;
    }
    else
    {
        embed_u8 tmp[4];
        embed_word t = 0;
        for (embed_u32 x = v; x; x >>= 8)
        {
            tmp[t++] = (embed_u8)x;
        }
        if (tmp[t - 1] & 0x80)
        {
            buf[k++] = 0x00; // keep it positive
        }
        for (embed_word i = 0; i < t; i++)
        {
            buf[k++] = tmp[t - 1 - i];
        }
    }
    return tlv(out, cap, n, tag, buf, k);
}

static embed_bool protocore_ber_str(embed_u8 *out, embed_word cap, embed_word *n, embed_u8 tag, const char *s)
{
    return tlv(out, cap, n, tag, (const embed_u8 *)(s ? s : ""),
               s ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap) : 0);
}

static embed_bool protocore_ber_bool(embed_u8 *out, embed_word cap, embed_word *n, embed_u8 tag, embed_bool v)
{
    embed_u8 b = v ? 0xFF : 0x00;
    return tlv(out, cap, n, tag, &b, 1);
}

// Read one definite-length BER TLV at *p within [*p, end). Advances *p past the value on success.
// Rejects truncation and indefinite / over-4-octet lengths (a GOOSE PDU never needs them).
static embed_bool ber_read(const embed_u8 *end, const embed_u8 **p, embed_u8 *tag, const embed_u8 **vptr,
                           embed_word *vlen)
{
    const embed_u8 *q = *p;
    if (end - q < 2)
    {
        return EMBED_FALSE;
    }
    embed_u8 t = *q++;
    embed_word len = *q++;
    if (len & 0x80)
    {
        embed_word nb = len & 0x7F;
        if (nb == 0 || nb > 4 || nb > (embed_word)(end - q)) // cast: q is never past the end
        {
            return EMBED_FALSE;
        }
        len = 0;
        for (embed_word i = 0; i < nb; i++)
        {
            len = (len << 8) | *q++;
        }
    }
    if (len > (embed_word)(end - q))
    {
        return EMBED_FALSE;
    }
    *tag = t;
    *vptr = q;
    *vlen = len;
    *p = q + len;
    return EMBED_TRUE;
}

// Read an INTEGER that is not negative (X.690 sec 8.3). A zero octet can come before the four octets of the value. A
// value of more than 32 bits is an error, because its low part is another number.
static embed_bool ber_uint(const embed_u8 *v, embed_word n, embed_u32 *out)
{
    if (n == 0 || n > 5 || (n == 5 && v[0] != 0))
    {
        return EMBED_FALSE;
    }
    embed_u32 x = 0;
    for (embed_word i = 0; i < n; i++)
    {
        x = (x << 8) | v[i];
    }
    *out = x;
    return EMBED_TRUE;
}

// Read a BOOLEAN: one octet, and each value other than zero is TRUE (X.690 sec 8.2).
static embed_bool ber_bool(const embed_u8 *v, embed_word n, embed_bool *out)
{
    if (n != 1)
    {
        return EMBED_FALSE;
    }
    *out = v[0] != 0;
    return EMBED_TRUE;
}

embed_word protocore_goose_pdu(const protocore_goose *g, embed_u8 *out, embed_word cap)
{
    if (!g || !out)
    {
        return 0;
    }
    const embed_word RESERVE = 4; // 0x61 tag + up to 3 length octets
    if (cap < RESERVE)
    {
        return 0;
    }

    embed_word n = RESERVE; // build the content after the reserved header area
    static const embed_u8 ZT[8] = {0};
    const embed_u8 *timestamp = ZT;
    if (g->t)
    {
        timestamp = g->t;
    }
    embed_bool ok =
        protocore_ber_str(out, cap, &n, 0x80, g->gocb_ref) &&
        protocore_ber_int(out, cap, &n, 0x81, g->time_allowed_to_live) &&
        protocore_ber_str(out, cap, &n, 0x82, g->dat_set) && protocore_ber_str(out, cap, &n, 0x83, g->go_id) &&
        tlv(out, cap, &n, 0x84, timestamp, 8) && protocore_ber_int(out, cap, &n, 0x85, g->st_num) &&
        protocore_ber_int(out, cap, &n, 0x86, g->sq_num) && protocore_ber_bool(out, cap, &n, 0x87, g->simulation) &&
        protocore_ber_int(out, cap, &n, 0x88, g->conf_rev) && protocore_ber_bool(out, cap, &n, 0x89, g->nds_com) &&
        protocore_ber_int(out, cap, &n, 0x8A, g->num_entries) && tlv(out, cap, &n, 0xAB, g->all_data, g->all_data_len);
    if (!ok)
    {
        return 0;
    }

    embed_word content_len = n - RESERVE;
    if (content_len > 0xFFFFu) // the reserved area has room for a length of two octets
    {
        return 0;
    }
    embed_word hdr = 1 + len_octets(content_len);
    // Move the content down so the 0x61 tag + length sit immediately before it (no gap).
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = out + hdr, .src = out + RESERVE, .bytes = content_len);
    out[0] = 0x61;
    write_len(out + 1, content_len);
    return hdr + content_len;
}

embed_word protocore_goose_frame(const embed_u8 *dst, const embed_u8 *src, embed_u16 appid, const protocore_goose *g,
                                 embed_u8 *out, embed_word cap)
{
    if (!dst || !src || !g || !out || cap < 22)
    {
        return 0;
    }
    // Ethernet II header (ethertype 0x88B8 = GOOSE).
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = dst, .bytes = 6);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 6, .src = src, .bytes = 6);
    out[12] = 0x88;
    out[13] = 0xB8;
    // GOOSE header: APPID(2), length(2, filled below), reserved1(2), reserved2(2).
    out[14] = (embed_u8)(appid >> 8);
    out[15] = (embed_u8)appid;
    out[18] = 0;
    out[19] = 0;
    out[20] = 0;
    out[21] = 0;

    embed_word pdu = protocore_goose_pdu(g, out + 22, cap - 22);
    if (!pdu || pdu > 0xFFFFu - 8u)
    {
        return 0;
    }
    embed_u16 goose_len = (embed_u16)(8 + pdu); // the header and the APDU. The test above bounds the sum
    out[16] = (embed_u8)(goose_len >> 8);
    out[17] = (embed_u8)goose_len;
    return 22 + pdu;
}

embed_bool protocore_goose_parse_frame(const embed_u8 *buf, embed_word len, protocore_goose_rx *out)
{
    if (!buf || !out || len < 24) // 14 Ethernet + 8 GOOSE header + a minimal PDU
    {
        return EMBED_FALSE;
    }
    if (buf[12] != 0x88 || buf[13] != 0xB8) // GOOSE ethertype
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    out->appid = (embed_u16)((buf[14] << 8) | buf[15]);

    const embed_u8 *end = buf + len;
    const embed_u8 *p = buf + 22; // the IECGoosePdu begins after the 8-octet GOOSE header
    embed_u8 tag = 0;
    const embed_u8 *v = EMBED_NULL;
    embed_word vlen = 0;
    if (!ber_read(end, &p, &tag, &v, &vlen) || tag != 0x61) // the outer IECGoosePdu SEQUENCE
    {
        return EMBED_FALSE;
    }

    const embed_u8 *inner_end = v + vlen;
    const embed_u8 *ip = v;
    while (ip < inner_end)
    {
        if (!ber_read(inner_end, &ip, &tag, &v, &vlen))
        {
            return EMBED_FALSE;
        }
        embed_bool ok = EMBED_TRUE;
        switch (tag)
        {
        case 0x80:
            out->gocb_ref = (const char *)v;
            out->gocb_ref_len = vlen;
            break;
        case 0x81:
            ok = ber_uint(v, vlen, &out->time_allowed_to_live);
            break;
        case 0x82:
            out->dat_set = (const char *)v;
            out->dat_set_len = vlen;
            break;
        case 0x83:
            out->go_id = (const char *)v;
            out->go_id_len = vlen;
            break;
        case 0x84:
            ok = vlen == 8; // a UtcTime has eight octets
            out->t = v;
            break;
        case 0x85:
            ok = ber_uint(v, vlen, &out->st_num);
            break;
        case 0x86:
            ok = ber_uint(v, vlen, &out->sq_num);
            break;
        case 0x87:
            ok = ber_bool(v, vlen, &out->simulation);
            break;
        case 0x88:
            ok = ber_uint(v, vlen, &out->conf_rev);
            break;
        case 0x89:
            ok = ber_bool(v, vlen, &out->nds_com);
            break;
        case 0x8A:
            ok = ber_uint(v, vlen, &out->num_entries);
            break;
        case 0xAB:
            out->all_data = v;
            out->all_data_len = vlen;
            break;
        default:
            break; // the walk steps over an unknown tag
        }
        if (!ok)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GOOSE
