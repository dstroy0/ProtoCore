// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_ber.c
 * @brief The SNMP serialization (RFC 3417 sec 8, over ITU-T X.690) - implementation. See snmp_ber.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SNMP

#include "services/net/snmp/snmp_ber/snmp_ber.h"

// ---------------------------------------------------------------------------
// Encoder primitives. Each runs over the caller's cursor and touches no module
// state. Thus each takes that cursor and not the handle.
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

static void enc_byte(BerEnc *e, embed_u8 b)
{
    if (!e->ok)
    {
        return;
    }
    if (e->len >= e->cap)
    {
        e->ok = EMBED_FALSE;
        return;
    }
    e->buf[e->len++] = b;
}

static void enc_bytes(BerEnc *e, const embed_u8 *p, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        enc_byte(e, p[i]);
    }
}

// Definite length octets (RFC 3417 sec 8 item 1): short form under 128, else long form with a
// count byte and the length big-endian.
static void enc_len(BerEnc *e, embed_word length)
{
    if (length < 0x80)
    {
        enc_byte(e, (embed_u8)length);
        return;
    }
    embed_u8 tmp[4];
    int k = 0;
    embed_word v = length;
    while (v)
    {
        tmp[k++] = (embed_u8)(v & 0xFF);
        v >>= 8;
    }
    enc_byte(e, (embed_u8)(0x80 | k));
    for (int i = k - 1; i >= 0; i--)
    {
        enc_byte(e, tmp[i]);
    }
}

// One primitive TLV: identifier octet, definite length, value.
static void enc_tlv(BerEnc *e, embed_u8 tag, const embed_u8 *val, embed_word n)
{
    enc_byte(e, tag);
    enc_len(e, n);
    enc_bytes(e, val, n);
}

// One subidentifier in base 128, big-endian, the high bit set on every octet but the last, into
// tmp[*t] bounded by cap. An overrun latches the cursor as full.
static void oid_emit_arc(embed_u8 *tmp, embed_word cap, embed_word *t, embed_u32 v, BerEnc *e)
{
    embed_u8 b[5];
    int k = 0;
    do
    {
        b[k++] = (embed_u8)(v & 0x7F);
        v >>= 7;
    } while (v);
    for (int i = k - 1; i >= 0; i--)
    {
        embed_u8 byte = b[i];
        if (i != 0)
        {
            byte |= 0x80;
        }
        if (*t < cap)
        {
            tmp[(*t)++] = byte;
        }
        else
        {
            e->ok = EMBED_FALSE;
        }
    }
}

// ---------------------------------------------------------------------------
// Encoder calls
// ---------------------------------------------------------------------------

void protocore_snmp_ber_enc_init(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    e->buf = SnmpBerV.buf.out;
    e->cap = SnmpBerV.buf.cap;
    e->len = 0;
    e->ok = (SnmpBerV.buf.out != EMBED_NULL && SnmpBerV.buf.cap > 0);
    SnmpBerV.ok = e->ok;
}

// INTEGER in two's complement, minimal: drop leading 0x00 and 0xFF octets that the next octet's
// sign bit already carries.
void protocore_snmp_ber_put_integer(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    // A long has 8 octets at most. Its eighth shift leaves 0 or -1 with the sign in tmp[7]. Thus the loop ends by the
    // eighth octet, and it does not need a test of k.
    EMBED_STATIC_ASSERT(EMBED_SIZEOF(long) <= 8u, "put_integer keeps at most eight octets of a long");
    embed_u8 tmp[8];
    int k = 0;
    long val = SnmpBerV.tlv.ival;
    do
    {
        tmp[k++] = (embed_u8)(val & 0xFF);
        val >>= 8;
    } while (!((val == 0 && !(tmp[k - 1] & 0x80)) || (val == -1 && (tmp[k - 1] & 0x80))));

    enc_byte(e, (embed_u8)SNMP_TAG_BER_INTEGER);
    enc_len(e, (embed_word)k);
    for (int i = k - 1; i >= 0; i--)
    {
        enc_byte(e, tmp[i]);
    }
    SnmpBerV.ok = e->ok;
}

// A non-negative application-type value (RFC 2578 sec 7.1.6 through 7.1.10): big-endian, minimal,
// with a leading 0x00 when the top bit would otherwise read as a sign.
void protocore_snmp_ber_put_uint(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    // val is 64 bits wide. Thus it reaches 0 by the eighth shift, and the loop writes at most eight octets. The ninth
    // octet holds the 0x00 that keeps the top bit from a sign.
    EMBED_STATIC_ASSERT(EMBED_SIZEOF(embed_u64) == 8u, "put_uint keeps at most eight value octets");
    embed_u8 tmp[9];
    int k = 0;
    embed_u64 val = SnmpBerV.tlv.uval;
    do
    {
        tmp[k++] = (embed_u8)(val & 0xFFu);
        val >>= 8;
    } while (val);
    if (tmp[k - 1] & 0x80)
    {
        tmp[k++] = 0x00;
    }

    enc_byte(e, SnmpBerV.tlv.tag);
    enc_len(e, (embed_word)k);
    for (int i = k - 1; i >= 0; i--)
    {
        enc_byte(e, tmp[i]);
    }
    SnmpBerV.ok = e->ok;
}

// One primitive TLV from tlv.tag and tlv.bytes. An OCTET STRING, an IpAddress, an Opaque and a
// bare exception marker are all this same encoding. Thus both calls bind here.
void protocore_snmp_ber_put_octet_string(const embed_u8 *work)
{
    (void)work;
    enc_tlv(SnmpBerV.enc, SnmpBerV.tlv.tag, SnmpBerV.tlv.bytes, SnmpBerV.tlv.len);
    SnmpBerV.ok = SnmpBerV.enc->ok;
}

void protocore_snmp_ber_put_null(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    enc_byte(e, (embed_u8)SNMP_TAG_BER_NULL);
    enc_byte(e, 0x00);
    SnmpBerV.ok = e->ok;
}

// OBJECT IDENTIFIER: the first two subidentifiers combine as 40 * arc0 + arc1, the rest follow
// one base-128 group each.
void protocore_snmp_ber_put_oid(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    const embed_u32 *arcs = SnmpBerV.tlv.arcs;
    const embed_word n = SnmpBerV.tlv.arc_count;
    if (n < 2)
    {
        e->ok = EMBED_FALSE;
        SnmpBerV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 tmp[SNMP_MAX_OID_LEN * 5];
    embed_word t = 0;
    oid_emit_arc(tmp, EMBED_SIZEOF(tmp), &t, 40u * arcs[0] + arcs[1], e);
    for (embed_word i = 2; i < n; i++)
    {
        oid_emit_arc(tmp, EMBED_SIZEOF(tmp), &t, arcs[i], e);
    }
    enc_tlv(e, (embed_u8)SNMP_TAG_BER_OID, tmp, t);
    SnmpBerV.ok = e->ok;
}

void protocore_snmp_ber_put_raw(const embed_u8 *work)
{
    (void)work;
    enc_bytes(SnmpBerV.enc, SnmpBerV.tlv.bytes, SnmpBerV.tlv.len);
    SnmpBerV.ok = SnmpBerV.enc->ok;
}

// Open a constructed type: identifier octet, then a definite-long length of two octets reserved at
// tlv.token. RFC 3417 sec 8 item 1 permits more length octets than the minimum. Thus the reservation
// is a valid encoding whatever the content turns out to measure.
void protocore_snmp_ber_seq_begin(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    enc_byte(e, SnmpBerV.tlv.tag);
    SnmpBerV.tlv.token = e->len;
    enc_byte(e, 0x82);
    enc_byte(e, 0x00);
    enc_byte(e, 0x00);
    SnmpBerV.ok = e->ok;
}

void protocore_snmp_ber_seq_end(const embed_u8 *work)
{
    (void)work;
    BerEnc *e = SnmpBerV.enc;
    const embed_word token = SnmpBerV.tlv.token;
    if (!e->ok)
    {
        SnmpBerV.ok = EMBED_FALSE;
        return;
    }
    embed_word content = e->len - (token + 3);
    if (content > 0xFFFF)
    {
        e->ok = EMBED_FALSE;
        SnmpBerV.ok = EMBED_FALSE;
        return;
    }
    e->buf[token] = 0x82;
    e->buf[token + 1] = (embed_u8)((content >> 8) & 0xFF);
    e->buf[token + 2] = (embed_u8)(content & 0xFF);
    SnmpBerV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

void protocore_snmp_ber_dec_init(const embed_u8 *work)
{
    (void)work;
    BerDec *d = SnmpBerV.dec;
    d->buf = SnmpBerV.buf.in;
    d->len = SnmpBerV.buf.cap;
    d->pos = 0;
    d->ok = (SnmpBerV.buf.in != EMBED_NULL);
    SnmpBerV.ok = d->ok;
}

// Identifier octet then definite length. The cursor then stays at the value. Runs over the caller's
// cursor and touches no module state. Thus the three reads below share it directly.
static embed_bool dec_header(BerDec *d, embed_u8 *tag, embed_word *length)
{
    if (!d->ok || d->pos >= d->len)
    {
        d->ok = EMBED_FALSE;
        return EMBED_FALSE;
    }
    *tag = d->buf[d->pos++];

    if (d->pos >= d->len)
    {
        d->ok = EMBED_FALSE;
        return EMBED_FALSE;
    }
    embed_u8 l0 = d->buf[d->pos++];
    embed_word length_val;
    if (l0 < 0x80)
    {
        length_val = l0;
    }
    else
    {
        int k = l0 & 0x7F;
        if (k == 0 || k > 4 || d->pos + (embed_word)k > d->len)
        {
            d->ok = EMBED_FALSE; // RFC 3417 sec 8 item 1 prohibits the indefinite form (k == 0)
            return EMBED_FALSE;
        }
        length_val = 0;
        for (int i = 0; i < k; i++)
        {
            length_val = (length_val << 8) | d->buf[d->pos++];
        }
    }
    // Compare against the octets left and not d->pos + length_val. A four-octet long-form length
    // reaches 0xFFFFFFFF. That sum wraps on a 32-bit target and goes under d->len. The count-byte
    // check above holds d->pos <= d->len here.
    if (length_val > d->len - d->pos)
    {
        d->ok = EMBED_FALSE;
        return EMBED_FALSE;
    }
    *length = length_val;
    return EMBED_TRUE;
}

void protocore_snmp_ber_read_header(const embed_u8 *work)
{
    (void)work;
    embed_u8 tag = 0;
    embed_word length = 0;
    SnmpBerV.ok = dec_header(SnmpBerV.dec, &tag, &length);
    SnmpBerV.tag = tag;
    SnmpBerV.vlen = length;
}

// INTEGER, sign-extended from the first octet. The accumulator has an unsigned type, because C leaves
// a left shift of a negative signed value undefined. The final cast gives the two's-complement value.
void protocore_snmp_ber_read_integer(const embed_u8 *work)
{
    (void)work;
    BerDec *d = SnmpBerV.dec;
    embed_u8 tag;
    embed_word len;
    if (!dec_header(d, &tag, &len) || tag != (embed_u8)SNMP_TAG_BER_INTEGER || len == 0 || len > 8)
    {
        d->ok = EMBED_FALSE;
        SnmpBerV.ok = EMBED_FALSE;
        return;
    }
    embed_u64 uv = (d->buf[d->pos] & 0x80) ? ~(embed_u64)0 : 0;
    for (embed_word i = 0; i < len; i++)
    {
        uv = (uv << 8) | d->buf[d->pos + i];
    }
    d->pos += len;
    SnmpBerV.ival = (long)uv;
    SnmpBerV.ok = EMBED_TRUE;
}

// OBJECT IDENTIFIER: each subidentifier is base 128 with the high bit as a continuation flag. The
// first subidentifier is itself multi-octet capable and encodes 40 * arc0 + arc1, where arc0 is
// 0 through 2 and the remainder is arc1, which may exceed 39.
void protocore_snmp_ber_read_oid(const embed_u8 *work)
{
    (void)work;
    BerDec *d = SnmpBerV.dec;
    embed_u32 *arcs = SnmpBerV.read_args.arc_out;
    const embed_word max = SnmpBerV.read_args.arc_cap;
    embed_u8 tag;
    embed_word len;
    if (!dec_header(d, &tag, &len) || tag != (embed_u8)SNMP_TAG_BER_OID || len == 0 || max < 2)
    {
        d->ok = EMBED_FALSE;
        SnmpBerV.ok = EMBED_FALSE;
        return;
    }
    const embed_u8 *p = d->buf + d->pos;
    embed_word count = 0;
    embed_u32 acc = 0;
    embed_bool first_done = EMBED_FALSE;
    for (embed_word i = 0; i < len; i++)
    {
        acc = (acc << 7) | (embed_u32)(p[i] & 0x7F);
        if (p[i] & 0x80)
        {
            continue;
        }
        if (!first_done)
        {
            embed_u32 arc0 = acc / 40u;
            if (arc0 > 2u)
            {
                arc0 = 2u;
            }
            arcs[count++] = arc0; // count is 0 here and max is at least 2
            arcs[count++] = acc - 40u * arc0;
            first_done = EMBED_TRUE;
        }
        else
        {
            if (count >= max)
            {
                d->ok = EMBED_FALSE;
                SnmpBerV.ok = EMBED_FALSE;
                return;
            }
            arcs[count++] = acc;
        }
        acc = 0;
    }
    d->pos += len;
    SnmpBerV.n = count;
    SnmpBerV.ok = EMBED_TRUE;
}

void protocore_snmp_ber_skip(const embed_u8 *work)
{
    (void)work;
    BerDec *d = SnmpBerV.dec;
    const embed_word length = SnmpBerV.read_args.skip;
    if (!d->ok || d->pos > d->len || length > d->len - d->pos) // wrap-safe, as in dec_header
    {
        d->ok = EMBED_FALSE;
        SnmpBerV.ok = EMBED_FALSE;
        return;
    }
    d->pos += length;
    SnmpBerV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SnmpBerVars SnmpBerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP
