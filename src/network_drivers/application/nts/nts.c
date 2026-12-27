// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nts.c
 * @brief Network Time Security wire codec (see nts.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NTS

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/nts/nts.h"

EMBED_BEGIN_DECLS

const char NTS_EXPORTER_LABEL[] = "EXPORTER-network-time-security";

static void put_u16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)v;
}
static embed_u16 get_u16(const embed_u8 *p)
{
    return (embed_u16)((p[0] << 8) | p[1]);
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_nts_ef(const embed_u8 *work);
void protocore_nts_ke_record(const embed_u8 *work);

void protocore_nts_ke_record(const embed_u8 *work)
{
    (void)work;
    embed_bool critical = NtsV.ke_record_args.critical;
    embed_u16 type = NtsV.ke_record_args.type;
    const embed_u8 *body = NtsV.ke_record_args.body;
    embed_word body_len = NtsV.ke_record_args.body_len;
    embed_u8 *out = NtsV.ke_record_args.out;
    embed_word cap = NtsV.ke_record_args.cap;

    if (!out || (body_len && !body) || body_len > 0xFFFF)
    {
        NtsV.n = 0;
        return;
    }
    embed_word n = 4 + body_len;
    if (n > cap)
    {
        NtsV.n = 0;
        return;
    }
    put_u16(out, (embed_u16)((type & 0x7FFF) | (critical ? NTS_KE_CRITICAL : 0)));
    put_u16(out + 2, (embed_u16)body_len);
    if (body_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = body, .bytes = body_len);
    }
    NtsV.n = n;
}

void protocore_nts_ke_request(const embed_u8 *work)
{
    embed_u8 *out = NtsV.ke_request_args.out;
    embed_word cap = NtsV.ke_request_args.cap;

    embed_u8 proto[2];
    put_u16(proto, NTS_NEXT_PROTO_NTPV4);
    embed_u8 aead[2];
    put_u16(aead, NTS_AEAD_AES_SIV_CMAC_256);

    embed_word n = 0;
    embed_word r;
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = proto;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = out + n;
    NtsV.ke_record_args.cap = cap - n;
    protocore_nts_ke_record(work);
    NtsV.ke_record_args.body = EMBED_NULL;
    r = NtsV.n;
    if (!r)
    {
        NtsV.n = 0;
        return;
    }
    n += r;
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_AEAD_ALGORITHM;
    NtsV.ke_record_args.body = aead;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = out + n;
    NtsV.ke_record_args.cap = cap - n;
    protocore_nts_ke_record(work);
    NtsV.ke_record_args.body = EMBED_NULL;
    r = NtsV.n;
    if (!r)
    {
        NtsV.n = 0;
        return;
    }
    n += r;
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_END_OF_MESSAGE;
    NtsV.ke_record_args.body = EMBED_NULL;
    NtsV.ke_record_args.body_len = 0;
    NtsV.ke_record_args.out = out + n;
    NtsV.ke_record_args.cap = cap - n;
    protocore_nts_ke_record(work);
    r = NtsV.n;
    if (!r)
    {
        NtsV.n = 0;
        return;
    }
    n += r;
    NtsV.n = n;
}

void protocore_nts_ke_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = NtsV.ke_parse_args.buf;
    embed_word len = NtsV.ke_parse_args.len;
    protocore_nts_ke_cb cb = NtsV.ke_parse_args.cb;
    void *arg = NtsV.ke_parse_args.arg;

    embed_word off = 0;
    while (off + 4 <= len)
    {
        embed_u16 tf = get_u16(buf + off);
        embed_u16 blen = get_u16(buf + off + 2);
        embed_bool critical = (tf & NTS_KE_CRITICAL) != 0;
        embed_u16 type = (embed_u16)(tf & 0x7FFF);
        if (off + 4 + blen > len)
        {
            NtsV.ok = EMBED_FALSE; // truncated body
            return;
        }
        if (cb)
        {
            cb(critical, type, blen ? (buf + off + 4) : EMBED_NULL, blen, arg);
        }
        off += 4 + blen;
        if (type == NTS_KE_END_OF_MESSAGE)
        {
            // RFC 8915 sec 4.1.1: End of Message is the final record. Thus octets past it are malformed.
            NtsV.ok = off == len ? EMBED_TRUE : EMBED_FALSE;
            return;
        }
    }
    NtsV.ok = EMBED_FALSE; // no End-of-Message record
}

void protocore_nts_ef(const embed_u8 *work)
{
    (void)work;
    embed_u16 field_type = NtsV.ef_args.field_type;
    const embed_u8 *value = NtsV.ef_args.value;
    embed_word value_len = NtsV.ef_args.value_len;
    embed_u8 *out = NtsV.ef_args.out;
    embed_word cap = NtsV.ef_args.cap;

    if (!out || (value_len && !value))
    {
        NtsV.n = 0;
        return;
    }
    // RFC 7822: Length = type + length + value + padding, a multiple of 4 (min 4).
    embed_word total = 4 + value_len;
    embed_word padded = (total + 3) & ~(embed_word)3;
    if (padded > 0xFFFF || padded > cap)
    {
        NtsV.n = 0;
        return;
    }
    put_u16(out, field_type);
    put_u16(out + 2, (embed_u16)padded);
    if (value_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = value, .bytes = value_len);
    }
    for (embed_word i = total; i < padded; i++)
    {
        out[i] = 0; // zero padding
    }
    NtsV.n = padded;
}

void protocore_nts_ef_unique_id(const embed_u8 *work)
{
    const embed_u8 *nonce = NtsV.ef_unique_id_args.nonce;
    embed_word nonce_len = NtsV.ef_unique_id_args.nonce_len;
    embed_u8 *out = NtsV.ef_unique_id_args.out;
    embed_word cap = NtsV.ef_unique_id_args.cap;

    NtsV.ef_args.field_type = NTS_EF_UNIQUE_IDENTIFIER;
    NtsV.ef_args.value = nonce;
    NtsV.ef_args.value_len = nonce_len;
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = cap;
    protocore_nts_ef(work);
}

void protocore_nts_ef_cookie(const embed_u8 *work)
{
    const embed_u8 *cookie = NtsV.ef_cookie_args.cookie;
    embed_word cookie_len = NtsV.ef_cookie_args.cookie_len;
    embed_u8 *out = NtsV.ef_cookie_args.out;
    embed_word cap = NtsV.ef_cookie_args.cap;

    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = cookie;
    NtsV.ef_args.value_len = cookie_len;
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = cap;
    protocore_nts_ef(work);
}

/** @brief The operands and the outcome. */
NtsVars NtsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTS
