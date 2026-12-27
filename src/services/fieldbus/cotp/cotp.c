// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cotp.c
 * @brief TPKT + COTP (X.224 class 0) frame builder + parser (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_COTP

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/cotp/cotp.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_cotp_tpkt_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = CotpV.tpkt_build_args.buf;
    embed_word cap = CotpV.tpkt_build_args.cap;
    const embed_u8 *payload = CotpV.tpkt_build_args.payload;
    embed_word payload_len = CotpV.tpkt_build_args.payload_len;

    if (!buf || (payload_len && !payload))
    {
        CotpV.n = 0;
        return;
    }
    embed_word total = TPKT_HEADER_SIZE + payload_len;
    if (total > 0xFFFF || total > cap)
    {
        CotpV.n = 0;
        return;
    }
    buf[0] = TPKT_VERSION;
    buf[1] = 0x00;                   // reserved
    buf[2] = (embed_u8)(total >> 8); // length, big-endian, whole packet
    buf[3] = (embed_u8)(total & 0xFF);
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + TPKT_HEADER_SIZE, .src = payload, .bytes = payload_len);
    }
    CotpV.n = total;
}

void protocore_cotp_tpkt_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = CotpV.tpkt_parse_args.buf;
    embed_word len = CotpV.tpkt_parse_args.len;
    const embed_u8 **payload = CotpV.tpkt_parse_args.payload;
    embed_word *payload_len = CotpV.tpkt_parse_args.payload_len;
    embed_word *consumed = CotpV.tpkt_parse_args.consumed;

    if (!buf || len < TPKT_HEADER_SIZE)
    {
        CotpV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != TPKT_VERSION)
    {
        CotpV.ok = EMBED_FALSE;
        return;
    }
    embed_word total = ((embed_word)buf[2] << 8) | buf[3];
    if (total < TPKT_HEADER_SIZE || total > len)
    {
        CotpV.ok = EMBED_FALSE;
        return; // invalid / not fully buffered
    }
    if (payload)
    {
        *payload = buf + TPKT_HEADER_SIZE;
    }
    if (payload_len)
    {
        *payload_len = total - TPKT_HEADER_SIZE;
    }
    if (consumed)
    {
        *consumed = total;
    }
    CotpV.ok = EMBED_TRUE;
}

void protocore_cotp_build_dt(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = CotpV.build_dt_args.buf;
    embed_word cap = CotpV.build_dt_args.cap;
    const embed_u8 *data = CotpV.build_dt_args.data;
    embed_word data_len = CotpV.build_dt_args.data_len;
    embed_bool eot = CotpV.build_dt_args.eot;

    if (!buf || (data_len && !data))
    {
        CotpV.n = 0;
        return;
    }
    embed_word total = COTP_DT_HEADER_LEN + data_len;
    if (total > cap)
    {
        CotpV.n = 0;
        return;
    }
    buf[0] = COTP_DT_HEADER_LEN - 1;         // LI = octets after LI (code + nr/eot)
    buf[1] = COTP_DT;                        // Data TPDU
    buf[2] = (embed_u8)(eot ? COTP_EOT : 0); // EOT flag | TPDU-NR (0 for class 0)
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + COTP_DT_HEADER_LEN, .src = data, .bytes = data_len);
    }
    CotpV.n = total;
}

void protocore_cotp_build_cr(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = CotpV.build_cr_args.buf;
    embed_word cap = CotpV.build_cr_args.cap;
    embed_u16 src_ref = CotpV.build_cr_args.src_ref;
    embed_u8 tpdu_size_code = CotpV.build_cr_args.tpdu_size_code;
    const embed_u8 *extra_params = CotpV.build_cr_args.extra_params;
    embed_word extra_len = CotpV.build_cr_args.extra_len;

    if (!buf || (extra_len && !extra_params))
    {
        CotpV.n = 0;
        return;
    }
    // after the LI octet the header is the one-octet code, the two-octet destination and source references,
    // the one-octet class, the three-octet TPDU-size parameter, then any extra parameters
    embed_word after_li = 1 + 2 + 2 + 1 + 3 + extra_len;
    embed_word total = 1 + after_li; // + the LI octet itself
    if (after_li > 0xFF || total > cap)
    {
        CotpV.n = 0;
        return;
    }
    embed_word p = 0;
    buf[p++] = (embed_u8)after_li; // LI
    buf[p++] = COTP_CR;
    buf[p++] = 0x00; // dst-ref = 0 (unknown on a request)
    buf[p++] = 0x00;
    buf[p++] = (embed_u8)(src_ref >> 8);
    buf[p++] = (embed_u8)(src_ref & 0xFF);
    buf[p++] = 0x00; // class 0, no options
    buf[p++] = COTP_PARAM_TPDU_SIZE;
    buf[p++] = 0x01; // parameter length
    buf[p++] = tpdu_size_code;
    if (extra_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = extra_params, .bytes = extra_len);
        p += extra_len;
    }
    CotpV.n = p;
}

void protocore_cotp_build_cc(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = CotpV.build_cc_args.buf;
    embed_word cap = CotpV.build_cc_args.cap;
    embed_u16 dst_ref = CotpV.build_cc_args.dst_ref;
    embed_u16 src_ref = CotpV.build_cc_args.src_ref;
    embed_u8 tpdu_size_code = CotpV.build_cc_args.tpdu_size_code;
    const embed_u8 *extra_params = CotpV.build_cc_args.extra_params;
    embed_word extra_len = CotpV.build_cc_args.extra_len;

    if (!buf || (extra_len && !extra_params))
    {
        CotpV.n = 0;
        return;
    }
    // after the LI octet the header is the one-octet code, the two-octet destination and source references,
    // the one-octet class, the three-octet TPDU-size parameter, then any extra parameters
    embed_word after_li = 1 + 2 + 2 + 1 + 3 + extra_len;
    embed_word total = 1 + after_li; // + the LI octet itself
    if (after_li > 0xFF || total > cap)
    {
        CotpV.n = 0;
        return;
    }
    embed_word p = 0;
    buf[p++] = (embed_u8)after_li; // LI
    buf[p++] = COTP_CC;
    buf[p++] = (embed_u8)(dst_ref >> 8); // dst-ref = the peer's src-ref, echoed
    buf[p++] = (embed_u8)(dst_ref & 0xFF);
    buf[p++] = (embed_u8)(src_ref >> 8);
    buf[p++] = (embed_u8)(src_ref & 0xFF);
    buf[p++] = 0x00; // class 0, no options
    buf[p++] = COTP_PARAM_TPDU_SIZE;
    buf[p++] = 0x01; // parameter length
    buf[p++] = tpdu_size_code;
    if (extra_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = extra_params, .bytes = extra_len);
        p += extra_len;
    }
    CotpV.n = p;
}

void protocore_cotp_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = CotpV.parse_args.buf;
    embed_word len = CotpV.parse_args.len;
    CotpHeader *out = CotpV.parse_args.out;

    if (!buf || !out || len < 2)
    {
        CotpV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 li = buf[0];
    embed_word header = (embed_word)li + 1; // LI counts the octets after itself
    if (header > len || li < 1)
    {
        CotpV.ok = EMBED_FALSE;
        return;
    }

    out->code = (embed_u8)(buf[1] & 0xF0); // type is the high nibble
    out->dst_ref = 0;
    out->src_ref = 0;
    out->eot = EMBED_FALSE;
    out->data = EMBED_NULL;
    out->data_len = 0;

    if (out->code == COTP_DT)
    {
        if (li < 2) // need the TPDU-NR/EOT octet
        {
            CotpV.ok = EMBED_FALSE;
            return;
        }
        out->eot = (buf[2] & COTP_EOT) != 0;
        out->data = buf + header;
        out->data_len = len - header;
        CotpV.ok = EMBED_TRUE;
        return;
    }
    if (out->code == COTP_CR || out->code == COTP_CC)
    {
        if (li < 6) // code + dst-ref(2) + src-ref(2) + class(1)
        {
            CotpV.ok = EMBED_FALSE;
            return;
        }
        out->dst_ref = (embed_u16)((buf[2] << 8) | buf[3]);
        out->src_ref = (embed_u16)((buf[4] << 8) | buf[5]);
        CotpV.ok = EMBED_TRUE;
        return;
    }
    // Other TPDU types (DR/DC/ER/...): the type code is reported; no body extracted.
    CotpV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
CotpVars CotpV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_COTP
