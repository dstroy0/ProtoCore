// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file spnego.c
 * @brief SPNEGO GSS-API DER wrapping implementation (see spnego.h). Definite-length DER; the
 *        nested lengths are computed bottom-up, then emitted forward with no temp buffers.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/spnego/spnego.h"

// The SecurityBufferLength of SMB2 SESSION_SETUP has 16 bits (MS-SMB2 sec 2.2.5). A longer token does not fit there.
#define SPNEGO_TOKEN_MAX 0xFFFFu

// OID TLVs (tag + length + content).
static const embed_u8 SPNEGO_OID[] = {0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}; // 1.3.6.1.5.5.2
static const embed_u8 NTLM_OID[] = {0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04,
                                    0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}; // 1.3.6.1.4.1.311.2.2.10

static embed_word der_len_size(embed_word n)
{
    return n < 0x80 ? 1 : n < 0x100 ? 2 : n < 0x10000 ? 3 : 4;
}
static embed_word tlv_size(embed_word clen)
{
    return 1 + der_len_size(clen) + clen;
}
// Write a tag + definite-length header for @p clen bytes of content; advance *p.
static void wr_tag_len(embed_u8 *out, embed_word *p, embed_u8 tag, embed_word clen)
{
    out[(*p)++] = tag;
    if (clen < 0x80)
    {
        out[(*p)++] = (embed_u8)clen;
    }
    else if (clen < 0x100)
    {
        out[(*p)++] = 0x81;
        out[(*p)++] = (embed_u8)clen;
    }
    else if (clen < 0x10000)
    {
        out[(*p)++] = 0x82;
        out[(*p)++] = (embed_u8)(clen >> 8);
        out[(*p)++] = (embed_u8)clen;
    }
    else
    {
        out[(*p)++] = 0x83;
        out[(*p)++] = (embed_u8)(clen >> 16);
        out[(*p)++] = (embed_u8)(clen >> 8);
        out[(*p)++] = (embed_u8)clen;
    }
}

// Read one DER TLV at *pos in [buf,buf+len): set tag / content length / content offset and advance
// *pos past the whole TLV. Definite short/long form only. Returns false on truncation / bad length.
static embed_bool der_read(const embed_u8 *buf, embed_word len, embed_word *pos, embed_u8 *tag, embed_word *clen,
                           embed_word *cstart)
{
    embed_word p = *pos;
    if (p + 2 > len)
    {
        return EMBED_FALSE;
    }
    *tag = buf[p++];
    embed_word l = buf[p++];
    if (l & 0x80)
    {
        embed_word nb = l & 0x7f;
        if (nb == 0 || nb > 4 || p + nb > len)
        {
            return EMBED_FALSE; // indefinite / oversized length not supported
        }
        l = 0;
        for (embed_word i = 0; i < nb; i++)
        {
            l = (l << 8) | buf[p++];
        }
    }
    if (l > len - p) // the server gives the length. A sum with it can wrap where embed_word has 32 bits
    {
        return EMBED_FALSE;
    }
    *cstart = p;
    *clen = l;
    *pos = p + l;
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_spnego_wrap_negotiate(const embed_u8 *work, const embed_u8 *ntlm, embed_word protocore_ntlm_len,
                                           embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!ntlm || protocore_ntlm_len > SPNEGO_TOKEN_MAX)
    {
        return 0;
    }
    embed_word octet = tlv_size(protocore_ntlm_len);     // OCTET STRING(mechToken)
    embed_word mt = tlv_size(octet);                     // [2] mechToken
    embed_word seqof = tlv_size(EMBED_SIZEOF(NTLM_OID)); // SEQUENCE OF { NTLM OID }
    embed_word mtypes = tlv_size(seqof);                 // [0] mechTypes
    embed_word seq = tlv_size(mtypes + mt);              // SEQUENCE (NegTokenInit)
    embed_word nti = tlv_size(seq);                      // [0] negTokenInit
    embed_word ictbody = EMBED_SIZEOF(SPNEGO_OID) + nti;
    embed_word total = tlv_size(ictbody); // [APPLICATION 0] InitialContextToken
    if (!out || total > cap)
    {
        return 0;
    }

    embed_word p = 0;
    wr_tag_len(out, &p, 0x60, ictbody);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = SPNEGO_OID, .bytes = EMBED_SIZEOF(SPNEGO_OID));
    p += EMBED_SIZEOF(SPNEGO_OID);
    wr_tag_len(out, &p, 0xa0, seq);                    // [0] negTokenInit
    wr_tag_len(out, &p, 0x30, mtypes + mt);            // SEQUENCE
    wr_tag_len(out, &p, 0xa0, seqof);                  // [0] mechTypes
    wr_tag_len(out, &p, 0x30, EMBED_SIZEOF(NTLM_OID)); // SEQUENCE OF
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = NTLM_OID, .bytes = EMBED_SIZEOF(NTLM_OID));
    p += EMBED_SIZEOF(NTLM_OID);
    wr_tag_len(out, &p, 0xa2, octet); // [2] mechToken
    wr_tag_len(out, &p, 0x04, protocore_ntlm_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = ntlm, .bytes = protocore_ntlm_len);
    p += protocore_ntlm_len;
    return p;
}

embed_word protocore_spnego_wrap_authenticate(const embed_u8 *work, const embed_u8 *ntlm, embed_word protocore_ntlm_len,
                                              embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!ntlm || protocore_ntlm_len > SPNEGO_TOKEN_MAX)
    {
        return 0;
    }
    embed_word octet = tlv_size(protocore_ntlm_len); // OCTET STRING(responseToken)
    embed_word rt = tlv_size(octet);                 // [2] responseToken
    embed_word seq = tlv_size(rt);                   // SEQUENCE
    embed_word total = tlv_size(seq);                // [1] NegTokenResp
    if (!out || total > cap)
    {
        return 0;
    }

    embed_word p = 0;
    wr_tag_len(out, &p, 0xa1, seq);   // [1] NegTokenResp
    wr_tag_len(out, &p, 0x30, rt);    // SEQUENCE
    wr_tag_len(out, &p, 0xa2, octet); // [2] responseToken
    wr_tag_len(out, &p, 0x04, protocore_ntlm_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = ntlm, .bytes = protocore_ntlm_len);
    p += protocore_ntlm_len;
    return p;
}

embed_bool protocore_spnego_parse_response(const embed_u8 *work, const embed_u8 *blob, embed_word len,
                                           const embed_u8 **protocore_resp_token, embed_word *protocore_resp_len)
{
    (void)work;

    if (!blob || !protocore_resp_token || !protocore_resp_len)
    {
        return EMBED_FALSE;
    }
    embed_word pos = 0;
    embed_word cstart;
    embed_word clen;
    embed_u8 tag;
    // [1] NegTokenResp
    if (!der_read(blob, len, &pos, &tag, &clen, &cstart) || tag != 0xa1)
    {
        return EMBED_FALSE;
    }
    embed_word neg_end = cstart + clen;
    embed_word p = cstart;
    // SEQUENCE
    if (!der_read(blob, neg_end, &p, &tag, &clen, &cstart) || tag != 0x30)
    {
        return EMBED_FALSE;
    }
    embed_word seq_end = cstart + clen;
    p = cstart;
    // walk the fields for [2] responseToken
    while (p < seq_end)
    {
        if (!der_read(blob, seq_end, &p, &tag, &clen, &cstart))
        {
            return EMBED_FALSE;
        }
        if (tag == 0xa2)
        {
            embed_word q = cstart;
            embed_word cs2;
            embed_word cl2;
            embed_u8 t2;
            if (!der_read(blob, cstart + clen, &q, &t2, &cl2, &cs2) || t2 != 0x04)
            {
                return EMBED_FALSE;
            }
            *protocore_resp_token = blob + cs2;
            *protocore_resp_len = cl2;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

#endif // PROTOCORE_ENABLE_SMB
