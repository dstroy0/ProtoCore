// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntlmssp.c
 * @brief NTLMSSP message codec implementation (see ntlmssp.h). Little-endian; text UTF-16LE.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/ntlmssp/ntlmssp.h"
#include "shared/utf8/utf8.h" // Utf8.to_utf16le: the form of each name

#include "endian/endian.h"

static const embed_u8 NTLMSSP_SIG[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};

// Write a Len/MaxLen/BufferOffset field triplet at @p f.
static void wr_field(embed_u8 *f, embed_u16 len, embed_u32 off)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = f + 0, .val = len, .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = f + 2, .val = len, .width = MMGR_ENDIAN_16); // MaxLen == Len
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = f + 4, .val = off, .width = MMGR_ENDIAN_32);
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_ntlmssp_build_negotiate(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u32 flags)
{
    (void)work;

    if (!buf || cap < 32)
    {
        return 0;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = 32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 0, .src = NTLMSSP_SIG, .bytes = 8); // Signature
    // MessageType = NEGOTIATE
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 8, .val = 1, .width = MMGR_ENDIAN_32);
    // NegotiateFlags
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 12, .val = flags, .width = MMGR_ENDIAN_32);
    wr_field(buf + 16, 0, 32); // DomainNameFields (empty; offset = end of header)
    wr_field(buf + 24, 0, 32); // WorkstationFields (empty)
    return 32;
}

embed_bool protocore_ntlmssp_parse_challenge(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                             NtlmChallenge *out)
{
    (void)work;

    if (!msg || !out || len < 48) // through TargetInfoFields
    {
        return EMBED_FALSE;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = msg, .other = NTLMSSP_SIG, .bytes = 8) != 0 ||
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + 8, .width = MMGR_ENDIAN_32) != 2)
    {
        return EMBED_FALSE;
    }
    out->flags = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + 20, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->server_challenge, .src = msg + 24, .bytes = 8);
    embed_u16 ti_len = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + 40, .width = MMGR_ENDIAN_16);
    embed_u32 ti_off = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + 44, .width = MMGR_ENDIAN_32);
    if (ti_len == 0)
    {
        out->target_info = EMBED_NULL;
        out->target_info_len = 0;
        return EMBED_TRUE;
    }
    // The peer gives the offset. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (ti_off > len || ti_len > len - ti_off) // target info out of bounds -> fail closed
    {
        return EMBED_FALSE;
    }
    out->target_info = msg + ti_off;
    out->target_info_len = ti_len;
    return EMBED_TRUE;
}

// Give the UTF-16LE form of @p text to the @p cap octets at @p out, and its length to @p length. With EMBED_NULL for @p
// out, the call counts only. EMBED_FALSE when the text is not UTF-8.
static embed_bool put_utf16le(const embed_u8 *work, const char *text, embed_u8 *out, embed_word cap, embed_word *length)
{
    Utf8V.utf16_args.text = text;
    Utf8V.utf16_args.out = out;
    Utf8V.utf16_args.cap = cap;
    Utf8V.utf16_args.upper = EMBED_FALSE;
    Utf8.to_utf16le(work);
    *length = Utf8V.n;
    return Utf8V.ok;
}

embed_word protocore_ntlmssp_build_authenticate(const embed_u8 *work, embed_u8 *buf, embed_word cap,
                                                const embed_u8 *lm_resp, embed_word lm_len, const embed_u8 *nt_resp,
                                                embed_word nt_len, const char *domain, const char *user,
                                                const char *workstation, embed_u32 flags, embed_bool with_mic)
{
    // With a MIC, the fixed part carries an 8-byte Version and a 16-byte MIC before the payload (MS-NLMP
    // §2.2.1.3). The flags then include NTLMSSP_NEGOTIATE_VERSION. Thus the server knows of the Version.
    const embed_word HDR = with_mic ? 88 : 64;
    if (with_mic)
    {
        flags |= NTLMSSP_NEGOTIATE_VERSION;
    }
    embed_word dlen = 0;
    embed_word ulen = 0;
    embed_word wlen = 0;
    if (!put_utf16le(work, domain, EMBED_NULL, 0, &dlen) || !put_utf16le(work, user, EMBED_NULL, 0, &ulen) ||
        !put_utf16le(work, workstation, EMBED_NULL, 0, &wlen))
    {
        return 0;
    }
    embed_word total = HDR + lm_len + nt_len + dlen + ulen + wlen; // session key empty
    // A response length without a response has no octets to copy. Thus the call refuses it, and the message
    // carries no octets that the call did not write.
    if (!buf || total > cap || (lm_len && !lm_resp) || (nt_len && !nt_resp))
    {
        return 0;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = HDR);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 0, .src = NTLMSSP_SIG, .bytes = 8); // Signature
    // MessageType = AUTHENTICATE
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 8, .val = 3, .width = MMGR_ENDIAN_32);
    if (with_mic)
    {
        // Version (offset 64): a plausible Windows build; servers do not validate the value. MIC (offset
        // 72) stays zero here. The caller writes it after it takes HMAC-MD5 over the three messages.
        buf[64] = 6; // ProductMajorVersion
        buf[65] = 1; // ProductMinorVersion
        // ProductBuild
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 66, .val = 7601, .width = MMGR_ENDIAN_16);
        buf[71] = 15; // NTLMRevisionCurrent (NTLMSSP_REVISION_W2K3)
    }

    // Lay out the payload after the fixed header, then point each field at it.
    embed_word off = HDR;
    embed_word lm_off = off;
    if (lm_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = lm_resp, .bytes = lm_len);
    }
    off += lm_len;
    embed_word nt_off = off;
    if (nt_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = nt_resp, .bytes = nt_len);
    }
    off += nt_len;
    embed_word dom_off = off;
    (void)put_utf16le(work, domain, buf + off, dlen, &dlen); // the count above gave its length
    off += dlen;
    embed_word usr_off = off;
    (void)put_utf16le(work, user, buf + off, ulen, &ulen); // the count above gave its length
    off += ulen;
    embed_word wks_off = off;
    (void)put_utf16le(work, workstation, buf + off, wlen, &wlen); // the count above gave its length
    off += wlen;
    embed_word key_off = off; // EncryptedRandomSessionKey empty

    wr_field(buf + 12, (embed_u16)lm_len, (embed_u32)lm_off); // LmChallengeResponseFields
    wr_field(buf + 20, (embed_u16)nt_len, (embed_u32)nt_off); // NtChallengeResponseFields
    wr_field(buf + 28, (embed_u16)dlen, (embed_u32)dom_off);  // DomainNameFields
    wr_field(buf + 36, (embed_u16)ulen, (embed_u32)usr_off);  // UserNameFields
    wr_field(buf + 44, (embed_u16)wlen, (embed_u32)wks_off);  // WorkstationFields
    wr_field(buf + 52, 0, (embed_u32)key_off);                // EncryptedRandomSessionKeyFields
    // NegotiateFlags
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 60, .val = flags, .width = MMGR_ENDIAN_32);
    return total;
}

#endif // PROTOCORE_ENABLE_SMB
