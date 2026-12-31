// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntlm.c
 * @brief NTLMv2 response computation (see ntlm.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/ntlm/ntlm.h"

#include "server/core/worker/worker.h"
#include "shared/utf8/utf8.h" // Utf8.to_utf16le: the form of each text in a digest
#include "spatium/spatium.h"
#include "src/crypto/hash/md4.h" // md4: the NT hash
#include "src/md5.h"             // md5: HMAC-MD5

EMBED_STATIC_ASSERT(IDEMIP_MD4_WORK_BYTES <= IDEMIP_MD5_WORK_BYTES,
                    "the digest of an NtlmCell must have room for MD4 and for HMAC-MD5");

// The working set of one digest, and the text that it reads. The secure pool clears them at the release.
typedef struct
{
    EMBED_ALIGN(IDEMIP_ALIGN) embed_u8 digest[IDEMIP_MD5_WORK_BYTES];
    embed_u8 text[PROTOCORE_NTLM_TEXT_MAX];
} NtlmCell;

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// Take a cell of the secure pool, or EMBED_NULL when the pool is full.
static NtlmCell *ntlm_cell(void)
{
    // Explicit cast gives the cell its type. The pool aligns each cell for every type.
    return (NtlmCell *)protocore_secure_guard()->temporary_buf_alloc(EMBED_SIZEOF(NtlmCell), protocore_secure_owner());
}

// Put the UTF-16LE form of @p text into the cell at @p at, and step past it. EMBED_FALSE when the text is not UTF-8 or
// does not fit.
static embed_bool ntlm_text(const embed_u8 *work, NtlmCell *cell, embed_word *at, const char *text, embed_bool upper)
{
    Utf8V.utf16_args.text = text;
    Utf8V.utf16_args.out = cell->text + *at;
    Utf8V.utf16_args.cap = EMBED_SIZEOF(cell->text) - *at;
    Utf8V.utf16_args.upper = upper;
    Utf8.to_utf16le(work);
    *at += Utf8V.n;
    return Utf8V.ok;
}

embed_bool protocore_ntlm_nt_hash(const embed_u8 *work, const char *password, embed_u8 *nt_hash)
{
    NtlmCell *const cell = ntlm_cell();
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_word length = 0u;
    const embed_bool made = ntlm_text(work, cell, &length, password, EMBED_FALSE);
    if (made)
    {
        md4.begin(cell->digest);
        md4.take(cell->digest, cell->text, length);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = nt_hash, .at = md4.finish(cell->digest),
                   .size = (embed_word)IDEMIP_MD4_LEN);
    }
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    return made;
}

embed_bool protocore_ntlm_ntowfv2(const embed_u8 *work, const embed_u8 *nt_hash, const char *user, const char *domain,
                                  embed_u8 *owf)
{
    NtlmCell *const cell = ntlm_cell();
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    // MS-NLMP sec 3.3.2: the user has capital letters, and the domain stays as it is
    embed_word length = 0u;
    const embed_bool made = (embed_bool)(ntlm_text(work, cell, &length, user, EMBED_TRUE) &&
                                         ntlm_text(work, cell, &length, domain, EMBED_FALSE));
    if (made)
    {
        md5.hmac_begin(cell->digest, nt_hash, IDEMIP_MD4_LEN);
        md5.take(cell->digest, cell->text, length);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = owf, .at = md5.hmac_finish(cell->digest),
                   .size = (embed_word)IDEMIP_MD5_LEN);
    }
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    return made;
}

embed_word protocore_ntlm_v2_response(const embed_u8 *work, const embed_u8 *owf, const embed_u8 *server_challenge,
                                      const embed_u8 *client_challenge, const embed_u8 *timestamp,
                                      const embed_u8 *target_info, embed_word ti_len, embed_u8 *out, embed_word out_cap,
                                      embed_u8 *session_key)
{
    (void)work;

    const embed_word temp_len = 2 + 6 + 8 + 8 + 4 + ti_len + 4; // MS-NLMP temp layout
    const embed_word protocore_resp_len = 16 + temp_len;        // NTProofStr(16) + temp
    if (!out || protocore_resp_len > out_cap)
    {
        return 0;
    }

    // Build temp in place at out+16. Thus the result is NTProofStr(16) || temp contiguously.
    embed_u8 *temp = out + 16;
    embed_word k = 0;
    temp[k++] = 0x01;                                                         // Responserversion
    temp[k++] = 0x01;                                                         // HiResponserversion
    EMBED_CALL(memor.set, MemoriaCfg, .dst = temp + k, .val = 0, .bytes = 6); // Z(6)
    k += 6;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = temp + k, .src = timestamp, .bytes = 8);
    k += 8;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = temp + k, .src = client_challenge, .bytes = 8);
    k += 8;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = temp + k, .val = 0, .bytes = 4); // Z(4)
    k += 4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = temp + k, .src = target_info, .bytes = ti_len);
    k += ti_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = temp + k, .val = 0,
               .bytes = 4); // Z(4) ends temp, and temp_len counts it

    // A full pool gives no proof and no session key. Then there is no response.
    embed_u8 *const digest_work =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_MD5_WORK_BYTES, protocore_secure_owner());
    if (digest_work == EMBED_NULL)
    {
        return 0;
    }
    // NTProofStr = HMAC-MD5(NTOWFv2, ServerChallenge || temp), and it goes in front of temp
    md5.hmac_begin(digest_work, owf, IDEMIP_MD5_LEN);
    md5.take(digest_work, server_challenge, 8u);
    md5.take(digest_work, temp, temp_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = md5.hmac_finish(digest_work),
               .size = (embed_word)IDEMIP_MD5_LEN);
    // MS-NLMP sec 3.3.2: the session base key is the HMAC-MD5 of the proof under the key NTOWFv2
    if (session_key)
    {
        md5.hmac_begin(digest_work, owf, IDEMIP_MD5_LEN);
        md5.take(digest_work, out, IDEMIP_MD5_LEN);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = session_key, .at = md5.hmac_finish(digest_work),
                   .size = (embed_word)IDEMIP_MD5_LEN);
    }
    protocore_secure_guard()->buf_release(digest_work, protocore_secure_owner());
    return protocore_resp_len;
}

embed_word protocore_ntlm_set_mic_flag(const embed_u8 *work, const embed_u8 *target_info, embed_word ti_len,
                                       embed_u8 *out, embed_word out_cap)
{
    (void)work;

    if (!target_info || !out)
    {
        return 0;
    }
    // Copy the AV_PAIR list (AvId u16, AvLen u16, Value[AvLen]) and walk the copy. An MsvAvFlags pair (AvId 6) gets
    // the bit 0x2 in its 32-bit LE value. The walk keeps the offset of the EOL, where a new pair goes when the list
    // has none.
    if (ti_len > out_cap)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = target_info, .bytes = ti_len);
    embed_word p = 0;
    embed_bool found = EMBED_FALSE;
    embed_word eol = ti_len; // offset of the MsvAvEOL header, if any
    while (p + 4 <= ti_len)
    {
        embed_u16 id = (embed_u16)(out[p] | (out[p + 1] << 8));
        embed_u16 len = (embed_u16)(out[p + 2] | (out[p + 3] << 8));
        if (id == 0) // MsvAvEOL
        {
            eol = p;
            break;
        }
        // A pair that ends past the list has no value. MsvAvFlags is a word of 32 bits (sec 2.2.2.1).
        if (len > ti_len - p - 4u || (id == 6 && len != 4))
        {
            return 0;
        }
        if (id == 6)
        {
            out[p + 4] |= 0x02; // MsvAvFlags: set "MIC provided" in the low byte of the LE value
            found = EMBED_TRUE;
        }
        p += 4u + (embed_word)len; // Explicit cast widens the length of the value
    }
    if (found)
    {
        return ti_len;
    }
    // Put a new MsvAvFlags pair (AvId 6, AvLen 4, value 0x00000002) in the list. It goes in front of the EOL (AvId 0).
    // A list with no EOL gets the pair at its end.
    if (ti_len + 8 > out_cap)
    {
        return 0;
    }
    const embed_word at = eol;
    if (at < ti_len)
    {
        // Shift the EOL and the octets behind it up by 8
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = out + at + 8, .src = out + at, .bytes = ti_len - at);
    }
    out[at + 0] = 0x06;
    out[at + 1] = 0x00;
    out[at + 2] = 0x04;
    out[at + 3] = 0x00;
    out[at + 4] = 0x02;
    out[at + 5] = 0x00;
    out[at + 6] = 0x00;
    out[at + 7] = 0x00;
    return ti_len + 8;
}

void protocore_ntlm_mic(const embed_u8 *work, const embed_u8 *session_key, const embed_u8 *neg, embed_word neg_len,
                        const embed_u8 *chal, embed_word chal_len, const embed_u8 *auth, embed_word auth_len,
                        embed_u8 *out)
{
    (void)work;

    // HMAC-MD5(session_key, neg || chal || auth), as a stream
    embed_u8 *const digest_work =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_MD5_WORK_BYTES, protocore_secure_owner());
    if (digest_work == EMBED_NULL)
    {
        return;
    }
    md5.hmac_begin(digest_work, session_key, IDEMIP_MD5_LEN);
    md5.take(digest_work, neg, neg_len);
    md5.take(digest_work, chal, chal_len);
    md5.take(digest_work, auth, auth_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = md5.hmac_finish(digest_work),
               .size = (embed_word)IDEMIP_MD5_LEN);
    protocore_secure_guard()->buf_release(digest_work, protocore_secure_owner());
}

#endif // PROTOCORE_ENABLE_SMB
