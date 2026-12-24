// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntlm.c
 * @brief NTLMv2 response computation (see ntlm.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/ntlm/ntlm.h"

#include "crypto/hash/md/md.h"
#include "server/core/worker/worker.h"
#include "shared/utf8/utf8.h" // Utf8.to_utf16le: the form of each text in a digest
#include "spatium/spatium.h"

// The bytes of one digest over a text. The secure pool clears them at the release.
typedef struct
{
    uint8_t digest[PROTOCORE_MD_BORROW];
    uint8_t text[PROTOCORE_NTLM_TEXT_MAX];
} NtlmCell;

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// Take a cell of the secure pool, or NULL when the pool is full.
static NtlmCell *ntlm_cell(void)
{
    // Explicit cast gives the cell its type. The pool aligns each cell for every type.
    return (NtlmCell *)protocore_secure_guard()->temporary_buf_alloc(sizeof(NtlmCell), protocore_secure_owner());
}

// Put the UTF-16LE form of @p text into the cell at @p at, and step past it. EMBED_FALSE when the text is not UTF-8 or
// does not fit.
static embed_bool ntlm_text(const uint8_t *work, NtlmCell *cell, size_t *at, const char *text, embed_bool upper)
{
    Utf8V.utf16_args.text = text;
    Utf8V.utf16_args.out = cell->text + *at;
    Utf8V.utf16_args.cap = sizeof(cell->text) - *at;
    Utf8V.utf16_args.upper = upper;
    Utf8.to_utf16le(work);
    *at += Utf8V.n;
    return Utf8V.ok;
}

embed_bool protocore_ntlm_nt_hash(const uint8_t *work, const char *password, uint8_t *nt_hash)
{
    NtlmCell *const cell = ntlm_cell();
    if (cell == NULL)
    {
        return EMBED_FALSE;
    }
    size_t length = 0u;
    const embed_bool made = ntlm_text(work, cell, &length, password, EMBED_FALSE);
    if (made)
    {
        Md.md4_init(cell->digest);
        MdV.update_args.data = cell->text;
        MdV.update_args.len = length;
        Md.update(cell->digest);
        MdV.final_args.out = nt_hash;
        Md.final(cell->digest);
    }
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    return made;
}

embed_bool protocore_ntlm_ntowfv2(const uint8_t *work, const uint8_t *nt_hash, const char *user, const char *domain,
                                  uint8_t *owf)
{
    NtlmCell *const cell = ntlm_cell();
    if (cell == NULL)
    {
        return EMBED_FALSE;
    }
    // MS-NLMP sec 3.3.2: the user has capital letters, and the domain stays as it is
    size_t length = 0u;
    const embed_bool made = (embed_bool)(ntlm_text(work, cell, &length, user, EMBED_TRUE) &&
                                         ntlm_text(work, cell, &length, domain, EMBED_FALSE));
    if (made)
    {
        MdV.hmac_args.key = nt_hash;
        MdV.hmac_args.key_len = 16;
        MdV.hmac_args.msg = cell->text;
        MdV.hmac_args.msg_len = length;
        MdV.hmac_args.out = owf;
        Md.hmac_md5(cell->digest);
    }
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    return made;
}

// HMAC-MD5 over a message of two parts. The key is the NTOWFv2 of 16 octets, which fits one MD5 block as it is. The
// digest runs in @p digest_work, a borrow of PROTOCORE_MD_BORROW octets.
static void protocore_hmac_md5_2(uint8_t *digest_work, const uint8_t key[16], const uint8_t *m1, size_t l1,
                                 const uint8_t *m2, size_t l2, uint8_t out[16])
{
    uint8_t ipad[64];
    uint8_t opad[64];
    for (int i = 0; i < 64; i++)
    {
        uint8_t k = (i < 16) ? key[i] : 0;
        ipad[i] = (uint8_t)(k ^ 0x36);
        opad[i] = (uint8_t)(k ^ 0x5c);
    }
    uint8_t inner[16];
    Md.md5_init(digest_work);
    MdV.update_args.data = ipad;
    MdV.update_args.len = 64;
    Md.update(digest_work);
    MdV.update_args.data = m1;
    MdV.update_args.len = l1;
    Md.update(digest_work);
    MdV.update_args.data = m2;
    MdV.update_args.len = l2;
    Md.update(digest_work);
    MdV.final_args.out = inner;
    Md.final(digest_work);
    Md.md5_init(digest_work);
    MdV.update_args.data = opad;
    MdV.update_args.len = 64;
    Md.update(digest_work);
    MdV.update_args.data = inner;
    MdV.update_args.len = 16;
    Md.update(digest_work);
    MdV.final_args.out = out;
    Md.final(digest_work);
}

size_t protocore_ntlm_v2_response(const uint8_t *work, const uint8_t *owf, const uint8_t *server_challenge,
                                  const uint8_t *client_challenge, const uint8_t *timestamp, const uint8_t *target_info,
                                  size_t ti_len, uint8_t *out, size_t out_cap, uint8_t *session_key)
{
    (void)work;

    const size_t temp_len = 2 + 6 + 8 + 8 + 4 + ti_len + 4; // MS-NLMP temp layout
    const size_t protocore_resp_len = 16 + temp_len;        // NTProofStr(16) + temp
    if (!out || protocore_resp_len > out_cap)
    {
        return 0;
    }

    // Build temp in place at out+16. Thus the result is NTProofStr(16) || temp contiguously.
    uint8_t *temp = out + 16;
    size_t k = 0;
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
    uint8_t *const digest_work =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_MD_BORROW, protocore_secure_owner());
    if (digest_work == NULL)
    {
        return 0;
    }
    uint8_t ntproof[16];
    protocore_hmac_md5_2(digest_work, owf, server_challenge, 8, temp, temp_len, ntproof);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = ntproof, .bytes = 16); // out = NTProofStr || temp
    // SessionBaseKey = HMAC-MD5(NTOWFv2, NTProofStr) (MS-NLMP sec 3.3.2)
    if (session_key)
    {
        protocore_hmac_md5_2(digest_work, owf, ntproof, 8, ntproof + 8, 8, session_key);
    }
    protocore_secure_guard()->buf_release(digest_work, protocore_secure_owner());
    return protocore_resp_len;
}

size_t protocore_ntlm_set_mic_flag(const uint8_t *work, const uint8_t *target_info, size_t ti_len, uint8_t *out,
                                   size_t out_cap)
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
    size_t p = 0;
    embed_bool found = EMBED_FALSE;
    size_t eol = ti_len; // offset of the MsvAvEOL header, if any
    while (p + 4 <= ti_len)
    {
        uint16_t id = (uint16_t)(out[p] | (out[p + 1] << 8));
        uint16_t len = (uint16_t)(out[p + 2] | (out[p + 3] << 8));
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
        p += 4u + (size_t)len; // Explicit cast widens the length of the value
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
    const size_t at = eol;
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

void protocore_ntlm_mic(const uint8_t *work, const uint8_t *session_key, const uint8_t *neg, size_t neg_len,
                        const uint8_t *chal, size_t chal_len, const uint8_t *auth, size_t auth_len, uint8_t *out)
{
    (void)work;

    // HMAC-MD5(session_key, neg || chal || auth), as a stream. The key of 16 octets fits one MD5 block as it is.
    uint8_t ipad[64];
    uint8_t opad[64];
    for (int i = 0; i < 64; i++)
    {
        uint8_t k = i < 16 ? session_key[i] : 0;
        ipad[i] = (uint8_t)(k ^ 0x36);
        opad[i] = (uint8_t)(k ^ 0x5c);
    }
    mmgr_span w = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_MD_BORROW, protocore_secure_owner()),
        .cap = PROTOCORE_MD_BORROW);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return;
    }
    uint8_t inner[16];
    Md.md5_init(w.buf);
    MdV.update_args.data = ipad;
    MdV.update_args.len = 64;
    Md.update(w.buf);
    MdV.update_args.data = neg;
    MdV.update_args.len = neg_len;
    Md.update(w.buf);
    MdV.update_args.data = chal;
    MdV.update_args.len = chal_len;
    Md.update(w.buf);
    MdV.update_args.data = auth;
    MdV.update_args.len = auth_len;
    Md.update(w.buf);
    MdV.final_args.out = inner;
    Md.final(w.buf);
    Md.md5_init(w.buf);
    MdV.update_args.data = opad;
    MdV.update_args.len = 64;
    Md.update(w.buf);
    MdV.update_args.data = inner;
    MdV.update_args.len = 16;
    Md.update(w.buf);
    MdV.final_args.out = out;
    Md.final(w.buf);
    protocore_secure_guard()->buf_release(w.buf, protocore_secure_owner());
}

#endif // PROTOCORE_ENABLE_SMB
