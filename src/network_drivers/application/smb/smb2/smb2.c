// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file smb2.c
 * @brief SMB2 client wire codec implementation (see smb2.h). All fields little-endian.
 */

#include "protocore_config.h" // The entry point: the widths.

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/smb2/smb2.h"

#include "src/aes_cmac.h"               // The message signature of SMB 3.x (aes_cmac).
#include "src/crypto/aead/aes_ccm.h"    // The AES-128-CCM and AES-256-CCM of SMB 3.x (aes_ccm).
#include "src/crypto/aead/aes_gcm.h"    // The AES-128-GCM and AES-256-GCM of SMB 3.x (aes_gcm).
#include "src/crypto/hash/sha512.h"     // The preauth-integrity chain of SMB 3.1.1 (sha512).
#include "src/crypto/kdf/kdf_counter.h" // The key derivation of SMB 3.x (kdf_counter).
#include "src/sha256.h"                 // The message signature of SMB 2.x (sha256).

#include "endian/endian.h"
#include "server/core/worker/worker.h" // The secure pool of the KDF and of each AEAD context.

static const embed_u8 SMB2_PROTOCOL_ID[4] = {0xFE, 'S', 'M', 'B'};

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_smb2_transport_frame(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *msg,
                                          embed_word msg_len)
{
    (void)work;

    if (!out || !msg || msg_len > 0x00FFFFFF || 4 + msg_len > cap)
    {
        return 0;
    }
    out[0] = 0x00; // Direct TCP: first byte MUST be zero
    out[1] = (embed_u8)(msg_len >> 16);
    out[2] = (embed_u8)(msg_len >> 8);
    out[3] = (embed_u8)(msg_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = msg, .bytes = msg_len);
    return 4 + msg_len;
}

embed_u32 protocore_smb2_transport_len(const embed_u8 *work, const embed_u8 *buf, embed_word len)
{
    (void)work;

    if (!buf || len < 4 || buf[0] != 0x00)
    {
        return 0;
    }
    return ((embed_u32)buf[1] << 16) | ((embed_u32)buf[2] << 8) | (embed_u32)buf[3];
}

embed_word protocore_smb2_build_header(const embed_u8 *work, embed_u8 *buf, embed_word cap, Smb2Command command,
                                       embed_u16 credit_request, embed_u64 message_id, embed_u32 tree_id,
                                       embed_u64 session_id)
{
    (void)work;

    if (!buf || cap < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return 0;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = PROTOCORE_SMB2_HEADER_SIZE);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 0, .src = SMB2_PROTOCOL_ID, .bytes = 4);         // ProtocolId
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 4, .val = 64, .width = MMGR_ENDIAN_16); // StructureSize
    // bytes 6 CreditCharge and 8 Status/ChannelSequence stay zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 12, .val = (embed_u16)command,
               .width = MMGR_ENDIAN_16); // Command
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 14, .val = credit_request,
               .width = MMGR_ENDIAN_16); // CreditRequest
    // byte 16 Flags stays zero for a client request; byte 20 NextCommand stays zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 24, .val = message_id,
               .width = MMGR_ENDIAN_64); // MessageId
    // byte 32 Reserved stays zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 36, .val = tree_id, .width = MMGR_ENDIAN_32); // TreeId
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 40, .val = session_id,
               .width = MMGR_ENDIAN_64); // SessionId
    // bytes 48 through 63 Signature stay zero
    return PROTOCORE_SMB2_HEADER_SIZE;
}

embed_bool protocore_smb2_parse_header(const embed_u8 *work, const embed_u8 *buf, embed_word len, Smb2Header *out)
{
    (void)work;

    if (!buf || !out || len < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return EMBED_FALSE;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = buf, .other = SMB2_PROTOCOL_ID, .bytes = 4) != 0 ||
        (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_16) != 64)
    {
        return EMBED_FALSE;
    }
    out->status = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_32);
    out->command =
        (Smb2Command)(embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 12, .width = MMGR_ENDIAN_16);
    out->credit_response =
        (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 14, .width = MMGR_ENDIAN_16);
    out->flags = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 16, .width = MMGR_ENDIAN_32);
    out->message_id = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 24, .width = MMGR_ENDIAN_64);
    out->tree_id = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 36, .width = MMGR_ENDIAN_32);
    out->session_id = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 40, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_negotiate(const embed_u8 *work, embed_u8 *buf, embed_word cap,
                                          const embed_u8 *client_guid, embed_u16 security_mode)
{
    static const Smb2Dialect dialects[] = {SMB2_DIALECT_0202, SMB2_DIALECT_0210, SMB2_DIALECT_0300, SMB2_DIALECT_0302};
    const embed_u16 ndialects = (embed_u16)(EMBED_SIZEOF(dialects) / EMBED_SIZEOF(dialects[0]));
    const embed_word total =
        PROTOCORE_SMB2_HEADER_SIZE + 36 + (embed_word)ndialects * 2; // header + fixed body + dialects
    if (!buf || !client_guid || cap < total)
    {
        return 0;
    }

    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_NEGOTIATE, 1, 0, 0, 0);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE; // NEGOTIATE request body
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = 36);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 36, .width = MMGR_ENDIAN_16); // StructureSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 2, .val = ndialects, .width = MMGR_ENDIAN_16); // DialectCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = security_mode,
               .width = MMGR_ENDIAN_16); // SecurityMode
    // byte 6 Reserved and byte 8 Capabilities stay zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 12, .src = client_guid, .bytes = 16); // ClientGuid
    // byte 28 ClientStartTime stays zero; only 3.1.1 reinterprets these 8 bytes as negotiate-context fields
    for (embed_u16 i = 0; i < ndialects; i++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 36 + i * 2, .val = (embed_u16)dialects[i],
                   .width = MMGR_ENDIAN_16);
    }
    return total;
}

embed_bool protocore_smb2_parse_negotiate_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                   Smb2NegotiateResp *out)
{
    embed_bool ok = EMBED_FALSE;
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_NEGOTIATE)
    {
        return EMBED_FALSE;
    }
    // The fixed response body is 64 bytes (StructureSize .. NegotiateContextOffset), Buffer follows.
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 64)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        65) // StructureSize
    {
        return EMBED_FALSE;
    }

    out->security_mode = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 2, .width = MMGR_ENDIAN_16);
    out->dialect = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->server_guid, .src = b + 8, .bytes = 16);
    out->capabilities = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 24, .width = MMGR_ENDIAN_32);
    out->max_transact = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 28, .width = MMGR_ENDIAN_32);
    out->max_read = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 32, .width = MMGR_ENDIAN_32);
    out->max_write = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 36, .width = MMGR_ENDIAN_32);

    embed_u16 sec_off = (embed_u16)EMBED_CALL(
        parva_extremitas.rd, EndianCfg, .src = b + 56,
        .width = MMGR_ENDIAN_16); // SecurityBufferOffset - from the start of the SMB2 header (msg)
    embed_u16 sec_len = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 58,
                                              .width = MMGR_ENDIAN_16); // SecurityBufferLength
    if (sec_len == 0)
    {
        out->sec_buf = EMBED_NULL;
        out->sec_buf_len = 0;
        return EMBED_TRUE;
    }
    if ((embed_word)sec_off + sec_len > len || sec_off < PROTOCORE_SMB2_HEADER_SIZE)
    {
        ok = EMBED_FALSE; // security buffer out of bounds - fail closed
        return ok;
    }
    out->sec_buf = msg + sec_off;
    out->sec_buf_len = sec_len;
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_negotiate_311(const embed_u8 *work, embed_u8 *buf, embed_word cap,
                                              const embed_u8 *client_guid, embed_u16 security_mode,
                                              const embed_u8 *salt, embed_word salt_len, const embed_u16 *ciphers,
                                              embed_word cipher_count)
{
    static const Smb2Dialect dialects[] = {SMB2_DIALECT_0202, SMB2_DIALECT_0210, SMB2_DIALECT_0300, SMB2_DIALECT_0302,
                                           SMB2_DIALECT_0311};
    const embed_u16 ndialects = (embed_u16)(EMBED_SIZEOF(dialects) / EMBED_SIZEOF(dialects[0]));
    if (!buf || !client_guid || !salt || salt_len == 0 || salt_len > 0xFFFF ||
        cipher_count > PROTOCORE_SMB2_MAX_OFFER_CIPHERS || (cipher_count > 0 && !ciphers))
    {
        return 0;
    }

    // header(64) + fixed body(36) + dialects(2*n), padded to 8, then the negotiate-context list. Each
    // context is ContextType(2) + DataLength(2) + Reserved(4) + Data, 8-byte aligned (MS-SMB2 §2.2.3.1).
    const embed_bool offer_enc = cipher_count > 0;
    const embed_word body_end = PROTOCORE_SMB2_HEADER_SIZE + 36 + (embed_word)ndialects * 2;
    const embed_word ctx_start = (body_end + 7) & ~(embed_word)7; // NegotiateContextOffset (from msg start)
    const embed_word preauth_data = 6 + salt_len;                 // HashAlgorithmCount + SaltLength + 1 hash + Salt
    const embed_word preauth_ctx = 8 + preauth_data;              // context header + data
    const embed_word after_preauth = ctx_start + preauth_ctx;
    const embed_word preauth_pad = ((after_preauth + 7) & ~(embed_word)7) - after_preauth; // align the next context
    const embed_word sign_ctx = 8 + 4; // header + SigningAlgorithmCount + 1 algorithm
    const embed_word after_sign = ctx_start + preauth_ctx + preauth_pad + sign_ctx;
    // Pad after signing only when an encryption context follows (it must be 8-byte aligned).
    const embed_word sign_pad = offer_enc ? (((after_sign + 7) & ~(embed_word)7) - after_sign) : 0;
    const embed_word enc_ctx = offer_enc ? (8 + 2 + 2 * cipher_count) : 0; // header + CipherCount + Ciphers[]
    const embed_u16 ctx_count = offer_enc ? 3 : 2;
    const embed_word total = ctx_start + preauth_ctx + preauth_pad + sign_ctx + sign_pad + enc_ctx;
    if (cap < total)
    {
        return 0;
    }

    // The checks above refuse a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_NEGOTIATE, 1, 0, 0, 0);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0,
               .bytes = ctx_start - PROTOCORE_SMB2_HEADER_SIZE); // fixed body + dialects + alignment pad
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 36, .width = MMGR_ENDIAN_16); // StructureSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 2, .val = ndialects, .width = MMGR_ENDIAN_16); // DialectCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = security_mode,
               .width = MMGR_ENDIAN_16); // SecurityMode
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 8, .val = SMB2_GLOBAL_CAP_ENCRYPTION,
               .width = MMGR_ENDIAN_32); // Capabilities: advertise encryption support
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 12, .src = client_guid, .bytes = 16); // ClientGuid
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 28, .val = (embed_u32)ctx_start,
               .width = MMGR_ENDIAN_32); // NegotiateContextOffset (overlays ClientStartTime)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 32, .val = ctx_count,
               .width = MMGR_ENDIAN_16); // NegotiateContextCount (preauth + signing [+ encryption])
    for (embed_u16 i = 0; i < ndialects; i++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 36 + i * 2, .val = (embed_u16)dialects[i],
                   .width = MMGR_ENDIAN_16);
    }

    // Context 1 - PREAUTH_INTEGRITY_CAPABILITIES, which a client that offers 0x0311 must send (§2.2.3.1.1).
    embed_u8 *c = buf + ctx_start;
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 0, .val = SMB2_PREAUTH_INTEGRITY_CAPABILITIES,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 2, .val = (embed_u16)preauth_data, .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 4, .val = 0, .width = MMGR_ENDIAN_32); // Reserved
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 8, .val = 1, .width = MMGR_ENDIAN_16); // HashAlgorithmCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 10, .val = (embed_u16)salt_len,
               .width = MMGR_ENDIAN_16); // SaltLength
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 12, .val = SMB2_PREAUTH_INTEGRITY_SHA512,
               .width = MMGR_ENDIAN_16);                                              // HashAlgorithms[0]
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c + 14, .src = salt, .bytes = salt_len); // Salt

    // Context 2 - SIGNING_CAPABILITIES, which names AES-CMAC. This client signs 3.x with it. SMB 3.x requires
    // each peer to implement it, and Windows uses it by default. A 3.1.1 server that accepts it
    // signs with AES-128-CMAC over the KDF-derived key; 3.0 / 3.0.2 use AES-CMAC unconditionally.
    embed_u8 *c2 = c + preauth_ctx + preauth_pad;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c + preauth_ctx, .val = 0, .bytes = preauth_pad); // 0 to 7 octets
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c2 + 0, .val = SMB2_SIGNING_CAPABILITIES,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c2 + 2, .val = 4, .width = MMGR_ENDIAN_16); // DataLength
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c2 + 4, .val = 0, .width = MMGR_ENDIAN_32); // Reserved
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c2 + 8, .val = 1,
               .width = MMGR_ENDIAN_16); // SigningAlgorithmCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c2 + 10, .val = SMB2_SIGNING_AES_CMAC,
               .width = MMGR_ENDIAN_16); // SigningAlgorithms[0]

    // Context 3 - ENCRYPTION_CAPABILITIES, with the ciphers that the client offers in order of preference
    // (§2.2.3.1.2). A server that accepts one can require an encrypted session or share. The client then puts
    // each message in a TRANSFORM_HEADER (protocore_smb2_encrypt). The client can offer all four ciphers of 3.1.1.
    if (offer_enc)
    {
        embed_u8 *c3 = c2 + sign_ctx + sign_pad;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = c2 + sign_ctx, .val = 0, .bytes = sign_pad);
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 0, .val = SMB2_ENCRYPTION_CAPABILITIES,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 2, .val = (embed_u16)(2 + 2 * cipher_count),
                   .width = MMGR_ENDIAN_16); // DataLength = CipherCount(2) + Ciphers[]
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 4, .val = 0, .width = MMGR_ENDIAN_32); // Reserved
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 8, .val = (embed_u16)cipher_count,
                   .width = MMGR_ENDIAN_16); // CipherCount
        for (embed_word i = 0; i < cipher_count; i++)
        {
            EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 10 + i * 2, .val = ciphers[i],
                       .width = MMGR_ENDIAN_16); // Ciphers[i]
        }
    }
    return total;
}

embed_bool protocore_smb2_parse_negotiate_contexts(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                   Smb2NegotiateContexts *out)
{
    embed_bool ok = EMBED_FALSE;
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_NEGOTIATE)
    {
        return EMBED_FALSE;
    }
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 64)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        65) // StructureSize
    {
        return EMBED_FALSE;
    }
    embed_u16 count = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 6,
                                            .width = MMGR_ENDIAN_16); // NegotiateContextCount (reserved for < 3.1.1)
    embed_u32 off =
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 60,
                              .width = MMGR_ENDIAN_32); // NegotiateContextOffset (from the SMB2 header start)
    if (count == 0 || off < PROTOCORE_SMB2_HEADER_SIZE)
    {
        ok = EMBED_FALSE; // not a 3.1.1 response with a context list
        return ok;
    }

    embed_word p = off;
    for (embed_u16 i = 0; i < count; i++)
    {
        p = (p + 7) & ~(embed_word)7; // every context is 8-byte aligned
        if (p + 8 > len)
        {
            return EMBED_FALSE;
        }
        embed_u16 ctype =
            (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + p, .width = MMGR_ENDIAN_16);
        embed_u16 dlen = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + p + 2,
                                               .width = MMGR_ENDIAN_16); // Reserved (4) follows at p+4
        embed_word data = p + 8;
        if (data + dlen > len)
        {
            return EMBED_FALSE;
        }
        const embed_u8 *d = msg + data;
        if (ctype == SMB2_PREAUTH_INTEGRITY_CAPABILITIES && dlen >= 6)
        {
            embed_u16 hcount = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 0,
                                                     .width = MMGR_ENDIAN_16); // HashAlgorithmCount
            embed_u16 slen = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 2,
                                                   .width = MMGR_ENDIAN_16); // SaltLength
            if (hcount >= 1 && (embed_word)dlen >= 4 + (embed_word)hcount * 2 + slen)
            {
                out->have_preauth = EMBED_TRUE;
                out->hash_algorithm = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 4,
                                                            .width = MMGR_ENDIAN_16); // HashAlgorithms[0]
                out->salt_len = slen;
                out->salt = slen ? d + 4 + (embed_word)hcount * 2 : EMBED_NULL;
            }
        }
        else if (ctype == SMB2_SIGNING_CAPABILITIES && dlen >= 4)
        {
            embed_u16 scount = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 0,
                                                     .width = MMGR_ENDIAN_16); // SigningAlgorithmCount
            if (scount >= 1 && (embed_word)dlen >= 2 + (embed_word)scount * 2)
            {
                out->have_signing = EMBED_TRUE;
                out->signing_algorithm = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 2,
                                                               .width = MMGR_ENDIAN_16); // SigningAlgorithms[0]
            }
        }
        else if (ctype == SMB2_ENCRYPTION_CAPABILITIES && dlen >= 4)
        {
            embed_u16 ccount = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 0,
                                                     .width = MMGR_ENDIAN_16); // CipherCount
            if (ccount >= 1 && (embed_word)dlen >= 2 + (embed_word)ccount * 2)
            {
                out->have_encryption = EMBED_TRUE;
                out->cipher = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 2,
                                                    .width = MMGR_ENDIAN_16); // Ciphers[0]
            }
        }
        p = data + dlen;
    }
    return EMBED_TRUE;
}

void protocore_smb2_preauth_init(const embed_u8 *work, SmbPreauth *p)
{
    (void)work;

    if (p)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = p->hash, .val = 0,
                   .bytes = EMBED_SIZEOF(p->hash)); // the preauth hash starts as 64 zero bytes (MS-SMB2 §3.1.5.2)
    }
}

void protocore_smb2_preauth_update(const embed_u8 *work, embed_u8 *crypto_work, SmbPreauth *p, const embed_u8 *msg,
                                   embed_word len)
{
    (void)work;

    if (!p || (!msg && len))
    {
        return;
    }
    // hash = SHA-512(previous hash || message); chain the current value with the next handshake message.
    sha512.begin(crypto_work);
    sha512.take(crypto_work, p->hash, EMBED_SIZEOF(p->hash));
    sha512.take(crypto_work, msg, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = p->hash, .at = sha512.finish(crypto_work),
               .size = EMBED_SIZEOF(p->hash));
}

embed_word protocore_smb2_build_session_setup(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                              embed_u64 session_id, embed_u8 security_mode, const embed_u8 *sec_buf,
                                              embed_word sec_len)
{
    const embed_word body = 24; // fixed SESSION_SETUP request body (§2.2.5)
    const embed_word total = PROTOCORE_SMB2_HEADER_SIZE + body + sec_len;
    if (!buf || !sec_buf || sec_len == 0 || sec_len > 0xFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_SESSION_SETUP, 1, message_id, 0, session_id);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 25,
               .width = MMGR_ENDIAN_16); // StructureSize (fixed 24 + 1 for the variable buffer)
    b[2] = 0;                            // Flags (SMB2_SESSION_FLAG_BINDING only for 3.x channel binding)
    b[3] = security_mode;                // SecurityMode (one byte here)
    // byte 4 Capabilities and byte 8 Channel stay zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 12, .val = (embed_u16)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // SecurityBufferOffset (from the header start)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 14, .val = (embed_u16)sec_len,
               .width = MMGR_ENDIAN_16); // SecurityBufferLength
    // byte 16 PreviousSessionId stays zero for a fresh session
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = sec_buf, .bytes = sec_len);
    return total;
}

embed_bool protocore_smb2_parse_session_setup_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                       Smb2SessionSetupResp *out)
{
    embed_bool ok = EMBED_FALSE;
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_SESSION_SETUP)
    {
        return EMBED_FALSE;
    }
    // The fixed response body is 8 bytes (StructureSize .. SecurityBufferLength), Buffer follows.
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 8)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        9) // StructureSize
    {
        return EMBED_FALSE;
    }

    out->session_flags = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 2, .width = MMGR_ENDIAN_16);
    embed_u16 sec_off = (embed_u16)EMBED_CALL(
        parva_extremitas.rd, EndianCfg, .src = b + 4,
        .width = MMGR_ENDIAN_16); // SecurityBufferOffset - from the start of the SMB2 header (msg)
    embed_u16 sec_len = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 6,
                                              .width = MMGR_ENDIAN_16); // SecurityBufferLength
    if (sec_len == 0)
    {
        out->sec_buf = EMBED_NULL;
        out->sec_buf_len = 0;
        return EMBED_TRUE;
    }
    if ((embed_word)sec_off + sec_len > len || sec_off < PROTOCORE_SMB2_HEADER_SIZE)
    {
        ok = EMBED_FALSE; // security buffer out of bounds - fail closed
        return ok;
    }
    out->sec_buf = msg + sec_off;
    out->sec_buf_len = sec_len;
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_tree_connect(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                             embed_u64 session_id, const embed_u8 *path_utf16, embed_word path_len)
{
    const embed_word body = 8; // fixed TREE_CONNECT request body (§2.2.9)
    const embed_word total = PROTOCORE_SMB2_HEADER_SIZE + body + path_len;
    if (!buf || !path_utf16 || path_len == 0 || path_len > 0xFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_TREE_CONNECT, 1, message_id, 0, session_id);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 9, .width = MMGR_ENDIAN_16); // StructureSize
    // byte 2 Flags/Reserved stays zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = (embed_u16)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // PathOffset (from the header start) = 72
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 6, .val = (embed_u16)path_len,
               .width = MMGR_ENDIAN_16); // PathLength
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = path_utf16,
               .bytes = path_len); // the \\server\share path (UTF-16LE)
    return total;
}

embed_bool protocore_smb2_parse_tree_connect_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                      Smb2TreeConnectResp *out)
{
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_TREE_CONNECT)
    {
        return EMBED_FALSE;
    }
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 16) // fixed 16-byte body, no variable buffer
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        16) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->share_type = b[2];
    out->share_flags = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_32);
    out->capabilities = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 8, .width = MMGR_ENDIAN_32);
    out->maximal_access = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 12, .width = MMGR_ENDIAN_32);
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_create(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                       embed_u64 session_id, embed_u32 tree_id, embed_u32 desired_access,
                                       embed_u32 share_access, embed_u32 create_disposition, embed_u32 create_options,
                                       const embed_u8 *name_utf16, embed_word name_len)
{
    const embed_word body = 56; // fixed CREATE request body (§2.2.13)
    const embed_word total = PROTOCORE_SMB2_HEADER_SIZE + body + name_len;
    if (!buf || !name_utf16 || name_len == 0 || name_len > 0xFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_CREATE, 1, message_id, tree_id, session_id);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 57,
               .width = MMGR_ENDIAN_16); // StructureSize (fixed 56 + 1 for the variable buffer)
    // byte 2 SecurityFlags and byte 3 RequestedOplockLevel stay zero (SMB2_OPLOCK_LEVEL_NONE)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = 2,
               .width = MMGR_ENDIAN_32); // ImpersonationLevel = Impersonation
    // byte 8 SmbCreateFlags and byte 16 Reserved stay zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 24, .val = desired_access,
               .width = MMGR_ENDIAN_32);                                                          // DesiredAccess
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 28, .val = 0, .width = MMGR_ENDIAN_32); // FileAttributes = 0
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 32, .val = share_access,
               .width = MMGR_ENDIAN_32); // ShareAccess
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 36, .val = create_disposition,
               .width = MMGR_ENDIAN_32); // CreateDisposition
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 40, .val = create_options,
               .width = MMGR_ENDIAN_32); // CreateOptions
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 44, .val = (embed_u16)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // NameOffset (from the header start) = 120
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 46, .val = (embed_u16)name_len,
               .width = MMGR_ENDIAN_16); // NameLength
    // bytes 48 CreateContextsOffset and 52 CreateContextsLength stay zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = name_utf16, .bytes = name_len);
    return total;
}

embed_bool protocore_smb2_parse_create_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                Smb2CreateResp *out)
{
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_CREATE)
    {
        return EMBED_FALSE;
    }
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 88) // fixed 88-byte body (StructureSize .. CreateContextsLength)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        89) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->create_action = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_32);
    out->end_of_file = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 48, .width = MMGR_ENDIAN_64);
    out->file_attributes =
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 56, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->file_id, .src = b + 64,
               .bytes = 16); // FileId (persistent 8 + volatile 8)
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_close(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                      embed_u64 session_id, embed_u32 tree_id, const embed_u8 *file_id)
{
    const embed_word body = 24; // fixed CLOSE request body (§2.2.15), no variable buffer
    const embed_word total = PROTOCORE_SMB2_HEADER_SIZE + body;
    if (!buf || !file_id || cap < total)
    {
        return 0;
    }
    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_CLOSE, 1, message_id, tree_id, session_id);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 24, .width = MMGR_ENDIAN_16); // StructureSize
    // byte 2 Flags stays zero (no POSTQUERY_ATTRIB); byte 4 Reserved stays zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 8, .src = file_id, .bytes = 16); // FileId
    return total;
}

embed_bool protocore_smb2_parse_close_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                               Smb2CloseResp *out)
{
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_CLOSE)
    {
        return EMBED_FALSE;
    }
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 60) // fixed 60-byte body
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        60) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->end_of_file = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 48, .width = MMGR_ENDIAN_64);
    out->file_attributes =
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 56, .width = MMGR_ENDIAN_32);
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_read(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                     embed_u64 session_id, embed_u32 tree_id, const embed_u8 *file_id, embed_u32 length,
                                     embed_u64 offset)
{
    const embed_word body = 48;                                     // fixed READ request body (§2.2.19)
    const embed_word total = PROTOCORE_SMB2_HEADER_SIZE + body + 1; // + a 1-byte buffer (StructureSize 49 convention)
    if (!buf || !file_id || cap < total)
    {
        return 0;
    }
    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_READ, 1, message_id, tree_id, session_id);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body + 1);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 49, .width = MMGR_ENDIAN_16); // StructureSize
    b[2] = (embed_u8)(PROTOCORE_SMB2_HEADER_SIZE +
                      16); // Padding: requested data offset in the response (header + 16-byte body)
    // byte 3 Flags stays zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = length, .width = MMGR_ENDIAN_32); // Length
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 8, .val = offset, .width = MMGR_ENDIAN_64); // Offset
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 16, .src = file_id, .bytes = 16);                    // FileId
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 32, .val = 1,
               .width = MMGR_ENDIAN_32); // MinimumCount = 1 (fail if the server returns nothing)
    // bytes 36 Channel, 40 RemainingBytes and 44/46 ReadChannelInfoOffset/Length stay zero
    // the one-byte Buffer at b+48 stays zero (already zeroed)
    return total;
}

embed_bool protocore_smb2_parse_read_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                              Smb2ReadResp *out)
{
    embed_bool ok = EMBED_FALSE;
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_READ)
    {
        return EMBED_FALSE;
    }
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 16) // fixed 16-byte body (StructureSize .. Reserved2), Buffer follows
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        17) // StructureSize
    {
        return EMBED_FALSE;
    }

    embed_u8 data_off = b[2]; // DataOffset - from the start of the SMB2 header (msg)
    embed_u32 data_len =
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_32); // DataLength
    if (data_len == 0)
    {
        out->data = EMBED_NULL;
        out->data_len = 0;
        return EMBED_TRUE;
    }
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (data_off < PROTOCORE_SMB2_HEADER_SIZE || data_off > len || data_len > len - data_off)
    {
        ok = EMBED_FALSE; // data out of bounds - fail closed
        return ok;
    }
    out->data = msg + data_off;
    out->data_len = data_len;
    return EMBED_TRUE;
}

embed_word protocore_smb2_build_write(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                      embed_u64 session_id, embed_u32 tree_id, const embed_u8 *file_id,
                                      const embed_u8 *data, embed_word data_len, embed_u64 offset)
{
    const embed_word body = 48; // fixed WRITE request body (§2.2.21)
    const embed_word total = PROTOCORE_SMB2_HEADER_SIZE + body + data_len;
    if (!buf || !file_id || !data || data_len == 0 || cap < PROTOCORE_SMB2_HEADER_SIZE + body ||
        data_len > cap - PROTOCORE_SMB2_HEADER_SIZE - body)
    {
        return 0;
    }
    // The check above refuses a EMBED_NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_WRITE, 1, message_id, tree_id, session_id);

    embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 49, .width = MMGR_ENDIAN_16); // StructureSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 2, .val = (embed_u16)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // DataOffset (from the header start) = 112
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = (embed_u32)data_len,
               .width = MMGR_ENDIAN_32);                                                              // Length
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 8, .val = offset, .width = MMGR_ENDIAN_64); // Offset
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 16, .src = file_id, .bytes = 16);                    // FileId
    // bytes 32 Channel, 36 RemainingBytes, 40/42 WriteChannelInfoOffset/Length and 44 Flags stay zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = data, .bytes = data_len); // the data to write
    return total;
}

embed_bool protocore_smb2_parse_write_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                               Smb2WriteResp *out)
{
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(work, msg, len, &h);
    if (!smb2_ok || h.command != SMB2_WRITE)
    {
        return EMBED_FALSE;
    }
    if (len < PROTOCORE_SMB2_HEADER_SIZE + 16) // fixed 16-byte body
    {
        return EMBED_FALSE;
    }
    const embed_u8 *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        17) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->count = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4,
                                       .width = MMGR_ENDIAN_32); // Count (bytes written)
    return EMBED_TRUE;
}

// --- Message signing (MS-SMB2 §3.1.4.1 / §3.1.5.1) -------------------------
// The SMB2 sync header places the Flags field at offset 16 (LE u32) and the 16-byte Signature at
// offset 48. The MAC covers the whole message with the Signature zeroed. SMB 2.x uses HMAC-SHA256 (the
// on-wire Signature is its first 16 octets); SMB 3.x uses AES-128-CMAC (its full 16-octet tag). The
// FLAGS_SIGNED / zero-Signature / MAC / write-back framing is identical - only the MAC differs.
#define PROTOCORE_SMB2_FLAGS_OFF 16
#define PROTOCORE_SMB2_SIGNATURE_OFF 48
#define PROTOCORE_SMB2_SIGNATURE_LEN 16

// A MAC over @p len octets at @p msg, in the working set at @p crypto_work. The Signature is the first 16 octets at the
// address that it returns.
typedef const embed_u8 *(*Smb2MacFn)(embed_u8 *crypto_work, const embed_u8 key[16], const embed_u8 *msg,
                                     embed_word len);

static const embed_u8 *mac_hmac_sha256(embed_u8 *crypto_work, const embed_u8 key[16], const embed_u8 *msg,
                                       embed_word len)
{
    sha256.hmac_begin(crypto_work, key, 16u);
    sha256.take(crypto_work, msg, len);
    return sha256.hmac_finish(crypto_work);
}

static const embed_u8 *mac_aes_cmac(embed_u8 *crypto_work, const embed_u8 key[16], const embed_u8 *msg, embed_word len)
{
    aes_cmac.begin(crypto_work, key);
    aes_cmac.take(crypto_work, msg, len);
    return aes_cmac.finish(crypto_work);
}

static void smb2_sign_framed(embed_u8 *crypto_work, const embed_u8 key[16], embed_u8 *msg, embed_word msg_len,
                             Smb2MacFn mac)
{
    if (!key || !msg || msg_len < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return;
    }
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = msg + PROTOCORE_SMB2_FLAGS_OFF,
               .val = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + PROTOCORE_SMB2_FLAGS_OFF,
                                            .width = MMGR_ENDIAN_32) |
                      SMB2_FLAGS_SIGNED,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .val = 0,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN); // zero the Signature before the MAC
    const embed_u8 *const tag = mac(crypto_work, key, msg, msg_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .at = tag,
               .size = (embed_word)PROTOCORE_SMB2_SIGNATURE_LEN);
}

static embed_bool smb2_verify_framed(embed_u8 *crypto_work, const embed_u8 key[16], embed_u8 *msg, embed_word msg_len,
                                     Smb2MacFn mac)
{
    if (!key || !msg || msg_len < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return EMBED_FALSE;
    }
    embed_u8 received[PROTOCORE_SMB2_SIGNATURE_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = received, .src = msg + PROTOCORE_SMB2_SIGNATURE_OFF,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .val = 0,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN);
    const embed_u8 *const tag = mac(crypto_work, key, msg, msg_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .src = received,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN); // put the received signature back in the message
    return span.eq(tag, received, PROTOCORE_SMB2_SIGNATURE_LEN);
}

void protocore_smb2_sign(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                         embed_word msg_len)
{
    (void)work;

    smb2_sign_framed(crypto_work, key, msg, msg_len, mac_hmac_sha256);
}

embed_bool protocore_smb2_verify(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                                 embed_word msg_len)
{
    (void)work;

    return smb2_verify_framed(crypto_work, key, msg, msg_len, mac_hmac_sha256);
}

void protocore_smb2_sign_cmac(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                              embed_word msg_len)
{
    (void)work;

    smb2_sign_framed(crypto_work, key, msg, msg_len, mac_aes_cmac);
}

embed_bool protocore_smb2_verify_cmac(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                                      embed_word msg_len)
{
    (void)work;

    return smb2_verify_framed(crypto_work, key, msg, msg_len, mac_aes_cmac);
}

// The SP 800-108 KDF of MS-SMB2 sec 3.1.4.2 over the @p n bytes of @p fixed, in a borrow of the secure pool. A full
// pool or a KDF that fails gives FALSE, and the caller uses no key.
static embed_bool smb3_kdf(const embed_u8 *session_key, const embed_u8 *fixed, embed_word n, embed_u8 *out_key,
                           embed_word key_len)
{
    embed_u8 *const w = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_KDF_COUNTER_WORK_BYTES,
                                                                                  protocore_secure_owner());
    if (w == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool derived = kdf_counter.derive(w, session_key, 16u, fixed, n, out_key, key_len);
    protocore_secure_guard()->buf_release(w, protocore_secure_owner());
    return derived;
}

embed_bool protocore_smb2_derive_signing_key(const embed_u8 *work, const embed_u8 *session_key, embed_u16 dialect,
                                             const embed_u8 *preauth, embed_u8 *out_key)
{
    (void)work;

    if (!session_key || !out_key)
    {
        return EMBED_FALSE;
    }

    // Assemble the SP800-108 fixed input: `Label || 0x00 || Context || [L]`. The KDF puts the 32-bit counter
    // first. The Label of MS-SMB2 sec 3.1.4.2 ends in its own NUL, and EMBED_SIZEOF counts that NUL. The 0x00 after it
    // is the separator of SP800-108. Thus two NULs follow the label text, as Windows, Samba and impacket send it.
    embed_u8 fixed[96];
    embed_word n = 0;
    if (dialect == (embed_u16)SMB2_DIALECT_0311)
    {
        if (!preauth)
        {
            return EMBED_FALSE;
        }
        static const char label[] = "SMBSigningKey"; // EMBED_SIZEOF == 14 ("SMBSigningKey\0")
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = label, .bytes = EMBED_SIZEOF(label));
        n += EMBED_SIZEOF(label);
        fixed[n++] = 0x00; // Label||0x00 separator
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = preauth,
                   .bytes = 64); // Context = the 64-byte preauth-integrity hash
        n += 64;
    }
    else
    {
        static const char label[] = "SMB2AESCMAC"; // EMBED_SIZEOF == 12 ("SMB2AESCMAC\0")
        static const char context[] = "SmbSign";   // EMBED_SIZEOF == 8  ("SmbSign\0")
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = label, .bytes = EMBED_SIZEOF(label));
        n += EMBED_SIZEOF(label);
        fixed[n++] = 0x00; // separator
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = context, .bytes = EMBED_SIZEOF(context));
        n += EMBED_SIZEOF(context);
    }
    // [L] = the derived-key length in bits (128), 32-bit big-endian.
    fixed[n++] = 0x00;
    fixed[n++] = 0x00;
    fixed[n++] = 0x00;
    fixed[n++] = 0x80;
    return smb3_kdf(session_key, fixed, n, out_key, 16);
}

// One SMB 3.x cipher key (MS-SMB2 §3.1.4.2), same SP800-108 construction as the signing key. @p c2s picks the
// client->server (encrypt) label/context vs server->client (decrypt). 3.1.1 keys the context on the preauth
// hash; 3.0/3.0.2 use the fixed "ServerIn "/"ServerOut" contexts (label "SMB2AESCCM" even when the cipher is
// GCM, per the spec).
static embed_bool smb3_derive_cipher_key(const embed_u8 session_key[16], embed_u16 dialect, const embed_u8 *preauth,
                                         embed_bool c2s, embed_word key_len, embed_u8 *out_key)
{
    embed_u8 fixed[96];
    embed_word n = 0;
    if (dialect == (embed_u16)SMB2_DIALECT_0311)
    {
        if (!preauth)
        {
            return EMBED_FALSE;
        }
        static const char c2s_label[] = "SMBC2SCipherKey"; // EMBED_SIZEOF == 16 (15 chars + NUL)
        static const char s2c_label[] = "SMBS2CCipherKey";
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = c2s ? c2s_label : s2c_label,
                   .bytes = EMBED_SIZEOF(c2s_label));
        n += EMBED_SIZEOF(c2s_label);
        fixed[n++] = 0x00; // Label||0x00 separator
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = preauth,
                   .bytes = 64); // Context = the 64-byte preauth-integrity hash
        n += 64;
    }
    else
    {
        static const char label[] = "SMB2AESCCM";  // EMBED_SIZEOF == 11
        static const char ctx_in[] = "ServerIn ";  // EMBED_SIZEOF == 10, with the space at the end (MS-SMB2 §3.1.4.2)
        static const char ctx_out[] = "ServerOut"; // EMBED_SIZEOF == 10
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = label, .bytes = EMBED_SIZEOF(label));
        n += EMBED_SIZEOF(label);
        fixed[n++] = 0x00;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = c2s ? ctx_in : ctx_out,
                   .bytes = EMBED_SIZEOF(ctx_in));
        n += EMBED_SIZEOF(ctx_in);
    }
    const embed_u32 l_bits = (embed_u32)(key_len * 8); // [L] = key length in bits, 32-bit big-endian
    fixed[n++] = (embed_u8)((l_bits >> 24) & 0xff);
    fixed[n++] = (embed_u8)((l_bits >> 16) & 0xff);
    fixed[n++] = (embed_u8)((l_bits >> 8) & 0xff);
    fixed[n++] = (embed_u8)(l_bits & 0xff);
    return smb3_kdf(session_key, fixed, n, out_key, key_len);
}

embed_bool protocore_smb2_derive_encryption_keys(const embed_u8 *work, const embed_u8 *session_key, embed_u16 dialect,
                                                 const embed_u8 *preauth, embed_word key_len, embed_u8 *out_c2s,
                                                 embed_u8 *out_s2c)
{
    (void)work;

    if (!session_key || !out_c2s || !out_s2c || (key_len != 16 && key_len != 32))
    {
        return EMBED_FALSE;
    }
    // The two keys take the same inputs and the same borrow. Thus they fail together, and the call derives both.
    const embed_bool c2s = smb3_derive_cipher_key(session_key, dialect, preauth, EMBED_TRUE, key_len, out_c2s);
    const embed_bool s2c = smb3_derive_cipher_key(session_key, dialect, preauth, EMBED_FALSE, key_len, out_s2c);
    return (embed_bool)(c2s && s2c);
}

// The working set of the larger of the two AEADs of SMB 3.x.
#define SMB3_AEAD_WORK                                                                                                 \
    ((IDEMIP_AES_GCM_WORK_BYTES > IDEMIP_AES_CCM_WORK_BYTES) ? IDEMIP_AES_GCM_WORK_BYTES : IDEMIP_AES_CCM_WORK_BYTES)

EMBED_STATIC_ASSERT(PROTOCORE_SECURE_WORK_SMB >= SMB3_AEAD_WORK + IDEMIP_KDF_COUNTER_WORK_BYTES,
                    "PROTOCORE_SECURE_WORK_SMB must cover the AEAD and the key derivation of SMB 3.x: raise it in "
                    "protocore_config.h");

// The AEAD of @p cipher. The length table has a key for these four ciphers only.
static const AeadNs *smb3_aead(embed_u16 cipher)
{
    const embed_bool gcm = (embed_bool)(cipher == SMB2_ENCRYPTION_AES128_GCM || cipher == SMB2_ENCRYPTION_AES256_GCM);
    return gcm ? &aes_gcm : &aes_ccm;
}

// Seal @p record, or open it when @p sealed_tag is not EMBED_NULL. The seal writes its tag at @p tag_out. The working
// set comes from the secure pool for this one call. A full pool, a record that the AEAD does not take or a wrong tag
// gives FALSE.
static embed_bool smb3_run(embed_u16 cipher, const embed_u8 *key, const AeadRecord *record, const embed_u8 *sealed_tag,
                           embed_u8 *tag_out)
{
    const AeadNs *const aead = smb3_aead(cipher);
    embed_u8 *const cell =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(SMB3_AEAD_WORK, protocore_secure_owner());
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    // The key length of the table is one that the AEAD takes. Thus the key setup has no refusal.
    (void)aead->key(cell, key, protocore_smb2_cipher_key_len(cipher));
    const embed_bool done =
        (sealed_tag != EMBED_NULL) ? aead->open(cell, record, sealed_tag) : aead->seal(cell, record, tag_out);
    mmgr_buf_zero(cell, SMB3_AEAD_WORK);
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    return done;
}

embed_word protocore_smb2_encrypt(const embed_u8 *work, embed_u16 cipher, const embed_u8 *key, const embed_u8 *nonce,
                                  embed_u64 session_id, const embed_u8 *msg, embed_word msg_len, embed_u8 *out,
                                  embed_word out_cap)
{
    (void)work;

    const embed_word key_len = protocore_smb2_cipher_key_len(cipher);
    const embed_word nonce_len = protocore_smb2_cipher_nonce_len(cipher);
    // The two length tables name the same ciphers. Thus a cipher with a key length has a nonce length.
    if (!key || !nonce || !msg || !out || key_len == 0 || out_cap < PROTOCORE_SMB2_TRANSFORM_HDR_LEN + msg_len)
    {
        return 0;
    }

    // TRANSFORM_HEADER (MS-SMB2 §2.2.41). The seal writes the AEAD tag into the Signature after the rest. The
    // Signature and the ProtocolId are outside the AAD. The AAD runs from the Nonce field to the end (offsets 20..51).
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = PROTOCORE_SMB2_TRANSFORM_HDR_LEN);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 0, .val = PROTOCORE_SMB2_TRANSFORM_PROTOCOL_ID,
               .width = MMGR_ENDIAN_32); // ProtocolId 0xFD 'S' 'M' 'B'
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 20, .src = nonce,
               .bytes = PROTOCORE_SMB2_NONCE_FIELD_LEN); // Nonce field (16 bytes; AEAD uses the leading bytes)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 36, .val = (embed_u32)msg_len,
               .width = MMGR_ENDIAN_32); // OriginalMessageSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 40, .val = 0, .width = MMGR_ENDIAN_16); // Reserved
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 42, .val = 0x0001,
               .width = MMGR_ENDIAN_16); // Flags = Encrypted (3.1.1)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 44, .val = session_id,
               .width = MMGR_ENDIAN_64); // SessionId

    // The 32 octets from the Nonce field to the SessionId are the associated data. The tag is the Signature.
    const AeadRecord record = {.nonce = out + 20,
                               .nonce_len = nonce_len,
                               .aad = out + 20,
                               .aad_len = 32u,
                               .in = msg,
                               .len = msg_len,
                               .out = out + PROTOCORE_SMB2_TRANSFORM_HDR_LEN};
    if (!smb3_run(cipher, key, &record, EMBED_NULL, out + 4))
    {
        // A failed seal leaves no part of the message in the buffer
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = PROTOCORE_SMB2_TRANSFORM_HDR_LEN + msg_len);
        return 0;
    }
    return PROTOCORE_SMB2_TRANSFORM_HDR_LEN + msg_len;
}

embed_word protocore_smb2_decrypt(const embed_u8 *work, embed_u16 cipher, const embed_u8 *key, const embed_u8 *in,
                                  embed_word in_len, embed_u8 *out, embed_word out_cap)
{
    (void)work;

    const embed_word key_len = protocore_smb2_cipher_key_len(cipher);
    const embed_word nonce_len = protocore_smb2_cipher_nonce_len(cipher);
    // The two length tables name the same ciphers. Thus a cipher with a key length has a nonce length.
    if (!key || !in || !out || key_len == 0 || in_len < PROTOCORE_SMB2_TRANSFORM_HDR_LEN)
    {
        return 0;
    }
    if ((embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in + 0, .width = MMGR_ENDIAN_32) !=
        PROTOCORE_SMB2_TRANSFORM_PROTOCOL_ID)
    {
        return 0;
    }
    embed_word ct_len = in_len - PROTOCORE_SMB2_TRANSFORM_HDR_LEN;
    if ((embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in + 36, .width = MMGR_ENDIAN_32) !=
            (embed_u32)ct_len ||
        out_cap < ct_len) // OriginalMessageSize must match
    {
        return 0;
    }

    // The associated data is header[20..51], and the AEAD nonce is its first octets. The tag is the Signature.
    const AeadRecord record = {.nonce = in + 20,
                               .nonce_len = nonce_len,
                               .aad = in + 20,
                               .aad_len = 32u,
                               .in = in + PROTOCORE_SMB2_TRANSFORM_HDR_LEN,
                               .len = ct_len,
                               .out = out};
    return smb3_run(cipher, key, &record, in + 4, EMBED_NULL) ? ct_len : 0;
}

#endif // PROTOCORE_ENABLE_SMB
