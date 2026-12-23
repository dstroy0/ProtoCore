// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file smb2.c
 * @brief SMB2 client wire codec implementation (see smb2.h). All fields little-endian.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/smb2/smb2.h"

#include "crypto/aead/aes128gcm/aes128gcm.h" // Aes128Gcm: the AES-128-GCM of SMB 3.x.
#include "crypto/aead/aesccm/aesccm.h"       // AesCcm: the AES-128-CCM and AES-256-CCM of SMB 3.x.
#include "crypto/aead/aesgcm/aesgcm.h"       // AesGcm: the AES-256-GCM of SMB 3.x.
#include "crypto/hash/sha512/sha512.h"       // Sha512: the preauth-integrity chain of SMB 3.1.1.

#include "crypto/kdf/kdf/kdf.h"                 // Kdf: the key derivation of SMB 3.x.
#include "crypto/mac/aes_cmac/aes_cmac.h"       // AesCmac: the message signing of SMB 3.x.
#include "crypto/mac/hmac_sha256/hmac_sha256.h" // HmacSha256: the message signing of SMB 2.x.
#include "endian/endian.h"
#include "server/core/worker/worker.h" // The secure pool of the KDF and of each AEAD context.

static const uint8_t SMB2_PROTOCOL_ID[4] = {0xFE, 'S', 'M', 'B'};

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

size_t protocore_smb2_transport_frame(const uint8_t *work, uint8_t *out, size_t cap, const uint8_t *msg, size_t msg_len)
{
    (void)work;

    if (!out || !msg || msg_len > 0x00FFFFFF || 4 + msg_len > cap)
    {
        return 0;
    }
    out[0] = 0x00; // Direct TCP: first byte MUST be zero
    out[1] = (uint8_t)(msg_len >> 16);
    out[2] = (uint8_t)(msg_len >> 8);
    out[3] = (uint8_t)(msg_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = msg, .bytes = msg_len);
    return 4 + msg_len;
}

uint32_t protocore_smb2_transport_len(const uint8_t *work, const uint8_t *buf, size_t len)
{
    (void)work;

    if (!buf || len < 4 || buf[0] != 0x00)
    {
        return 0;
    }
    return ((uint32_t)buf[1] << 16) | ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
}

size_t protocore_smb2_build_header(const uint8_t *work, uint8_t *buf, size_t cap, Smb2Command command,
                                   uint16_t credit_request, uint64_t message_id, uint32_t tree_id, uint64_t session_id)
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
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + 12, .val = (uint16_t)command,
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

embed_bool protocore_smb2_parse_header(const uint8_t *work, const uint8_t *buf, size_t len, Smb2Header *out)
{
    (void)work;

    if (!buf || !out || len < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return EMBED_FALSE;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = buf, .other = SMB2_PROTOCOL_ID, .bytes = 4) != 0 ||
        (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_16) != 64)
    {
        return EMBED_FALSE;
    }
    out->status = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_32);
    out->command =
        (Smb2Command)(uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 12, .width = MMGR_ENDIAN_16);
    out->credit_response =
        (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 14, .width = MMGR_ENDIAN_16);
    out->flags = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 16, .width = MMGR_ENDIAN_32);
    out->message_id = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 24, .width = MMGR_ENDIAN_64);
    out->tree_id = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 36, .width = MMGR_ENDIAN_32);
    out->session_id = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 40, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

size_t protocore_smb2_build_negotiate(const uint8_t *work, uint8_t *buf, size_t cap, const uint8_t *client_guid,
                                      uint16_t security_mode)
{
    static const Smb2Dialect dialects[] = {SMB2_DIALECT_0202, SMB2_DIALECT_0210, SMB2_DIALECT_0300, SMB2_DIALECT_0302};
    const uint16_t ndialects = (uint16_t)(sizeof(dialects) / sizeof(dialects[0]));
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + 36 + (size_t)ndialects * 2; // header + fixed body + dialects
    if (!buf || !client_guid || cap < total)
    {
        return 0;
    }

    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_NEGOTIATE, 1, 0, 0, 0);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE; // NEGOTIATE request body
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = 36);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 36, .width = MMGR_ENDIAN_16); // StructureSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 2, .val = ndialects, .width = MMGR_ENDIAN_16); // DialectCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = security_mode,
               .width = MMGR_ENDIAN_16); // SecurityMode
    // byte 6 Reserved and byte 8 Capabilities stay zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 12, .src = client_guid, .bytes = 16); // ClientGuid
    // byte 28 ClientStartTime stays zero; only 3.1.1 reinterprets these 8 bytes as negotiate-context fields
    for (uint16_t i = 0; i < ndialects; i++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 36 + i * 2, .val = (uint16_t)dialects[i],
                   .width = MMGR_ENDIAN_16);
    }
    return total;
}

embed_bool protocore_smb2_parse_negotiate_response(const uint8_t *work, const uint8_t *msg, size_t len,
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        65) // StructureSize
    {
        return EMBED_FALSE;
    }

    out->security_mode = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 2, .width = MMGR_ENDIAN_16);
    out->dialect = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->server_guid, .src = b + 8, .bytes = 16);
    out->capabilities = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 24, .width = MMGR_ENDIAN_32);
    out->max_transact = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 28, .width = MMGR_ENDIAN_32);
    out->max_read = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 32, .width = MMGR_ENDIAN_32);
    out->max_write = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 36, .width = MMGR_ENDIAN_32);

    uint16_t sec_off =
        (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 56,
                             .width = MMGR_ENDIAN_16); // SecurityBufferOffset - from the start of the SMB2 header (msg)
    uint16_t sec_len = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 58,
                                            .width = MMGR_ENDIAN_16); // SecurityBufferLength
    if (sec_len == 0)
    {
        out->sec_buf = NULL;
        out->sec_buf_len = 0;
        return EMBED_TRUE;
    }
    if ((size_t)sec_off + sec_len > len || sec_off < PROTOCORE_SMB2_HEADER_SIZE)
    {
        ok = EMBED_FALSE; // security buffer out of bounds - fail closed
        return ok;
    }
    out->sec_buf = msg + sec_off;
    out->sec_buf_len = sec_len;
    return EMBED_TRUE;
}

size_t protocore_smb2_build_negotiate_311(const uint8_t *work, uint8_t *buf, size_t cap, const uint8_t *client_guid,
                                          uint16_t security_mode, const uint8_t *salt, size_t salt_len,
                                          const uint16_t *ciphers, size_t cipher_count)
{
    static const Smb2Dialect dialects[] = {SMB2_DIALECT_0202, SMB2_DIALECT_0210, SMB2_DIALECT_0300, SMB2_DIALECT_0302,
                                           SMB2_DIALECT_0311};
    const uint16_t ndialects = (uint16_t)(sizeof(dialects) / sizeof(dialects[0]));
    if (!buf || !client_guid || !salt || salt_len == 0 || salt_len > 0xFFFF ||
        cipher_count > PROTOCORE_SMB2_MAX_OFFER_CIPHERS || (cipher_count > 0 && !ciphers))
    {
        return 0;
    }

    // header(64) + fixed body(36) + dialects(2*n), padded to 8, then the negotiate-context list. Each
    // context is ContextType(2) + DataLength(2) + Reserved(4) + Data, 8-byte aligned (MS-SMB2 §2.2.3.1).
    const embed_bool offer_enc = cipher_count > 0;
    const size_t body_end = PROTOCORE_SMB2_HEADER_SIZE + 36 + (size_t)ndialects * 2;
    const size_t ctx_start = (body_end + 7) & ~(size_t)7; // NegotiateContextOffset (from msg start)
    const size_t preauth_data = 6 + salt_len;             // HashAlgorithmCount + SaltLength + 1 hash + Salt
    const size_t preauth_ctx = 8 + preauth_data;          // context header + data
    const size_t after_preauth = ctx_start + preauth_ctx;
    const size_t preauth_pad = ((after_preauth + 7) & ~(size_t)7) - after_preauth; // align the next context
    const size_t sign_ctx = 8 + 4; // header + SigningAlgorithmCount + 1 algorithm
    const size_t after_sign = ctx_start + preauth_ctx + preauth_pad + sign_ctx;
    // Pad after signing only when an encryption context follows (it must be 8-byte aligned).
    const size_t sign_pad = offer_enc ? (((after_sign + 7) & ~(size_t)7) - after_sign) : 0;
    const size_t enc_ctx = offer_enc ? (8 + 2 + 2 * cipher_count) : 0; // header + CipherCount + Ciphers[]
    const uint16_t ctx_count = offer_enc ? 3 : 2;
    const size_t total = ctx_start + preauth_ctx + preauth_pad + sign_ctx + sign_pad + enc_ctx;
    if (cap < total)
    {
        return 0;
    }

    // The checks above refuse a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_NEGOTIATE, 1, 0, 0, 0);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0,
               .bytes = ctx_start - PROTOCORE_SMB2_HEADER_SIZE); // fixed body + dialects + alignment pad
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 36, .width = MMGR_ENDIAN_16); // StructureSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 2, .val = ndialects, .width = MMGR_ENDIAN_16); // DialectCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = security_mode,
               .width = MMGR_ENDIAN_16); // SecurityMode
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 8, .val = SMB2_GLOBAL_CAP_ENCRYPTION,
               .width = MMGR_ENDIAN_32); // Capabilities: advertise encryption support
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 12, .src = client_guid, .bytes = 16); // ClientGuid
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 28, .val = (uint32_t)ctx_start,
               .width = MMGR_ENDIAN_32); // NegotiateContextOffset (overlays ClientStartTime)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 32, .val = ctx_count,
               .width = MMGR_ENDIAN_16); // NegotiateContextCount (preauth + signing [+ encryption])
    for (uint16_t i = 0; i < ndialects; i++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 36 + i * 2, .val = (uint16_t)dialects[i],
                   .width = MMGR_ENDIAN_16);
    }

    // Context 1 - PREAUTH_INTEGRITY_CAPABILITIES, which a client that offers 0x0311 must send (§2.2.3.1.1).
    uint8_t *c = buf + ctx_start;
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 0, .val = SMB2_PREAUTH_INTEGRITY_CAPABILITIES,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 2, .val = (uint16_t)preauth_data, .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 4, .val = 0, .width = MMGR_ENDIAN_32); // Reserved
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 8, .val = 1, .width = MMGR_ENDIAN_16); // HashAlgorithmCount
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 10, .val = (uint16_t)salt_len,
               .width = MMGR_ENDIAN_16); // SaltLength
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c + 12, .val = SMB2_PREAUTH_INTEGRITY_SHA512,
               .width = MMGR_ENDIAN_16);                                              // HashAlgorithms[0]
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c + 14, .src = salt, .bytes = salt_len); // Salt

    // Context 2 - SIGNING_CAPABILITIES, which names AES-CMAC. This client signs 3.x with it. SMB 3.x requires
    // each peer to implement it, and Windows uses it by default. A 3.1.1 server that accepts it
    // signs with AES-128-CMAC over the KDF-derived key; 3.0 / 3.0.2 use AES-CMAC unconditionally.
    uint8_t *c2 = c + preauth_ctx + preauth_pad;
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
        uint8_t *c3 = c2 + sign_ctx + sign_pad;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = c2 + sign_ctx, .val = 0, .bytes = sign_pad);
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 0, .val = SMB2_ENCRYPTION_CAPABILITIES,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 2, .val = (uint16_t)(2 + 2 * cipher_count),
                   .width = MMGR_ENDIAN_16); // DataLength = CipherCount(2) + Ciphers[]
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 4, .val = 0, .width = MMGR_ENDIAN_32); // Reserved
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 8, .val = (uint16_t)cipher_count,
                   .width = MMGR_ENDIAN_16); // CipherCount
        for (size_t i = 0; i < cipher_count; i++)
        {
            EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = c3 + 10 + i * 2, .val = ciphers[i],
                       .width = MMGR_ENDIAN_16); // Ciphers[i]
        }
    }
    return total;
}

embed_bool protocore_smb2_parse_negotiate_contexts(const uint8_t *work, const uint8_t *msg, size_t len,
                                                   Smb2NegotiateContexts *out)
{
    embed_bool ok = EMBED_FALSE;
    if (!msg || !out)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = sizeof(*out));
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        65) // StructureSize
    {
        return EMBED_FALSE;
    }
    uint16_t count = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 6,
                                          .width = MMGR_ENDIAN_16); // NegotiateContextCount (reserved for < 3.1.1)
    uint32_t off = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 60,
                                        .width = MMGR_ENDIAN_32); // NegotiateContextOffset (from the SMB2 header start)
    if (count == 0 || off < PROTOCORE_SMB2_HEADER_SIZE)
    {
        ok = EMBED_FALSE; // not a 3.1.1 response with a context list
        return ok;
    }

    size_t p = off;
    for (uint16_t i = 0; i < count; i++)
    {
        p = (p + 7) & ~(size_t)7; // every context is 8-byte aligned
        if (p + 8 > len)
        {
            return EMBED_FALSE;
        }
        uint16_t ctype = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + p, .width = MMGR_ENDIAN_16);
        uint16_t dlen = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + p + 2,
                                             .width = MMGR_ENDIAN_16); // Reserved (4) follows at p+4
        size_t data = p + 8;
        if (data + dlen > len)
        {
            return EMBED_FALSE;
        }
        const uint8_t *d = msg + data;
        if (ctype == SMB2_PREAUTH_INTEGRITY_CAPABILITIES && dlen >= 6)
        {
            uint16_t hcount = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 0,
                                                   .width = MMGR_ENDIAN_16); // HashAlgorithmCount
            uint16_t slen = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 2,
                                                 .width = MMGR_ENDIAN_16); // SaltLength
            if (hcount >= 1 && (size_t)dlen >= 4 + (size_t)hcount * 2 + slen)
            {
                out->have_preauth = EMBED_TRUE;
                out->hash_algorithm = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 4,
                                                           .width = MMGR_ENDIAN_16); // HashAlgorithms[0]
                out->salt_len = slen;
                out->salt = slen ? d + 4 + (size_t)hcount * 2 : NULL;
            }
        }
        else if (ctype == SMB2_SIGNING_CAPABILITIES && dlen >= 4)
        {
            uint16_t scount = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 0,
                                                   .width = MMGR_ENDIAN_16); // SigningAlgorithmCount
            if (scount >= 1 && (size_t)dlen >= 2 + (size_t)scount * 2)
            {
                out->have_signing = EMBED_TRUE;
                out->signing_algorithm = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 2,
                                                              .width = MMGR_ENDIAN_16); // SigningAlgorithms[0]
            }
        }
        else if (ctype == SMB2_ENCRYPTION_CAPABILITIES && dlen >= 4)
        {
            uint16_t ccount = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 0,
                                                   .width = MMGR_ENDIAN_16); // CipherCount
            if (ccount >= 1 && (size_t)dlen >= 2 + (size_t)ccount * 2)
            {
                out->have_encryption = EMBED_TRUE;
                out->cipher = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d + 2,
                                                   .width = MMGR_ENDIAN_16); // Ciphers[0]
            }
        }
        p = data + dlen;
    }
    return EMBED_TRUE;
}

void protocore_smb2_preauth_init(const uint8_t *work, SmbPreauth *p)
{
    (void)work;

    if (p)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = p->hash, .val = 0,
                   .bytes = sizeof(p->hash)); // the preauth hash starts as 64 zero bytes (MS-SMB2 §3.1.5.2)
    }
}

void protocore_smb2_preauth_update(const uint8_t *work, uint8_t *crypto_work, SmbPreauth *p, const uint8_t *msg,
                                   size_t len)
{
    (void)work;

    if (!p || (!msg && len))
    {
        return;
    }
    // hash = SHA-512(previous hash || message); chain the current value with the next handshake message.
    // Snapshot the previous hash so the digest input never aliases its output buffer.
    uint8_t prev[PROTOCORE_SMB2_PREAUTH_HASH_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = prev, .src = p->hash, .bytes = sizeof(prev));
    Sha512.init(crypto_work);
    Sha512.update(crypto_work, prev, sizeof(prev));
    Sha512.update(crypto_work, msg, len);
    Sha512.final(crypto_work, p->hash);
}

size_t protocore_smb2_build_session_setup(const uint8_t *work, uint8_t *buf, size_t cap, uint64_t message_id,
                                          uint64_t session_id, uint8_t security_mode, const uint8_t *sec_buf,
                                          size_t sec_len)
{
    const size_t body = 24; // fixed SESSION_SETUP request body (§2.2.5)
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + body + sec_len;
    if (!buf || !sec_buf || sec_len == 0 || sec_len > 0xFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_SESSION_SETUP, 1, message_id, 0, session_id);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 25,
               .width = MMGR_ENDIAN_16); // StructureSize (fixed 24 + 1 for the variable buffer)
    b[2] = 0;                            // Flags (SMB2_SESSION_FLAG_BINDING only for 3.x channel binding)
    b[3] = security_mode;                // SecurityMode (one byte here)
    // byte 4 Capabilities and byte 8 Channel stay zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 12, .val = (uint16_t)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // SecurityBufferOffset (from the header start)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 14, .val = (uint16_t)sec_len,
               .width = MMGR_ENDIAN_16); // SecurityBufferLength
    // byte 16 PreviousSessionId stays zero for a fresh session
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = sec_buf, .bytes = sec_len);
    return total;
}

embed_bool protocore_smb2_parse_session_setup_response(const uint8_t *work, const uint8_t *msg, size_t len,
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        9) // StructureSize
    {
        return EMBED_FALSE;
    }

    out->session_flags = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 2, .width = MMGR_ENDIAN_16);
    uint16_t sec_off =
        (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4,
                             .width = MMGR_ENDIAN_16); // SecurityBufferOffset - from the start of the SMB2 header (msg)
    uint16_t sec_len = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 6,
                                            .width = MMGR_ENDIAN_16); // SecurityBufferLength
    if (sec_len == 0)
    {
        out->sec_buf = NULL;
        out->sec_buf_len = 0;
        return EMBED_TRUE;
    }
    if ((size_t)sec_off + sec_len > len || sec_off < PROTOCORE_SMB2_HEADER_SIZE)
    {
        ok = EMBED_FALSE; // security buffer out of bounds - fail closed
        return ok;
    }
    out->sec_buf = msg + sec_off;
    out->sec_buf_len = sec_len;
    return EMBED_TRUE;
}

size_t protocore_smb2_build_tree_connect(const uint8_t *work, uint8_t *buf, size_t cap, uint64_t message_id,
                                         uint64_t session_id, const uint8_t *path_utf16, size_t path_len)
{
    const size_t body = 8; // fixed TREE_CONNECT request body (§2.2.9)
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + body + path_len;
    if (!buf || !path_utf16 || path_len == 0 || path_len > 0xFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_TREE_CONNECT, 1, message_id, 0, session_id);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 9, .width = MMGR_ENDIAN_16); // StructureSize
    // byte 2 Flags/Reserved stays zero
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = (uint16_t)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // PathOffset (from the header start) = 72
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 6, .val = (uint16_t)path_len,
               .width = MMGR_ENDIAN_16); // PathLength
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = path_utf16,
               .bytes = path_len); // the \\server\share path (UTF-16LE)
    return total;
}

embed_bool protocore_smb2_parse_tree_connect_response(const uint8_t *work, const uint8_t *msg, size_t len,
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        16) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->share_type = b[2];
    out->share_flags = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_32);
    out->capabilities = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 8, .width = MMGR_ENDIAN_32);
    out->maximal_access = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 12, .width = MMGR_ENDIAN_32);
    return EMBED_TRUE;
}

size_t protocore_smb2_build_create(const uint8_t *work, uint8_t *buf, size_t cap, uint64_t message_id,
                                   uint64_t session_id, uint32_t tree_id, uint32_t desired_access,
                                   uint32_t share_access, uint32_t create_disposition, uint32_t create_options,
                                   const uint8_t *name_utf16, size_t name_len)
{
    const size_t body = 56; // fixed CREATE request body (§2.2.13)
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + body + name_len;
    if (!buf || !name_utf16 || name_len == 0 || name_len > 0xFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_CREATE, 1, message_id, tree_id, session_id);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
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
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 44, .val = (uint16_t)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // NameOffset (from the header start) = 120
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 46, .val = (uint16_t)name_len,
               .width = MMGR_ENDIAN_16); // NameLength
    // bytes 48 CreateContextsOffset and 52 CreateContextsLength stay zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = name_utf16, .bytes = name_len);
    return total;
}

embed_bool protocore_smb2_parse_create_response(const uint8_t *work, const uint8_t *msg, size_t len,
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        89) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->create_action = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_32);
    out->end_of_file = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 48, .width = MMGR_ENDIAN_64);
    out->file_attributes = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 56, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->file_id, .src = b + 64,
               .bytes = 16); // FileId (persistent 8 + volatile 8)
    return EMBED_TRUE;
}

size_t protocore_smb2_build_close(const uint8_t *work, uint8_t *buf, size_t cap, uint64_t message_id,
                                  uint64_t session_id, uint32_t tree_id, const uint8_t *file_id)
{
    const size_t body = 24; // fixed CLOSE request body (§2.2.15), no variable buffer
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + body;
    if (!buf || !file_id || cap < total)
    {
        return 0;
    }
    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_CLOSE, 1, message_id, tree_id, session_id);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 24, .width = MMGR_ENDIAN_16); // StructureSize
    // byte 2 Flags stays zero (no POSTQUERY_ATTRIB); byte 4 Reserved stays zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 8, .src = file_id, .bytes = 16); // FileId
    return total;
}

embed_bool protocore_smb2_parse_close_response(const uint8_t *work, const uint8_t *msg, size_t len, Smb2CloseResp *out)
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        60) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->end_of_file = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 48, .width = MMGR_ENDIAN_64);
    out->file_attributes = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 56, .width = MMGR_ENDIAN_32);
    return EMBED_TRUE;
}

size_t protocore_smb2_build_read(const uint8_t *work, uint8_t *buf, size_t cap, uint64_t message_id,
                                 uint64_t session_id, uint32_t tree_id, const uint8_t *file_id, uint32_t length,
                                 uint64_t offset)
{
    const size_t body = 48;                                     // fixed READ request body (§2.2.19)
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + body + 1; // + a 1-byte buffer (StructureSize 49 convention)
    if (!buf || !file_id || cap < total)
    {
        return 0;
    }
    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_READ, 1, message_id, tree_id, session_id);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body + 1);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 49, .width = MMGR_ENDIAN_16); // StructureSize
    b[2] = (uint8_t)(PROTOCORE_SMB2_HEADER_SIZE +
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

embed_bool protocore_smb2_parse_read_response(const uint8_t *work, const uint8_t *msg, size_t len, Smb2ReadResp *out)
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        17) // StructureSize
    {
        return EMBED_FALSE;
    }

    uint8_t data_off = b[2]; // DataOffset - from the start of the SMB2 header (msg)
    uint32_t data_len =
        (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4, .width = MMGR_ENDIAN_32); // DataLength
    if (data_len == 0)
    {
        out->data = NULL;
        out->data_len = 0;
        return EMBED_TRUE;
    }
    // The peer gives the length. A sum with it can wrap where size_t has 32 bits, and the difference cannot.
    if (data_off < PROTOCORE_SMB2_HEADER_SIZE || data_off > len || data_len > len - data_off)
    {
        ok = EMBED_FALSE; // data out of bounds - fail closed
        return ok;
    }
    out->data = msg + data_off;
    out->data_len = data_len;
    return EMBED_TRUE;
}

size_t protocore_smb2_build_write(const uint8_t *work, uint8_t *buf, size_t cap, uint64_t message_id,
                                  uint64_t session_id, uint32_t tree_id, const uint8_t *file_id, const uint8_t *data,
                                  size_t data_len, uint64_t offset)
{
    const size_t body = 48; // fixed WRITE request body (§2.2.21)
    const size_t total = PROTOCORE_SMB2_HEADER_SIZE + body + data_len;
    if (!buf || !file_id || !data || data_len == 0 || data_len > 0xFFFFFFFF || cap < total)
    {
        return 0;
    }
    // The check above refuses a NULL buffer and a buffer shorter than the message. Thus the header fits.
    (void)Smb2.build_header(work, buf, cap, SMB2_WRITE, 1, message_id, tree_id, session_id);

    uint8_t *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = b, .val = 0, .bytes = body);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 0, .val = 49, .width = MMGR_ENDIAN_16); // StructureSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 2, .val = (uint16_t)(PROTOCORE_SMB2_HEADER_SIZE + body),
               .width = MMGR_ENDIAN_16); // DataOffset (from the header start) = 112
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 4, .val = (uint32_t)data_len,
               .width = MMGR_ENDIAN_32);                                                              // Length
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b + 8, .val = offset, .width = MMGR_ENDIAN_64); // Offset
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + 16, .src = file_id, .bytes = 16);                    // FileId
    // bytes 32 Channel, 36 RemainingBytes, 40/42 WriteChannelInfoOffset/Length and 44 Flags stay zero
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b + body, .src = data, .bytes = data_len); // the data to write
    return total;
}

embed_bool protocore_smb2_parse_write_response(const uint8_t *work, const uint8_t *msg, size_t len, Smb2WriteResp *out)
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
    const uint8_t *b = msg + PROTOCORE_SMB2_HEADER_SIZE;
    if ((uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 0, .width = MMGR_ENDIAN_16) !=
        17) // StructureSize
    {
        return EMBED_FALSE;
    }
    out->count = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b + 4,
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

// A MAC that writes its first 16 octets into out16 (HMAC-SHA256 truncated, or AES-CMAC whole tag).
typedef void (*Smb2MacFn)(uint8_t *crypto_work, const uint8_t key[16], const uint8_t *msg, size_t len,
                          uint8_t out16[16]);

static void mac_hmac_sha256(uint8_t *crypto_work, const uint8_t key[16], const uint8_t *msg, size_t len,
                            uint8_t out16[16])
{
    uint8_t mac[32];
    HmacSha256.mac(crypto_work, key, 16, msg, len, mac);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out16, .src = mac, .bytes = 16); // Signature = first 16 octets of the HMAC
}

static void mac_aes_cmac(uint8_t *crypto_work, const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t out16[16])
{
    AesCmac.mac(crypto_work, key, msg, len, out16); // the whole 16-octet CMAC tag
}

static void smb2_sign_framed(uint8_t *crypto_work, const uint8_t key[16], uint8_t *msg, size_t msg_len, Smb2MacFn mac)
{
    if (!key || !msg || msg_len < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return;
    }
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = msg + PROTOCORE_SMB2_FLAGS_OFF,
               .val = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = msg + PROTOCORE_SMB2_FLAGS_OFF,
                                           .width = MMGR_ENDIAN_32) |
                      SMB2_FLAGS_SIGNED,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .val = 0,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN); // zero the Signature before the MAC
    uint8_t tag[PROTOCORE_SMB2_SIGNATURE_LEN];
    mac(crypto_work, key, msg, msg_len, tag);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .src = tag,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN);
}

static embed_bool smb2_verify_framed(uint8_t *crypto_work, const uint8_t key[16], uint8_t *msg, size_t msg_len,
                                     Smb2MacFn mac)
{
    if (!key || !msg || msg_len < PROTOCORE_SMB2_HEADER_SIZE)
    {
        return EMBED_FALSE;
    }
    uint8_t received[PROTOCORE_SMB2_SIGNATURE_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = received, .src = msg + PROTOCORE_SMB2_SIGNATURE_OFF,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .val = 0,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN);
    uint8_t tag[PROTOCORE_SMB2_SIGNATURE_LEN];
    mac(crypto_work, key, msg, msg_len, tag);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + PROTOCORE_SMB2_SIGNATURE_OFF, .src = received,
               .bytes = PROTOCORE_SMB2_SIGNATURE_LEN); // put the received signature back in the message
    uint8_t diff = 0;
    for (size_t i = 0; i < PROTOCORE_SMB2_SIGNATURE_LEN; i++)
    {
        diff |= (uint8_t)(tag[i] ^ received[i]); // constant-time compare (no early exit)
    }
    return diff == 0;
}

void protocore_smb2_sign(const uint8_t *work, uint8_t *crypto_work, const uint8_t *key, uint8_t *msg, size_t msg_len)
{
    (void)work;

    smb2_sign_framed(crypto_work, key, msg, msg_len, mac_hmac_sha256);
}

embed_bool protocore_smb2_verify(const uint8_t *work, uint8_t *crypto_work, const uint8_t *key, uint8_t *msg,
                                 size_t msg_len)
{
    (void)work;

    return smb2_verify_framed(crypto_work, key, msg, msg_len, mac_hmac_sha256);
}

void protocore_smb2_sign_cmac(const uint8_t *work, uint8_t *crypto_work, const uint8_t *key, uint8_t *msg,
                              size_t msg_len)
{
    (void)work;

    smb2_sign_framed(crypto_work, key, msg, msg_len, mac_aes_cmac);
}

embed_bool protocore_smb2_verify_cmac(const uint8_t *work, uint8_t *crypto_work, const uint8_t *key, uint8_t *msg,
                                      size_t msg_len)
{
    (void)work;

    return smb2_verify_framed(crypto_work, key, msg, msg_len, mac_aes_cmac);
}

// The SP 800-108 KDF of MS-SMB2 sec 3.1.4.2 over the @p n bytes of @p fixed, in a borrow of the secure pool. A full
// pool or a KDF that fails gives FALSE, and the caller uses no key.
static embed_bool smb3_kdf(const uint8_t *session_key, const uint8_t *fixed, size_t n, uint8_t *out_key, size_t key_len)
{
    uint8_t *const w =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_KDF_BORROW, protocore_secure_owner());
    if (w == NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool derived = Kdf.ctr_hmac_sha256(w, session_key, 16, fixed, n, out_key, key_len);
    protocore_secure_guard()->buf_release(w, protocore_secure_owner());
    return derived;
}

embed_bool protocore_smb2_derive_signing_key(const uint8_t *work, const uint8_t *session_key, uint16_t dialect,
                                             const uint8_t *preauth, uint8_t *out_key)
{
    (void)work;

    if (!session_key || !out_key)
    {
        return EMBED_FALSE;
    }

    // Assemble the SP800-108 fixed input: `Label || 0x00 || Context || [L]`. The KDF puts the 32-bit counter
    // first. The Label of MS-SMB2 sec 3.1.4.2 ends in its own NUL, and sizeof counts that NUL. The 0x00 after it is
    // the separator of SP800-108. Thus two NULs follow the label text, as Windows, Samba and impacket send it.
    uint8_t fixed[96];
    size_t n = 0;
    if (dialect == (uint16_t)SMB2_DIALECT_0311)
    {
        if (!preauth)
        {
            return EMBED_FALSE;
        }
        static const char label[] = "SMBSigningKey"; // sizeof == 14 ("SMBSigningKey\0")
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = label, .bytes = sizeof(label));
        n += sizeof(label);
        fixed[n++] = 0x00; // Label||0x00 separator
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = preauth,
                   .bytes = 64); // Context = the 64-byte preauth-integrity hash
        n += 64;
    }
    else
    {
        static const char label[] = "SMB2AESCMAC"; // sizeof == 12 ("SMB2AESCMAC\0")
        static const char context[] = "SmbSign";   // sizeof == 8  ("SmbSign\0")
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = label, .bytes = sizeof(label));
        n += sizeof(label);
        fixed[n++] = 0x00; // separator
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = context, .bytes = sizeof(context));
        n += sizeof(context);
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
static embed_bool smb3_derive_cipher_key(const uint8_t session_key[16], uint16_t dialect, const uint8_t *preauth,
                                         embed_bool c2s, size_t key_len, uint8_t *out_key)
{
    uint8_t fixed[96];
    size_t n = 0;
    if (dialect == (uint16_t)SMB2_DIALECT_0311)
    {
        if (!preauth)
        {
            return EMBED_FALSE;
        }
        static const char c2s_label[] = "SMBC2SCipherKey"; // sizeof == 16 (15 chars + NUL)
        static const char s2c_label[] = "SMBS2CCipherKey";
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = c2s ? c2s_label : s2c_label,
                   .bytes = sizeof(c2s_label));
        n += sizeof(c2s_label);
        fixed[n++] = 0x00; // Label||0x00 separator
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = preauth,
                   .bytes = 64); // Context = the 64-byte preauth-integrity hash
        n += 64;
    }
    else
    {
        static const char label[] = "SMB2AESCCM";  // sizeof == 11
        static const char ctx_in[] = "ServerIn ";  // sizeof == 10, with the space at the end (MS-SMB2 §3.1.4.2)
        static const char ctx_out[] = "ServerOut"; // sizeof == 10
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = label, .bytes = sizeof(label));
        n += sizeof(label);
        fixed[n++] = 0x00;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fixed + n, .src = c2s ? ctx_in : ctx_out, .bytes = sizeof(ctx_in));
        n += sizeof(ctx_in);
    }
    const uint32_t l_bits = (uint32_t)(key_len * 8); // [L] = key length in bits, 32-bit big-endian
    fixed[n++] = (uint8_t)((l_bits >> 24) & 0xff);
    fixed[n++] = (uint8_t)((l_bits >> 16) & 0xff);
    fixed[n++] = (uint8_t)((l_bits >> 8) & 0xff);
    fixed[n++] = (uint8_t)(l_bits & 0xff);
    return smb3_kdf(session_key, fixed, n, out_key, key_len);
}

embed_bool protocore_smb2_derive_encryption_keys(const uint8_t *work, const uint8_t *session_key, uint16_t dialect,
                                                 const uint8_t *preauth, size_t key_len, uint8_t *out_c2s,
                                                 uint8_t *out_s2c)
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

size_t protocore_smb2_encrypt(const uint8_t *work, uint16_t cipher, const uint8_t *key, const uint8_t *nonce,
                              uint64_t session_id, const uint8_t *msg, size_t msg_len, uint8_t *out, size_t out_cap)
{
    (void)work;

    const size_t key_len = protocore_smb2_cipher_key_len(cipher);
    const size_t nonce_len = protocore_smb2_cipher_nonce_len(cipher);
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
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 36, .val = (uint32_t)msg_len,
               .width = MMGR_ENDIAN_32); // OriginalMessageSize
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 40, .val = 0, .width = MMGR_ENDIAN_16); // Reserved
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 42, .val = 0x0001,
               .width = MMGR_ENDIAN_16); // Flags = Encrypted (3.1.1)
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + 44, .val = session_id,
               .width = MMGR_ENDIAN_64); // SessionId

    uint8_t *ct = out + PROTOCORE_SMB2_TRANSFORM_HDR_LEN;
    const uint8_t *aad = out + 20; // 32 bytes: Nonce field .. SessionId
    uint8_t tag[16];
    embed_bool ok = EMBED_FALSE;
    switch (cipher)
    {
    // Each case takes a context from the secure pool for this one call. A full pool, a key that does not load or a
    // seal that fails leaves ok FALSE.
    case SMB2_ENCRYPTION_AES128_GCM: {
        uint8_t *const g = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AES128GCM_BORROW,
                                                                                    protocore_secure_owner());
        if (g == NULL)
        {
            break;
        }
        // The key setup fails only on a NULL key, and the check above refuses one.
        Aes128GcmV.key_args.key = key;
        Aes128Gcm.key_init(g);
        Aes128GcmV.seal_args.nonce = out + 20;
        Aes128GcmV.seal_args.aad = aad;
        Aes128GcmV.seal_args.aad_len = 32;
        Aes128GcmV.seal_args.pt = msg;
        Aes128GcmV.seal_args.pt_len = msg_len;
        Aes128GcmV.seal_args.ct_out = ct;
        Aes128GcmV.seal_args.tag_out = tag;
        Aes128Gcm.seal(g);
        ok = Aes128GcmV.ok;
        Aes128Gcm.key_wipe(g);
        protocore_secure_guard()->buf_release(g, protocore_secure_owner());
    }
    break;
    case SMB2_ENCRYPTION_AES256_GCM: {
        // The cost of the context is the lifecycle of about 9,200 cycles that aesgcm.h gives.
        uint8_t *const gcm =
            (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AESGCM_BORROW, protocore_secure_owner());
        if (gcm == NULL)
        {
            break;
        }
        // The key setup fails only on a NULL key, and the check above refuses one.
        AesGcmV.key_args.key = key;
        AesGcm.key_init(gcm);
        AesGcmV.seal_args.nonce = out + 20;
        AesGcmV.seal_args.aad = aad;
        AesGcmV.seal_args.aad_len = 32;
        AesGcmV.seal_args.pt = msg;
        AesGcmV.seal_args.pt_len = msg_len;
        AesGcmV.seal_args.ct_out = ct;
        AesGcmV.seal_args.tag_out = tag;
        AesGcm.seal(gcm);
        ok = AesGcmV.ok;
        AesGcm.key_wipe(gcm);
        protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    }
    break;
    // The key length check above refuses each cipher with no case. Thus the default arm is AES-128-CCM or AES-256-CCM.
    default: {
        uint8_t *const c =
            (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AESCCM_BORROW, protocore_secure_owner());
        if (c == NULL)
        {
            break;
        }
        ok = AesCcm.seal(c, key, key_len, out + 20, nonce_len, aad, 32, msg, msg_len, ct, tag);
        protocore_secure_guard()->buf_release(c, protocore_secure_owner());
    }
    break;
    }
    if (!ok)
    {
        // A failed seal leaves no part of the message in the buffer
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = PROTOCORE_SMB2_TRANSFORM_HDR_LEN + msg_len);
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = tag, .bytes = 16); // Signature = the 16-byte AEAD tag
    return PROTOCORE_SMB2_TRANSFORM_HDR_LEN + msg_len;
}

size_t protocore_smb2_decrypt(const uint8_t *work, uint16_t cipher, const uint8_t *key, const uint8_t *in,
                              size_t in_len, uint8_t *out, size_t out_cap)
{
    (void)work;

    const size_t key_len = protocore_smb2_cipher_key_len(cipher);
    const size_t nonce_len = protocore_smb2_cipher_nonce_len(cipher);
    // The two length tables name the same ciphers. Thus a cipher with a key length has a nonce length.
    if (!key || !in || !out || key_len == 0 || in_len < PROTOCORE_SMB2_TRANSFORM_HDR_LEN)
    {
        return 0;
    }
    if ((uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in + 0, .width = MMGR_ENDIAN_32) !=
        PROTOCORE_SMB2_TRANSFORM_PROTOCOL_ID)
    {
        return 0;
    }
    size_t ct_len = in_len - PROTOCORE_SMB2_TRANSFORM_HDR_LEN;
    if ((uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in + 36, .width = MMGR_ENDIAN_32) !=
            (uint32_t)ct_len ||
        out_cap < ct_len) // OriginalMessageSize must match
    {
        return 0;
    }

    // AAD = header[20..51] (32 bytes), tag = Signature (in+4), ciphertext = in+52. The AEAD nonce is the first
    // bytes of the AAD (the Nonce field). The callers decrypt in place, with out at the same address as in. The CCM
    // open writes the plaintext over the header before it reads the AAD and the tag for the MAC. Thus this call
    // copies the 48 header bytes first, and the open reads the copies.
    //
    // That makes a decrypt in place safe for each cipher. A bad tag fails closed.
    uint8_t aad[32];
    uint8_t tag[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = aad, .src = in + 20, .bytes = 32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tag, .src = in + 4, .bytes = 16);
    const uint8_t *ct = in + PROTOCORE_SMB2_TRANSFORM_HDR_LEN;
    embed_bool ok = EMBED_FALSE;
    switch (cipher)
    {
    // Each case takes a context from the secure pool for this one call. A full pool, a key that does not load or a tag
    // that does not match leaves ok FALSE. The open writes no plaintext on a bad tag.
    case SMB2_ENCRYPTION_AES128_GCM: {
        uint8_t *const g = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AES128GCM_BORROW,
                                                                                    protocore_secure_owner());
        if (g == NULL)
        {
            break;
        }
        // The key setup fails only on a NULL key, and the check above refuses one.
        Aes128GcmV.key_args.key = key;
        Aes128Gcm.key_init(g);
        Aes128GcmV.open_args.nonce = aad;
        Aes128GcmV.open_args.aad = aad;
        Aes128GcmV.open_args.aad_len = 32;
        Aes128GcmV.open_args.ct = ct;
        Aes128GcmV.open_args.ct_len = ct_len;
        Aes128GcmV.open_args.tag = tag;
        Aes128GcmV.open_args.out = out;
        Aes128Gcm.open(g);
        ok = Aes128GcmV.ok;
        Aes128Gcm.key_wipe(g);
        protocore_secure_guard()->buf_release(g, protocore_secure_owner());
    }
    break;
    case SMB2_ENCRYPTION_AES256_GCM: {
        uint8_t *const gcm =
            (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AESGCM_BORROW, protocore_secure_owner());
        if (gcm == NULL)
        {
            break;
        }
        // The key setup fails only on a NULL key, and the check above refuses one.
        AesGcmV.key_args.key = key;
        AesGcm.key_init(gcm);
        AesGcmV.open_args.nonce = aad;
        AesGcmV.open_args.aad = aad;
        AesGcmV.open_args.aad_len = 32;
        AesGcmV.open_args.ct = ct;
        AesGcmV.open_args.ct_len = ct_len;
        AesGcmV.open_args.tag = tag;
        AesGcmV.open_args.out = out;
        AesGcm.open(gcm);
        ok = AesGcmV.ok;
        AesGcm.key_wipe(gcm);
        protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    }
    break;
    // The key length check above refuses each cipher with no case. Thus the default arm is AES-128-CCM or AES-256-CCM.
    default: {
        uint8_t *const c =
            (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AESCCM_BORROW, protocore_secure_owner());
        if (c == NULL)
        {
            break;
        }
        ok = AesCcm.open(c, key, key_len, aad, nonce_len, aad, 32, ct, ct_len, tag, out);
        protocore_secure_guard()->buf_release(c, protocore_secure_owner());
    }
    break;
    }
    return ok ? ct_len : 0;
}

#endif // PROTOCORE_ENABLE_SMB
