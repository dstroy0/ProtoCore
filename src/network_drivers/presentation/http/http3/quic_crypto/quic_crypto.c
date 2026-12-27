// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_crypto.c
 * @brief QUIC packet protection and Initial secrets (see quic_crypto.h).
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"

#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "server/core/worker/worker.h" // the secure pool: header-protection key schedule
#include "src/crypto/aead/aes_gcm.h"   // aes_gcm: the AEAD of the records
#include "src/crypto/kdf/hkdf.h"       // hkdf: the packet keys of RFC 9001
#include "src/sha256.h"                // IDEMIP_SHA256_LEN

// RFC 9001 sec 5.2: the version-1 Initial salt.
static const uint8_t INITIAL_SALT[20] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                         0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};

// RFC 9001 sec 5.8: the version-1 Retry integrity key and nonce.
static const uint8_t RETRY_KEY[16] = {0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
                                      0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e};
static const uint8_t RETRY_NONCE[12] = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb};

// Build the AEAD nonce: the packet number, left-padded to the 12-byte IV width, XOR the IV.
static void build_nonce(const uint8_t iv[12], uint64_t full_pn, uint8_t nonce[12])
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = iv, .bytes = 12);
    for (int i = 0; i < 8; i++)
    {
        nonce[11 - i] ^= (uint8_t)(full_pn >> (8 * i));
    }
}

// HKDF-Expand-Label of @p secret under SHA-256, the prefix "tls13 " and an empty context (RFC 9001 sec 5.1). Each
// label and each length of this file is in range, thus the call has no refusal.
static void expand_label(uint8_t *keys_work, const uint8_t *secret, const char *label, uint8_t *out, embed_word out_len)
{
    const HkdfLabel terms = {.secret = secret, .prefix = "tls13 ", .label = label};
    (void)hkdf.expand_label(keys_work, IDEMIP_SHA256_LEN, &terms, out, out_len);
    // The region lives as long as the connection, and it holds terms of the secret after the call
    mmgr_buf_zero(keys_work, IDEMIP_HKDF_WORK_BYTES);
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_quic_crypto_keys_from_secret(const uint8_t *work, uint8_t *keys_work, const uint8_t *secret,
                                            QuicPacketKeys *out)
{
    (void)work;

    // RFC 9001 sec 5.1: the packet keys of each encryption level are these three Expand-Labels of its traffic
    // secret. That secret is an Initial secret below, or a TLS handshake or application secret. The key becomes a
    // context here, and this call wipes the raw bytes, because no later step reads them.
    uint8_t *k = keys_work + IDEMIP_HKDF_WORK_BYTES;
    uint8_t *hpk = k + IDEMIP_AES128_KEY_LEN;
    expand_label(keys_work, secret, "quic key", k, IDEMIP_AES128_KEY_LEN);
    (void)aes_gcm.key(out->gcm, k, IDEMIP_AES128_KEY_LEN); // the key length is right
    expand_label(keys_work, secret, "quic iv", out->iv, sizeof(out->iv));
    expand_label(keys_work, secret, "quic hp", hpk, IDEMIP_AES128_KEY_LEN);
    (void)aes.key(out->header_key, hpk, IDEMIP_AES128_KEY_LEN); // the key length is right
    mmgr_buf_zero(k, 2 * IDEMIP_AES128_KEY_LEN);
}

void protocore_quic_crypto_derive_initial_secrets(const uint8_t *work, uint8_t *keys_work, const uint8_t *dcid,
                                                  embed_word dcid_len, QuicInitialSecrets *out)
{

    uint8_t initial_secret[IDEMIP_SHA256_LEN];
    (void)hkdf.extract(keys_work, IDEMIP_SHA256_LEN, INITIAL_SALT, sizeof(INITIAL_SALT), dcid, dcid_len,
                       initial_secret); // the length of the digest is right
    mmgr_buf_zero(keys_work, IDEMIP_HKDF_WORK_BYTES);

    uint8_t client_secret[IDEMIP_SHA256_LEN];
    uint8_t server_secret[IDEMIP_SHA256_LEN];
    expand_label(keys_work, initial_secret, "client in", client_secret, sizeof(client_secret));
    expand_label(keys_work, initial_secret, "server in", server_secret, sizeof(server_secret));

    QuicCrypto.keys_from_secret(work, keys_work, client_secret, &out->client);
    QuicCrypto.keys_from_secret(work, keys_work, server_secret, &out->server);
}

embed_word protocore_quic_crypto_packet_protect(const uint8_t *work, uint8_t *pkt, embed_word cap, embed_word pn_offset,
                                                uint8_t pn_len, uint64_t full_pn, embed_word payload_len,
                                                QuicPacketKeys *keys, embed_bool is_long)
{
    (void)work;

    if (pn_len < 1 || pn_len > 4)
    {
        return 0;
    }
    embed_word hdr_len = pn_offset + pn_len;
    embed_word total = hdr_len + payload_len + IDEMIP_AEAD_TAG_LEN;
    if (total > cap)
    {
        return 0;
    }

    // AEAD-seal the payload in place; associated data is the unprotected header.
    uint8_t nonce[12];
    build_nonce(keys->iv, full_pn, nonce);
    if (!aes_gcm.seal(keys->gcm,
                      &(AeadRecord){.nonce = nonce,
                                    .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                    .aad = pkt,
                                    .aad_len = hdr_len,
                                    .in = pkt + hdr_len,
                                    .len = payload_len,
                                    .out = pkt + hdr_len},
                      pkt + hdr_len + payload_len))
    {
        return 0;
    }

    // Header protection (RFC 9001 sec 5.4): take a sample of 16 bytes at pn_offset + 4. Because pn_len <= 4, the
    // sample is always inside the ciphertext. Encrypt it with AES-ECB under hp, and mask the low bits of the first
    // byte and the PN. The key material holds the expanded header protection key.
    uint8_t protection_mask[16];
    aes.encrypt(keys->header_key, pkt + pn_offset + 4, protection_mask, 1u);

    pkt[0] ^= protection_mask[0] & (is_long ? 0x0f : 0x1f);
    for (uint8_t i = 0; i < pn_len; i++)
    {
        pkt[pn_offset + i] ^= protection_mask[1 + i];
    }

    return total;
}

embed_word protocore_quic_crypto_packet_unprotect(const uint8_t *work, uint8_t *pkt, embed_word pn_offset,
                                                  embed_word length, uint64_t largest_pn, QuicPacketKeys *keys,
                                                  embed_bool is_long, uint8_t *out, uint64_t *out_pn)
{
    // Header protection needs a full sample of 16 bytes from pn_offset + 4. Without the packet number of up to 4
    // bytes, the AEAD region must hold at least the 16-byte tag.
    if (length < 4 + IDEMIP_AEAD_TAG_LEN)
    {
        return (embed_word)-1;
    }

    // The key material holds the expanded header protection key.
    uint8_t protection_mask[16];
    aes.encrypt(keys->header_key, pkt + pn_offset + 4, protection_mask, 1u);

    pkt[0] ^= protection_mask[0] & (is_long ? 0x0f : 0x1f);
    uint8_t pn_len = (uint8_t)((pkt[0] & 0x03) + 1);

    uint64_t truncated_pn = 0;
    for (uint8_t i = 0; i < pn_len; i++)
    {
        pkt[pn_offset + i] ^= protection_mask[1 + i];
        truncated_pn = (truncated_pn << 8) | pkt[pn_offset + i];
    }
    uint64_t quic_packet_u64 = QuicPacket.pn_decode(work, largest_pn, truncated_pn, (uint8_t)(pn_len * 8));
    uint64_t full_pn = quic_packet_u64;
    if (out_pn)
    {
        *out_pn = full_pn;
    }

    embed_word hdr_len = pn_offset + pn_len;
    embed_word ct_len = length - pn_len; // ciphertext + tag
    // This check refuses a record too short to hold a tag. The detached-tag api takes the ciphertext length and the
    // tag pointer separately. Thus it has no combined length to check for the caller, and ct_len comes off the wire.
    // Without this check, the subtraction below would wrap to a huge embed_word and not fail.
    if (ct_len < IDEMIP_AEAD_TAG_LEN)
    {
        return (embed_word)-1;
    }
    uint8_t nonce[12];
    build_nonce(keys->iv, full_pn, nonce);
    const embed_word pt_len = ct_len - IDEMIP_AEAD_TAG_LEN;
    if (!aes_gcm.open(keys->gcm,
                      &(AeadRecord){.nonce = nonce,
                                    .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                    .aad = pkt,
                                    .aad_len = hdr_len,
                                    .in = pkt + hdr_len,
                                    .len = pt_len,
                                    .out = out},
                      pkt + hdr_len + pt_len))
    {
        return (embed_word)-1;
    }

    // On success pkt[0] holds the unprotected first byte. The caller reads the Reserved Bits of RFC 9000 sec 17.2 and
    // 17.3.1 there. Only at this point are both protections off. Only the connection can answer a violation with a
    // CONNECTION_CLOSE.
    return ct_len - IDEMIP_AEAD_TAG_LEN;
}

void protocore_quic_crypto_retry_integrity_tag(const uint8_t *work, const uint8_t *odcid, embed_word odcid_len,
                                               const uint8_t *retry, embed_word retry_len, uint8_t *tag)
{
    (void)work;

    // AAD = Retry Pseudo-Packet: ODCID Length (1 byte) || ODCID || Retry packet (sans tag).
    // Assemble it into a scratch buffer; a Retry is small (short token). Thus a fixed cap suffices.
    uint8_t aad[1 + QUIC_MAX_CID_LEN + 256];
    embed_word p = 0;
    aad[p++] = (uint8_t)odcid_len;
    if (odcid_len > QUIC_MAX_CID_LEN || 1 + odcid_len + retry_len > sizeof(aad))
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = tag, .val = 0, .bytes = 16);
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = aad + p, .src = odcid, .bytes = odcid_len);
    p += odcid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = aad + p, .src = retry, .bytes = retry_len);
    p += retry_len;

    // The seal has no plaintext, and writes only the 16-byte tag. The fixed key of RFC 9001 sec 5.8 gets a context
    // from the secure pool once for each Retry packet. A full pool or a seal that fails gives a zero tag, as a bad
    // input does, and the peer drops the Retry.
    uint8_t *const rk =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (rk == NULL)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = tag, .val = 0, .bytes = 16);
        return;
    }
    (void)aes_gcm.key(rk, RETRY_KEY, IDEMIP_AES128_KEY_LEN); // the key length is right
    const AeadRecord record = {
        .nonce = RETRY_NONCE, .nonce_len = IDEMIP_AEAD_NONCE_LEN, .aad = aad, .aad_len = p, .out = tag};
    const embed_bool ok = aes_gcm.seal(rk, &record, tag);
    mmgr_buf_zero(rk, IDEMIP_AES_GCM_WORK_BYTES);
    protocore_secure_guard()->buf_release(rk, protocore_secure_owner());
    if (!ok)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = tag, .val = 0, .bytes = 16);
    }
}

#endif // PROTOCORE_ENABLE_HTTP3
