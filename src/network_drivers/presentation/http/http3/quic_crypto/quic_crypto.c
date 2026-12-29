// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static const embed_u8 INITIAL_SALT[20] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                          0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};

// RFC 9001 sec 5.8: the version-1 Retry integrity key and nonce.
static const embed_u8 RETRY_KEY[16] = {0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
                                       0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e};
static const embed_u8 RETRY_NONCE[12] = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb};

// Build the AEAD nonce: the packet number, left-padded to the 12-byte IV width, XOR the IV.
static void build_nonce(const embed_u8 iv[12], embed_u64 full_pn, embed_u8 nonce[12])
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = iv, .bytes = 12);
    for (int i = 0; i < 8; i++)
    {
        nonce[11 - i] ^= (embed_u8)(full_pn >> (8 * i));
    }
}

// HKDF-Expand-Label of @p secret under SHA-256, the prefix "tls13 " and an empty context (RFC 9001 sec 5.1). Each
// label and each length of this file is in range, thus the call has no refusal.
static void expand_label(embed_u8 *keys_work, const embed_u8 *secret, const char *label, embed_u8 *out,
                         embed_word out_len)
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

void protocore_quic_crypto_keys_from_secret(const embed_u8 *work, embed_u8 *keys_work, const embed_u8 *secret,
                                            QuicPacketKeys *out)
{
    (void)work;

    // RFC 9001 sec 5.1: the packet keys of each encryption level are these three Expand-Labels of its traffic
    // secret. That secret is an Initial secret below, or a TLS handshake or application secret. The key becomes a
    // context here, and this call wipes the raw bytes, because no later step reads them.
    embed_u8 *k = keys_work + IDEMIP_HKDF_WORK_BYTES;
    embed_u8 *hpk = k + IDEMIP_AES128_KEY_LEN;
    expand_label(keys_work, secret, "quic key", k, IDEMIP_AES128_KEY_LEN);
    (void)aes_gcm.key(out->gcm, k, IDEMIP_AES128_KEY_LEN); // the key length is right
    expand_label(keys_work, secret, "quic iv", out->iv, EMBED_SIZEOF(out->iv));
    expand_label(keys_work, secret, "quic hp", hpk, IDEMIP_AES128_KEY_LEN);
    (void)aes.key(out->header_key, hpk, IDEMIP_AES128_KEY_LEN); // the key length is right
    mmgr_buf_zero(k, 2 * IDEMIP_AES128_KEY_LEN);
}

void protocore_quic_crypto_derive_initial_secrets(const embed_u8 *work, embed_u8 *keys_work, const embed_u8 *dcid,
                                                  embed_word dcid_len, QuicInitialSecrets *out)
{

    embed_u8 initial_secret[IDEMIP_SHA256_LEN];
    (void)hkdf.extract(keys_work, IDEMIP_SHA256_LEN, INITIAL_SALT, EMBED_SIZEOF(INITIAL_SALT), dcid, dcid_len,
                       initial_secret); // the length of the digest is right
    mmgr_buf_zero(keys_work, IDEMIP_HKDF_WORK_BYTES);

    embed_u8 client_secret[IDEMIP_SHA256_LEN];
    embed_u8 server_secret[IDEMIP_SHA256_LEN];
    expand_label(keys_work, initial_secret, "client in", client_secret, EMBED_SIZEOF(client_secret));
    expand_label(keys_work, initial_secret, "server in", server_secret, EMBED_SIZEOF(server_secret));

    QuicCrypto.keys_from_secret(work, keys_work, client_secret, &out->client);
    QuicCrypto.keys_from_secret(work, keys_work, server_secret, &out->server);
}

embed_word protocore_quic_crypto_packet_protect(const embed_u8 *work, embed_u8 *pkt, embed_word cap,
                                                embed_word pn_offset, embed_u8 pn_len, embed_u64 full_pn,
                                                embed_word payload_len, QuicPacketKeys *keys, embed_bool is_long)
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
    embed_u8 nonce[12];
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
    embed_u8 protection_mask[16];
    aes.encrypt(keys->header_key, pkt + pn_offset + 4, protection_mask, 1u);

    pkt[0] ^= protection_mask[0] & (is_long ? 0x0f : 0x1f);
    for (embed_u8 i = 0; i < pn_len; i++)
    {
        pkt[pn_offset + i] ^= protection_mask[1 + i];
    }

    return total;
}

void protocore_quic_crypto_keys_next(const embed_u8 *work, embed_u8 *keys_work, embed_u8 *secret,
                                     const QuicPacketKeys *from, QuicPacketKeys *out)
{
    (void)work;
    // RFC 9001 sec 6.1: secret_<n+1> = HKDF-Expand-Label(secret_<n>, "quic ku", "", Hash.length). A key update makes a
    // new key and a new IV, and it does not change the header protection key.
    embed_u8 *const next = keys_work + IDEMIP_HKDF_WORK_BYTES;
    expand_label(keys_work, secret, "quic ku", next, IDEMIP_SHA256_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = secret, .src = next, .bytes = IDEMIP_SHA256_LEN);
    expand_label(keys_work, secret, "quic key", next, IDEMIP_AES128_KEY_LEN);
    (void)aes_gcm.key(out->gcm, next, IDEMIP_AES128_KEY_LEN); // the key length is right
    expand_label(keys_work, secret, "quic iv", out->iv, EMBED_SIZEOF(out->iv));
    if (out != from)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->header_key, .src = from->header_key,
                   .bytes = EMBED_SIZEOF(out->header_key));
    }
    mmgr_buf_zero(next, IDEMIP_SHA256_LEN);
}

embed_u8 protocore_quic_crypto_header_unprotect(const embed_u8 *work, embed_u8 *pkt, embed_word pn_offset,
                                                embed_word length, embed_u64 largest_pn, QuicPacketKeys *keys,
                                                embed_bool is_long, embed_u64 *out_pn)
{
    // Header protection needs a full sample of 16 bytes from pn_offset + 4. Without the packet number of up to 4
    // bytes, the AEAD region must hold at least the 16-byte tag.
    if (length < 4 + IDEMIP_AEAD_TAG_LEN)
    {
        return 0u;
    }

    // The key material holds the expanded header protection key.
    embed_u8 protection_mask[16];
    aes.encrypt(keys->header_key, pkt + pn_offset + 4, protection_mask, 1u);

    pkt[0] ^= protection_mask[0] & (is_long ? 0x0f : 0x1f);
    const embed_u8 pn_len = (embed_u8)((pkt[0] & 0x03) + 1); // explicit cast: 1 to 4

    embed_u64 truncated_pn = 0;
    for (embed_u8 i = 0; i < pn_len; i++)
    {
        pkt[pn_offset + i] ^= protection_mask[1 + i];
        truncated_pn = (truncated_pn << 8) | pkt[pn_offset + i];
    }
    if (out_pn)
    {
        *out_pn = QuicPacket.pn_decode(work, largest_pn, truncated_pn, (embed_u8)(pn_len * 8)); // 32 bits at most
    }
    return pn_len;
}

embed_word protocore_quic_crypto_payload_open(const embed_u8 *work, const embed_u8 *pkt, embed_word hdr_len,
                                              embed_word ct_len, embed_u64 full_pn, QuicPacketKeys *keys, embed_u8 *out)
{
    (void)work;
    embed_u8 nonce[12];
    build_nonce(keys->iv, full_pn, nonce);
    // The test of the length in header_unprotect leaves 16 bytes or more behind the packet number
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
    return pt_len;
}

embed_word protocore_quic_crypto_packet_unprotect(const embed_u8 *work, embed_u8 *pkt, embed_word pn_offset,
                                                  embed_word length, embed_u64 largest_pn, QuicPacketKeys *keys,
                                                  embed_bool is_long, embed_u8 *out, embed_u64 *out_pn)
{
    embed_u64 full_pn = 0;
    const embed_u8 pn_len =
        QuicCrypto.header_unprotect(work, pkt, pn_offset, length, largest_pn, keys, is_long, &full_pn);
    if (pn_len == 0u)
    {
        return (embed_word)-1;
    }
    if (out_pn)
    {
        *out_pn = full_pn;
    }
    return QuicCrypto.payload_open(work, pkt, pn_offset + pn_len, length - pn_len, full_pn, keys, out);
}

void protocore_quic_crypto_retry_integrity_tag(const embed_u8 *work, const embed_u8 *odcid, embed_word odcid_len,
                                               const embed_u8 *retry, embed_word retry_len, embed_u8 *tag)
{
    (void)work;

    // AAD = Retry Pseudo-Packet: ODCID Length (1 byte) || ODCID || Retry packet (sans tag).
    // Assemble it into a scratch buffer; a Retry is small (short token). Thus a fixed cap suffices.
    embed_u8 aad[1 + QUIC_MAX_CID_LEN + 256];
    embed_word p = 0;
    aad[p++] = (embed_u8)odcid_len;
    if (odcid_len > QUIC_MAX_CID_LEN || 1 + odcid_len + retry_len > EMBED_SIZEOF(aad))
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
    embed_u8 *const rk =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (rk == EMBED_NULL)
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
