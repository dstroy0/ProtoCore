// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_QUIC_CRYPTO_H
#define PROTOCORE_QUIC_CRYPTO_H

#include "protocore_config.h"        // the entry point: embed_types.h for the widths
#include "src/crypto/aead/aes_gcm.h" // IDEMIP_AES_GCM_WORK_BYTES

EMBED_BEGIN_DECLS

/**
 * @file quic_crypto.h
 * @brief QUIC packet protection: Initial secrets, AEAD payload protection, header protection,
and the Retry integrity tag (RFC 9001).
 *
 * This ties the HKDF key schedule (protocore_hkdf) and AEAD_AES_128_GCM (aes128gcm) into the two QUIC
 * packet-protection operations of RFC 9001 sec 5:
 *
 * - QuicCrypto.derive_initial_secrets runs the sec 5.2 Initial key derivation: a fixed salt and the
 * client's Destination Connection ID produce the client and server {key, iv, hp} triples that
 * protect Initial packets (the only keys available before the TLS handshake yields more).
 * - QuicCrypto.packet_protect / QuicCrypto.packet_unprotect perform sec 5.3 AEAD payload protection and
 * sec 5.4 header protection together, on a whole packet in a buffer. They take a {key, iv, hp}
 * triple and a header form. Thus the same code protects Initial, Handshake, and 1-RTT packets -
 * only the secrets differ. AES-128-GCM header protection samples a 16-byte AES-ECB block.
 * - QuicCrypto.retry_integrity_tag computes the sec 5.8 Retry Integrity Tag (a fixed-key AEAD over the
 * Retry Pseudo-Packet).
 *
 * Pure, zero heap, host-tested against RFC 9001 Appendix A (client Initial A.2, server Initial A.3,
 * Retry A.4).
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_QUIC_CRYPTO_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief The client/server packet-protection secrets for one QUIC encryption level. */
typedef struct
{
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 gcm[IDEMIP_AES_GCM_WORK_BYTES]; ///< the working set of the packet AEAD, with the key of this direction
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 header_key[IDEMIP_AES128_WORK_BYTES]; ///< the expanded header protection key (RFC 9001 sec 5.4)
    embed_u8 iv[12];                               ///< AEAD nonce base (XOR'd with the padded packet number).
} QuicPacketKeys;

/** @brief Both directions' Initial secrets derived from the client's Destination Connection ID. */
typedef struct
{
    QuicPacketKeys client; ///< Protects client-sent Initial packets (server opens with this).
    QuicPacketKeys server; ///< Protects server-sent Initial packets (server seals with this).
} QuicInitialSecrets;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*derive_initial_secrets)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_word, QuicInitialSecrets *);
    void (*keys_from_secret)(const embed_u8 *, embed_u8 *, const embed_u8 *, QuicPacketKeys *);
    embed_word (*packet_protect)(const embed_u8 *, embed_u8 *, embed_word, embed_word, embed_u8, embed_u64, embed_word,
                                 QuicPacketKeys *, embed_bool);
    embed_word (*packet_unprotect)(const embed_u8 *, embed_u8 *, embed_word, embed_word, embed_u64, QuicPacketKeys *,
                                   embed_bool, embed_u8 *, embed_u64 *);
    void (*retry_integrity_tag)(const embed_u8 *, const embed_u8 *, embed_word, const embed_u8 *, embed_word,
                                embed_u8 *);
    void (*keys_next)(const embed_u8 *, embed_u8 *, embed_u8 *, const QuicPacketKeys *, QuicPacketKeys *);
    embed_u8 (*header_unprotect)(const embed_u8 *, embed_u8 *, embed_word, embed_word, embed_u64, QuicPacketKeys *,
                                 embed_bool, embed_u64 *);
    embed_word (*payload_open)(const embed_u8 *, const embed_u8 *, embed_word, embed_word, embed_u64, QuicPacketKeys *,
                               embed_u8 *);
} QuicCryptoNs;
PROTOCORE_NS_LAYOUT(QuicCryptoNs, derive_initial_secrets, keys_from_secret, packet_protect, packet_unprotect,
                    retry_integrity_tag, keys_next, header_unprotect, payload_open);

/**
 * @brief Derive the Initial packet-protection secrets (RFC 9001 sec 5.2). .
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param keys_work Keys work
 * @param dcid Dcid
 * @param dcid_len Dcid len
 * @param out Out
 */
void protocore_quic_crypto_derive_initial_secrets(const embed_u8 *work, embed_u8 *keys_work, const embed_u8 *dcid,
                                                  embed_word dcid_len, QuicInitialSecrets *out);
/**
 * @brief Expand one traffic secret into a {key, iv, hp} triple (RFC 9001 sec .
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param keys_work Keys work
 * @param secret IDEMIP_SHA256_LEN bytes
 * @param out Out
 */
void protocore_quic_crypto_keys_from_secret(const embed_u8 *work, embed_u8 *keys_work, const embed_u8 *secret,
                                            QuicPacketKeys *out);
/**
 * @brief Protect one QUIC packet in place: AEAD-seal the payload, then apply .
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pkt Buffer holding header || plaintext payload; rewritten to header || ciphertext
 * @param cap Capacity of pkt; must be >= pn_offset + pn_len + payload_len + 16
 * @param pn_offset Offset of the packet number within the header
 * @param pn_len Packet-number length in bytes (1..4)
 * @param full_pn Full (untruncated) packet number, for the AEAD nonce
 * @param payload_len Plaintext payload length in bytes
 * @param keys The {key, iv, hp} triple for this encryption level
 * @param is_long True for a long header (Initial/Handshake), false for a 1-RTT short header
 * @return The embed_word.
 */
embed_word protocore_quic_crypto_packet_protect(const embed_u8 *work, embed_u8 *pkt, embed_word cap,
                                                embed_word pn_offset, embed_u8 pn_len, embed_u64 full_pn,
                                                embed_word payload_len, QuicPacketKeys *keys, embed_bool is_long);
/**
 * @brief Remove header protection and AEAD-open one QUIC packet in place .
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pkt Buffer holding the protected packet (mutated: header unprotected in place)
 * @param pn_offset Offset of the protected packet number
 * @param length QUIC Length field (packet-number + payload + tag bytes)
 * @param largest_pn Largest packet number already received at this level (0 if none yet)
 * @param keys The {key, iv, hp} triple for this encryption level
 * @param is_long True for a long header, false for a 1-RTT short header
 * @param out Output plaintext frames (>= length - pn_len - 16 bytes); may alias pkt payload
 * @param out_pn Receives the reconstructed full packet number (may be EMBED_NULL)
 * @return The embed_word.
 */
embed_word protocore_quic_crypto_packet_unprotect(const embed_u8 *work, embed_u8 *pkt, embed_word pn_offset,
                                                  embed_word length, embed_u64 largest_pn, QuicPacketKeys *keys,
                                                  embed_bool is_long, embed_u8 *out, embed_u64 *out_pn);
/**
 * @brief Compute the Retry Integrity Tag (RFC 9001 sec 5.8). .
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param odcid Original Destination Connection ID (from the client's first Initial)
 * @param odcid_len ODCID length in bytes
 * @param retry Retry packet bytes from the first byte up to (not including) the tag
 * @param retry_len Length of retry
 * @param tag Output 16-byte integrity tag 16 bytes
 */
void protocore_quic_crypto_retry_integrity_tag(const embed_u8 *work, const embed_u8 *odcid, embed_word odcid_len,
                                               const embed_u8 *retry, embed_word retry_len, embed_u8 *tag);

/**
 * @brief Move a traffic secret to its next generation, and expand the packet keys of it (RFC 9001 sec 6.1).
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param keys_work PROTOCORE_QUIC_KEYS_BORROW bytes for the expansion
 * @param secret IDEMIP_SHA256_LEN bytes; the next secret takes the place of the old one
 * @param from The keys of the old secret. Their header protection key stays in use
 * @param out The keys of the next secret; can be @p from
 */
void protocore_quic_crypto_keys_next(const embed_u8 *work, embed_u8 *keys_work, embed_u8 *secret,
                                     const QuicPacketKeys *from, QuicPacketKeys *out);
/**
 * @brief Remove the header protection of one QUIC packet in place (RFC 9001 sec 5.4).
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pkt Buffer with the protected packet
 * @param pn_offset Offset of the protected packet number
 * @param length QUIC Length field (packet-number + payload + tag bytes)
 * @param largest_pn Largest packet number already received at this level (0 if none yet)
 * @param keys The keys of this encryption level
 * @param is_long True for a long header, false for a 1-RTT short header
 * @param out_pn Receives the full packet number (can be EMBED_NULL)
 * @return The length of the packet number, or 0 for a packet that is too short.
 */
embed_u8 protocore_quic_crypto_header_unprotect(const embed_u8 *work, embed_u8 *pkt, embed_word pn_offset,
                                                embed_word length, embed_u64 largest_pn, QuicPacketKeys *keys,
                                                embed_bool is_long, embed_u64 *out_pn);
/**
 * @brief AEAD-open the payload of a packet whose header has no protection now (RFC 9001 sec 5.3).
 * @param work PROTOCORE_QUIC_CRYPTO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pkt Buffer with the packet
 * @param hdr_len Length of the header with its packet number
 * @param ct_len Length of the ciphertext with its tag
 * @param full_pn The full packet number
 * @param keys The keys of this encryption level
 * @param out Output plaintext frames (>= ct_len - 16 bytes)
 * @return The length of the plaintext, or (embed_word)-1 for a packet that does not open.
 */
embed_word protocore_quic_crypto_payload_open(const embed_u8 *work, const embed_u8 *pkt, embed_word hdr_len,
                                              embed_word ct_len, embed_u64 full_pn, QuicPacketKeys *keys,
                                              embed_u8 *out);

/** @brief Module namespace. */
PROTOCORE_NS QuicCryptoNs QuicCrypto PROTOCORE_UNUSED = {
    .derive_initial_secrets = protocore_quic_crypto_derive_initial_secrets,
    .keys_from_secret = protocore_quic_crypto_keys_from_secret,
    .packet_protect = protocore_quic_crypto_packet_protect,
    .packet_unprotect = protocore_quic_crypto_packet_unprotect,
    .retry_integrity_tag = protocore_quic_crypto_retry_integrity_tag,
    .keys_next = protocore_quic_crypto_keys_next,
    .header_unprotect = protocore_quic_crypto_header_unprotect,
    .payload_open = protocore_quic_crypto_payload_open};

EMBED_END_DECLS

#endif // PROTOCORE_QUIC_CRYPTO_H
