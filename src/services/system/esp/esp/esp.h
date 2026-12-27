// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_ESP_H
#define PROTOCORE_ESP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file esp.h
 * @brief ESP (RFC 4303) packet transform with AES-256-GCM (RFC 4106) - the IPsec datapath's crypto core.
 *
 * Tier 3 of the IPsec roadmap item is the ESP datapath. Its two halves separate cleanly: this pure,
 * host-testable PACKET transform (encapsulate a payload into an ESP packet / verify + decapsulate one),
 * and the device-side network-layer integration (the IP input/output hook + the SAD/SPD), which is
 * a separate, later track. This file is only the transform, gated with the IKEv2 feature (its Child-SA
 * keys - SK_ei / SK_er from Ike.child_keymat - drive it) and reusing the library's AES-256-GCM.
 *
 * Wire layout (RFC 4303 §2, AES-GCM per RFC 4106):
 * SPI(4) | Sequence Number(4) | IV(8, explicit) | { AES-GCM: Payload | Padding | Pad Length | Next
 * Header } | ICV(16).
 * The AEAD authenticates SPI | Seq as additional data; the nonce is the 4-byte salt (from the ESP key)
 * concatenated with the 8-byte explicit IV. Padding right-aligns Pad Length + Next Header to a 4-octet
 * boundary and holds the RFC 4303 monotonic bytes 1, 2, 3 ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_ESP_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief ESP header size: SPI(4) + Sequence Number(4). */
#define PROTOCORE_ESP_HDR_LEN 8

/** @brief Explicit IV length carried in the packet (AES-GCM, RFC 4106). */
#define PROTOCORE_ESP_IV_LEN 8

/** @brief Implicit salt length (the tail of the ESP key, not on the wire). */
#define PROTOCORE_ESP_SALT_LEN 4

/** @brief AES-GCM authentication tag / ICV length. */
#define PROTOCORE_ESP_ICV_LEN 16

/** @brief AES-256 key length. */
#define PROTOCORE_ESP_KEY_LEN 32

/** @brief ESP anti-replay window size (fixed by the 64-bit bitmap). */
#define PROTOCORE_ESP_REPLAY_WINDOW 64

/** @brief Anti-replay sliding-window state for one inbound SA (zero-heap). */
typedef struct
{
    embed_u32 highest;   ///< highest accepted sequence number so far
    embed_u64 bitmap;    ///< bit i set = (highest - i) already accepted (bit 0 = highest itself)
    embed_bool seen_any; ///< false until the first packet is accepted
} EspReplay;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*gcm_encapsulate)(const embed_u8 *, embed_u32, embed_u32, const embed_u8 *, const embed_u8 *,
                                  const embed_u8 *, embed_u8, const embed_u8 *, embed_word, embed_u8 *, embed_word);
    embed_bool (*gcm_decapsulate)(const embed_u8 *, const embed_u8 *, const embed_u8 *, embed_u8 *, embed_word,
                                  embed_u32 *, embed_u32 *, embed_u8 *, const embed_u8 **, embed_word *);
    void (*replay_init)(const embed_u8 *, EspReplay *);
    embed_bool (*replay_check)(const embed_u8 *, EspReplay *, embed_u32);
} EspNs;
PROTOCORE_NS_LAYOUT(EspNs, gcm_encapsulate, gcm_decapsulate, replay_init, replay_check);

/**
 * @brief Encapsulate payload in an RFC 4303 ESP packet with AES-256-GCM. .
 * @param work PROTOCORE_ESP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param spi Spi
 * @param seq Seq
 * @param key 32-byte AES-256 key (SK_ei / SK_er without the salt) PROTOCORE_ESP_KEY_LEN bytes
 * @param salt the 4-byte salt (the ESP key's tail) PROTOCORE_ESP_SALT_LEN bytes
 * @param iv the 8-byte explicit IV (unique per packet under a key - e.g. the sequence number)
 * @param next_header Next header
 * @param payload Payload
 * @param payload_len Payload len
 * @param out Out
 * @param out_cap Out cap
 * @return the ESP packet length written, or 0 on a bad argument / overflow.
 */
embed_word protocore_esp_gcm_encapsulate(const embed_u8 *work, embed_u32 spi, embed_u32 seq, const embed_u8 *key,
                                         const embed_u8 *salt, const embed_u8 *iv, embed_u8 next_header,
                                         const embed_u8 *payload, embed_word payload_len, embed_u8 *out,
                                         embed_word out_cap);
/**
 * @brief Verify + decapsulate an ESP packet in place (the call decrypts the ciphertext in @p packet).
 * @param work PROTOCORE_ESP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param key PROTOCORE_ESP_KEY_LEN bytes
 * @param salt PROTOCORE_ESP_SALT_LEN bytes
 * @param packet the ESP packet (mutated: decrypted in place). payload_out points into it on success
 * @param len Len
 * @param spi_out Spi out
 * @param seq_out Seq out
 * @param next_header_out Next header out
 * @param payload_out Payload out
 * @param payload_len_out Payload len out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_esp_gcm_decapsulate(const embed_u8 *work, const embed_u8 *key, const embed_u8 *salt,
                                         embed_u8 *packet, embed_word len, embed_u32 *spi_out, embed_u32 *seq_out,
                                         embed_u8 *next_header_out, const embed_u8 **payload_out,
                                         embed_word *payload_len_out);
/**
 * @brief Reset an anti-replay window (no packets seen yet).
 * @param work PROTOCORE_ESP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param r R
 */
void protocore_esp_replay_init(const embed_u8 *work, EspReplay *r);
/**
 * @brief Anti-replay check + record for a received sequence number seq (RFC .
 * @param work PROTOCORE_ESP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param r R
 * @param seq Seq
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_esp_replay_check(const embed_u8 *work, EspReplay *r, embed_u32 seq);

/** @brief Module namespace. */
PROTOCORE_NS EspNs Esp PROTOCORE_UNUSED = {.gcm_encapsulate = protocore_esp_gcm_encapsulate,
                                           .gcm_decapsulate = protocore_esp_gcm_decapsulate,
                                           .replay_init = protocore_esp_replay_init,
                                           .replay_check = protocore_esp_replay_check};

EMBED_END_DECLS

#endif // PROTOCORE_ESP_H
