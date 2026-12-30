// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_DTLS_RECORD_H
#define PROTOCORE_DTLS_RECORD_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file dtls_record.h
 * @brief DTLS 1.3 record layer (RFC 9147 §4).
 *
 * The datagram counterpart to the TLS 1.3 record layer: it protects and unprotects individual
 * UDP-carried records. This is the transport-specific half of DTLS 1.3; the handshake it carries
 * reuses the TLS 1.3 crypto that already backs HTTP/3 (protocore_tls13_*, protocore_hkdf, aes128gcm).
 *
 * Two record shapes (RFC 9147 §4):
 * - **DTLSPlaintext** - the classic 13-byte header (type, legacy_version, epoch, 48-bit sequence
 * number, length, fragment). Used unencrypted for the first handshake flight and for alerts
 * sent in epoch 0.
 * - **DTLSCiphertext** - the compact "unified header" plus an AEAD-sealed body, used once record
 * keys exist. The record's sequence number is itself encrypted (RFC 9147 §4.2.3), and the AEAD
 * nonce is the TLS 1.3 construction over the full 64-bit sequence number (§4.2.2, epoch excluded).
 *
 * ─ Reuse ─
 * AEAD (AEAD_AES_128_GCM) and the AES-128 block used for sequence-number encryption come from
 * aes128gcm; key/iv/sn derivation from protocore_hkdf (HKDF-Expand-Label). Phase 1 supports the one
 * cipher suite the whole hand-rolled TLS 1.3 stack uses: TLS_AES_128_GCM_SHA256.
 *
 * Pure, zero heap, host-tested. This is the self-contained datagram record layer, and not the TCP record
 * layer of the TLS of ProtoCore (network_drivers/tls).
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_DTLS_RECORD_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @name Record content types (RFC 8446 §5 / RFC 9147 §4).
 *  Shared by the DTLSPlaintext `type` field and the DTLSInnerPlaintext trailing content type. */
///@{
#define PROTOCORE_DTLS_CT_CHANGE_CIPHER_SPEC 20
#define PROTOCORE_DTLS_CT_ALERT 21
#define PROTOCORE_DTLS_CT_HANDSHAKE 22
#define PROTOCORE_DTLS_CT_APPLICATION_DATA 23
#define PROTOCORE_DTLS_CT_ACK 26 ///< DTLS 1.3 acknowledgement (RFC 9147 §7)
///@}

/** @brief DTLSPlaintext legacy_version on the wire: DTLS 1.2 (RFC 9147 §4). */
#define PROTOCORE_DTLS_LEGACY_VERSION 0xFEFD

/** @brief DTLSPlaintext header length: type(1) + version(2) + epoch(2) + seq(6) + length(2). */
#define PROTOCORE_DTLS_PLAINTEXT_HDR_LEN 13

/** @brief AEAD tag length (all supported suites: 16 bytes). */
#define PROTOCORE_DTLS_TAG_LEN 16

/** @brief Largest connection id carried in a DTLSCiphertext header (RFC 9146 / RFC 9147 §9). The CID
 *         is not length-prefixed on the wire. Thus the receiver must know its length from negotiation; 8
 *         bytes is ample routing entropy and bounds the fixed header-scratch buffers. */
#define PROTOCORE_DTLS_CID_MAX 8

/** @brief Record-layer AEAD suites (phase 1: AEAD_AES_128_GCM with SHA-256). */
EMBED_ENUM_BYTE(DtlsCipher, DTLS_CIPHER_AES_128_GCM_SHA256 = 0);

/**
 * @brief One direction's record-protection keys for one epoch (RFC 9147 §4).
 *
 * Derived from a TLS 1.3 traffic secret; holds the AEAD key + write IV plus the separate
 * sequence-number-encryption key. One instance per (epoch, direction).
 */
typedef struct
{
    DtlsCipher cipher; ///< negotiated AEAD (phase 1: AES-128-GCM)
    embed_u64 epoch;   ///< this epoch number; its low 2 bits appear in the unified header
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 gcm[IDEMIP_AES_GCM_WORK_BYTES]; ///< the working set of the record AEAD, with the key of this epoch
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 sequence_key[IDEMIP_AES128_WORK_BYTES]; ///< the expanded key that encrypts the sequence number (sec 4.2.3)
    embed_u8 iv[12];                                 ///< AEAD write IV (per-record nonce = iv XOR sequence_number)
    embed_bool ready; ///< the keys are in place. If not, no record goes out and none opens
} DtlsRecordKeys;

/** @brief Parsed view of a DTLSPlaintext record (fields point into the caller's buffer). */
typedef struct
{
    embed_u8 content_type;
    embed_u16 epoch;
    embed_u64 seq;            ///< 48-bit record sequence number
    const embed_u8 *fragment; ///< into the input buffer
    embed_word frag_len;
} DtlsPlaintext;

/** @brief Result of a successful @ref protocore_dtls_record_unprotect. */
typedef struct
{
    embed_u8 content_type; ///< recovered inner content type (last non-zero byte of the inner plaintext)
    embed_u64 epoch;       ///< epoch of @p keys (its low 2 bits matched the header)
    embed_u64 seq;         ///< reconstructed full sequence number
    embed_word pt_len;     ///< plaintext bytes written to @p out
} DtlsCiphertext;

/** @brief 64-record sliding replay window over the highest sequence number accepted in an epoch. */
typedef struct
{
    embed_u64 highest; ///< highest accepted sequence number (bit 0 of @ref bitmap)
    embed_u64 bitmap;  ///< bit i set => (highest - i) has been accepted
    embed_bool seeded; ///< false until the first record is accepted
} DtlsReplayWindow;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*keys_derive)(const embed_u8 *, DtlsRecordKeys *, DtlsCipher, embed_u64, const embed_u8 *);
    embed_word (*plaintext_build)(const embed_u8 *, embed_u8, embed_u16, embed_u64, const embed_u8 *, embed_word,
                                  embed_u8 *, embed_word);
    embed_word (*plaintext_parse)(const embed_u8 *, const embed_u8 *, embed_word, DtlsPlaintext *);
    embed_word (*protect)(const embed_u8 *, DtlsRecordKeys *, embed_u64, embed_u8, const embed_u8 *, embed_word,
                          embed_u8 *, embed_word, const embed_u8 *, embed_word);
    embed_bool (*unprotect)(const embed_u8 *, DtlsRecordKeys *, embed_u64, const embed_u8 *, embed_word, embed_u8 *,
                            embed_word, DtlsCiphertext *, const embed_u8 *, embed_word);
    void (*replay_init)(const embed_u8 *, DtlsReplayWindow *);
    embed_bool (*replay_check)(const embed_u8 *, const DtlsReplayWindow *, embed_u64);
    void (*replay_mark)(const embed_u8 *, DtlsReplayWindow *, embed_u64);
} DtlsRecordNs;
PROTOCORE_NS_LAYOUT(DtlsRecordNs, keys_derive, plaintext_build, plaintext_parse, protect, unprotect, replay_init,
                    replay_check, replay_mark);

/**
 * @brief Derive one direction's record keys from a 32-byte TLS 1.3 traffic .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cipher Cipher
 * @param epoch Epoch
 * @param secret 32 bytes
 */
void protocore_dtls_record_keys_derive(const embed_u8 *work, DtlsRecordKeys *out, DtlsCipher cipher, embed_u64 epoch,
                                       const embed_u8 *secret);
/**
 * @brief A DTLSPlaintext record; bytes written (13 + frag_len), or 0 on .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param content_type Content type
 * @param epoch Epoch
 * @param seq Seq
 * @param fragment Fragment
 * @param frag_len Frag len
 * @param out Out
 * @param out_cap Out cap
 * @return The embed_word.
 */
embed_word protocore_dtls_record_plaintext_build(const embed_u8 *work, embed_u8 content_type, embed_u16 epoch,
                                                 embed_u64 seq, const embed_u8 *fragment, embed_word frag_len,
                                                 embed_u8 *out, embed_word out_cap);
/**
 * @brief The same record back, validating legacy_version and the length .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param rec Rec
 * @param rec_len Rec len
 * @param out Out
 * @return The embed_word.
 */
embed_word protocore_dtls_record_plaintext_parse(const embed_u8 *work, const embed_u8 *rec, embed_word rec_len,
                                                 DtlsPlaintext *out);
/**
 * @brief Seal one record (RFC 9147 sec 4.2): the unified header, the .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param keys Keys
 * @param seq Seq
 * @param content_type Content type
 * @param plaintext Plaintext
 * @param pt_len Pt len
 * @param out Out
 * @param out_cap Out cap
 * @param cid Cid
 * @param cid_len Cid len
 * @return The embed_word.
 */
embed_word protocore_dtls_record_protect(const embed_u8 *work, DtlsRecordKeys *keys, embed_u64 seq,
                                         embed_u8 content_type, const embed_u8 *plaintext, embed_word pt_len,
                                         embed_u8 *out, embed_word out_cap, const embed_u8 *cid, embed_word cid_len);
/**
 * @brief Open one received record: decrypt the sequence number, rebuild the .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param keys Keys
 * @param next_seq Next seq
 * @param rec Rec
 * @param rec_len Rec len
 * @param out Out
 * @param out_cap Out cap
 * @param info Info
 * @param expected_cid Expected cid
 * @param expected_cid_len Expected cid len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_dtls_record_unprotect(const embed_u8 *work, DtlsRecordKeys *keys, embed_u64 next_seq,
                                           const embed_u8 *rec, embed_word rec_len, embed_u8 *out, embed_word out_cap,
                                           DtlsCiphertext *info, const embed_u8 *expected_cid,
                                           embed_word expected_cid_len);
/**
 * @brief Reset a replay window to empty.
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param w W
 */
void protocore_dtls_record_replay_init(const embed_u8 *work, DtlsReplayWindow *w);
/**
 * @brief Whether seq is new and inside the window, and not a replay or .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param w W
 * @param seq Seq
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_dtls_record_replay_check(const embed_u8 *work, const DtlsReplayWindow *w, embed_u64 seq);
/**
 * @brief Record seq as accepted and advance the window; only after a .
 * @param work PROTOCORE_DTLS_RECORD_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param w W
 * @param seq Seq
 */
void protocore_dtls_record_replay_mark(const embed_u8 *work, DtlsReplayWindow *w, embed_u64 seq);

/** @brief Module namespace. */
PROTOCORE_NS DtlsRecordNs DtlsRecord PROTOCORE_UNUSED = {.keys_derive = protocore_dtls_record_keys_derive,
                                                         .plaintext_build = protocore_dtls_record_plaintext_build,
                                                         .plaintext_parse = protocore_dtls_record_plaintext_parse,
                                                         .protect = protocore_dtls_record_protect,
                                                         .unprotect = protocore_dtls_record_unprotect,
                                                         .replay_init = protocore_dtls_record_replay_init,
                                                         .replay_check = protocore_dtls_record_replay_check,
                                                         .replay_mark = protocore_dtls_record_replay_mark};

EMBED_END_DECLS

#endif // PROTOCORE_DTLS_RECORD_H
