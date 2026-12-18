// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file record.h
 * @brief TLS 1.3 record layer over a reliable stream (RFC 8446 sec 5).
 *
 * The TCP counterpart to protocore_dtls_record: it protects and unprotects individual records on a byte
 * stream. TCP delivers them in order, exactly once. Thus this half of the protocol is the smaller one.
 * It has no epoch, no sequence number on the wire, no anti-replay window and no fragment reassembly.
 * What stays is the header, the AEAD, and a record counter that each side keeps.
 *
 * Two record shapes (RFC 8446 sec 5.1, 5.2):
 *   - **TLSPlaintext** - the 5-byte header (type, legacy_record_version, length) followed by the
 *     fragment, sent unencrypted for the first handshake flight and for alerts before keys exist.
 *   - **TLSCiphertext** - the same header with opaque_type = application_data(23) over an AEAD-sealed
 *     body. The sealed plaintext is `content || real_type`. Thus the true content type travels inside
 *     the encryption; the header's type is a constant that reveals nothing.
 *
 * The record sequence number never goes on the wire. It starts at zero with each new key, and counts
 * the records under that key (sec 5.3). Thus both ends derive the same nonce from their own count.
 *
 * -- Reuse --
 *   The AEAD and the key/iv derivation follow the selected suite (@ref TlsCipher). The derivation
 *   runs through ::Tls13Ks under the "tls13 " label prefix (@ref TLS13_KDF). Two suites:
 *   TLS_AES_128_GCM_SHA256 over AEAD_AES_128_GCM with a SHA-256 schedule, and TLS_AES_256_GCM_SHA384
 *   over AEAD_AES_256_GCM with a SHA-384 one. The key of a record tells its AEAD. Thus nothing below
 *   the key derivation branches on the suite.
 *
 * Pure, zero heap, host-tested. This is the record layer of the TLS of ProtoCore. It compiles with
 * PROTOCORE_ENABLE_TLS.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TLS_RECORD_H
#define PROTOCORE_TLS_RECORD_H

#include "crypto/aead/aes128gcm/aes128gcm.h" // Aes128Gcm, the 0x1301 record AEAD
#include "crypto/aead/aesgcm/aesgcm.h"       // AesGcm, the 0x1302 record AEAD
#include "protocore_config.h"                // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TLS

EMBED_BEGIN_DECLS

#include "network_drivers/tls/tls13_msg/tls13_msg.h" // the suite code points TlsCipher takes its values from

/** @name Record content types (RFC 8446 sec 5).
 *  The TLSPlaintext `type` field and the last content type of TLSInnerPlaintext share them. */
///@{
#define PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC 20
#define PROTOCORE_TLS_CT_ALERT 21
#define PROTOCORE_TLS_CT_HANDSHAKE 22
#define PROTOCORE_TLS_CT_APPLICATION_DATA 23
///@}

/** @brief TLSPlaintext legacy_record_version on the wire: TLS 1.2 (RFC 8446 sec 5.1). */
#define PROTOCORE_TLS_LEGACY_VERSION 0x0303

/** @brief TLSPlaintext header length: type(1) + legacy_record_version(2) + length(2). */
#define PROTOCORE_TLS_PLAINTEXT_HDR_LEN 5

/** @brief AEAD tag length (all supported suites: 16 bytes). */
#define PROTOCORE_TLS_TAG_LEN 16

/** @brief Largest plaintext fragment one record carries: 2^14 (RFC 8446 sec 5.1). */
#define PROTOCORE_TLS_MAX_PLAINTEXT 16384

/**
 * @brief Largest protected record body: the fragment, its inner content type, and the tag.
 *
 * RFC 8446 sec 5.2 allows up to 256 further bytes of padding. Nothing here pads. Thus a record this
 * side builds never reaches that; a peer's may, and @ref TlsRecordNs::unprotect strips it.
 */
#define PROTOCORE_TLS_MAX_CIPHERTEXT (PROTOCORE_TLS_MAX_PLAINTEXT + 1 + PROTOCORE_TLS_TAG_LEN)

/** @brief Record-layer AEAD suites, as the two RFC 8446 sec B.4 mandatory-to-implement code points
 *  name them. The suite fixes both the AEAD and the hash the key schedule under it runs. Zero is the
 *  sec 9.1 mandatory-to-implement suite. Thus a config that starts at zero names it. */
EMBED_ENUM_BYTE(TlsCipher,
                TLS_CIPHER_AES_128_GCM_SHA256 = 0, ///< 0x1301: AEAD_AES_128_GCM, 16-byte key, SHA-256 schedule
                TLS_CIPHER_AES_256_GCM_SHA384 = 1  ///< 0x1302: AEAD_AES_256_GCM, 32-byte key, SHA-384 schedule
);

/** @brief Whether @p c runs its key schedule and Transcript-Hash on SHA-384 (RFC 8446 sec 7.1).
 *  This is the only statement of the hash of a suite. Thus a driver reads it here, and has no copy. */
embed_bool protocore_tls_cipher_is384(TlsCipher c);

/** @brief @p c as its IANA CipherSuite code point, the form a ClientHello or ServerHello carries. */
uint16_t protocore_tls_cipher_code(TlsCipher c);

/** @brief AEAD write-IV length. Both record suites are 12 (RFC 5116); a static_assert in record.c
 *  holds the two primitives to it. */
#define PROTOCORE_TLS_RECORD_IV_LEN 12

/**
 * @brief One direction's record-protection state (RFC 8446 sec 5.3).
 *
 * A TLS 1.3 traffic secret gives it. It holds the AEAD key, the write IV, and the record counter of
 * the nonce. One instance for each (direction, key generation).
 */
typedef struct
{
    TlsCipher cipher;                              ///< the AEAD this key is under
    uint8_t gcm[PROTOCORE_TLS_RECORD_AEAD_BORROW]; ///< the AEAD's borrow, keyed once per key.
                                                   ///< Replaces the raw key: the schedule is what
                                                   ///< the AEAD needs. Thus no raw key stays resident.
                                                   ///< Sized at the wider of the two suites.
    uint8_t iv[PROTOCORE_TLS_RECORD_IV_LEN];       ///< AEAD write IV (nonce = iv XOR seq)
    uint8_t nonce[PROTOCORE_TLS_RECORD_IV_LEN];    ///< this record's nonce, rebuilt from iv and seq
    uint64_t seq;                                  ///< records sealed/opened under this key, never sent
    embed_bool ready;                              ///< the AEAD context holds a key
} TlsRecordKeys;

/** @brief Parsed view of a TLSPlaintext record (fields point into the caller's buffer). */
typedef struct
{
    uint8_t content_type;
    const uint8_t *fragment; ///< into the input buffer
    size_t frag_len;
} TlsPlaintext;

/** @brief Result of a successful @ref TlsRecordNs::unprotect. */
typedef struct
{
    uint8_t content_type; ///< recovered inner content type (last non-zero byte of the inner plaintext)
    size_t pt_len;        ///< plaintext bytes written to @p out
} TlsCiphertext;

/** @brief RFC 8446 sec 5.3: the direction a call acts on, and what a derive installs into it. */
typedef struct
{
    TlsRecordKeys *keys;   ///< the direction a call acts on
    TlsCipher cipher;      ///< the negotiated AEAD a derive installs
    const uint8_t *secret; ///< the traffic secret it derives from, 32 or 48 octets by @c cipher
} TlsKeyArgs;

/** @brief RFC 8446 sec 5.1 TLSPlaintext: the fragment a build carries, and the view a parse fills. */
typedef struct
{
    const uint8_t *fragment; ///< the bytes an unencrypted record carries
    size_t frag_len;         ///< how many
    TlsPlaintext *view;      ///< where a parse lands its view of the record
} TlsPlaintextArgs;

/** @brief RFC 8446 sec 5.2 TLSCiphertext: the fragment a seal takes, and the record an open takes. */
typedef struct
{
    const uint8_t *pt;   ///< the fragment a protect seals
    size_t pt_len;       ///< how many
    const uint8_t *rec;  ///< the received record an unprotect opens
    size_t rec_len;      ///< how many bytes of it there are
    TlsCiphertext *info; ///< what an unprotect recovered
} TlsCiphertextArgs;

/** @brief Where a build, a protect or an unprotect writes. */
typedef struct
{
    uint8_t *out;   ///< where the record or the recovered plaintext lands
    size_t out_cap; ///< how much room it has
} TlsRecordOut;

/**
 * @brief The record layer (RFC 8446 sec 5): the two record shapes and their keys.
 *
 * A caller sets the members that a call takes, and calls it through ::TlsRecord. The caller then
 * reads the outcome off the same handle. The keys belong to the caller, named in @ref TlsRecordVars::key.
 *
 * @var TlsRecordVars::content_type
 *                                   the record's true content type, on the way out or the way in
 * @var TlsRecordVars::key
 *                                   the direction a call acts on, and what a derive installs
 * @var TlsRecordVars::plain
 *                                   sec 5.1 the fragment a build carries and the view a parse fills
 * @var TlsRecordVars::sealed
 *                                   sec 5.2 the fragment a seal takes and the record an open takes
 * @var TlsRecordVars::out_args
 *                                   where a build, a protect or an unprotect writes
 * @var TlsRecordVars::ok
 *                                   a call's true/false outcome
 * @var TlsRecordVars::n
 *                                   bytes written, or the record length consumed; 0 on refusal
 * @var TlsRecordNs::keys_derive
 *                                derive the record keys of one direction from a 32-byte TLS 1.3 traffic
 *      secret. RFC 8446 sec 7.3: key and iv are each an HKDF-Expand-Label of it under the "tls13 "
 *      prefix. It sets seq to zero, because a new key generation starts there (sec 5.3).
 * @var TlsRecordNs::plaintext_build
 *                                    build a TLSPlaintext record; bytes written, or 0 on overflow
 * @var TlsRecordNs::plaintext_parse
 *                                    parse one back, and check the length field. @c n is the length of
 *      the record, or 0 for a malformed or truncated record.
 * @var TlsRecordNs::protect
 *                            seal one record (sec 5.2). The inner plaintext is @c sealed.pt, with the
 *      real content type after it. The header carries application_data(23) and the sealed length. The
 *      nonce is iv XOR seq, with the header as the associated data. It moves seq on. @c n is the count
 *      of written bytes, or 0 on overflow or an over-long fragment.
 * @var TlsRecordNs::unprotect
 *                              open a received record. Verify and decrypt into @c out_args.out, then
 *      scan back past the zero padding for the real content type. It moves seq on only on success.
 *      The call refuses a record with an inner plaintext of all zeros, because it has no content type
 *      (sec 5.4).
 * @var TlsRecordNs::keys_wipe
 *                              wipe the AEAD schedule and the IV; the storage stays the caller's
 *
 * No storage member: every call works in the buffers of the caller, and in the keys that it got.
 */
typedef struct
{
    uint8_t content_type;
    TlsKeyArgs key;
    TlsPlaintextArgs plain;
    TlsCiphertextArgs sealed;
    TlsRecordOut out_args;
    embed_bool ok;
    size_t n;
} TlsRecordVars;

/** @brief The operands and the outcome. */
extern TlsRecordVars TlsRecordV;

/** @brief The entries. */
typedef struct
{
    void (*const keys_derive)(const uint8_t *work);
    void (*const plaintext_build)(const uint8_t *work);
    void (*const plaintext_parse)(const uint8_t *work);
    void (*const protect)(const uint8_t *work);
    void (*const unprotect)(const uint8_t *work);
    void (*const keys_wipe)(const uint8_t *work);
} TlsRecordNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TlsRecordV, or a region of the borrow at a fixed offset.
void protocore_tls_record_keys_derive(const uint8_t *work);
void protocore_tls_record_plaintext_build(const uint8_t *work);
void protocore_tls_record_plaintext_parse(const uint8_t *work);
void protocore_tls_record_protect(const uint8_t *work);
void protocore_tls_record_unprotect(const uint8_t *work);
void protocore_tls_record_keys_wipe(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TlsRecord.keys_derive(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TlsRecordNs TlsRecord __attribute__((unused)) = {
    .keys_derive = protocore_tls_record_keys_derive,
    .plaintext_build = protocore_tls_record_plaintext_build,
    .plaintext_parse = protocore_tls_record_plaintext_parse,
    .protect = protocore_tls_record_protect,
    .unprotect = protocore_tls_record_unprotect,
    .keys_wipe = protocore_tls_record_keys_wipe,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TLS

#endif // PROTOCORE_TLS_RECORD_H
