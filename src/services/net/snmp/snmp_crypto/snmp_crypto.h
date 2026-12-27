// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_crypto.h
 * @brief The two USM transforms: key localization and the privacy cipher (PROTOCORE_ENABLE_SNMP_V3).
 *
 * Exactly what the User-based Security Model needs, and nothing more.
 *
 * **Key localization.** RFC 3414 sec 2.6 defines a localized key as one derived from a user's
 * secret and the authoritative snmpEngineID. Thus a key that leaks reaches one engine only. RFC 7860
 * sec 5 says that localization for the HMAC-SHA-2 protocols "SHALL be performed according to
 * [RFC3414] using the same SHA-2 hash function as in the HMAC-SHA-2 authentication protocol", and
 * RFC 7860 sec 9.3 states the password-to-key derivation: the password is repeated to a 1,048,576
 * octet string and hashed to digest1, then digest1, snmpEngineID and digest1 again are hashed to
 * the localized key. It is the RFC 3414 password-to-key algorithm with SHA-256 in place of MD5.
 * The same procedure produces the authentication key and the privacy key, each from its own
 * password.
 *
 * **Privacy.** RFC 3826 defines usmAesCfb128Protocol: CFB128-AES-128. The cipher is AES (FIPS 197,
 * not an RFC) and the mode is CFB with a 128-bit feedback segment (NIST SP 800-38A, not an RFC).
 * RFC 3826 sec 3.1.2.1 states the 16-octet IV: snmpEngineBoots big-endian, then snmpEngineTime
 * big-endian, then the 8-octet msgPrivacyParameters salt. The privacy key is the first 16 octets
 * of the localized key.
 *
 * CFB is a stream mode. Thus the output length equals the input length and no padding is added, and
 * decryption is the same construction with the feedback taken from the ciphertext. The transform
 * is safe in place. SHA-256, HMAC-SHA-256 and AES come from idemIP. Its AES reads no table at an
 * address that depends on a secret.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SNMP_CRYPTO_H
#define PROTOCORE_SNMP_CRYPTO_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SNMP_V3

EMBED_BEGIN_DECLS

/** @brief Localized-key length: the SHA-256 digest size (RFC 7860 sec 9.3). */
#define SNMP_USM_KEY_LEN 32

/** @brief Octets of the working set of the two transforms: a SHA-256 stream, which is wider than the AES-128 cipher. */
#define PROTOCORE_SNMP_USM_WORK IDEMIP_SHA256_STREAM_BYTES

/** @brief RFC 7860 sec 9.3: what a password-to-key derivation reads, and where the key lands. */
typedef struct
{
    const char *password;      ///< the user's authentication or privacy password
    const embed_u8 *engine_id; ///< the authoritative snmpEngineID (RFC 3414 sec 2.6)
    embed_word engine_id_len;  ///< how many octets
    embed_u8 *out;             ///< where ::SNMP_USM_KEY_LEN localized-key octets land
} SnmpUsmKeyArgs;

/** @brief RFC 3826 sec 3.1.2.1: what the privacy transform reads and where it writes. */
typedef struct
{
    const embed_u8 *key; ///< the 16-octet AES key: the first 16 octets of the localized privacy key
    const embed_u8 *iv;  ///< the 16-octet IV: snmpEngineBoots, snmpEngineTime, msgPrivacyParameters
    const embed_u8 *in;  ///< the octets to transform
    embed_u8 *out;       ///< where they land; may be @c in
    embed_word len;      ///< how many
    embed_bool encrypt;  ///< encrypt, otherwise decrypt with the feedback taken from the ciphertext
} SnmpUsmPrivArgs;

/**
 * @brief The USM transforms (RFC 3414 sec 2.6, RFC 7860 sec 9.3, RFC 3826 sec 3.1.2.1).
 *
 * A caller sets the members a call takes, invokes it through ::SnmpCrypto, and reads the outcome
 * off the same handle.
 *
 * No storage member: both transforms read their inputs and write the caller's destination. Thus the
 * module holds no key and no state between calls.
 *
 * @var SnmpCryptoVars::work
 *                                    the caller's working set for the hash and the cipher
 * @var SnmpCryptoVars::key
 *                                    what a password-to-key derivation reads, and where its key lands
 * @var SnmpCryptoVars::priv
 *                                    what the privacy transform reads and where it writes
 * @var SnmpCryptoVars::ok
 *                                    a call's true/false outcome
 * @var SnmpCryptoNs::localize_key
 *                                  derive the engine-localized key from a password
 * @var SnmpCryptoNs::aes_cfb128
 *                                  run CFB128-AES-128 over @c priv.in into @c priv.out
 */
typedef struct
{
    embed_u8 *work;       ///< ::PROTOCORE_SNMP_USM_WORK octets that start on IDEMIP_ALIGN, alive across the call
    SnmpUsmKeyArgs key;   ///< what a derivation reads and writes
    SnmpUsmPrivArgs priv; ///< what the privacy transform reads and writes
    embed_bool ok;
} SnmpCryptoVars;

/** @brief The operands and the outcome. */
extern SnmpCryptoVars SnmpCryptoV;

/** @brief The entries. */
typedef struct
{
    void (*const localize_key)(const embed_u8 *work);
    void (*const aes_cfb128)(const embed_u8 *work);
} SnmpCryptoNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SnmpCryptoV, or a region of the borrow at a fixed offset.
void protocore_snmp_crypto_localize_key(const embed_u8 *work);
void protocore_snmp_crypto_aes_cfb128(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SnmpCrypto.localize_key(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SnmpCryptoNs SnmpCrypto __attribute__((unused)) = {
    .localize_key = protocore_snmp_crypto_localize_key,
    .aes_cfb128 = protocore_snmp_crypto_aes_cfb128,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_V3

#endif // PROTOCORE_SNMP_CRYPTO_H
