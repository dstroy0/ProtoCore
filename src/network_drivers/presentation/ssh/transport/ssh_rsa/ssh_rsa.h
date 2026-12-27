// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_rsa.h
 * @brief SSH RSA host-key layer: NVS-backed host key, host-key signing, and "ssh-rsa" blob encoding.
 *
 * This is the SSH-specific wrapper around the RSA of idemIP. It owns the RSA-2048
 * host key of the device, which it loads from NVS. It signs handshake data with that key. It writes
 * the public key as the RFC 4253 / RFC 8332 "ssh-rsa" blob.
 *
 * The RSASSA-PKCS1-v1.5 math (verify, sign, PKCS#1 encoding, modexp) is the table ::rsa of idemIP. The same table
 * verifies the signatures of peers.
 *
 * ═══════════════════════════════════════════════════════════════════════════
 * SECURITY MODEL - PRIVATE KEY LIFETIME
 * ═══════════════════════════════════════════════════════════════════════════
 * The RSA-2048 private key MUST NEVER live in static or global memory. The private exponent is a
 * secure-pool borrow (worker.h). The load wipes and releases its source DER before it returns,
 * and the signature takes its working set from the same pool. The signature scheme is PKCS#1 v1.5
 * (RFC 8017 §8.2), "rsa-sha2-256" / "rsa-sha2-512" (RFC 8332) - only the hash and its DigestInfo OID
 * differ.
 *
 * NVS: the private key is a PKCS#8 DER in namespace "ssh_host_key" / key "priv_der". This module
 * walks n, e and d out of it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SSH_RSA_H
#define PROTOCORE_SSH_RSA_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SSH_RSA

#include "src/crypto/hash/sha512.h" // IDEMIP_SHA512_LEN: the digest of rsa-sha2-512
#include "src/sha256.h"             // IDEMIP_SHA256_LEN: the digest of rsa-sha2-256

EMBED_BEGIN_DECLS

// PROTOCORE_SSH_RSA_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

/** @brief Maximum DER size for a PKCS#1 RSAPrivateKey with 2048-bit fields. */
#define SSH_RSA_KEY_DER_MAX 1700

/**
 * @brief Key-blob type string for an RSA host key.
 *
 * Per RFC 8332 §3, the RSA *public-key blob* always carries the type string "ssh-rsa" - even when the
 * negotiated *signature* algorithm is "rsa-sha2-256" / "rsa-sha2-512". Only the signature and
 * authentication algorithm-name fields use "rsa-sha2-256". The key blob format is the same as in
 * RFC 4253 §6.6.
 */
#define SSH_RSA_PUBKEY_ALG "ssh-rsa"

/** @brief Length of SSH_RSA_PUBKEY_ALG ("ssh-rsa" = 7 bytes). */
#define SSH_RSA_PUBKEY_ALG_LEN 7

/** @brief Signature algorithm name for SHA-256 (RFC 8332). Used in the signature blob. */
#define SSH_RSA_SIG_ALG_SHA256 "rsa-sha2-256"

/** @brief Signature algorithm name for SHA-512 (RFC 8332). Used in the signature blob. */
#define SSH_RSA_SIG_ALG_SHA512 "rsa-sha2-512"

/** @brief Upper bound on the encoded "ssh-rsa" public-key blob (len+alg + mpint e + mpint n). */
#define SSH_RSA_PUBKEY_BLOB_MAX (4 + 7 + 4 + 1 + 4 + 4 + 1 + 256)

/**
 * @brief RSA-2048 public host key parameters. Allocated in BSS; contains only n and e.
 */
typedef struct
{
    embed_u8 n[PROTOCORE_RSA_KEY_BYTES]; ///< Modulus n (256 bytes, big-endian).
    embed_u8 e_bytes[4];                 ///< Public exponent e (big-endian uint32).
    embed_bool loaded;                   ///< True after protocore_ssh_rsa_load_pubkey() succeeds.
} SshRsaPubKey;

/** @brief What sign takes: msg, msg_len, hash, sig. */
typedef struct
{
    const embed_u8 *msg;
    embed_word msg_len;
    embed_word hash; ///< the octets of the digest: IDEMIP_SHA256_LEN or IDEMIP_SHA512_LEN
    embed_u8 *sig;   ///< PROTOCORE_RSA_KEY_BYTES bytes.
} SshRsaSignArgs;

/** @brief What encode_pubkey takes: out, out_len, out_cap. */
typedef struct
{
    embed_u8 *out;
    embed_word *out_len;
    embed_word out_cap;
} SshRsaEncodePubkeyArgs;

/**
 * @brief SSH RSA host-key layer: NVS-backed host key, host-key signing, and "ssh-rsa" blob encoding.
 *
 * A caller sets the members that a call takes, and calls it through ::SshRsa with the bytes that
 * it runs out of. The caller then reads the outcome off the same handle.
 *
 * @code{.c}
 *   SshRsa.load_pubkey(work);
 *   // Result: SshRsa.n
 * @endcode
 *
 * @var SshRsaVars::sign_args
 *                             what sign takes: crypto_work, msg, msg_len, hash, sig
 * @var SshRsaVars::encode_pubkey_args
 *                                      what encode_pubkey takes: out, out_len, out_cap
 * @var SshRsaVars::ok
 *                      a call's true/false outcome
 * @var SshRsaVars::n
 *                     0 on success, -1 if the key is absent or malformed
 * @var SshRsaNs::load_pubkey
 *                             load the public portion of the RSA host key into ssh_host_pubkey. ...
 * @var SshRsaNs::sign
 *                      sign msg with the RSA host key (PKCS#1 v1.5, rsa-sha2-256/512)
 * @var SshRsaNs::encode_pubkey
 *                               encode ssh_host_pubkey as the RFC 4253 §6.6 "ssh-rsa" public-key ...
 *
 * @c work is PROTOCORE_SSH_RSA_BORROW bytes that the CALLER took, at an address it knows. No call keeps it after it
 * returns. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names
 * it.
 */
typedef struct
{
    SshRsaSignArgs sign_args;
    SshRsaEncodePubkeyArgs encode_pubkey_args;
    embed_bool ok;
    int n;
} SshRsaVars;

/** @brief The operands and the outcome. */
extern SshRsaVars SshRsaV;

/** @brief The entries. */
typedef struct
{
    void (*const load_pubkey)(embed_u8 *work);
    void (*const sign)(embed_u8 *work);
    void (*const encode_pubkey)(const embed_u8 *work);
} SshRsaNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshRsaV, or a region of the borrow at a fixed offset.
void protocore_ssh_rsa_load_pubkey(embed_u8 *work);
void protocore_ssh_rsa_sign(embed_u8 *work);
void protocore_ssh_rsa_encode_pubkey(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshRsa.load_pubkey(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshRsaNs SshRsa __attribute__((unused)) = {
    .load_pubkey = protocore_ssh_rsa_load_pubkey,
    .sign = protocore_ssh_rsa_sign,
    .encode_pubkey = protocore_ssh_rsa_encode_pubkey,
};

/**
 * @brief The public half of the RSA host key: modulus and exponent, and a flag for a completed load.
 *
 * This half is public by definition. Thus a caller reads it directly, and not through the
 * namespace. Only the private exponent lives in the borrow. The transport reads @c loaded to
 * decide if it can offer an RSA host-key algorithm.
 */
extern SshRsaPubKey ssh_host_pubkey;

/**
 * @brief The PROTOCORE_SSH_RSA_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_rsa_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_RSA

#endif // PROTOCORE_SSH_RSA_H
