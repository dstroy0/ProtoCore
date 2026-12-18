// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_MLDSA_H
#define PROTOCORE_MLDSA_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file mldsa.h
 * @brief ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204): key generation, signature and verification.
 *
 * This module is the Module-Lattice-Based Digital Signature Algorithm. Its key generation is ML-DSA.KeyGen_internal,
 * from a seed of 32 octets. @ref MlDsaNs::sign and @ref MlDsaNs::verify take the message in
 * one of four forms:
 * - PROTOCORE_MLDSA_PURE: ML-DSA.Sign and ML-DSA.Verify of sec 5.2 and 5.3. M' = 0 || |ctx| || ctx || M.
 * - PROTOCORE_MLDSA_PREHASH: HashML-DSA of sec 5.4. M' = 1 || |ctx| || ctx || OID || PH(M), under one hash of
 *   pqc_prehash.h. The hash must give at least lambda bits of strength: 128 for ML-DSA-44, 192 for ML-DSA-65 and 256
 *   for ML-DSA-87. A sign and a verify refuse a weaker hash.
 * - PROTOCORE_MLDSA_INTERNAL: ML-DSA.Sign_internal and ML-DSA.Verify_internal on M' as the caller gives it.
 * - PROTOCORE_MLDSA_MU: the internal forms on the message representative mu of 64 octets, as the caller gives it.
 *   @ref MlDsaNs::mu makes mu from the public key and a pure or a pre-hash message, as Compute-mu of RFC 9881
 *   Appendix D does. Thus a caller can hash the message apart from the signer.
 *
 * @ref MlDsaNs::keygen and @ref MlDsaNs::sign take xi and rnd from the approved generator of hmac_drbg.h, as FIPS 204
 * sec 3.6.1 requires. Thus a signature of @ref MlDsaNs::sign is the hedged variant. @ref MlDsaNs::keygen_internal and
 * @ref MlDsaNs::sign_internal take xi and rnd from the caller. They are ML-DSA.KeyGen_internal and the signature
 * with a given rnd, for the NIST vectors and for a key from a stored seed. A NULL rnd selects the deterministic
 * variant, in which rnd is 32 zero octets.
 *
 * A context string is at most 255 octets. Each entry refuses a longer one.
 *
 * @c work is PROTOCORE_MLDSA_BORROW secure bytes the CALLER took, or PROTOCORE_MLDSA_VERIFY_BORROW bytes for a
 * verification or a mu. The call does not keep it after it returns. A key generation and a signature leave secret
 * values in it. The caller releases it, and the pool wipes it on release.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief The parameter sets of FIPS 204 Table 1. */
#define PROTOCORE_MLDSA_44 0u
#define PROTOCORE_MLDSA_65 1u
#define PROTOCORE_MLDSA_87 2u

/** @brief The key and signature sizes of FIPS 204 Table 2. */
#define PROTOCORE_MLDSA44_PK_BYTES 1312u
#define PROTOCORE_MLDSA44_SK_BYTES 2560u
#define PROTOCORE_MLDSA44_SIG_BYTES 2420u
#define PROTOCORE_MLDSA65_PK_BYTES 1952u
#define PROTOCORE_MLDSA65_SK_BYTES 4032u
#define PROTOCORE_MLDSA65_SIG_BYTES 3309u
#define PROTOCORE_MLDSA87_PK_BYTES 2592u
#define PROTOCORE_MLDSA87_SK_BYTES 4896u
#define PROTOCORE_MLDSA87_SIG_BYTES 4627u

/** @brief The seed of a key, the randomness of a signature, mu, and the longest context. */
#define PROTOCORE_MLDSA_SEED_BYTES 32u
#define PROTOCORE_MLDSA_RND_BYTES 32u
#define PROTOCORE_MLDSA_MU_BYTES 64u
#define PROTOCORE_MLDSA_CTX_MAX 255u

/** @brief The forms of the message. */
#define PROTOCORE_MLDSA_PURE 0u
#define PROTOCORE_MLDSA_PREHASH 1u
#define PROTOCORE_MLDSA_INTERNAL 2u
#define PROTOCORE_MLDSA_MU 3u

/** @brief The message of a signature or a verification, and its form. */
typedef struct
{
    const uint8_t *msg; ///< M, or M' for the internal form, or mu for the mu form
    size_t msg_len;     ///< its length: 64 for the mu form
    const uint8_t *ctx; ///< the context string of the pure and the pre-hash forms
    size_t ctx_len;     ///< its length, at most PROTOCORE_MLDSA_CTX_MAX
    uint8_t form;       ///< PROTOCORE_MLDSA_PURE, _PREHASH, _INTERNAL or _MU
    uint8_t hash;       ///< the PROTOCORE_PQC_HASH_* of the pre-hash form
} MlDsaMessage;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*keygen)(uint8_t *, uint8_t, uint8_t *, uint8_t *, uint8_t *);
    embed_bool (*keygen_internal)(uint8_t *, uint8_t, const uint8_t *, uint8_t *, uint8_t *);
    embed_bool (*sign)(uint8_t *, uint8_t, const uint8_t *, const MlDsaMessage *, uint8_t *);
    embed_bool (*sign_internal)(uint8_t *, uint8_t, const uint8_t *, const MlDsaMessage *, const uint8_t *, uint8_t *);
    embed_bool (*verify)(uint8_t *, uint8_t, const uint8_t *, size_t, const MlDsaMessage *, const uint8_t *, size_t);
    embed_bool (*mu)(uint8_t *, uint8_t, const uint8_t *, size_t, const MlDsaMessage *, uint8_t *);
    embed_bool (*key_check)(uint8_t *, uint8_t, const uint8_t *, uint8_t *);
    embed_bool (*sizes)(uint8_t, size_t *, size_t *, size_t *);
} MlDsaNs;
PROTOCORE_NS_LAYOUT(MlDsaNs, keygen, keygen_internal, sign, sign_internal, verify, mu, key_check, sizes);

/**
 * @brief A key pair from a seed that the approved generator gives (FIPS 204 Algorithm 1).
 * @param work      PROTOCORE_MLDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set       PROTOCORE_MLDSA_44, _65 or _87
 * @param pk        the public key out
 * @param sk        the private key out
 * @param seed_out  PROTOCORE_MLDSA_SEED_BYTES octets out: the seed xi of the key, the private key form of RFC 9881
 *                  sec 6. NULL when the caller does not keep the seed.
 * @return EMBED_FALSE for an unknown set or a NULL pointer. It is also EMBED_FALSE when the approved generator gives
 *         no seed: no noise source, a failed health test, or the error state of the generator.
 */
embed_bool protocore_mldsa_keygen(uint8_t *work, uint8_t set, uint8_t *pk, uint8_t *sk, uint8_t *seed_out);

/**
 * @brief A key pair from @p seed (FIPS 204 Algorithm 6).
 * @param work  PROTOCORE_MLDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set   PROTOCORE_MLDSA_44, _65 or _87
 * @param seed  xi, PROTOCORE_MLDSA_SEED_BYTES octets
 * @param pk    the public key out
 * @param sk    the private key out
 * @return EMBED_FALSE for an unknown set or a NULL pointer.
 */
embed_bool protocore_mldsa_keygen_internal(uint8_t *work, uint8_t set, const uint8_t *seed, uint8_t *pk, uint8_t *sk);

/**
 * @brief Sign @p message with @p sk and an rnd that the approved generator gives (FIPS 204 Algorithms 2 and 4).
 * @param work     PROTOCORE_MLDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      PROTOCORE_MLDSA_44, _65 or _87
 * @param sk       the private key
 * @param message  the message and its form
 * @param sig      the signature out, of the size of the set
 * @return EMBED_FALSE for an unknown set or form, a long context, a weak hash, a bad mu length or a NULL pointer. It
 *         is also EMBED_FALSE when the approved generator gives no rnd.
 */
embed_bool protocore_mldsa_sign(uint8_t *work, uint8_t set, const uint8_t *sk, const MlDsaMessage *message,
                                uint8_t *sig);

/**
 * @brief Sign @p message with @p sk and the given @p rnd (FIPS 204 Algorithms 2, 4 and 7).
 * @param work     PROTOCORE_MLDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      PROTOCORE_MLDSA_44, _65 or _87
 * @param sk       the private key
 * @param message  the message and its form
 * @param rnd      PROTOCORE_MLDSA_RND_BYTES random octets, or NULL for the deterministic variant
 * @param sig      the signature out, of the size of the set
 * @return EMBED_FALSE for an unknown set or form, a long context, a weak hash, a bad mu length or a NULL pointer.
 */
embed_bool protocore_mldsa_sign_internal(uint8_t *work, uint8_t set, const uint8_t *sk, const MlDsaMessage *message,
                                         const uint8_t *rnd, uint8_t *sig);

/**
 * @brief Verify @p sig on @p message under @p pk (FIPS 204 Algorithms 3, 5 and 8).
 * @param work     PROTOCORE_MLDSA_VERIFY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      PROTOCORE_MLDSA_44, _65 or _87
 * @param pk       the public key
 * @param pk_len   its length, which must be exact
 * @param message  the message and its form
 * @param sig      the signature
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when the signature is valid.
 */
embed_bool protocore_mldsa_verify(uint8_t *work, uint8_t set, const uint8_t *pk, size_t pk_len,
                                  const MlDsaMessage *message, const uint8_t *sig, size_t sig_len);

/**
 * @brief mu = H(H(pk, 64) || M', 64) of a pure or a pre-hash message (RFC 9881 Appendix D, Compute-mu).
 * @param work     PROTOCORE_MLDSA_VERIFY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      PROTOCORE_MLDSA_44, _65 or _87
 * @param pk       the public key
 * @param pk_len   its length, which must be exact
 * @param message  the message, of the form PROTOCORE_MLDSA_PURE or _PREHASH
 * @param mu       PROTOCORE_MLDSA_MU_BYTES octets out
 * @return EMBED_FALSE for an unknown set or form, a bad length, a long context, a weak hash or a NULL pointer.
 */
embed_bool protocore_mldsa_mu(uint8_t *work, uint8_t set, const uint8_t *pk, size_t pk_len, const MlDsaMessage *message,
                              uint8_t *mu);

/**
 * @brief The public key of an expanded private key, and a check that the parts of the private key agree.
 *
 * The call makes t again from rho, s1 and s2, as ML-DSA.KeyGen_internal does. The low bits of t must equal the t0
 * of @p sk. H(pk, 64) must equal the tr of @p sk. Each coefficient of s1 and s2 must be in [-eta, eta]. RFC 9881
 * sec 8.2 and Appendix C.4 give private keys that fail this check.
 * @param work  PROTOCORE_MLDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set   PROTOCORE_MLDSA_44, _65 or _87
 * @param sk    the expanded private key
 * @param pk    the public key out. It is complete only when the call returns EMBED_TRUE.
 * @return EMBED_FALSE when the parts disagree, for an unknown set or for a NULL pointer.
 */
embed_bool protocore_mldsa_key_check(uint8_t *work, uint8_t set, const uint8_t *sk, uint8_t *pk);

/**
 * @brief The key and signature sizes of @p set.
 * @return EMBED_FALSE for an unknown set. Each NULL pointer receives nothing.
 */
embed_bool protocore_mldsa_sizes(uint8_t set, size_t *pk_len, size_t *sk_len, size_t *sig_len);

/** @brief Module namespace. */
PROTOCORE_NS MlDsaNs MlDsa PROTOCORE_UNUSED = {.keygen = protocore_mldsa_keygen,
                                               .keygen_internal = protocore_mldsa_keygen_internal,
                                               .sign = protocore_mldsa_sign,
                                               .sign_internal = protocore_mldsa_sign_internal,
                                               .verify = protocore_mldsa_verify,
                                               .mu = protocore_mldsa_mu,
                                               .key_check = protocore_mldsa_key_check,
                                               .sizes = protocore_mldsa_sizes};

EMBED_END_DECLS

#endif // PROTOCORE_MLDSA_H
