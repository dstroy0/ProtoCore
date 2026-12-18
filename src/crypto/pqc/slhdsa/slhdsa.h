// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SLHDSA_H
#define PROTOCORE_SLHDSA_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file slhdsa.h
 * @brief SLH-DSA (FIPS 205): key generation, signature and verification for the 12 parameter sets of Table 2.
 *
 * This module is the Stateless Hash-Based Digital Signature Algorithm. A key holds no state, and each key can sign up
 * to 2^64 messages. @ref SlhDsaNs::sign and @ref SlhDsaNs::verify take the message in one of three forms:
 * - PROTOCORE_SLHDSA_PURE: slh_sign and slh_verify of sec 10.2.1 and 10.3. M' = 0 || |ctx| || ctx || M.
 * - PROTOCORE_SLHDSA_PREHASH: hash_slh_sign and hash_slh_verify of sec 10.2.2 and 10.3. M' = 1 || |ctx| || ctx || OID
 *   || PH(M), under one hash of pqc_prehash.h. The hash must give at least 8n bits of strength. A sign and a verify
 *   refuse a weaker hash.
 * - PROTOCORE_SLHDSA_INTERNAL: slh_sign_internal and slh_verify_internal on M as the caller gives it.
 *
 * @ref SlhDsaNs::keygen takes SK.seed, SK.prf and PK.seed from the approved generator of hmac_drbg.h, as FIPS 205 sec
 * 10.1 requires. @ref SlhDsaNs::sign takes opt_rand from it. Thus a signature of @ref SlhDsaNs::sign is the hedged
 * variant. @ref SlhDsaNs::keygen_internal and @ref SlhDsaNs::sign_internal take the seeds and opt_rand from the caller,
 * for the NIST vectors. A NULL opt_rand selects the deterministic variant, in which opt_rand is PK.seed.
 *
 * A context string is at most 255 octets. Each entry refuses a longer one.
 *
 * @c work is PROTOCORE_SLHDSA_BORROW secure bytes the CALLER took. The call does not keep it after it returns. A key
 * generation and a signature leave secret values in it. The caller releases it, and the pool wipes it on release.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief The parameter sets of FIPS 205 Table 2. */
#define PROTOCORE_SLHDSA_SHA2_128S 0u
#define PROTOCORE_SLHDSA_SHA2_128F 1u
#define PROTOCORE_SLHDSA_SHA2_192S 2u
#define PROTOCORE_SLHDSA_SHA2_192F 3u
#define PROTOCORE_SLHDSA_SHA2_256S 4u
#define PROTOCORE_SLHDSA_SHA2_256F 5u
#define PROTOCORE_SLHDSA_SHAKE_128S 6u
#define PROTOCORE_SLHDSA_SHAKE_128F 7u
#define PROTOCORE_SLHDSA_SHAKE_192S 8u
#define PROTOCORE_SLHDSA_SHAKE_192F 9u
#define PROTOCORE_SLHDSA_SHAKE_256S 10u
#define PROTOCORE_SLHDSA_SHAKE_256F 11u
#define PROTOCORE_SLHDSA_SET_COUNT 12u

/** @brief The widest n, the longest public key, private key and signature, and the longest context. */
#define PROTOCORE_SLHDSA_N_MAX 32u
#define PROTOCORE_SLHDSA_PK_MAX 64u
#define PROTOCORE_SLHDSA_SK_MAX 128u
#define PROTOCORE_SLHDSA_SIG_MAX 49856u
#define PROTOCORE_SLHDSA_CTX_MAX 255u

/** @brief The forms of the message. */
#define PROTOCORE_SLHDSA_PURE 0u
#define PROTOCORE_SLHDSA_PREHASH 1u
#define PROTOCORE_SLHDSA_INTERNAL 2u

/** @brief The message of a signature or a verification, and its form. */
typedef struct
{
    const uint8_t *msg; ///< M
    size_t msg_len;     ///< its length
    const uint8_t *ctx; ///< the context string of the pure and the pre-hash forms
    size_t ctx_len;     ///< its length, at most PROTOCORE_SLHDSA_CTX_MAX
    uint8_t form;       ///< PROTOCORE_SLHDSA_PURE, _PREHASH or _INTERNAL
    uint8_t hash;       ///< the PROTOCORE_PQC_HASH_* of the pre-hash form
} SlhDsaMessage;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*keygen)(uint8_t *, uint8_t, uint8_t *, uint8_t *);
    embed_bool (*keygen_internal)(uint8_t *, uint8_t, const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *,
                                  uint8_t *);
    embed_bool (*sign)(uint8_t *, uint8_t, const uint8_t *, const SlhDsaMessage *, uint8_t *);
    embed_bool (*sign_internal)(uint8_t *, uint8_t, const uint8_t *, const SlhDsaMessage *, const uint8_t *, uint8_t *);
    embed_bool (*verify)(uint8_t *, uint8_t, const uint8_t *, size_t, const SlhDsaMessage *, const uint8_t *, size_t);
    embed_bool (*sizes)(uint8_t, size_t *, size_t *, size_t *);
} SlhDsaNs;
PROTOCORE_NS_LAYOUT(SlhDsaNs, keygen, keygen_internal, sign, sign_internal, verify, sizes);

/**
 * @brief A key pair from three seeds that the approved generator gives (FIPS 205 Algorithm 21).
 * @param work  PROTOCORE_SLHDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set   one of PROTOCORE_SLHDSA_SHA2_128S to PROTOCORE_SLHDSA_SHAKE_256F
 * @param pk    the public key out: PK.seed || PK.root, 2n octets
 * @param sk    the private key out: SK.seed || SK.prf || PK.seed || PK.root, 4n octets
 * @return EMBED_FALSE for an unknown set or a NULL pointer. It is also EMBED_FALSE when the approved generator gives
 *         no seed.
 */
embed_bool protocore_slhdsa_keygen(uint8_t *work, uint8_t set, uint8_t *pk, uint8_t *sk);

/**
 * @brief A key pair from @p sk_seed, @p sk_prf and @p pk_seed (FIPS 205 Algorithm 18).
 * @param work     PROTOCORE_SLHDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      one of PROTOCORE_SLHDSA_SHA2_128S to PROTOCORE_SLHDSA_SHAKE_256F
 * @param sk_seed  SK.seed, n octets
 * @param sk_prf   SK.prf, n octets
 * @param pk_seed  PK.seed, n octets
 * @param pk       the public key out, 2n octets
 * @param sk       the private key out, 4n octets
 * @return EMBED_FALSE for an unknown set or a NULL pointer.
 */
embed_bool protocore_slhdsa_keygen_internal(uint8_t *work, uint8_t set, const uint8_t *sk_seed, const uint8_t *sk_prf,
                                            const uint8_t *pk_seed, uint8_t *pk, uint8_t *sk);

/**
 * @brief Sign @p message with @p sk and an opt_rand that the approved generator gives (FIPS 205 Algorithms 22 and 23).
 * @param work     PROTOCORE_SLHDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      one of PROTOCORE_SLHDSA_SHA2_128S to PROTOCORE_SLHDSA_SHAKE_256F
 * @param sk       the private key, 4n octets
 * @param message  the message and its form
 * @param sig      the signature out, of the size of the set
 * @return EMBED_FALSE for an unknown set or form, a long context, a weak hash or a NULL pointer. It is also EMBED_FALSE
 *         when the approved generator gives no opt_rand.
 */
embed_bool protocore_slhdsa_sign(uint8_t *work, uint8_t set, const uint8_t *sk, const SlhDsaMessage *message,
                                 uint8_t *sig);

/**
 * @brief Sign @p message with @p sk and the opt_rand of the caller (FIPS 205 Algorithm 19 under 22 or 23).
 * @param work      PROTOCORE_SLHDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set       one of PROTOCORE_SLHDSA_SHA2_128S to PROTOCORE_SLHDSA_SHAKE_256F
 * @param sk        the private key, 4n octets
 * @param message   the message and its form
 * @param opt_rand  n octets, or NULL for the deterministic variant
 * @param sig       the signature out, of the size of the set
 * @return EMBED_FALSE for an unknown set or form, a long context, a weak hash or a NULL pointer.
 */
embed_bool protocore_slhdsa_sign_internal(uint8_t *work, uint8_t set, const uint8_t *sk, const SlhDsaMessage *message,
                                          const uint8_t *opt_rand, uint8_t *sig);

/**
 * @brief Verify @p sig over @p message under @p pk (FIPS 205 Algorithms 20, 24 and 25).
 * @param work     PROTOCORE_SLHDSA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param set      one of PROTOCORE_SLHDSA_SHA2_128S to PROTOCORE_SLHDSA_SHAKE_256F
 * @param pk       the public key
 * @param pk_len   its length: 2n
 * @param message  the message and its form
 * @param sig      the signature
 * @param sig_len  its length
 * @return EMBED_TRUE when the signature is valid.
 */
embed_bool protocore_slhdsa_verify(uint8_t *work, uint8_t set, const uint8_t *pk, size_t pk_len,
                                   const SlhDsaMessage *message, const uint8_t *sig, size_t sig_len);

/**
 * @brief The sizes of the keys and of a signature of @p set.
 * @return EMBED_FALSE for an unknown set. Each NULL pointer receives nothing.
 */
embed_bool protocore_slhdsa_sizes(uint8_t set, size_t *pk_len, size_t *sk_len, size_t *sig_len);

/** @brief Module namespace. */
PROTOCORE_NS SlhDsaNs SlhDsa PROTOCORE_UNUSED = {.keygen = protocore_slhdsa_keygen,
                                                 .keygen_internal = protocore_slhdsa_keygen_internal,
                                                 .sign = protocore_slhdsa_sign,
                                                 .sign_internal = protocore_slhdsa_sign_internal,
                                                 .verify = protocore_slhdsa_verify,
                                                 .sizes = protocore_slhdsa_sizes};

EMBED_END_DECLS

#endif // PROTOCORE_SLHDSA_H
