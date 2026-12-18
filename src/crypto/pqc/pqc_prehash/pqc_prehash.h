// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_PQC_PREHASH_H
#define PROTOCORE_PQC_PREHASH_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file pqc_prehash.h
 * @brief OID || PH(M), the pre-hash of HashML-DSA (FIPS 204 sec 5.4) and HashSLH-DSA (FIPS 205 sec 10.2).
 *
 * The pre-hash form signs the DER encoding of the OID of a hash, then the digest of the message under that hash. The
 * module knows the twelve hashes that FIPS 204 and FIPS 205 approve. SHAKE128 gives 256 bits, and SHAKE256 gives 512.
 *
 * @c work is PROTOCORE_PQC_PREHASH_BORROW bytes the CALLER took. The call does not keep it after it returns.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief The hashes of the pre-hash form, in the order of their names in the ACVP vectors. */
#define PROTOCORE_PQC_HASH_NONE 0u
#define PROTOCORE_PQC_HASH_SHA2_224 1u
#define PROTOCORE_PQC_HASH_SHA2_256 2u
#define PROTOCORE_PQC_HASH_SHA2_384 3u
#define PROTOCORE_PQC_HASH_SHA2_512 4u
#define PROTOCORE_PQC_HASH_SHA2_512_224 5u
#define PROTOCORE_PQC_HASH_SHA2_512_256 6u
#define PROTOCORE_PQC_HASH_SHA3_224 7u
#define PROTOCORE_PQC_HASH_SHA3_256 8u
#define PROTOCORE_PQC_HASH_SHA3_384 9u
#define PROTOCORE_PQC_HASH_SHA3_512 10u
#define PROTOCORE_PQC_HASH_SHAKE128 11u
#define PROTOCORE_PQC_HASH_SHAKE256 12u
#define PROTOCORE_PQC_HASH_COUNT 13u

/** @brief The DER OID of a hash, 11 octets, and the longest OID || PH(M). */
#define PROTOCORE_PQC_PREHASH_OID_LEN 11u
#define PROTOCORE_PQC_PREHASH_MAX (PROTOCORE_PQC_PREHASH_OID_LEN + 64u)

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*digest)(uint8_t *, uint8_t, const uint8_t *, size_t, uint8_t *, size_t *);
    uint16_t (*strength)(uint8_t);
} PqcPrehashNs;
PROTOCORE_NS_LAYOUT(PqcPrehashNs, digest, strength);

/**
 * @brief OID || PH(M) for the hash @p hash.
 * @param work     PROTOCORE_PQC_PREHASH_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param hash     one of PROTOCORE_PQC_HASH_SHA2_224 to PROTOCORE_PQC_HASH_SHAKE256
 * @param msg      the message M
 * @param msg_len  its length
 * @param out      PROTOCORE_PQC_PREHASH_MAX octets out
 * @param out_len  the length of OID || PH(M) out
 * @return EMBED_FALSE for an unknown hash or a NULL pointer.
 */
embed_bool protocore_pqc_prehash(uint8_t *work, uint8_t hash, const uint8_t *msg, size_t msg_len, uint8_t *out,
                                 size_t *out_len);

/**
 * @brief The classical strength of @p hash in bits: the lower of its collision and second preimage strengths.
 *
 * FIPS 204 sec 5.4 and FIPS 205 sec 10.2 require a pre-hash of at least lambda bits of this strength. A signer and a
 * verifier refuse a hash below the lambda of their set.
 * @return 0 for PROTOCORE_PQC_HASH_NONE or an unknown hash.
 */
uint16_t protocore_pqc_prehash_strength(uint8_t hash);

/** @brief Module namespace. */
PROTOCORE_NS PqcPrehashNs PqcPrehash PROTOCORE_UNUSED = {.digest = protocore_pqc_prehash,
                                                         .strength = protocore_pqc_prehash_strength};

EMBED_END_DECLS

#endif // PROTOCORE_PQC_PREHASH_H
