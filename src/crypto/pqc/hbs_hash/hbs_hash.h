// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_HBS_HASH_H
#define PROTOCORE_HBS_HASH_H

#include "protocore_config.h" // the entry point: the widths

/**
 * @file hbs_hash.h
 * @brief The hash of the stateful hash-based signatures: SHA-256 or SHAKE256 at a width of 24 or 32 octets.
 *
 * XMSS (RFC 8391) uses these two hashes, and NIST SP 800-208 sec 5 approves the two widths. A SHA-256 output of 24
 * octets is the leftmost 24 octets of the digest. A SHAKE256 output of n octets is the first n octets of the squeeze.
 *
 * Each helper works in one hash region of PROTOCORE_HBS_HASH_REGION bytes, which the caller splits from its borrow. The
 * region is the hash state, then 32 octets for the SHA-256 digest. The end cuts that digest to n octets. SHA-256 and
 * SHAKE256 are in idemIP.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "memoria_operor/memoria_operor.h"
#include "src/crypto/hash/sha3.h"
#include "src/sha256.h"

/** @brief The hash families. Zero is not a family. Thus a zero row of a parameter table is not a type. */
#define PROTOCORE_HBS_FAMILY_SHA256 1u
#define PROTOCORE_HBS_FAMILY_SHAKE256 2u

/** @brief The widest output of the two families, in octets. */
#define PROTOCORE_HBS_MAX_N 32u

/** @brief One hash region: the working set of the wider family, which has its digest too. */
#define PROTOCORE_HBS_HASH_REGION PROTOCORE_HBS_HASH_STATE
EMBED_STATIC_ASSERT(PROTOCORE_HBS_HASH_REGION >= IDEMIP_SHA256_STREAM_BYTES &&
                        PROTOCORE_HBS_HASH_REGION >= IDEMIP_SHA3_WORK_BYTES && PROTOCORE_HBS_HASH_REGION % 8u == 0u,
                    "PROTOCORE_HBS_HASH_STATE must hold each family and keep the next region aligned");

// The helpers exist only where LMS or XMSS calls them. Thus a build with neither one needs no SHA-256 for them.
#if PROTOCORE_ENABLE_XMSS

/** @brief Start a hash of @p family in @p region. */
static inline void hbs_hash_begin(embed_u8 *region, embed_u8 family)
{
    if (family == PROTOCORE_HBS_FAMILY_SHA256)
    {
        sha256.begin(region);
        return;
    }
    (void)sha3.begin(region, IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN); // the rate is one of FIPS 202 sec 6.2
}

/** @brief Add @p len octets at @p data to the hash in @p region. */
static inline void hbs_hash_feed(embed_u8 *region, embed_u8 family, const embed_u8 *data, embed_word len)
{
    if (family == PROTOCORE_HBS_FAMILY_SHA256)
    {
        sha256.take(region, data, len);
        return;
    }
    (void)sha3.take(region, data, len); // the sponge is open up to hbs_hash_end
}

/** @brief Write the first @p n octets of the hash in @p region to @p out. @p n is 24 or 32. */
static inline void hbs_hash_end(embed_u8 *region, embed_u8 family, embed_u8 *out, embed_u8 n)
{
    if (family == PROTOCORE_HBS_FAMILY_SHA256)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = sha256.finish(region), .bytes = n);
        return;
    }
    (void)sha3.close(region);
    (void)sha3.squeeze(region, out, n);
}

/** @brief The first @p n octets of the hash of one buffer. */
static inline void hbs_hash_once(embed_u8 *region, embed_u8 family, const embed_u8 *in, embed_word len, embed_u8 *out,
                                 embed_u8 n)
{
    hbs_hash_begin(region, family);
    hbs_hash_feed(region, family, in, len);
    hbs_hash_end(region, family, out, n);
}

#endif // PROTOCORE_ENABLE_XMSS

#endif // PROTOCORE_HBS_HASH_H
