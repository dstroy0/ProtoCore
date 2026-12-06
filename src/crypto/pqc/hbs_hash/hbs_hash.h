// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef PROTOCORE_HBS_HASH_H
#define PROTOCORE_HBS_HASH_H

#include "protocore_config.h" // the entry point: the widths

/**
 * @file hbs_hash.h
 * @brief The hash of the stateful hash-based signatures: SHA-256 or SHAKE256 at a width of 24 or 32 octets.
 *
 * LMS (RFC 8554, RFC 9858) and XMSS (RFC 8391) use the same two hashes, and NIST SP 800-208 sec 5 approves the same
 * two widths for each. A SHA-256 output of 24 octets is the leftmost 24 octets of the digest. A SHAKE256 output of
 * n octets is the first n octets of the squeeze.
 *
 * Each helper works in one hash region of PROTOCORE_HBS_HASH_REGION bytes, which the caller splits from its borrow. The
 * region is the hash state, then 32 octets for the SHA-256 digest. The end cuts that digest to n octets. A translation
 * unit that includes this header links crypto/hash/sha256 and crypto/hash/sha3.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "crypto/hash/sha256/sha256.h"
#include "crypto/hash/sha3/sha3.h"
#include "memoria_operor/memoria_operor.h"

/** @brief The hash families. Zero is not a family. Thus a zero row of a parameter table is not a type. */
#define PROTOCORE_HBS_FAMILY_SHA256 1u
#define PROTOCORE_HBS_FAMILY_SHAKE256 2u

/** @brief The widest output of the two families, in octets. */
#define PROTOCORE_HBS_MAX_N 32u

/** @brief The hash state of a region: a SHA-256 context or a sponge. */
#define PROTOCORE_HBS_HASH_STATE                                                                                       \
    (PROTOCORE_SHA256_BORROW > PROTOCORE_SHA3_BORROW ? PROTOCORE_SHA256_BORROW : PROTOCORE_SHA3_BORROW)

/** @brief One hash region: the hash state, then the 32 octets of the SHA-256 digest. */
#define PROTOCORE_HBS_HASH_REGION (PROTOCORE_HBS_HASH_STATE + PROTOCORE_SHA256_DIGEST_LEN)
static_assert(PROTOCORE_HBS_HASH_STATE % 8u == 0u,
              "PROTOCORE_HBS_HASH_STATE is not a multiple of 8 - the digest slot is misaligned");

/** @brief Start a hash of @p family in @p region. */
static inline void hbs_hash_begin(uint8_t *region, uint8_t family)
{
    if (family == PROTOCORE_HBS_FAMILY_SHA256)
    {
        (void)Sha256.init(region);
        return;
    }
    Sha3V.stream_args.rate = KECCAK_RATE_SHAKE256;
    Sha3V.stream_args.domain = PROTOCORE_KECCAK_DOMAIN_SHAKE;
    Sha3.stream_begin(region);
}

/** @brief Add @p len octets at @p data to the hash in @p region. */
static inline void hbs_hash_feed(uint8_t *region, uint8_t family, const uint8_t *data, size_t len)
{
    if (family == PROTOCORE_HBS_FAMILY_SHA256)
    {
        (void)Sha256.update(region, data, len);
        return;
    }
    Sha3V.feed_args.in = data;
    Sha3V.feed_args.inlen = len;
    Sha3.stream_feed(region);
}

/** @brief Write the first @p n octets of the hash in @p region to @p out. @p n is 24 or 32. */
static inline void hbs_hash_end(uint8_t *region, uint8_t family, uint8_t *out, uint8_t n)
{
    if (family == PROTOCORE_HBS_FAMILY_SHA256)
    {
        uint8_t *const digest = region + PROTOCORE_HBS_HASH_STATE;
        (void)Sha256.final(region, digest);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = digest, .bytes = n);
        return;
    }
    Sha3.stream_close(region);
    Sha3V.squeeze_args.out = out;
    Sha3V.squeeze_args.outlen = n;
    Sha3.squeeze(region);
}

/** @brief The first @p n octets of the hash of one buffer. */
static inline void hbs_hash_once(uint8_t *region, uint8_t family, const uint8_t *in, size_t len, uint8_t *out,
                                 uint8_t n)
{
    hbs_hash_begin(region, family);
    hbs_hash_feed(region, family, in, len);
    hbs_hash_end(region, family, out, n);
}

#endif // PROTOCORE_HBS_HASH_H
