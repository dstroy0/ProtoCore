// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_crypto_hal.c
 * @brief The host arm of the RSA/MPI accelerator. See host_crypto_hal.h.
 *
 * Schoolbook multiply into a double-width product, then a bit-serial reduction from the top. The
 * peripheral reaches the same residue by Montgomery, which is why it needs m' and R^2. The answer is
 * the same value either way, which is what the arms above this are checked against.
 */

#include "ports/host/host_crypto_hal.h"

#if PROTOCORE_HOST && (PROTOCORE_RSA_MODMUL_HW || defined(PROTOCORE_RSA_CLASSIC))

EMBED_BEGIN_DECLS

// a -= m over n limbs where a >= m or top is nonzero. Both passes read every limb, and a mask selects the
// subtract. Thus the time does not depend on a, m or top. This file builds where the bignum module does not. Thus it
// holds its own copy of bn_csub_ct.
static void csub_ct(uint32_t *a, const uint32_t *m, uint32_t top, unsigned n)
{
    uint64_t borrow = 0u;
    for (unsigned i = 0; i < n; i++)
    {
        const uint64_t difference = (uint64_t)a[i] - m[i] - borrow;
        borrow = (difference >> 32) & 1u;
    }
    const uint32_t top_set = (top | (0u - top)) >> 31;
    const uint32_t subtract_mask = 0u - (top_set | ((uint32_t)borrow ^ 1u));
    borrow = 0u;
    for (unsigned i = 0; i < n; i++)
    {
        const uint64_t difference = (uint64_t)a[i] - (m[i] & subtract_mask) - borrow;
        a[i] = (uint32_t)difference;
        borrow = (difference >> 32) & 1u;
    }
}

void protocore_rsa_hw_acquire(void)
{
    // No clock, no reset, no second user. The bracket is kept so the arm's shape is the same
    // natively as on the part.
}

void protocore_rsa_hw_release(void)
{
    // The host has no clock and no reset to give back. The bracket is kept so the arm's shape is the same natively
    // as on the part.
}

// One Montgomery multiply (CIOS): t = a*b*R^-1 mod m, R = 2^(32*words). Interleaving the reduction
// with the product keeps this O(words^2) machine words, which is what the peripheral's single-shot
// MODMULT costs and what the ladders above this are written against - a bit-serial reduction would be
// 32x the work per multiply and is what makes a 1,000-round X25519 iteration crawl.
static void montmul(uint32_t *t, const uint32_t *a, const uint32_t *b, const uint32_t *m, uint32_t mprime, unsigned n)
{
    uint32_t s[PROTOCORE_RSA_HOST_MAX_WORDS + 2] = {0};
    for (unsigned i = 0; i < n; i++)
    {
        uint64_t c = 0;
        for (unsigned j = 0; j < n; j++)
        {
            uint64_t v = (uint64_t)s[j] + (uint64_t)a[j] * (uint64_t)b[i] + c;
            s[j] = (uint32_t)v;
            c = v >> 32;
        }
        uint64_t v = (uint64_t)s[n] + c;
        s[n] = (uint32_t)v;
        s[n + 1] = (uint32_t)(v >> 32);

        // u zeroes the low limb. Thus the whole accumulator shifts down one limb per round.
        uint32_t u = (uint32_t)((uint64_t)s[0] * (uint64_t)mprime);
        v = (uint64_t)s[0] + (uint64_t)u * (uint64_t)m[0];
        c = v >> 32;
        for (unsigned j = 1; j < n; j++)
        {
            v = (uint64_t)s[j] + (uint64_t)u * (uint64_t)m[j] + c;
            s[j - 1] = (uint32_t)v;
            c = v >> 32;
        }
        v = (uint64_t)s[n] + c;
        s[n - 1] = (uint32_t)v;
        s[n] = s[n + 1] + (uint32_t)(v >> 32);
    }
    csub_ct(s, m, s[n], n); // the accumulator is below 2m. Thus one masked subtract canonicalizes it
    for (unsigned i = 0; i < n; i++)
    {
        t[i] = s[i];
    }
}

void protocore_rsa_modmul(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m, uint32_t mprime,
                          const uint32_t *rinv, unsigned words)
{
    if (!z || !x || !y || !m || !rinv || words == 0u || words > PROTOCORE_RSA_HOST_MAX_WORDS)
    {
        return;
    }
    // The peripheral preloads R^2 into the result block so MODMULT hands back the plain residue
    // and not a Montgomery form. The same two steps reach it here: lift x into the Montgomery
    // domain against R^2, then multiply by y, which drops the R back out.
    uint32_t xr[PROTOCORE_RSA_HOST_MAX_WORDS];
    montmul(xr, x, rinv, m, mprime, words); // x * R^2 * R^-1 = x*R
    montmul(z, xr, y, m, mprime, words);    // x*R * y * R^-1 = x*y
}

void protocore_rsa_modexp(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m, uint32_t mprime,
                          const uint32_t *rinv, unsigned words)
{
    if (!z || !x || !y || !m || !rinv || words == 0u || words > PROTOCORE_RSA_HOST_MAX_WORDS)
    {
        return;
    }
    // The ladder runs in the Montgomery domain. x*R is the base there, and R mod m is one there.
    uint32_t one[PROTOCORE_RSA_HOST_MAX_WORDS] = {0};
    one[0] = 1u;
    uint32_t base_mont[PROTOCORE_RSA_HOST_MAX_WORDS];
    uint32_t acc[PROTOCORE_RSA_HOST_MAX_WORDS];
    uint32_t product[PROTOCORE_RSA_HOST_MAX_WORDS];
    montmul(base_mont, x, rinv, m, mprime, words); // x * R^2 * R^-1 = x*R
    montmul(acc, one, rinv, m, mprime, words);     // 1 * R^2 * R^-1 = R
    for (unsigned limb = words; limb-- > 0u;)
    {
        for (unsigned bit = 32u; bit-- > 0u;)
        {
            montmul(acc, acc, acc, m, mprime, words);
            montmul(product, acc, base_mont, m, mprime, words);
            // The mask is all ones where the bit is 1 and zero where it is 0.
            const uint32_t bit_mask = 0u - ((y[limb] >> bit) & 1u);
            for (unsigned i = 0; i < words; i++)
            {
                acc[i] ^= (acc[i] ^ product[i]) & bit_mask;
            }
        }
    }
    montmul(z, acc, one, m, mprime, words); // acc * 1 * R^-1 leaves the Montgomery domain
}

void protocore_rsa_montmul(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m, uint32_t mprime,
                           unsigned words)
{
    if (!z || !x || !y || !m || words == 0u || words > PROTOCORE_RSA_HOST_MAX_WORDS)
    {
        return;
    }
    montmul(z, x, y, m, mprime, words);
}

EMBED_END_DECLS

#endif // PROTOCORE_HOST && (PROTOCORE_RSA_MODMUL_HW || PROTOCORE_RSA_CLASSIC)
