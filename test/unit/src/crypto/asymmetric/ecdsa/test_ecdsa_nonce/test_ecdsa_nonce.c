// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the nonce loop of the ECDSA sign (crypto/asymmetric/ecdsa/ecdsa.c).
//
// RFC 6979 sec 3.2 step h.3 takes the next candidate where a candidate is out of [1, n-1], and where r or s is 0. HMAC
// gives such a candidate with a probability of about 2^-32. Thus this suite has an HMAC of its own, and each case gives
// the candidates. A second implementation made the expected signatures.

#include "crypto/asymmetric/ecdsa/ecdsa.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

/** @brief The octets of a scalar and of a digest. */
#define NONCE_LEN 32u

/** @brief The HMAC calls before the first candidate (RFC 6979 sec 3.2 steps d to g). */
#define NONCE_SETUP_CALLS 4u

/** @brief The HMAC calls from one candidate to the next: the candidate, and the K and the V of step h.3. */
#define NONCE_ROUND_CALLS 3u

/** @brief The candidates that a sign takes at most. */
#define NONCE_TRIES 64u

static uint8_t s_work[PROTOCORE_ECDSA_BORROW] __attribute__((aligned(8)));
static const uint8_t (*s_candidates)[NONCE_LEN]; // the candidates of the case, and the last one comes again
static unsigned s_candidate_count;
static unsigned s_calls;

void setUp(void)
{
    s_calls = 0u;
}

void tearDown(void)
{
}

// The HMAC of the build under test. The first call of each round gives a candidate, and each other call gives zero.
embed_bool protocore_hmac_sha256_mac(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                                     uint8_t *out)
{
    (void)work;
    (void)key;
    (void)key_len;
    (void)data;
    (void)len;
    const unsigned call = s_calls;
    s_calls++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0u, .bytes = NONCE_LEN);
    if (call >= NONCE_SETUP_CALLS && (call - NONCE_SETUP_CALLS) % NONCE_ROUND_CALLS == 0u)
    {
        const unsigned round = (call - NONCE_SETUP_CALLS) / NONCE_ROUND_CALLS;
        const unsigned row = round < s_candidate_count ? round : s_candidate_count - 1u;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s_candidates[row], .bytes = NONCE_LEN);
    }
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha256_init(uint8_t *work, const uint8_t *key, size_t key_len)
{
    (void)work;
    (void)key;
    (void)key_len;
    return EMBED_FALSE;
}

embed_bool protocore_hmac_sha256_update(uint8_t *work, const uint8_t *data, size_t len)
{
    (void)work;
    (void)data;
    (void)len;
    return EMBED_FALSE;
}

embed_bool protocore_hmac_sha256_final(uint8_t *work, uint8_t *out)
{
    (void)work;
    (void)out;
    return EMBED_FALSE;
}

// The sign of the message "x" with the private scalar @p priv.
static embed_bool sign_x(const uint8_t priv[NONCE_LEN], uint8_t sig[2u * NONCE_LEN])
{
    return Ecdsa.sign(s_work, (const uint8_t *)"x", 1u, priv, sig);
}

static const uint8_t s_one[NONCE_LEN] = {[NONCE_LEN - 1u] = 1u};

// The candidates 2^256 - 1 and 0 are out of [1, n-1]. The third one is 1. Thus r is the X coordinate of G, mod n.
void test_a_candidate_out_of_the_range_is_passed_over(void)
{
    static const uint8_t candidates[3][NONCE_LEN] = {{0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                                      0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                                      0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                                      0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu},
                                                     {0u},
                                                     {[NONCE_LEN - 1u] = 1u}};
    static const uint8_t want[2u * NONCE_LEN] = {
        0x6Bu, 0x17u, 0xD1u, 0xF2u, 0xE1u, 0x2Cu, 0x42u, 0x47u, 0xF8u, 0xBCu, 0xE6u, 0xE5u, 0x63u, 0xA4u, 0x40u, 0xF2u,
        0x77u, 0x03u, 0x7Du, 0x81u, 0x2Du, 0xEBu, 0x33u, 0xA0u, 0xF4u, 0xA1u, 0x39u, 0x45u, 0xD8u, 0x98u, 0xC2u, 0x96u,
        0x98u, 0x88u, 0xE8u, 0x35u, 0x98u, 0x52u, 0xF2u, 0x8Bu, 0xFAu, 0x1Fu, 0x63u, 0x8Fu, 0x5Fu, 0x50u, 0x73u, 0xE8u,
        0x3Fu, 0x56u, 0x8Du, 0x32u, 0xBEu, 0x27u, 0xF8u, 0x7Bu, 0xF6u, 0xC6u, 0xC0u, 0x5Du, 0x6Au, 0xB3u, 0x0Bu, 0x17u};
    uint8_t sig[2u * NONCE_LEN];
    s_candidates = candidates;
    s_candidate_count = 3u;
    TEST_ASSERT_TRUE(sign_x(s_one, sig));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sig, sizeof(sig));
    TEST_ASSERT_EQUAL_UINT(NONCE_SETUP_CALLS + 2u * NONCE_ROUND_CALLS + 1u, s_calls);
}

// With this private scalar, the candidate 1 gives an s of 0. Thus the sign takes the next candidate, which is 2.
void test_a_candidate_with_an_s_of_zero_is_passed_over(void)
{
    static const uint8_t candidates[2][NONCE_LEN] = {{[NONCE_LEN - 1u] = 1u}, {[NONCE_LEN - 1u] = 2u}};
    static const uint8_t priv[NONCE_LEN] = {0x5Cu, 0xDAu, 0x49u, 0xFDu, 0x88u, 0x0Bu, 0x4Eu, 0xBFu, 0x62u, 0xF0u, 0x36u,
                                            0x6Eu, 0x31u, 0xB4u, 0xE8u, 0x4Au, 0x14u, 0x93u, 0xA7u, 0x38u, 0x7Eu, 0x69u,
                                            0x6Du, 0xFBu, 0xD5u, 0x31u, 0xB9u, 0x13u, 0xB2u, 0xE3u, 0x58u, 0x37u};
    static const uint8_t want[2u * NONCE_LEN] = {
        0x7Cu, 0xF2u, 0x7Bu, 0x18u, 0x8Du, 0x03u, 0x4Fu, 0x7Eu, 0x8Au, 0x52u, 0x38u, 0x03u, 0x04u, 0xB5u, 0x1Au, 0xC3u,
        0xC0u, 0x89u, 0x69u, 0xE2u, 0x77u, 0xF2u, 0x1Bu, 0x35u, 0xA6u, 0x0Bu, 0x48u, 0xFCu, 0x47u, 0x66u, 0x99u, 0x78u,
        0xB3u, 0xEBu, 0x3Du, 0x17u, 0xAFu, 0xE1u, 0x48u, 0x4Fu, 0x26u, 0x1Du, 0xE0u, 0x1Cu, 0xF6u, 0xFFu, 0xFCu, 0x21u,
        0x9Au, 0xF0u, 0x86u, 0xCAu, 0x71u, 0x6Eu, 0x03u, 0x4Bu, 0x41u, 0x8Fu, 0x33u, 0xEDu, 0xD9u, 0x7Cu, 0x76u, 0x0Bu};
    uint8_t sig[2u * NONCE_LEN];
    s_candidates = candidates;
    s_candidate_count = 2u;
    TEST_ASSERT_TRUE(sign_x(priv, sig));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sig, sizeof(sig));
}

// An HMAC that gives 0 each time gives no valid candidate. The sign ends after NONCE_TRIES of them.
void test_no_valid_candidate_gives_no_signature(void)
{
    static const uint8_t candidates[1][NONCE_LEN] = {{0u}};
    static const uint8_t none[2u * NONCE_LEN];
    uint8_t sig[2u * NONCE_LEN] = {0u};
    s_candidates = candidates;
    s_candidate_count = 1u;
    TEST_ASSERT_FALSE(sign_x(s_one, sig));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(none, sig, sizeof(sig));
    TEST_ASSERT_EQUAL_UINT(NONCE_SETUP_CALLS + NONCE_TRIES * NONCE_ROUND_CALLS, s_calls);
}
