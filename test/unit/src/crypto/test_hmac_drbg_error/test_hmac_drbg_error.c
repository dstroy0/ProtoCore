// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of the error state of HMAC_DRBG (crypto/hmac_drbg/hmac_drbg.h). SP 800-90A sec 11.4.2: a generator whose
// known-answer test fails goes into an error state, and it gives no output.
//
// The suite has its own HMAC-SHA-512, and that one gives a wrong MAC. Thus the known-answer test fails.

#include "crypto/hmac_drbg/hmac_drbg.h"
#include "crypto/mac/hmac_sha512/hmac_sha512.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

static uint8_t g_work[PROTOCORE_HMAC_DRBG_BORROW] __attribute__((aligned(8)));
static uint8_t g_out[64];
static const uint8_t INPUT[PROTOCORE_HMAC_DRBG_ENTROPY_MIN] = {1u};

embed_bool protocore_hmac_sha512_init(uint8_t *work, const uint8_t *key, size_t key_len)
{
    (void)work;
    (void)key;
    (void)key_len;
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha512_update(uint8_t *work, const uint8_t *data, size_t len)
{
    (void)work;
    (void)data;
    (void)len;
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha512_final(uint8_t *work, uint8_t *out)
{
    (void)work;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x5Au, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha512_mac(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                                     uint8_t *out)
{
    (void)key;
    (void)key_len;
    (void)data;
    (void)len;
    return protocore_hmac_sha512_final(work, out);
}

void setUp(void)
{
}
void tearDown(void)
{
}

// The failed test puts the borrow into the error state. Each call then fails, and an uninstantiate does not end it.
void test_a_failed_known_answer_test_stops_the_generator(void)
{
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, sizeof(g_out)));
    for (size_t round = 0u; round < 2u; round++)
    {
        TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_ERROR, HmacDrbg.state(g_work));
        TEST_ASSERT_FALSE(HmacDrbg.self_test(g_work));
        TEST_ASSERT_FALSE(
            HmacDrbg.instantiate(g_work, INPUT, sizeof(INPUT), INPUT, PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
        TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, 1u));
        HmacDrbg.uninstantiate(g_work);
    }
}

// The known-answer test also ends a state that has a seed. The state then has no seed, and it has the error.
void test_the_error_ends_a_state_with_a_seed(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_work, .val = 0u, .bytes = sizeof(g_work));
    TEST_ASSERT_TRUE(
        HmacDrbg.instantiate(g_work, INPUT, sizeof(INPUT), INPUT, PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_SEEDED, HmacDrbg.state(g_work));
    TEST_ASSERT_FALSE(HmacDrbg.self_test(g_work));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_ERROR, HmacDrbg.state(g_work));
    TEST_ASSERT_FALSE(HmacDrbg.reseed(g_work, INPUT, sizeof(INPUT), NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
}
