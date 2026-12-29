// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the random generator of the library (crypto/rng/rng.h). idemIP has the generator itself, and its own
// suite has the vectors. These cases check the entries: what they refuse, and that no two answers are the same.

#include "crypto/rng/rng.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_bool same(const embed_u8 *one, const embed_u8 *other, embed_word len)
{
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = one, .other = other, .bytes = len) == 0);
}

// Each answer is new, also behind a new seed, and also from a generator with a borrow of its own.
void test_each_answer_is_new(void)
{
    static EMBED_ALIGN(16) embed_u8 own[PROTOCORE_RNG_BORROW];
    embed_u8 answers[4][32] = {{0}};
    TEST_ASSERT_TRUE(protocore_rng_octets(answers[0], EMBED_SIZEOF(answers[0])));
    TEST_ASSERT_TRUE(protocore_rng_octets(answers[1], EMBED_SIZEOF(answers[1])));
    protocore_rng_reseed(protocore_rng_span());
    TEST_ASSERT_TRUE(RngV.ok);
    TEST_ASSERT_TRUE(protocore_rng_octets(answers[2], EMBED_SIZEOF(answers[2])));
    RngV.fill_args.out = answers[3];
    RngV.fill_args.len = EMBED_SIZEOF(answers[3]);
    protocore_rng_fill(own);
    TEST_ASSERT_TRUE(RngV.ok);
    for (embed_word one = 0u; one < 4u; one++)
    {
        for (embed_word other = one + 1u; other < 4u; other++)
        {
            TEST_ASSERT_FALSE(same(answers[one], answers[other], EMBED_SIZEOF(answers[0])));
        }
    }
}

// No buffer and no length give no answer, and the caller sees that.
void test_a_fill_with_no_place_is_refused(void)
{
    embed_u8 octet = 0x5Au;
    TEST_ASSERT_FALSE(protocore_rng_octets(EMBED_NULL, 16u));
    TEST_ASSERT_FALSE(protocore_rng_octets(&octet, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x5Au, octet);
}
