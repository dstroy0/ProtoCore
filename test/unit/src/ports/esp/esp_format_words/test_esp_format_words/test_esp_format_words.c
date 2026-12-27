// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// Each case gives the words of a call as a 32-bit ESP die has them, and reads the entries that MMgr reads.
//
// The call puts a value of 64 bits at an even register. MMgr reads it at an even entry of the array.

#include "ports/esp/esp_format_words/esp_format_words.h"

#include <unity.h>

static embed_u32 s_aligned[PROTOCORE_ESP_ALIGNED_WORDS];

// The word at index n is n + 1. Thus each entry of the result names the word that it came from.
static const embed_u32 s_words[PROTOCORE_ESP_CALL_WORDS] = {1u, 2u, 3u,  4u,  5u,  6u,  7u,
                                                            8u, 9u, 10u, 11u, 12u, 13u, 14u};

void setUp(void)
{
    for (embed_word entry = 0u; entry < PROTOCORE_ESP_ALIGNED_WORDS; entry++)
    {
        s_aligned[entry] = 0u;
    }
}

void tearDown(void)
{
}

static void align(const char *format, embed_word first_register)
{
    EMBED_CALL(protocore_esp_words_align, EspFormatWords, .aligned = s_aligned, .format = format, .words = s_words,
               .first_register = first_register);
}

void test_words_of_32_bits_stay_in_order(void)
{
    const embed_u32 expected[5] = {1u, 2u, 3u, 4u, 0u};

    align("%d and %-08x, %5.2s then %c", 1u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, 5);
}

// printf has its format in register 0. The first word after it is register 1, and the value starts at register 2.
void test_a_wide_value_skips_the_odd_register(void)
{
    const embed_u32 expected[4] = {2u, 3u, 4u, 0u};

    align("%llu %d", 1u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, 4);
}

// sprintf has its first word in register 2, where a value of 64 bits starts at once.
void test_a_wide_value_at_an_even_register_stays(void)
{
    const embed_u32 expected[4] = {1u, 2u, 3u, 0u};

    align("%lld%u", 2u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, 4);
}

// The int goes to entry 0. The value is at registers 2 and 3 of the call, and MMgr reads it at entries 2 and 3.
void test_a_wide_value_after_an_int_starts_at_an_even_entry(void)
{
    const embed_u32 expected[5] = {1u, 0u, 2u, 3u, 4u};

    align("%d %llx %d", 1u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, 5);
}

void test_each_wide_size_and_each_double_takes_two_words(void)
{
    static const char *const formats[] = {"%jd", "%qd", "%Lf", "%llo", "%f", "%F", "%e",
                                          "%E",  "%g",  "%G",  "%a",   "%A", "%lf"};
    const embed_u32 expected[3] = {2u, 3u, 0u};

    for (embed_word index = 0u; index < EMBED_SIZEOF(formats) / EMBED_SIZEOF(formats[0]); index++)
    {
        setUp();
        align(formats[index], 1u);
        TEST_ASSERT_EQUAL_UINT32_ARRAY_MESSAGE(expected, s_aligned, 3, formats[index]);
    }
}

void test_each_other_size_takes_one_word(void)
{
    static const char *const formats[] = {"%ld%d", "%hd%d", "%hhd%d", "%zu%d", "%td%d", "%p%d"};
    const embed_u32 expected[3] = {1u, 2u, 0u};

    for (embed_word index = 0u; index < EMBED_SIZEOF(formats) / EMBED_SIZEOF(formats[0]); index++)
    {
        setUp();
        align(formats[index], 1u);
        TEST_ASSERT_EQUAL_UINT32_ARRAY_MESSAGE(expected, s_aligned, 3, formats[index]);
    }
}

void test_a_star_takes_one_word_for_the_width_and_one_for_the_precision(void)
{
    const embed_u32 expected[5] = {1u, 2u, 4u, 5u, 0u};

    align("%*.*f", 1u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, 5);
}

void test_a_percent_sign_takes_no_word(void)
{
    const embed_u32 expected[2] = {1u, 0u};

    align("100%% of %d", 1u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, 2);
}

void test_a_format_with_no_conversion_copies_nothing(void)
{
    const embed_u32 expected[PROTOCORE_ESP_ALIGNED_WORDS] = {0u};

    align("text", 1u);
    align("", 1u);
    align("cut %", 1u);
    align("cut %ll", 1u);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(expected, s_aligned, PROTOCORE_ESP_ALIGNED_WORDS);
}

void test_an_argument_past_the_last_word_stays_zero(void)
{
    align("%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d", 1u);
    TEST_ASSERT_EQUAL_UINT32(14u, s_aligned[13]);
    TEST_ASSERT_EQUAL_UINT32(0u, s_aligned[14]);

    setUp();
    align("%d%d%d%d%d%d%d%d%d%d%d%d%d%d%*d", 1u);
    TEST_ASSERT_EQUAL_UINT32(14u, s_aligned[13]);
    TEST_ASSERT_EQUAL_UINT32(0u, s_aligned[14]);
}

// Thirteen ints leave one word. A value of 64 bits needs two. Thus the walk ends in front of it.
void test_a_wide_value_with_one_word_left_is_not_copied(void)
{
    align("%d%d%d%d%d%d%d%d%d%d%d%d%d%lld", 1u);
    TEST_ASSERT_EQUAL_UINT32(13u, s_aligned[12]);
    TEST_ASSERT_EQUAL_UINT32(0u, s_aligned[14]);
    TEST_ASSERT_EQUAL_UINT32(0u, s_aligned[15]);
}
