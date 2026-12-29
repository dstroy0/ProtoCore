// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// The sort, the numbers, the letters and the floor of the ESP port, against the functions of the C library.

#include "ports/esp/esp_stdlib/esp_stdlib.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unity.h>

#define COUNT_MAX 64u
#define SIZE_LARGEST 13u

static uint8_t s_ours[COUNT_MAX * SIZE_LARGEST];
static uint8_t s_library[COUNT_MAX * SIZE_LARGEST];
static size_t s_size;

void setUp(void)
{
}

void tearDown(void)
{
}

// Each octet of an element counts. Thus equal elements are the same, and the two results must be the same too.
static int order(const void *left, const void *right)
{
    return memcmp(left, right, s_size);
}

void test_the_sort_gives_the_result_of_qsort(void)
{
    uint32_t state = 1u;

    for (s_size = 1u; s_size <= SIZE_LARGEST; s_size++)
    {
        for (size_t count = 0u; count <= COUNT_MAX; count++)
        {
            for (size_t at = 0u; at < count * s_size; at++)
            {
                state = state * 1103515245u + 12345u;
                s_ours[at] = (uint8_t)((state >> 16) % 5u); // few values, and thus many equal elements
                s_library[at] = s_ours[at];
            }
            protocore_esp_sort(s_ours, count, s_size, order);
            qsort(s_library, count, s_size, order);
            TEST_ASSERT_EQUAL_INT(0, memcmp(s_ours, s_library, count * s_size));
        }
    }
}

void test_the_sort_writes_nothing_past_the_elements(void)
{
    s_size = 3u;
    memset(s_ours, 0xEE, EMBED_SIZEOF(s_ours));
    memcpy(s_ours, "cccbbbaaa", 9u);
    protocore_esp_sort(s_ours, 3u, s_size, order);
    TEST_ASSERT_EQUAL_INT(0, memcmp(s_ours, "aaabbbccc", 9u));
    TEST_ASSERT_EQUAL_HEX8(0xEE, s_ours[9]);
}

void test_the_digits_are_those_of_printf(void)
{
    static const uint32_t VALUES[] = {0u,  1u,   7u,     9u,          10u,         15u,
                                      16u, 255u, 65535u, 0x40080400u, 0x7FFFFFFFu, UINT32_MAX};
    char ours[34];
    char library[34];

    for (size_t k = 0u; k < EMBED_SIZEOF(VALUES) / EMBED_SIZEOF(VALUES[0]); k++)
    {
        snprintf(library, EMBED_SIZEOF(library), "%lu", (unsigned long)VALUES[k]);
        TEST_ASSERT_EQUAL_STRING(library, protocore_esp_digits(VALUES[k], EMBED_FALSE, ours, 10));
        snprintf(library, EMBED_SIZEOF(library), "-%lu", (unsigned long)VALUES[k]);
        TEST_ASSERT_EQUAL_STRING(library, protocore_esp_digits(VALUES[k], EMBED_TRUE, ours, 10));
        snprintf(library, EMBED_SIZEOF(library), "%lx", (unsigned long)VALUES[k]);
        TEST_ASSERT_EQUAL_STRING(library, protocore_esp_digits(VALUES[k], EMBED_FALSE, ours, 16));
        snprintf(library, EMBED_SIZEOF(library), "%lo", (unsigned long)VALUES[k]);
        TEST_ASSERT_EQUAL_STRING(library, protocore_esp_digits(VALUES[k], EMBED_FALSE, ours, 8));
    }
    TEST_ASSERT_EQUAL_STRING("11111111111111111111111111111111",
                             protocore_esp_digits(UINT32_MAX, EMBED_FALSE, ours, 2));
    TEST_ASSERT_EQUAL_STRING("z", protocore_esp_digits(35u, EMBED_FALSE, ours, 36));
}

void test_a_base_out_of_the_bounds_gives_no_digits(void)
{
    char text[34] = "x";

    TEST_ASSERT_NULL(protocore_esp_digits(5u, EMBED_FALSE, text, 1));
    TEST_ASSERT_EQUAL_STRING("", text);
    TEST_ASSERT_NULL(protocore_esp_digits(5u, EMBED_FALSE, text, 37));
}

void test_the_floor_is_that_of_the_math_library(void)
{
    static const double VALUES[] = {
        0.0,    -0.0,   0.5,   -0.5,     1.0,      -1.0,  2.999999,           -2.000001,
        1e10,   -1e10,  0.1,   -0.1,     1e15,     -1e15, 4503599627370495.5, -4503599627370495.5,
        4.6e15, -1e300, 1e300, INFINITY, -INFINITY};

    for (size_t k = 0u; k < EMBED_SIZEOF(VALUES) / EMBED_SIZEOF(VALUES[0]); k++)
    {
        const double ours = protocore_esp_floor(VALUES[k]);
        const double library = floor(VALUES[k]);
        TEST_ASSERT_EQUAL_INT(0, memcmp(&ours, &library, EMBED_SIZEOF(ours))); // the sign of a zero counts too
    }
    TEST_ASSERT_TRUE(isnan(protocore_esp_floor(NAN)));
}

// strtol of the host has 64 bits, and the two limits of 32 bits bound its answer here.
void test_a_number_is_that_of_the_c_library(void)
{
    static const char *const TEXTS[] = {"0",
                                        "",
                                        "-",
                                        "+7",
                                        "-0",
                                        "  \t\n\v\f\r42x",
                                        "--5",
                                        "+-5",
                                        "abc",
                                        "007",
                                        "-0000000000000000000012",
                                        "2147483646",
                                        "2147483647",
                                        "2147483648",
                                        "-2147483647",
                                        "-2147483648",
                                        "-2147483649",
                                        "1999999999",
                                        "9999999999",
                                        "123456789012345678",
                                        "-123456789012345678",
                                        "12 34"};

    for (size_t k = 0u; k < EMBED_SIZEOF(TEXTS) / EMBED_SIZEOF(TEXTS[0]); k++)
    {
        long long library = strtoll(TEXTS[k], NULL, 10);
        library = library > INT32_MAX ? INT32_MAX : library < INT32_MIN ? INT32_MIN : library;
        TEST_ASSERT_EQUAL_INT64_MESSAGE(library, protocore_esp_number(TEXTS[k]), TEXTS[k]);
    }
}

void test_each_letter_and_space_is_that_of_the_c_library(void)
{
    for (int character = -1; character < 256; character++)
    {
        TEST_ASSERT_EQUAL_INT(isspace(character) != 0, protocore_esp_is_space(character));
        TEST_ASSERT_EQUAL_INT(tolower(character), protocore_esp_to_lower(character));
        TEST_ASSERT_EQUAL_INT(toupper(character), protocore_esp_to_upper(character));
    }
}
