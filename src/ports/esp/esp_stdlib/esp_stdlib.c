// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_stdlib.c
 * @brief The sort, the integer text and the floor that the vendor objects of an ESP die call.
 */

#include "ports/esp/esp_stdlib/esp_stdlib.h"

#include "memoria_operor/memoria_operor.h" // The exchange of two elements (memor.cpy).

EMBED_BEGIN_DECLS

#define ESP_BASE_MIN 2
#define ESP_BASE_MAX 36

/** @brief A double with this size has no fraction: 2^52. */
#define ESP_WHOLE_FROM 4503599627370496.0

// Exchanges the @p size octets at @p left and at @p right, a word at a time.
static void sort_exchange(embed_u8 *left, embed_u8 *right, embed_word size)
{
    embed_word at = 0u;

    while (at < size)
    {
        const embed_word rest = size - at;
        const embed_word part = rest < EMBED_SIZEOF(embed_u32) ? rest : EMBED_SIZEOF(embed_u32);
        embed_u32 left_word = 0u;
        embed_u32 right_word = 0u;

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &left_word, .src = left + at, .bytes = part);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &right_word, .src = right + at, .bytes = part);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = left + at, .src = &right_word, .bytes = part);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = right + at, .src = &left_word, .bytes = part);
        at += part;
    }
}

// Moves the element @p root down the heap of @p count elements, until no child is larger.
static void sort_sift(embed_u8 *base, embed_word root, embed_word count, embed_word size, EspOrder order)
{
    embed_word parent = root;

    while (parent < count / 2u)
    {
        embed_word child = 2u * parent + 1u;

        if (child + 1u < count && order(base + child * size, base + (child + 1u) * size) < 0)
        {
            child += 1u;
        }
        if (order(base + parent * size, base + child * size) >= 0)
        {
            return;
        }
        sort_exchange(base + parent * size, base + child * size, size);
        parent = child;
    }
}

void protocore_esp_sort(void *base, embed_word count, embed_word size, EspOrder order)
{
    embed_u8 *const first = (embed_u8 *)base;

    for (embed_word root = count / 2u; root > 0u; root--)
    {
        sort_sift(first, root - 1u, count, size, order);
    }
    for (embed_word last = count; last > 1u; last--)
    {
        sort_exchange(first, first + (last - 1u) * size, size);
        sort_sift(first, 0u, last - 1u, size, order);
    }
}

char *protocore_esp_digits(embed_u32 value, embed_bool negative, char *out, int base)
{
    if (base < ESP_BASE_MIN || base > ESP_BASE_MAX)
    {
        out[0] = '\0';
        return EMBED_NULL;
    }
    // Explicit cast: the test above holds the base from 2 to 36
    const embed_u32 radix = (embed_u32)base;
    embed_word len = negative ? 1u : 0u;

    for (embed_u32 rest = value; rest >= radix; rest /= radix)
    {
        len += 1u;
    }
    len += 1u;
    out[len] = '\0';
    embed_u32 rest = value;

    for (embed_word at = len; at > (negative ? 1u : 0u); at--)
    {
        const embed_u32 digit = rest % radix;

        // Explicit cast: the digit is below 36, and each character is ASCII
        out[at - 1u] = (char)(digit < 10u ? (embed_u32)'0' + digit : (embed_u32)'a' + digit - 10u);
        rest /= radix;
    }
    if (negative)
    {
        out[0] = '-';
    }
    return out;
}

double protocore_esp_floor(double value)
{
    // A NaN fails both compares, and it comes back here
    if (!(value > -ESP_WHOLE_FROM && value < ESP_WHOLE_FROM))
    {
        return value;
    }
    // Explicit casts: 64 bits hold each whole number below 2^52, and the first cast drops the fraction
    const double whole = (double)(embed_i64)value;

    if (whole == value)
    {
        return value;
    }
    return whole > value ? whole - 1.0 : whole;
}

EMBED_END_DECLS
