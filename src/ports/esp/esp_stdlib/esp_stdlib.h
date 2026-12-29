// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_stdlib.h
 * @brief The sort, the numbers, the letters and the floor that the vendor objects of an ESP die call.
 *
 * esp_runtime.c gives these functions the names of the C library.
 *
 * This module includes no ESP-IDF header. Thus a host build compiles it and tests it.
 */

#ifndef PROTOCORE_ESP_STDLIB_H
#define PROTOCORE_ESP_STDLIB_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/** @brief The order of two elements: below 0, 0, or above 0. ISO C 7.22.5.2 has this form. */
typedef int (*EspOrder)(const void *left, const void *right);

/**
 * @brief Sorts @p count elements of @p size octets at @p base, with no memory of its own.
 *
 * The sort is a heap sort. Its time is count * log(count) for each input. Equal elements can change their order.
 */
void protocore_esp_sort(void *base, embed_word count, embed_word size, EspOrder order);

/**
 * @brief Writes @p value in base @p base to @p out, with a NUL behind it.
 *
 * @param value    the number without its sign
 * @param negative EMBED_TRUE writes a minus sign first
 * @param out      room for 34 octets: a sign, 32 digits and the NUL
 * @param base     2 to 36. Each other base writes the empty text
 * @return         @p out, or EMBED_NULL for a base out of the bounds
 */
char *protocore_esp_digits(embed_u32 value, embed_bool negative, char *out, int base);

/**
 * @brief The decimal number at the start of @p text: white space, one sign, then the digits.
 *
 * @return the number, 0 for no digit, and the nearest limit of 32 bits for a number past it
 */
embed_i32 protocore_esp_number(const char *text);

/** @brief If @p character is a space, a tab, a line feed, a vertical tab, a form feed or a carriage return. */
embed_bool protocore_esp_is_space(int character);

/** @brief The small letter of a large ASCII letter. Each other value comes back as it is. */
int protocore_esp_to_lower(int character);

/** @brief The large letter of a small ASCII letter. Each other value comes back as it is. */
int protocore_esp_to_upper(int character);

/** @brief The largest whole number that is not above @p value. A NaN and an infinity come back as they are. */
double protocore_esp_floor(double value);

EMBED_END_DECLS

#endif // PROTOCORE_ESP_STDLIB_H
