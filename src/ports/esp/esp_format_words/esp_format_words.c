// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_format_words.c
 * @brief The walk over a format that puts its argument words in order. See esp_format_words.h.
 */

#include "ports/esp/esp_format_words/esp_format_words.h"

#include "cellularum_laboro/cellularum_laboro.h" // the search and the spans of the format (cellul)
#include "config/platform/types.h"               // PROTOCORE_WORD_MAX

/** @brief The flags, the width digits and the point of a conversion. */
#define ESP_WORDS_FLAGS "-+ #0123456789."

/** @brief The size letters of a conversion. */
#define ESP_WORDS_SIZES "hljqLzt"

/** @brief The conversions that take a double. */
#define ESP_WORDS_DOUBLES "aAeEfFgG"

/** @brief The size letters that always name 64 bits. */
#define ESP_WORDS_WIDE_SIZES "jqL"

/** @brief The place of the walk in the two arrays. */
typedef struct
{
    embed_word taken;  ///< the words of the call that the walk passed
    embed_word placed; ///< the entries of the aligned array that the walk passed
} EspWordsPlace;

static embed_word words_span(const char *text, const char *set, embed_word set_size)
{
    return EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text, .cap = PROTOCORE_WORD_MAX, .other = set,
                      .other_cap = set_size);
}

static embed_bool words_has(const char *set, embed_word set_size, char byte)
{
    // Explicit cast keeps the bits of the character
    return EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = set, .cap = set_size, .byte = (embed_u8)byte) != EMBED_NULL;
}

// True where the conversion takes 64 bits. A double always does, and an integer does after ll, j, q or L.
static embed_bool words_wide(const char *sizes, embed_word size_count, char conversion)
{
    if (words_has(ESP_WORDS_DOUBLES, EMBED_SIZEOF(ESP_WORDS_DOUBLES) - 1u, conversion))
    {
        return EMBED_TRUE;
    }
    if (size_count == 0u)
    {
        return EMBED_FALSE;
    }
    return words_has(ESP_WORDS_WIDE_SIZES, EMBED_SIZEOF(ESP_WORDS_WIDE_SIZES) - 1u, sizes[0]) ||
           (size_count == 2u && sizes[0] == 'l');
}

// Copies one argument, and moves the place past it. False where the argument passes the end of an array.
static embed_bool words_copy(const EspFormatWords *args, EspWordsPlace *place, embed_bool wide)
{
    if (wide)
    {
        place->taken += (place->taken + args->first_register) & 1u;
        place->placed += place->placed & 1u;
    }
    const embed_word count = wide ? 2u : 1u;

    if (place->taken + count > PROTOCORE_ESP_CALL_WORDS || place->placed + count > PROTOCORE_ESP_ALIGNED_WORDS)
    {
        return EMBED_FALSE;
    }
    args->aligned[place->placed] = args->words[place->taken];
    if (wide)
    {
        args->aligned[place->placed + 1u] = args->words[place->taken + 1u];
    }
    place->taken += count;
    place->placed += count;
    return EMBED_TRUE;
}

// The next percent sign of the text at @p text, or EMBED_NULL.
static const char *words_percent(const char *text)
{
    return EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = text, .cap = PROTOCORE_WORD_MAX, .byte = '%');
}

void protocore_esp_words_align(const EspFormatWords *args)
{
    EspWordsPlace place = {0u, 0u};
    embed_bool room = EMBED_TRUE;
    const char *percent = words_percent(args->format);

    while (room && percent != EMBED_NULL)
    {
        const char *cursor = percent + 1u;
        cursor += words_span(cursor, ESP_WORDS_FLAGS, EMBED_SIZEOF(ESP_WORDS_FLAGS) - 1u);
        // Each star takes one int from the call, for the width or for the precision
        while (room && cursor[0] == '*')
        {
            room = words_copy(args, &place, EMBED_FALSE);
            cursor += 1u;
            cursor += words_span(cursor, ESP_WORDS_FLAGS, EMBED_SIZEOF(ESP_WORDS_FLAGS) - 1u);
        }
        const embed_word size_count = words_span(cursor, ESP_WORDS_SIZES, EMBED_SIZEOF(ESP_WORDS_SIZES) - 1u);
        const char conversion = cursor[size_count];

        if (conversion == '\0')
        {
            return;
        }
        if (room && conversion != '%')
        {
            room = words_copy(args, &place, words_wide(cursor, size_count, conversion));
        }
        percent = words_percent(cursor + size_count + 1u);
    }
}
