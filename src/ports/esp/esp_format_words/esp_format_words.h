// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_format_words.h
 * @brief Puts the argument words of a format call at the places where MMgr reads them.
 *
 * A 32-bit ESP die passes a value of 64 bits at an even register. MMgr reads such a value at an even entry of its word
 * array. The two agree only where the first word after the format is in an even register. This step
 * walks the format, and copies each argument to its entry.
 */

#ifndef PROTOCORE_PORTS_ESP_FORMAT_WORDS_H
#define PROTOCORE_PORTS_ESP_FORMAT_WORDS_H

#include "embed_types.h"

EMBED_BEGIN_DECLS

/** @brief The argument words that a format call of a vendor object can carry after its format. */
#define PROTOCORE_ESP_CALL_WORDS 14u

/** @brief The entries of the aligned array. Each value of 64 bits can leave one empty entry in front of it. */
#define PROTOCORE_ESP_ALIGNED_WORDS 16u

/** @brief The arguments of protocore_esp_words_align. */
typedef struct
{
    uint32_t *aligned;         ///< PROTOCORE_ESP_ALIGNED_WORDS entries, each of them zero, on an 8-byte boundary
    const char *format;        ///< the terminated format of the call
    const uint32_t *words;     ///< PROTOCORE_ESP_CALL_WORDS words of the call, in register order
    embed_word first_register; ///< the register of words[0], or its word index in the memory of the call
} EspFormatWords;

/**
 * @brief Copies each argument of the format to the entry where mmgr_line_format_words reads it.
 *
 * An argument past the last word stays zero.
 */
void protocore_esp_words_align(const EspFormatWords *args);

EMBED_END_DECLS

#endif // PROTOCORE_PORTS_ESP_FORMAT_WORDS_H
