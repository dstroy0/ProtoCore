// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file octets.h
 * @brief Compare and search a run of octets of any length, and read no octet behind it.
 *
 * MMgr reads whole words. memor.cmp and memor.chr thus need a region that a program can read up to the next whole word.
 * A short text, a field of a message or the end of a buffer does not have that. These calls give MMgr the whole words
 * of the run. They copy the rest, which is less than one word, into a word of their own.
 *
 * The time of a compare depends on the octets. Thus a secret must not go through it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_OCTETS_H
#define PROTOCORE_OCTETS_H

#include "protocore_config.h" // the entry point: the widths

#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

/** @brief True when the @p count octets at @p left are the same as those at @p right. */
static inline embed_bool protocore_octets_eq(const void *left, const void *right, embed_word count)
{
    const embed_word rest = count % EMBED_SIZEOF(embed_word);
    const embed_word whole = count - rest;
    if (whole > 0u && EMBED_CALL(memor.cmp, MemoriaCfg, .src = left, .other = right, .bytes = whole) != 0)
    {
        return EMBED_FALSE;
    }
    if (rest == 0u)
    {
        return EMBED_TRUE;
    }
    embed_word left_end = 0u;
    embed_word right_end = 0u;
    // Explicit casts step over the whole words, in octets
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &left_end, .src = (const embed_u8 *)left + whole, .bytes = rest);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &right_end, .src = (const embed_u8 *)right + whole, .bytes = rest);
    return (embed_bool)(left_end == right_end);
}

/** @brief The first octet @p val in the @p count octets at @p from, or EMBED_NULL. */
static inline const void *protocore_octet_find(const void *from, embed_word count, embed_u8 val)
{
    const embed_word rest = count % EMBED_SIZEOF(embed_word);
    const embed_word whole = count - rest;
    if (whole > 0u)
    {
        const void *const found = EMBED_CALL(memor.chr, MemoriaCfg, .src = from, .bytes = whole, .val = val);
        if (found != EMBED_NULL)
        {
            return found;
        }
    }
    if (rest == 0u)
    {
        return EMBED_NULL;
    }
    const embed_u8 *const end = (const embed_u8 *)from + whole; // explicit cast: a step over the whole words, in octets
    embed_word last = 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &last, .src = end, .bytes = rest);
    // Explicit cast reads the word as its octets
    const embed_u8 *const octets = (const embed_u8 *)&last;
    const embed_u8 *const found =
        (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = octets, .bytes = rest, .val = val);
    return found != EMBED_NULL ? end + (found - octets) : EMBED_NULL;
}

EMBED_END_DECLS

#endif // PROTOCORE_OCTETS_H
