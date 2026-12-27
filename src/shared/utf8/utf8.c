// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file utf8.c
 * @brief The UTF-8 decoder, its check and its UTF-16LE form. See utf8.h.
 *
 * The octets belong to the caller, and the module keeps none of them.
 */

#include "shared/utf8/utf8.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the length of a text
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a text with no length of its own

// Decode the code point at @p octets, which has @p room octets, into @p point. Gives the octets of its sequence, or 0
// for octets that RFC 3629 sec 3 does not have as a sequence.
static embed_word utf8_take(const uint8_t *octets, embed_word room, uint32_t *point)
{
    // The marks and the lowest value of a sequence with one, two and three continuation octets
    static const struct
    {
        uint8_t lead_mask;
        uint8_t mark;
        uint32_t lowest;
    } LEADS[] = {{0xE0u, 0xC0u, 0x80u}, {0xF0u, 0xE0u, 0x800u}, {0xF8u, 0xF0u, 0x10000u}};
    const uint8_t lead = octets[0];
    if (lead < 0x80u)
    {
        *point = lead;
        return 1u;
    }
    for (embed_word form = 0u; form < sizeof(LEADS) / sizeof(LEADS[0]); form++)
    {
        if ((lead & LEADS[form].lead_mask) != LEADS[form].mark)
        {
            continue;
        }
        const embed_word length = form + 2u;
        if (length > room)
        {
            return 0u; // the end of the run cuts the sequence
        }
        // Explicit cast takes the bits of the lead that the mark does not cover
        uint32_t value = lead & (uint8_t)~LEADS[form].lead_mask;
        for (embed_word at = 1u; at < length; at++)
        {
            if ((octets[at] & 0xC0u) != 0x80u)
            {
                return 0u;
            }
            value = (value << 6) | (octets[at] & 0x3Fu);
        }
        if (value < LEADS[form].lowest || value > 0x10FFFFu || (value >= 0xD800u && value <= 0xDFFFu))
        {
            return 0u;
        }
        *point = value;
        return length;
    }
    return 0u; // a continuation octet with no lead, or a lead above 0xF7
}

// The capital letter of @p point, or @p point itself. In each row, the letters start at first and end at last, step
// apart. The capital letter is down below each of them.
static uint32_t utf8_upper(uint32_t point)
{
    static const struct
    {
        uint16_t first;
        uint16_t last;
        uint8_t step;
        uint8_t down;
    } ROWS[] = {
        {0x61u, 0x7Au, 1u, 0x20u},   {0xE0u, 0xF6u, 1u, 0x20u},   {0xF8u, 0xFEu, 1u, 0x20u},
        {0x101u, 0x12Fu, 2u, 0x1u},  {0x133u, 0x137u, 2u, 0x1u},  {0x13Au, 0x148u, 2u, 0x1u},
        {0x14Bu, 0x177u, 2u, 0x1u},  {0x17Au, 0x17Eu, 2u, 0x1u},  {0x3ACu, 0x3ACu, 1u, 0x26u},
        {0x3ADu, 0x3AFu, 1u, 0x25u}, {0x3B1u, 0x3C1u, 1u, 0x20u}, {0x3C3u, 0x3CBu, 1u, 0x20u},
        {0x3CCu, 0x3CCu, 1u, 0x40u}, {0x3CDu, 0x3CEu, 1u, 0x3Fu}, {0x430u, 0x44Fu, 1u, 0x20u},
        {0x450u, 0x45Fu, 1u, 0x50u},
    };
    if (point == 0xFFu) // its capital letter is the only one above it
    {
        return 0x178u;
    }
    for (embed_word row = 0u; row < sizeof(ROWS) / sizeof(ROWS[0]); row++)
    {
        if (point >= ROWS[row].first && point <= ROWS[row].last && (point - ROWS[row].first) % ROWS[row].step == 0u)
        {
            return point - ROWS[row].down;
        }
    }
    return point;
}

// Write one UTF-16 unit, the low octet first.
static void utf16_put(uint8_t *out, uint32_t unit)
{
    out[0] = (uint8_t)unit; // Explicit casts keep one octet of the unit each
    out[1] = (uint8_t)(unit >> 8);
}

void protocore_utf8_valid(const uint8_t *work)
{
    (void)work;
    const uint8_t *const octets = Utf8V.args.s;
    const embed_word length = Utf8V.args.n;

    Utf8V.ok = EMBED_FALSE;
    embed_word at = 0u;
    while (at < length)
    {
        uint32_t point = 0u;
        const embed_word taken = utf8_take(octets + at, length - at, &point);
        if (taken == 0u)
        {
            return;
        }
        at += taken;
    }
    Utf8V.ok = EMBED_TRUE;
}

void protocore_utf8_to_utf16le(const uint8_t *work)
{
    (void)work;
    const char *const text = Utf8V.utf16_args.text;
    uint8_t *const out = Utf8V.utf16_args.out;
    // Explicit cast reads the characters as octets with no sign
    const uint8_t *const octets = (const uint8_t *)text;

    Utf8V.n = 0u;
    Utf8V.ok = EMBED_FALSE;
    const embed_word length =
        text != NULL ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX) : 0u;
    embed_word at = 0u;
    embed_word written = 0u;
    while (at < length)
    {
        uint32_t point = 0u;
        const embed_word taken = utf8_take(octets + at, length - at, &point);
        if (taken == 0u)
        {
            return;
        }
        at += taken;
        point = Utf8V.utf16_args.upper ? utf8_upper(point) : point;
        const embed_word width = point > 0xFFFFu ? 4u : 2u;
        if (out != NULL && width > Utf8V.utf16_args.cap - written)
        {
            return;
        }
        if (out != NULL && width == 2u)
        {
            utf16_put(out + written, point);
        }
        else if (out != NULL)
        {
            // RFC 2781 sec 2.1: a point above U+FFFF is a pair of units
            utf16_put(out + written, 0xD800u + ((point - 0x10000u) >> 10));
            utf16_put(out + written + 2u, 0xDC00u + ((point - 0x10000u) & 0x3FFu));
        }
        written += width;
    }
    Utf8V.n = written;
    Utf8V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Utf8Vars Utf8V;
