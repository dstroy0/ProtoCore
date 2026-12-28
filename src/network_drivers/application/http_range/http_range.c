// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_range.c
 * @brief Shared single-range `Range: bytes=...` parser. See http_range.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_RANGE

#include "cellularum_laboro/cellularum_laboro.h" // cellul.starts / cellul.find: the unit prefix and the multi-range comma
#include "network_drivers/application/http_range/http_range.h"

// strncasecmp, strchr

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// The number at @p text, and the count of its digits, 0 when there is none. A number above the word stays at its
// largest value. That is past the end of each file. Thus a start there is not in range, and an end there is the last
// octet.
static embed_word range_number(const char *text, embed_word *value)
{
    const embed_word largest = (embed_word)-1;
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text, .cap = MAX_VAL_LEN,
                                         .other = "0123456789", .other_cap = 11u);
    *value = 0u;
    for (embed_word k = 0u; k < digits; k++)
    {
        // Explicit cast widens a digit, 0 to 9
        const embed_word digit = (embed_word)(text[k] - '0');
        *value = (*value > (largest - digit) / 10u) ? largest : *value * 10u + digit;
    }
    return digits;
}

int protocore_http_range_http_parse_byte_range(embed_u8 *work, const char *hdr, embed_word size, embed_word *out_start,
                                               embed_word *out_end)
{
    int n = 0;
    (void)work;

    if (!hdr)
    {
        return 0;
    }
    // Require the "bytes=" unit (case-insensitive).
    if (!EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = hdr, .other = "bytes=", .cap = 6, .ci = EMBED_TRUE))
    {
        return 0;
    }
    const char *p = hdr + 6;
    p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = MAX_VAL_LEN, .other = " ", .other_cap = 2u);
    if (EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = p, .cap = MAX_VAL_LEN, .other = ",",
                   .other_cap = EMBED_SIZEOF(","),
                   .ci = EMBED_FALSE)) // multi-range not supported -> fall back to full 200
    {
        return 0;
    }

    embed_word start = 0;
    embed_word end = 0;
    embed_word digits = range_number(p, &start);
    const embed_bool have_start = (embed_bool)(digits != 0u);
    p += digits;
    if (*p != '-')
    {
        n = 0; // malformed
        return n;
    }
    p++;
    digits = range_number(p, &end);
    const embed_bool have_end = (embed_bool)(digits != 0u);
    p += digits;
    p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = MAX_VAL_LEN, .other = " ", .other_cap = 2u);
    if (*p != '\0')
    {
        n = 0; // trailing garbage -> ignore the header
        return n;
    }

    if (!have_start)
    {
        // Suffix form "bytes=-N": the last N bytes.
        if (!have_end || end == 0)
        {
            n = -1; // "-" alone, or "-0" -> unsatisfiable
            return n;
        }
        if (size == 0)
        {
            // RFC 9110 sec 14.1.2: "When a selected representation has zero length, the only
            // satisfiable form of range-spec in a GET request is a suffix-range with a non-zero
            // suffix-length." So this is satisfiable and 416 would be wrong. It covers zero bytes,
            // which an inclusive [start, end] cannot express. Thus the caller is told there is no
            // usable range and serves the whole (empty) representation with 200 - which is what
            // sec 14.2 permits a server to do with any Range it does not act on.
            return 0;
        }
        start = (end >= size) ? 0 : (size - end);
        end = size - 1;
    }
    else
    {
        if (start >= size)
        {
            n = -1; // start past EOF -> unsatisfiable
            return n;
        }
        if (!have_end || end >= size)
        {
            end = size - 1; // open-ended or clamped to last byte
        }
        if (start > end)
        {
            return -1;
        }
    }
    *out_start = start;
    *out_end = end;
    return 1;
}

#endif // PROTOCORE_ENABLE_RANGE
