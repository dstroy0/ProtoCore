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
    while (*p == ' ')
    {
        p++;
    }
    if (EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = p, .cap = MAX_VAL_LEN, .other = ",",
                   .other_cap = EMBED_SIZEOF(","),
                   .ci = EMBED_FALSE)) // multi-range not supported -> fall back to full 200
    {
        return 0;
    }

    embed_bool have_start = EMBED_FALSE;
    embed_bool have_end = EMBED_FALSE;
    embed_word start = 0;
    embed_word end = 0;
    const embed_word SZMAX = (embed_word)-1;
    if (*p >= '0' && *p <= '9')
    {
        have_start = EMBED_TRUE;
        while (*p >= '0' && *p <= '9')
        {
            embed_word d = (embed_word)(*p++ - '0');
            // Saturate on overflow: a start past PROTOCORE_WORD_MAX is past EOF -> 416, never wraps.
            start = (start > (SZMAX - d) / 10) ? SZMAX : start * 10 + d;
        }
    }
    if (*p != '-')
    {
        n = 0; // malformed
        return n;
    }
    p++;
    if (*p >= '0' && *p <= '9')
    {
        have_end = EMBED_TRUE;
        end = 0;
        while (*p >= '0' && *p <= '9')
        {
            embed_word d = (embed_word)(*p++ - '0');
            end = (end > (SZMAX - d) / 10) ? SZMAX : end * 10 + d; // saturate -> clamps to last byte
        }
    }
    while (*p == ' ')
    {
        p++;
    }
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
