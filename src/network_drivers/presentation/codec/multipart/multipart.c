// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file multipart.c
 * @brief In-place multipart/form-data parser implementation.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_MULTIPART

#include "cellularum_laboro/cellularum_laboro.h" // cellul.find: a quoted parameter key, and the boundary in a Content-Type
#include "memoria_operor/memoria_operor.h"
#include "multipart.h"

// Longest parameter key the header scan will match ("name=", "filename=").
#define MULTIPART_KEY_MAX 32

// Length-bounded, binary-safe forward search for needle[0..nlen) within hay[0..hlen).
// Unlike strstr, it does not stop at a NUL. Thus a body containing NUL bytes scans correctly.
static char *mem_find(char *hay, embed_word hlen, const char *needle, embed_word nlen)
{
    if (nlen == 0 || nlen > hlen)
    {
        return EMBED_NULL; // a fixed literal (2) or a length derived from an already-checked nonzero blen
    }
    for (embed_word i = 0; i + nlen <= hlen; i++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = hay + i, .other = needle, .bytes = nlen) == 0)
        {
            return hay + i;
        }
    }
    return EMBED_NULL;
}

// Extract parameter value: search for `key="<value>"` inside `src`.
// If found, null-terminates in-place and returns pointer to the value.
// Returns EMBED_NULL if not found.
static char *extract_quoted_param(const char *src, const char *key)
{
    char *p = (char *)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = src,
        .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = 0xFFFF) + 1u, .other = key,
        .other_cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = MULTIPART_KEY_MAX) + 1u,
        .ci = EMBED_FALSE);
    if (!p)
    {
        return EMBED_NULL;
    }
    p += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = MULTIPART_KEY_MAX);
    if (*p != '"')
    {
        return EMBED_NULL;
    }
    p++; // skip opening quote
    char *end = (char *)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = p,
                                   .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = p, .cap = 0xFFFF) + 1u,
                                   .other = "\"", .other_cap = EMBED_SIZEOF("\""), .ci = EMBED_FALSE);
    if (!end)
    {
        return EMBED_NULL;
    }
    *end = '\0';
    return p;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_bool protocore_multipart_parse(const embed_u8 *work, HttpReq *req, MultipartBody *mp)
{
    (void)work;

    mp->part_count = 0;

    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Content-Type");
    const char *ct = http_parser_text;
    if (!ct)
    {
        return EMBED_FALSE;
    }

    // Extract boundary value (may be quoted or unquoted)
    const char *bsearch = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = ct, .cap = MAX_VAL_LEN,
                                     .other = "boundary=", .other_cap = EMBED_SIZEOF("boundary="), .ci = EMBED_FALSE);
    if (!bsearch)
    {
        return EMBED_FALSE;
    }
    bsearch += 9;
    if (*bsearch == '"')
    {
        bsearch++;
    }

    char bval[MAX_BOUNDARY_LEN + 1];
    embed_word blen = 0;
    // blen reaching MAX_BOUNDARY_LEN (72) never terminates this loop in practice: bsearch points into
    // the stored Content-Type value, which http_parser caps at MAX_VAL_LEN-1 (47) bytes total, and
    // "boundary=" alone consumes 9+ of those - so the NUL (or a '"'/';'/' ' delimiter) is always hit first.
    while (*bsearch && *bsearch != '"' && *bsearch != ';' && *bsearch != ' ' && blen < MAX_BOUNDARY_LEN)
    {
        bval[blen++] = *bsearch++;
    }
    bval[blen] = '\0';

    if (blen == 0)
    {
        return EMBED_FALSE;
    }

    // Delimiter is "--" + boundary
    char delim[MAX_BOUNDARY_LEN + 3];
    delim[0] = '-';
    delim[1] = '-';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = delim + 2, .src = bval, .bytes = blen + 1); // includes null
    embed_word dlen = blen + 2;

    char *body = (char *)req->body;
    const char *end = body + req->body_len; // length-bounded scanning: NUL bytes in a binary part are fine

    // A part's data ends at the full "\r\n--boundary" delimiter (RFC 2046): matching only the
    // "--boundary" bytes would false-truncate a binary part that happens to contain them.
    char ddelim[MAX_BOUNDARY_LEN + 5];
    ddelim[0] = '\r';
    ddelim[1] = '\n';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ddelim + 2, .src = delim,
               .bytes = dlen); // "--boundary" (dlen bytes, no NUL)
    embed_word ddlen = dlen + 2;

    // Find the first delimiter ("--boundary"; a leading CRLF / preamble is optional here).
    char *pos = mem_find(body, (embed_word)(end - body), delim, dlen);
    if (!pos)
    {
        return EMBED_FALSE;
    }
    pos += dlen;
    if (pos + 2 <= end && pos[0] == '\r' && pos[1] == '\n')
    {
        pos += 2;
    }

    while (mp->part_count < MAX_MULTIPART_PARTS)
    {
        // "--" immediately after the delimiter marks the terminating boundary.
        if (pos + 2 <= end && pos[0] == '-' && pos[1] == '-')
        {
            break;
        }

        MultipartPart *part = &mp->parts[mp->part_count];
        part->name = EMBED_NULL;
        part->filename = EMBED_NULL;
        part->type = EMBED_NULL;
        part->data = EMBED_NULL;
        part->data_len = 0;

        // Parse the per-part headers (text) until the blank line.
        for (;;)
        {
            if (pos + 2 <= end && pos[0] == '\r' && pos[1] == '\n')
            {
                pos += 2; // blank line → start of data
                break;
            }

            char *line_end = mem_find(pos, (embed_word)(end - pos), "\r\n", 2);
            if (!line_end)
            {
                return EMBED_FALSE;
            }

            *line_end = '\0'; // null-terminate header line

            const embed_word hlen = (embed_word)(line_end - pos);

            if (hlen >= 20 && EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = pos,
                                         .other = "Content-Disposition:", .cap = 20, .ci = EMBED_TRUE))
            {
                const char *v = pos + 20;
                v += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = v, .cap = hlen - 20u, .other = " ",
                                .other_cap = EMBED_SIZEOF(" "), .ci = EMBED_FALSE);
                // Extract filename before name: filename= appears after name= in the
                // header. Thus extracting it first avoids corrupting name='s search
                // when extract_quoted_param null-terminates the value in-place.
                part->filename = extract_quoted_param(v, "filename=");
                part->name = extract_quoted_param(v, "name=");
            }
            else if (hlen >= 13 && EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = pos,
                                              .other = "Content-Type:", .cap = 13, .ci = EMBED_TRUE))
            {
                const char *v = pos + 13;
                v += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = v, .cap = hlen - 13u, .other = " ",
                                .other_cap = EMBED_SIZEOF(" "), .ci = EMBED_FALSE);
                part->type = v;
            }

            pos = line_end + 2; // next line (skip '\0' + '\n')
        }

        // Data runs from pos until the next "\r\n--boundary" (binary-safe, length-bounded).
        char *next = mem_find(pos, (embed_word)(end - pos), ddelim, ddlen);
        if (!next)
        {
            return EMBED_FALSE;
        }

        part->data = pos;
        part->data_len = (embed_word)(next - pos);
        *next = '\0'; // terminate at the CRLF so a text part is still usable as a C-string

        mp->part_count++;

        pos = next + ddlen; // past "\r\n--boundary"
        if (pos + 2 <= end && pos[0] == '\r' && pos[1] == '\n')
        {
            pos += 2;
        }
    }

    return mp->part_count > 0;
}

const char *protocore_multipart_get_field(const embed_u8 *work, const MultipartBody *mp, const char *field)
{
    (void)work;

    for (int i = 0; i < mp->part_count; i++)
    {
        if (mp->parts[i].name &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = mp->parts[i].name, .other = field,
                       .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = mp->parts[i].name,
                                         .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = field, .cap = 0xFFFF)) +
                              1u,
                       .ci = EMBED_FALSE))
        {
            return mp->parts[i].data;
        }
    }
    return EMBED_NULL;
}

#endif // PROTOCORE_ENABLE_MULTIPART
