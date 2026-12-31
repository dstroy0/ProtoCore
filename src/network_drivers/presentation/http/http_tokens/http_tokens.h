// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_tokens.h
 * @brief Read a field value that is a list of tokens (RFC 9110 sec 5.6.1), and unfold a header section.
 *
 * The HTTP/1.1 parser, the fields of HTTP/2 and the engine of HTTP/3 read such lists. The HTTP clients unfold the
 * header section of a response. The functions are in the header. Thus a program with one of them links no other one.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HTTP_TOKENS_H
#define PROTOCORE_HTTP_TOKENS_H

#include "protocore_config.h" // the entry point: the widths

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "shared/octets/octets.h"

EMBED_BEGIN_DECLS

/**
 * @brief True when the list of @p len characters at @p value has the element @p token, of @p token_len characters.
 *
 * The match has no case, and it is on a whole element. The call ignores each other element.
 */
static inline embed_bool protocore_http_list_has(const char *value, embed_word len, const char *token,
                                                 embed_word token_len)
{
    embed_word at = 0u;
    while (at < len)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value + at, .cap = len - at, .other = " \t,");
        const embed_word element =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = value + at, .cap = len - at, .other = " \t,");
        if (element == token_len && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = value + at, .other = token,
                                               .cap = token_len, .ci = EMBED_TRUE) == token_len)
        {
            return EMBED_TRUE;
        }
        at += element;
    }
    return EMBED_FALSE;
}

/**
 * @brief Put spaces in the place of each line fold and each bare CR in the @p len octets of a header section at @p
 * head.
 *
 * RFC 9112 sec 5.2: "A user agent that receives an obs-fold in a response message that is not within a "message/http"
 * container MUST replace each received obs-fold with one or more SP octets". A
 * fold is a CRLF with a space or a tab behind it. The section keeps its length.
 *
 * RFC 9112 sec 2.2: "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR
 * with SP before processing the element". A bare CR has no LF behind it. Thus it never ends a line of the section.
 */
static inline void protocore_http_normalize(embed_u8 *head, embed_word len)
{
    embed_word at = 0u;
    while (at < len)
    {
        const embed_u8 *const found = protocore_octet_find(head + at, len - at, '\r');
        if (found == EMBED_NULL)
        {
            return;
        }
        const embed_word cr = (embed_word)(found - head); // explicit cast: the octet is in the section
        // The analyzer does not see that the caller bounds @p len by its buffer.
        const embed_bool ends = (embed_bool)(cr + 1u < len && head[cr + 1u] == '\n'); // NOSONAR(c:S3519): see above
        const embed_bool folds = (embed_bool)(ends && cr + 2u < len && (head[cr + 2u] == ' ' || head[cr + 2u] == '\t'));
        if (!ends || folds)
        {
            head[cr] = ' ';
        }
        if (folds)
        {
            head[cr + 1u] = ' ';
        }
        at = cr + 1u;
    }
}

/** @brief protocore_http_list_has() with a string literal as the token. */
#define PROTOCORE_HTTP_LIST_HAS(value_, len_, token_)                                                                  \
    protocore_http_list_has((value_), (len_), (token_), EMBED_SIZEOF(token_) - 1u)

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_TOKENS_H
