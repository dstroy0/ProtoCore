// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
 * @brief Put spaces in the place of each obsolete line fold in the @p len octets of a header section at @p head.
 *
 * RFC 9112 sec 5.2: "A user agent that receives an obs-fold in a response message that is not within a "message/http"
 * container MUST replace each received obs-fold with one or more SP octets". A
 * fold is a CRLF with a space or a tab behind it. The section keeps its length.
 */
static inline void protocore_http_unfold(embed_u8 *head, embed_word len)
{
    embed_word at = 0u;
    while (at < len)
    {
        const embed_u8 *const found =
            EMBED_CALL(memor.chr, MemoriaCfg, .src = head + at, .bytes = len - at, .val = '\n');
        if (found == EMBED_NULL)
        {
            return;
        }
        const embed_word lf = (embed_word)(found - head); // explicit cast: the octet is in the section
        if (lf > 0u && lf + 1u < len && head[lf - 1u] == '\r' && (head[lf + 1u] == ' ' || head[lf + 1u] == '\t'))
        {
            head[lf - 1u] = ' ';
            head[lf] = ' ';
        }
        at = lf + 1u;
    }
}

/** @brief protocore_http_list_has() with a string literal as the token. */
#define PROTOCORE_HTTP_LIST_HAS(value_, len_, token_)                                                                  \
    protocore_http_list_has((value_), (len_), (token_), EMBED_SIZEOF(token_) - 1u)

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_TOKENS_H
