// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_expect.h
 * @brief Read the value of an Expect field (RFC 9110 sec 10.1.1), for each version of HTTP.
 *
 * The HTTP/1.1 parser, the fields of HTTP/2 and the engine of HTTP/3 read it. The function is in the header. Thus a
 * program with one of them links no other one.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HTTP_EXPECT_H
#define PROTOCORE_HTTP_EXPECT_H

#include "protocore_config.h" // the entry point: the widths

#include "cellularum_laboro/cellularum_laboro.h"

EMBED_BEGIN_DECLS

/**
 * @brief True when an Expect value of @p len characters has the element 100-continue.
 *
 * The value is a list with no case. The call ignores each other element.
 */
static inline embed_bool protocore_http_expects_continue(const char *value, embed_word len)
{
    const embed_word want = EMBED_SIZEOF("100-continue") - 1u;
    embed_word at = 0u;
    while (at < len)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value + at, .cap = len - at, .other = " \t,");
        const embed_word element =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = value + at, .cap = len - at, .other = " \t,");
        if (element == want && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = value + at, .other = "100-continue",
                                          .cap = want, .ci = EMBED_TRUE) == want)
        {
            return EMBED_TRUE;
        }
        at += element;
    }
    return EMBED_FALSE;
}

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_EXPECT_H
