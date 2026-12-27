// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_head.c
 * @brief Read the fields of an HTTP/1.1 response head. See http_head.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3

#include "ascii_persona_bitorum/ascii_persona_bitorum.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_head/http_head.h"

EMBED_BEGIN_DECLS

// The status line starts with "HTTP/1.1 ", and the three digits of the code follow (RFC 9112 sec 4).
#define HEAD_STATUS_AT 9u
#define HEAD_STATUS_LEN 3u

// The field in the cursor belongs to one HTTP/1.1 connection. RFC 9113 sec 8.2.2 and RFC 9114 sec 4.2: an endpoint
// must not generate it.
static embed_bool head_field_of_connection(const HttpHeadCursor *cursor)
{
    static const struct
    {
        const char *name;
        embed_word len;
    } FIELDS[] = {
        {"connection", EMBED_SIZEOF("connection") - 1u},
        {"keep-alive", EMBED_SIZEOF("keep-alive") - 1u},
        {"proxy-connection", EMBED_SIZEOF("proxy-connection") - 1u},
        {"transfer-encoding", EMBED_SIZEOF("transfer-encoding") - 1u},
        {"upgrade", EMBED_SIZEOF("upgrade") - 1u},
    };
    for (embed_word index = 0; index < EMBED_SIZEOF(FIELDS) / EMBED_SIZEOF(FIELDS[0]); index++)
    {
        if (cursor->name_len == FIELDS[index].len &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = cursor->name, .other = FIELDS[index].name,
                       .bytes = FIELDS[index].len) == 0)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Take the field of the line into the cursor. A line with no name, or with a name that is too long, is malformed.
static embed_bool head_line_take(HttpHeadCursor *cursor, const char *line, embed_word line_len)
{
    // Explicit cast gives the found octet its type
    const char *const colon =
        (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = line, .bytes = line_len, .val = (embed_u8)':');
    if (colon == EMBED_NULL || colon == line || (embed_word)(colon - line) > EMBED_SIZEOF(cursor->name))
    {
        return EMBED_FALSE;
    }
    cursor->name_len = (embed_word)(colon - line);
    for (embed_word index = 0; index < cursor->name_len; index++)
    {
        // Explicit casts between the octet and its character
        cursor->name[index] = (char)EMBED_CALL(ascii.lower, AsciiCfg, .byte = (embed_u8)line[index]);
    }
    // The space around a value is no part of it (RFC 9110 sec 5.5).
    const char *const rest = colon + 1;
    const embed_word rest_len = line_len - cursor->name_len - 1u;
    const embed_word before = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = rest, .cap = rest_len, .other = " \t");
    cursor->value = rest + before;
    cursor->value_len = rest_len - before;
    cursor->value_len -=
        EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = cursor->value, .cap = cursor->value_len, .other = " \t");
    return EMBED_TRUE;
}

HttpHeadStep protocore_http_head_next(HttpHeadCursor *cursor)
{
    static const char STATUS[] = ":status";
    for (;;)
    {
        const char *const line = cursor->text + cursor->at;
        const embed_bool first = (embed_bool)(cursor->at == 0u);
        const char *const end = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = line, .cap = cursor->len - cursor->at,
                                           .other = "\r\n", .other_cap = EMBED_SIZEOF("\r\n"), .ci = EMBED_FALSE);
        if (end == EMBED_NULL)
        {
            return HTTP_HEAD_MALFORMED;
        }
        const embed_word line_len = (embed_word)(end - line);
        cursor->at += line_len + EMBED_SIZEOF("\r\n") - 1u;
        if (first)
        {
            if (line_len < HEAD_STATUS_AT + HEAD_STATUS_LEN)
            {
                return HTTP_HEAD_MALFORMED;
            }
            cursor->name_len = EMBED_SIZEOF(STATUS) - 1u;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cursor->name, .src = STATUS, .bytes = EMBED_SIZEOF(STATUS) - 1u);
            cursor->value = line + HEAD_STATUS_AT;
            cursor->value_len = HEAD_STATUS_LEN;
            return HTTP_HEAD_FIELD;
        }
        if (line_len == 0u)
        {
            return HTTP_HEAD_END;
        }
        if (!head_line_take(cursor, line, line_len))
        {
            return HTTP_HEAD_MALFORMED;
        }
        if (!head_field_of_connection(cursor))
        {
            return HTTP_HEAD_FIELD;
        }
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3
