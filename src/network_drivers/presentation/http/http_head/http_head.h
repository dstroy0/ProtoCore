// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_head.h
 * @brief Read the fields of an HTTP/1.1 response head, for HTTP/2 (RFC 9113) and HTTP/3 (RFC 9114).
 *
 * Every writer of a response builds one head in the form of HTTP/1.1. HTTP/2 and HTTP/3 send the same fields in a
 * compressed section. This module gives them the fields of that head, one after the other. The first one is the
 * pseudo-header `:status`.
 *
 * A name comes in lower case, because RFC 9113 sec 8.2.1 and RFC 9114 sec 4.2 permit no other. A field of the
 * connection does not come, because the two protocols have no such field (RFC 9113 sec 8.2.2, RFC 9114 sec 4.2).
 *
 * The module has no state. The cursor of the caller has all of it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HTTP_HEAD_H
#define PROTOCORE_HTTP_HEAD_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3

EMBED_BEGIN_DECLS

/** @brief The longest field name that a cursor gives. A head with a longer one is malformed. */
#define PROTOCORE_HTTP_HEAD_NAME_MAX 64u

/** @brief What one step on a head found. */
EMBED_ENUM_BYTE(HttpHeadStep, HTTP_HEAD_NONE,
                HTTP_HEAD_FIELD,    ///< the cursor has the next field
                HTTP_HEAD_END,      ///< the empty line: the head has no more fields
                HTTP_HEAD_MALFORMED ///< a line that is no field, or a head with no empty line
);

/** @brief A place in a response head, and the field that the last step found there. */
typedef struct
{
    const char *text;                        ///< the head, from the status line to its empty line
    size_t len;                              ///< its length
    size_t at;                               ///< the start of the next line; zero before the first step
    const char *value;                       ///< the value of the field, in the text of the head
    size_t value_len;                        ///< its length
    size_t name_len;                         ///< the length of the name
    char name[PROTOCORE_HTTP_HEAD_NAME_MAX]; ///< the name of the field in lower case, with no terminator
} HttpHeadCursor;

/**
 * @brief Go to the next field of the head.
 *
 * @param cursor The place. The caller sets text and len, and sets at to zero.
 * @return ::HTTP_HEAD_FIELD with the field in the cursor, or the reason that there is none.
 */
HttpHeadStep protocore_http_head_next(HttpHeadCursor *cursor);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_HTTP_HEAD_H
