// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_fields.h
 * @brief An HTTP/2 or HTTP/3 request, as an ::HttpReq: its header section and its body.
 *
 * The two protocols have the same rules for a request: RFC 9113 sec 8.2 and 8.3, and RFC 9114 sec 4.2 and 4.3. The
 * engine of each one decodes the fields and gives them to this module in their order. This module examines each field,
 * and it puts the request into the ::HttpReq that the route dispatcher reads.
 *
 * This module alone moves HttpReq::parse_state of such a request. The state goes from PARSE_METHOD to PARSE_BODY, and
 * then to PARSE_COMPLETE. A refusal ends it before that: PARSE_ERROR, PARSE_ENTITY_TOO_LARGE or PARSE_URI_TOO_LONG, as
 * in the HTTP/1.1 parser. For a malformed header section, @ref HttpFieldsNs::end also gives EMBED_FALSE.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HTTP_FIELDS_H
#define PROTOCORE_HTTP_FIELDS_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3 || (PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS)

#include "network_drivers/presentation/http/http_parser/http_parser.h" // HttpReq: the request that the fields fill

EMBED_BEGIN_DECLS

/**
 * @brief The entries of the module.
 *
 * @c work is a borrow that the CALLER took. No entry reads it.
 *
 * @var HttpFieldsNs::take
 *                       put one field of the header section into the request
 * @var HttpFieldsNs::end
 *                       give the verdict on the header section
 * @var HttpFieldsNs::body
 *                       append bytes to the body of the request
 */
typedef struct
{
    void (*take)(const embed_u8 *, HttpReq *, embed_u8 *, const char *, embed_word, const char *, embed_word);
    embed_bool (*end)(const embed_u8 *, HttpReq *, embed_u8 *, embed_bool);
    void (*body)(const embed_u8 *, HttpReq *, const embed_u8 *, embed_word, embed_bool);
} HttpFieldsNs;

/**
 * @brief Put one field of the header section into the request.
 *
 * @param work A borrow. The call does not read it.
 * @param req The request, in the state PARSE_METHOD before its first field.
 * @param seen What the section has until now. The caller keeps it, and it is zero before the first field.
 * @param name The name of the field, of @p name_len characters, with the ':' of a pseudo-header.
 * @param name_len The length of the name.
 * @param value The value of the field, of @p value_len characters.
 * @param value_len The length of the value.
 */
void protocore_http_fields_take(const embed_u8 *work, HttpReq *req, embed_u8 *seen, const char *name,
                                embed_word name_len, const char *value, embed_word value_len);

/**
 * @brief Give the verdict on the header section, and set @p seen to zero for the next one.
 *
 * @param work A borrow. The call does not read it.
 * @param req The request. A refusal that a field gave stays.
 * @param seen What the section has.
 * @param last The request has no body, and it is complete. If not, it waits for its body in PARSE_BODY.
 * @return EMBED_FALSE for a malformed section. The state is then PARSE_ERROR.
 */
embed_bool protocore_http_fields_end(const embed_u8 *work, HttpReq *req, embed_u8 *seen, embed_bool last);

/**
 * @brief Append bytes to the body of a request in PARSE_BODY. The call drops the bytes of a request in another state.
 *
 * A body past BODY_BUF_SIZE sets PARSE_ENTITY_TOO_LARGE. A body with another length than the Content-Length sets
 * PARSE_ERROR at its end.
 *
 * @param work A borrow. The call does not read it.
 * @param req The request.
 * @param data The bytes. It can be EMBED_NULL when @p len is zero.
 * @param len How many bytes.
 * @param last The body ends with these bytes.
 */
void protocore_http_fields_body(const embed_u8 *work, HttpReq *req, const embed_u8 *data, embed_word len,
                                embed_bool last);

/** @brief Module namespace. */
PROTOCORE_NS HttpFieldsNs HttpFields PROTOCORE_UNUSED = {
    .take = protocore_http_fields_take, .end = protocore_http_fields_end, .body = protocore_http_fields_body};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3 || (PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS)

#endif // PROTOCORE_HTTP_FIELDS_H
