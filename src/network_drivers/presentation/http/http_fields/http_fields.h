// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_fields.h
 * @brief The header section of an HTTP/2 or HTTP/3 request, as an ::HttpReq.
 *
 * The two protocols have the same rules for a request: RFC 9113 sec 8.2 and 8.3, and RFC 9114 sec 4.2 and 4.3. The
 * engine of each one decodes the fields and gives them to this module in their order. This module examines each field,
 * and it puts the request into the ::HttpReq that the route dispatcher reads.
 *
 * A malformed request and a request past a bound are two results. For a malformed one, @ref HttpFieldsNs::end gives
 * EMBED_FALSE. For one past a bound, HttpReq::parse_state has the refusal of the HTTP/1.1 parser: PARSE_ERROR,
 * PARSE_ENTITY_TOO_LARGE or PARSE_URI_TOO_LONG.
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
    void (*take)(const uint8_t *, HttpReq *, uint8_t *, const char *, size_t, const char *, size_t);
    embed_bool (*end)(const uint8_t *, uint8_t *);
    void (*body)(const uint8_t *, HttpReq *, const uint8_t *, size_t);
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
void protocore_http_fields_take(const uint8_t *work, HttpReq *req, uint8_t *seen, const char *name, size_t name_len,
                                const char *value, size_t value_len);

/**
 * @brief Give the verdict on the header section, and set @p seen to zero for the next one.
 *
 * @param work A borrow. The call does not read it.
 * @param seen What the section has.
 * @return EMBED_FALSE for a malformed section, and the caller must not dispatch the request.
 */
embed_bool protocore_http_fields_end(const uint8_t *work, uint8_t *seen);

/**
 * @brief Append bytes to the body of the request. A body past BODY_BUF_SIZE sets PARSE_ENTITY_TOO_LARGE.
 *
 * @param work A borrow. The call does not read it.
 * @param req The request.
 * @param data The bytes. It can be NULL when @p len is zero.
 * @param len How many bytes.
 */
void protocore_http_fields_body(const uint8_t *work, HttpReq *req, const uint8_t *data, size_t len);

/** @brief Module namespace. */
PROTOCORE_NS HttpFieldsNs HttpFields PROTOCORE_UNUSED = {
    .take = protocore_http_fields_take, .end = protocore_http_fields_end, .body = protocore_http_fields_body};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3 || (PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS)

#endif // PROTOCORE_HTTP_FIELDS_H
