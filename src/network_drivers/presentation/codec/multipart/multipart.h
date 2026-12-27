// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_MULTIPART_H
#define PROTOCORE_MULTIPART_H

#include "network_drivers/presentation/http/http_parser/http_parser.h" // the complete type a public struct below holds by value
#include "protocore_config.h"                                          // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file multipart.h
 * @brief In-place multipart/form-data parser (RFC 7578).
 *
 * Parses the body already stored in `HttpReq::body[]`.  The parser modifies
 * the body buffer in-place by inserting null terminators. Thus `part->data`
 * pointers are valid only while the `HttpReq` lives (before `http_reset()`).
 *
 * The scan is length-bounded over `HttpReq::body_len` and matches the full
 * `\r\n--boundary` delimiter (RFC 2046). Thus a **binary** part is safe: embedded
 * NUL bytes and even the raw boundary string inside the payload do not truncate it
 * (only the true `CRLF--boundary` delimiter ends a part). Read a binary part via
 * `part->data` + `part->data_len` (the in-place NUL terminator is a convenience for
 * text parts, not a length).
 *
 * **Limitations**
 * - Maximum parts: `MAX_MULTIPART_PARTS` (default 4).
 * - Maximum total body size: `BODY_BUF_SIZE` bytes.
 * - Only `name` and `filename` are extracted from Content-Disposition;
 * other parameters are ignored.
 * - Boundary value must be ≤ `MAX_BOUNDARY_LEN` bytes (RFC 2046 cap: 70).
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_MULTIPART_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/**
 * @brief One parsed part from a multipart body.
 *
 * All char* fields point into the (modified) `HttpReq::body[]` buffer.
 * They are null-terminated and valid until `http_reset()` is called.
 */
typedef struct
{
    const char *name;     ///< Form field name from Content-Disposition, or nullptr.
    const char *filename; ///< Upload filename from Content-Disposition, or nullptr.
    const char *type;     ///< Content-Type of this part, or nullptr.
    const char *data;     ///< Part body (null-terminated in-place).
    embed_word data_len;  ///< Part body length in bytes (not counting the null).
} MultipartPart;

/**
 * @brief Container for all parsed parts of a multipart body.
 */
typedef struct
{
    MultipartPart parts[MAX_MULTIPART_PARTS]; ///< Parsed parts.
    int part_count;                           ///< Number of valid entries in parts[].
} MultipartBody;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*parse)(const embed_u8 *, HttpReq *, MultipartBody *);
    const char *(*get_field)(const embed_u8 *, const MultipartBody *, const char *);
} MultipartNs;
PROTOCORE_NS_LAYOUT(MultipartNs, parse, get_field);

/**
 * @brief Scan req's body as multipart/form-data, reading the boundary from.
 * @param work PROTOCORE_MULTIPART_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param mp Mp
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_multipart_parse(const embed_u8 *work, HttpReq *req, MultipartBody *mp);
/**
 * @brief The data pointer of the first part whose name matches field, or.
 * @param work PROTOCORE_MULTIPART_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mp Mp
 * @param field Field
 * @return The const char *.
 */
const char *protocore_multipart_get_field(const embed_u8 *work, const MultipartBody *mp, const char *field);

/** @brief Module namespace. */
PROTOCORE_NS MultipartNs Multipart PROTOCORE_UNUSED = {.parse = protocore_multipart_parse,
                                                       .get_field = protocore_multipart_get_field};

EMBED_END_DECLS

#endif // PROTOCORE_MULTIPART_H
