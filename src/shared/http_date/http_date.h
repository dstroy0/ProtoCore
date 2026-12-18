// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_date.h
 * @brief Render a Unix epoch as an RFC 7231 IMF-fixdate.
 *
 * One formatter serves every header that carries a timestamp (`Date`, `Last-Modified`, `Expires`),
 * so the wire rendering is fixed in one place. The break-down writes into storage of the call, and so a
 * worker can call it at any time.
 *
 * Every rejection - no epoch, no buffer, a time that will not break down - returns 0 and leaves
 * @p out an empty string. Thus a caller that ignores the length still emits a well-formed header
 * value and not whatever the buffer held.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HTTP_DATE_H
#define PROTOCORE_HTTP_DATE_H

#include "shared/time_compat/time_compat.h" // ::TimeCompat, ::TimeCompatCivil, and the entry point behind it

EMBED_BEGIN_DECLS

/**
 * @brief Smallest buffer that holds an RFC 7231 IMF-fixdate plus its NUL.
 *
 * `Sun, 06 Nov 1994 08:49:37 GMT` is 29 characters and the format is fixed-width. Thus this is a
 * property of the protocol and not a tuning choice. A smaller buffer truncates silently,
 * because the builder writes nothing and reports 0 when the result does not fit.
 */
#define PROTOCORE_HTTP_DATE_MAX 30

/** @brief The instant a format renders, and where it lands. */
typedef struct
{
    int64_t epoch;    ///< seconds since the Unix epoch; 0 renders empty
    char *out;        ///< where the date lands
    uint32_t out_cap; ///< how much room it has; ::PROTOCORE_HTTP_DATE_MAX holds the whole form
} HttpDateArgs;

/**
 * @brief The IMF-fixdate an HTTP Date header carries.
 *
 * @var HttpDateVars::args
 *                              the instant a format renders, and where it lands
 * @var HttpDateVars::n
 *                              characters written, excluding the NUL, or 0 on any rejection
 * @var HttpDateNs::format
 *                            render the instant in GMT
 *
 * A buffer smaller than ::PROTOCORE_HTTP_DATE_MAX truncates to empty and not to a partial date,
 * because the formatter writes nothing and reports 0 when the result does not fit.
 *
 * No storage member: the destination is the caller's and nothing is held between calls.
 */
typedef struct
{
    HttpDateArgs args;
    uint8_t n;
} HttpDateVars;

/** @brief The operands and the outcome. */
extern HttpDateVars HttpDateV;

/** @brief The entries. */
typedef struct
{
    void (*const format)(const uint8_t *work);
} HttpDateNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HttpDateV, or a region of the borrow at a fixed offset.
void protocore_http_date_format(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `HttpDate.format(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const HttpDateNs HttpDate __attribute__((unused)) = {
    .format = protocore_http_date_format,
};

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_DATE_H
