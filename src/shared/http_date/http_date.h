// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_date.h
 * @brief The HTTP-date of RFC 9110 sec 5.6.7: its text from a Unix epoch, and the epoch from a text.
 *
 * One formatter serves each header with a time (`Date`, `Last-Modified`, `Expires`). It writes into storage of the
 * call. Thus a worker can call it at any time.
 *
 * Every rejection - no epoch, no buffer, a time that will not break down - returns 0 and leaves
 * @p out an empty string. Thus a caller that ignores the length still emits a well-formed header
 * value.
 *
 * The parse takes each of the three forms that sec 5.6.7 has: the IMF-fixdate, the RFC 850 form and the asctime form.
 * A text that names no instant gives the epoch -1.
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
 * `Sun, 06 Nov 1994 08:49:37 GMT` is 29 characters, and each date has that width. A smaller buffer gets no date: the
 * builder writes nothing and reports 0 when the result does not fit.
 */
#define PROTOCORE_HTTP_DATE_MAX 30

/** @brief The instant a format renders, and where it lands. */
typedef struct
{
    embed_i64 epoch;   ///< seconds since the Unix epoch; 0 renders empty
    char *out;         ///< where the date lands
    embed_u32 out_cap; ///< how much room it has; ::PROTOCORE_HTTP_DATE_MAX holds the whole form
} HttpDateArgs;

/** @brief What parse takes: the text of a date, and its length. */
typedef struct
{
    const char *text;    ///< the date, which needs no terminator; EMBED_NULL names no instant
    embed_word text_len; ///< its length
} HttpDateParseArgs;

/**
 * @brief The IMF-fixdate an HTTP Date header carries.
 *
 * @var HttpDateVars::args
 *                              the instant a format renders, and where it lands
 * @var HttpDateVars::n
 *                              characters written, without the NUL, or 0 on any rejection
 * @var HttpDateVars::parse_args
 *                              what parse takes: text, text_len
 * @var HttpDateVars::epoch
 *                              the instant that a parse read, or -1 for a text that names none
 * @var HttpDateNs::format
 *                            render the instant in GMT
 * @var HttpDateNs::parse
 *                            read a date in one of its three forms
 *
 * A buffer smaller than ::PROTOCORE_HTTP_DATE_MAX gets an empty text, and not a part of a date.
 *
 * The caller owns the destination, and no state stays between two calls.
 */
typedef struct
{
    HttpDateArgs args;
    HttpDateParseArgs parse_args;
    embed_i64 epoch;
    embed_u8 n;
} HttpDateVars;

/** @brief The operands and the outcome. */
extern HttpDateVars HttpDateV;

/** @brief The entries. */
typedef struct
{
    void (*const format)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
} HttpDateNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HttpDateV, or a region of the borrow at a fixed offset.
void protocore_http_date_format(const embed_u8 *work);
void protocore_http_date_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `HttpDate.format(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const HttpDateNs HttpDate __attribute__((unused)) = {
    .format = protocore_http_date_format,
    .parse = protocore_http_date_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_DATE_H
