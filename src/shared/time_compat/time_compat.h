// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file time_compat.h
 * @brief Reentrant UTC broken-down time, in caller storage.
 *
 * Responses are formatted from worker threads. Thus every conversion writes into caller storage. The
 * conversion is arithmetic on the count of days since the epoch, in the proleptic Gregorian calendar,
 * and it calls no runtime function.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TIME_COMPAT_H
#define PROTOCORE_TIME_COMPAT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/** @brief One instant in UTC, field by field, in the proleptic Gregorian calendar. */
typedef struct
{
    embed_i32 year;  ///< the Gregorian year, 1970 for the Unix epoch
    embed_u16 yday;  ///< the day of the year, 0 for 1 January
    embed_u8 month;  ///< the month, 0 for January to 11 for December
    embed_u8 mday;   ///< the day of the month, 1 to 31
    embed_u8 hour;   ///< 0 to 23
    embed_u8 minute; ///< 0 to 59
    embed_u8 second; ///< 0 to 59
    embed_u8 wday;   ///< the day of the week, 0 for Sunday to 6 for Saturday
} TimeCompatCivil;

/** @brief The instant a conversion reads, and the storage it fills. */
typedef struct
{
    embed_i64 epoch;      ///< seconds since the Unix epoch
    TimeCompatCivil *out; ///< the caller's destination; must be non-null
} TimeCompatArgs;

/**
 * @brief Broken-down UTC in caller storage.
 *
 * @var TimeCompatVars::args
 *                                the instant a conversion reads, and the storage it fills
 * @var TimeCompatVars::civil_out
 *                                @c args.out on success, or EMBED_NULL when the year does not fit an embed_i32
 * @var TimeCompatNs::gmtime
 *                              convert to broken-down UTC
 *
 * Reentrant: the destination is the caller's. UTC has no daylight time, and so the fields hold none.
 *
 * No storage member: nothing is held between calls.
 */
typedef struct
{
    TimeCompatArgs args;
    TimeCompatCivil *civil_out;
} TimeCompatVars;

/** @brief The operands and the outcome. */
extern TimeCompatVars TimeCompatV;

/** @brief The entries. */
typedef struct
{
    void (*const gmtime)(const embed_u8 *work);
} TimeCompatNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TimeCompatV, or a region of the borrow at a fixed offset.
void protocore_time_compat_gmtime(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TimeCompat.gmtime(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TimeCompatNs TimeCompat __attribute__((unused)) = {
    .gmtime = protocore_time_compat_gmtime,
};

EMBED_END_DECLS

#endif // PROTOCORE_TIME_COMPAT_H
