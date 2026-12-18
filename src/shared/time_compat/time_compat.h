// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/** @brief One instant in UTC, field by field, in the proleptic Gregorian calendar. */
typedef struct
{
    int32_t year;   ///< the Gregorian year, 1970 for the Unix epoch
    uint16_t yday;  ///< the day of the year, 0 for 1 January
    uint8_t month;  ///< the month, 0 for January to 11 for December
    uint8_t mday;   ///< the day of the month, 1 to 31
    uint8_t hour;   ///< 0 to 23
    uint8_t minute; ///< 0 to 59
    uint8_t second; ///< 0 to 59
    uint8_t wday;   ///< the day of the week, 0 for Sunday to 6 for Saturday
} TimeCompatCivil;

/** @brief The instant a conversion reads, and the storage it fills. */
typedef struct
{
    int64_t epoch;        ///< seconds since the Unix epoch
    TimeCompatCivil *out; ///< the caller's destination; must be non-null
} TimeCompatArgs;

/**
 * @brief Broken-down UTC in caller storage.
 *
 * @var TimeCompatVars::args
 *                                the instant a conversion reads, and the storage it fills
 * @var TimeCompatVars::civil_out
 *                                @c args.out on success, or NULL when the year does not fit an int32_t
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
    void (*const gmtime)(const uint8_t *work);
} TimeCompatNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TimeCompatV, or a region of the borrow at a fixed offset.
void protocore_time_compat_gmtime(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TimeCompat.gmtime(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TimeCompatNs TimeCompat __attribute__((unused)) = {
    .gmtime = protocore_time_compat_gmtime,
};

EMBED_END_DECLS

#endif // PROTOCORE_TIME_COMPAT_H
