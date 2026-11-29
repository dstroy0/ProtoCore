// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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

#include <time.h> // struct tm and time_t, the types that the conversion fills and reads

#include "protocore_config.h" // the entry point

/** @brief The instant a conversion reads, and the storage it fills. */
typedef struct
{
    time_t epoch;   ///< seconds since the Unix epoch
    struct tm *out; ///< the caller's destination; must be non-null
} TimeCompatArgs;

/**
 * @brief Broken-down UTC in caller storage.
 *
 * @var TimeCompatVars::args
 *                                the instant a conversion reads, and the storage it fills
 * @var TimeCompatVars::tm_out
 *                                @c args.out on success, or NULL when the year does not fit an int
 * @var TimeCompatNs::gmtime
 *                              convert to broken-down UTC
 *
 * Reentrant: the destination is the caller's. tm_isdst is always 0, because UTC has no daylight time.
 *
 * No storage member: nothing is held between calls.
 */
typedef struct
{
    TimeCompatArgs args;
    struct tm *tm_out;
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

#endif // PROTOCORE_TIME_COMPAT_H
