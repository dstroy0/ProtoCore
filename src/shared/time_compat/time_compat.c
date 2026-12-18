// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file time_compat.c
 * @brief Broken-down UTC in caller storage. See time_compat.h.
 *
 * Pure: the destination is the caller's and nothing is held between calls. Thus there is no storage
 * member. The conversion is arithmetic on the count of days, and no runtime call does it.
 */

#include "shared/time_compat/time_compat.h"

#define TIME_COMPAT_DAY_S 86400
#define TIME_COMPAT_ERA_DAYS 146097    // the days of 400 Gregorian years
#define TIME_COMPAT_EPOCH_SHIFT 719468 // the days from 0000-03-01 to 1970-01-01
#define TIME_COMPAT_EPOCH_WDAY 4       // 1970-01-01 is a Thursday, and Sunday is 0

// The quotient of @p num by a positive @p den, rounded toward minus infinity.
static int64_t time_compat_floor_div(int64_t num, int64_t den)
{
    const int64_t q = num / den;
    return (num % den < 0) ? q - 1 : q;
}

// The day of the year from 1 January, 0 for that day, in the Gregorian calendar.
static uint16_t time_compat_yday(int64_t year, unsigned month, unsigned mday)
{
    static const uint16_t before[12] = {0u, 31u, 59u, 90u, 120u, 151u, 181u, 212u, 243u, 273u, 304u, 334u};
    const embed_bool leap = (embed_bool)((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
    // Explicit cast narrows the sum, which is at most 365
    return (uint16_t)(before[month - 1u] + mday - 1u + ((leap && month > 2u) ? 1u : 0u));
}

void protocore_time_compat_gmtime(const uint8_t *work)
{
    (void)work;
    TimeCompatCivil *const out = TimeCompatV.args.out;
    TimeCompatV.civil_out = NULL;
    if (out == NULL)
    {
        return;
    }
    const int64_t epoch = TimeCompatV.args.epoch;
    const int64_t days = time_compat_floor_div(epoch, TIME_COMPAT_DAY_S);
    const int64_t secs = epoch - days * TIME_COMPAT_DAY_S;

    // The civil date of a count of days. A year starts on 1 March here, so the leap day is the last day of the year.
    // Each era of 400 years has the same days.
    const int64_t shifted = days + TIME_COMPAT_EPOCH_SHIFT;
    const int64_t era = time_compat_floor_div(shifted, TIME_COMPAT_ERA_DAYS);
    const int64_t doe = shifted - era * TIME_COMPAT_ERA_DAYS;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp = (5 * doy + 2) / 153;
    // Explicit casts narrow the day and the month, which are at most 31 and 12
    const unsigned mday = (unsigned)(doy - (153 * mp + 2) / 5 + 1);
    const unsigned month = (unsigned)(mp < 10 ? mp + 3 : mp - 9);
    const int64_t year = yoe + era * 400 + (month <= 2u ? 1 : 0);
    if (year > INT32_MAX || year < INT32_MIN)
    {
        return;
    }

    // Explicit casts narrow each field to its member, and each value is inside the range of that member
    out->year = (int32_t)year;
    out->month = (uint8_t)(month - 1u);
    out->mday = (uint8_t)mday;
    out->hour = (uint8_t)(secs / 3600);
    out->minute = (uint8_t)((secs % 3600) / 60);
    out->second = (uint8_t)(secs % 60);
    const int64_t wday = (days + TIME_COMPAT_EPOCH_WDAY) % 7;
    out->wday = (uint8_t)(wday < 0 ? wday + 7 : wday);
    out->yday = time_compat_yday(year, month, mday);
    TimeCompatV.civil_out = out;
}

/** @brief The operands and the outcome. */
TimeCompatVars TimeCompatV;
