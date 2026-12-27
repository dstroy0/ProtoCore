// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static embed_i64 time_compat_floor_div(embed_i64 num, embed_i64 den)
{
    const embed_i64 q = num / den;
    return (num % den < 0) ? q - 1 : q;
}

// The day of the year from 1 January, 0 for that day, in the Gregorian calendar.
static embed_u16 time_compat_yday(embed_i64 year, unsigned month, unsigned mday)
{
    static const embed_u16 before[12] = {0u, 31u, 59u, 90u, 120u, 151u, 181u, 212u, 243u, 273u, 304u, 334u};
    const embed_bool leap = (embed_bool)((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
    // Explicit cast narrows the sum, which is at most 365
    return (embed_u16)(before[month - 1u] + mday - 1u + ((leap && month > 2u) ? 1u : 0u));
}

void protocore_time_compat_gmtime(const embed_u8 *work)
{
    (void)work;
    TimeCompatCivil *const out = TimeCompatV.args.out;
    TimeCompatV.civil_out = EMBED_NULL;
    if (out == EMBED_NULL)
    {
        return;
    }
    const embed_i64 epoch = TimeCompatV.args.epoch;
    const embed_i64 days = time_compat_floor_div(epoch, TIME_COMPAT_DAY_S);
    const embed_i64 secs = epoch - days * TIME_COMPAT_DAY_S;

    // The civil date of a count of days. A year starts on 1 March here, so the leap day is the last day of the year.
    // Each era of 400 years has the same days.
    const embed_i64 shifted = days + TIME_COMPAT_EPOCH_SHIFT;
    const embed_i64 era = time_compat_floor_div(shifted, TIME_COMPAT_ERA_DAYS);
    const embed_i64 doe = shifted - era * TIME_COMPAT_ERA_DAYS;
    const embed_i64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const embed_i64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const embed_i64 mp = (5 * doy + 2) / 153;
    // Explicit casts narrow the day and the month, which are at most 31 and 12
    const unsigned mday = (unsigned)(doy - (153 * mp + 2) / 5 + 1);
    const unsigned month = (unsigned)(mp < 10 ? mp + 3 : mp - 9);
    const embed_i64 year = yoe + era * 400 + (month <= 2u ? 1 : 0);
    if (year > 2147483647 || year < (-2147483647 - 1))
    {
        return;
    }

    // Explicit casts narrow each field to its member, and each value is inside the range of that member
    out->year = (embed_i32)year;
    out->month = (embed_u8)(month - 1u);
    out->mday = (embed_u8)mday;
    out->hour = (embed_u8)(secs / 3600);
    out->minute = (embed_u8)((secs % 3600) / 60);
    out->second = (embed_u8)(secs % 60);
    const embed_i64 wday = (days + TIME_COMPAT_EPOCH_WDAY) % 7;
    out->wday = (embed_u8)(wday < 0 ? wday + 7 : wday);
    out->yday = time_compat_yday(year, month, mday);
    TimeCompatV.civil_out = out;
}

/** @brief The operands and the outcome. */
TimeCompatVars TimeCompatV;
