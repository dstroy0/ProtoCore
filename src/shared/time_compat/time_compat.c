// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file time_compat.c
 * @brief Broken-down UTC in caller storage. See time_compat.h.
 *
 * Pure: the destination is the caller's and nothing is held between calls. Thus there is no storage
 * member. The conversion is arithmetic on the count of days, and no runtime call does it.
 */

#include "shared/time_compat/time_compat.h"

#define TIME_COMPAT_DAY_S 86400
#define TIME_COMPAT_ERA_DAYS 146097 // the days of 400 Gregorian years
#define TIME_COMPAT_EPOCH_SHIFT 719468 // the days from 0000-03-01 to 1970-01-01
#define TIME_COMPAT_EPOCH_WDAY 4 // 1970-01-01 is a Thursday, and Sunday is 0

// The quotient of @p num by a positive @p den, rounded toward minus infinity.
static int64_t time_compat_floor_div(int64_t num, int64_t den)
{
    const int64_t q = num / den;
    return (num % den < 0) ? q - 1 : q;
}

// The day of the year from 1 January, 0 for that day, in the Gregorian calendar.
static int time_compat_yday(int64_t year, unsigned month, unsigned mday)
{
    static const int before[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    const embed_bool leap = (embed_bool)((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
    return before[month - 1u] + (int)mday - 1 + ((leap && month > 2u) ? 1 : 0);
}

void protocore_time_compat_gmtime(const uint8_t *work)
{
    (void)work;
    struct tm *const out = TimeCompatV.args.out;
    TimeCompatV.tm_out = NULL;
    if (out == NULL)
    {
        return;
    }
    const int64_t epoch = (int64_t)TimeCompatV.args.epoch;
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
    if (year - 1900 > INT32_MAX || year - 1900 < INT32_MIN)
    {
        return;
    }

    // Explicit casts narrow each field to int, and each is inside its struct tm range
    out->tm_year = (int)(year - 1900);
    out->tm_mon = (int)month - 1;
    out->tm_mday = (int)mday;
    out->tm_hour = (int)(secs / 3600);
    out->tm_min = (int)((secs % 3600) / 60);
    out->tm_sec = (int)(secs % 60);
    const int64_t wday = (days + TIME_COMPAT_EPOCH_WDAY) % 7;
    out->tm_wday = (int)(wday < 0 ? wday + 7 : wday);
    out->tm_yday = time_compat_yday(year, month, mday);
    out->tm_isdst = 0;
    TimeCompatV.tm_out = out;
}

/** @brief The operands and the outcome. */
TimeCompatVars TimeCompatV;
