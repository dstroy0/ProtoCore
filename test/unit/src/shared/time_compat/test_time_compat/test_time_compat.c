// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for reentrant broken-down UTC (shared/time_compat/time_compat.h).
//
// The conversion is arithmetic on the count of days, and it calls no runtime function. It fills the CALLER's struct.
// A response is formatted from a worker thread, and a shared static would take writes from each other thread.
//
// The oracle is a calendar walk in this file. It steps one day at a time with a table of the days in each month and
// the Gregorian leap rule. The conversion computes each date in closed form, and so the two methods agree only when
// both are correct.
//
// The fields count as TimeCompatCivil states: the full year, the month from 0, the day of the week from Sunday, and
// the day of the year from 0. Each expected value below comes from the definition of the Unix epoch, in the comment
// beside it.

#include "memoria_operor/memoria_operor.h"
#include "shared/time_compat/time_compat.h"
#include "verba_scribo/verba_scribo.h" // verba_numerus: the day of a failure, in its message

#include <unity.h>

static embed_u8 time_compat_work[16]; // the borrow an entry takes; TimeCompat never reads it

#define TIME_COMPAT_TEST_DAY_S 86400

void setUp(void)
{
}
void tearDown(void)
{
}

static TimeCompatCivil *conv(embed_i64 epoch, TimeCompatCivil *dst)
{
    TimeCompatV.args.epoch = epoch;
    TimeCompatV.args.out = dst;
    TimeCompat.gmtime(time_compat_work);
    return TimeCompatV.civil_out;
}

// One date of the walk, with the count of days from 1970-01-01 that names it.
typedef struct
{
    embed_i64 day;
    embed_i32 year;
    embed_u8 month; // 0 for January
    embed_u8 mday;
    embed_u8 wday; // 0 for Sunday
    embed_u16 yday;
} CalendarWalk;

static embed_bool walk_leap(embed_i32 year)
{
    return (embed_bool)((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
}

static embed_u8 walk_month_days(embed_i32 year, embed_u8 month)
{
    static const embed_u8 days[12] = {31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u};
    return (embed_u8)(days[month] + ((month == 1u && walk_leap(year)) ? 1u : 0u));
}

static void walk_forward(CalendarWalk *walk)
{
    walk->day += 1;
    walk->wday = (embed_u8)((walk->wday + 1u) % 7u);
    if (walk->mday < walk_month_days(walk->year, walk->month))
    {
        walk->mday = (embed_u8)(walk->mday + 1u);
        walk->yday = (embed_u16)(walk->yday + 1u);
        return;
    }
    walk->mday = 1u;
    if (walk->month < 11u)
    {
        walk->month = (embed_u8)(walk->month + 1u);
        walk->yday = (embed_u16)(walk->yday + 1u);
        return;
    }
    walk->month = 0u;
    walk->year += 1;
    walk->yday = 0u;
}

static void walk_backward(CalendarWalk *walk)
{
    walk->day -= 1;
    walk->wday = (embed_u8)((walk->wday + 6u) % 7u);
    if (walk->mday > 1u)
    {
        walk->mday = (embed_u8)(walk->mday - 1u);
        walk->yday = (embed_u16)(walk->yday - 1u);
        return;
    }
    if (walk->month > 0u)
    {
        walk->month = (embed_u8)(walk->month - 1u);
        walk->mday = walk_month_days(walk->year, walk->month);
        walk->yday = (embed_u16)(walk->yday - 1u);
        return;
    }
    walk->year -= 1;
    walk->month = 11u;
    walk->mday = 31u;
    walk->yday = (embed_u16)(walk_leap(walk->year) ? 365u : 364u);
}

// Each field of the conversion agrees with the walk, at one second of the day that the day count picks. Thus every
// hour, minute and second takes each of its values across the walk.
static void agree_with_walk(const CalendarWalk *walk)
{
    const embed_i64 second_of_day = (walk->day * 3727) % TIME_COMPAT_TEST_DAY_S;
    const embed_i64 positive_second = (second_of_day < 0) ? second_of_day + TIME_COMPAT_TEST_DAY_S : second_of_day;
    const embed_i64 epoch = walk->day * TIME_COMPAT_TEST_DAY_S + positive_second;
    TimeCompatCivil got;
    char where[32];
    embed_word at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = where, .cap = EMBED_SIZEOF(where), .at = 0u,
                               .text = walk->day < 0 ? "day -" : "day ");
    // Explicit cast takes the magnitude of the day count, which the walk keeps far inside 64 bits
    at = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = where, .cap = EMBED_SIZEOF(where), .at = at,
                    .val = (embed_u64)(walk->day < 0 ? -walk->day : walk->day));
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = where, .cap = EMBED_SIZEOF(where), .at = at);

    TEST_ASSERT_NOT_NULL_MESSAGE(conv(epoch, &got), where);
    TEST_ASSERT_EQUAL_INT32_MESSAGE(walk->year, got.year, where);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(walk->month, got.month, where);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(walk->mday, got.mday, where);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(walk->wday, got.wday, where);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(walk->yday, got.yday, where);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)(positive_second / 3600), got.hour, where);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)((positive_second % 3600) / 60), got.minute, where);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)(positive_second % 60), got.second, where);
}

// Each day from the epoch to 2999-12-31. The 400-year cycle, the century years and the leap days are all inside the
// walk.
void test_agrees_with_the_walk_to_year_3000(void)
{
    CalendarWalk walk = {.day = 0, .year = 1970, .month = 0u, .mday = 1u, .wday = 4u, .yday = 0u};
    while (walk.year < 3000)
    {
        agree_with_walk(&walk);
        walk_forward(&walk);
    }
}

// Each day from 1969-12-31 back to 1900-01-01, where the count of days is negative and the division rounds toward
// minus infinity.
void test_agrees_with_the_walk_before_1970(void)
{
    CalendarWalk walk = {.day = 0, .year = 1970, .month = 0u, .mday = 1u, .wday = 4u, .yday = 0u};
    walk_backward(&walk);
    while (walk.year >= 1900)
    {
        agree_with_walk(&walk);
        walk_backward(&walk);
    }
}

// Epoch 0 is 1970-01-01 00:00:00 UTC, a Thursday, by the definition of the Unix epoch.
void test_epoch_zero_is_the_definition(void)
{
    TimeCompatCivil t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(t)));
    TEST_ASSERT_NOT_NULL(conv(0, &t));
    TEST_ASSERT_EQUAL_INT32(1970, t.year);
    TEST_ASSERT_EQUAL_UINT8(0u, t.month);
    TEST_ASSERT_EQUAL_UINT8(1u, t.mday);
    TEST_ASSERT_EQUAL_UINT8(0u, t.hour);
    TEST_ASSERT_EQUAL_UINT8(0u, t.minute);
    TEST_ASSERT_EQUAL_UINT8(0u, t.second);
    TEST_ASSERT_EQUAL_UINT8(4u, t.wday); // Thursday
    TEST_ASSERT_EQUAL_UINT16(0u, t.yday);
}

// The result is written into the caller's storage and reported as that same pointer, which is what
// makes it safe to call from two worker threads at once.
void test_fills_caller_storage(void)
{
    TimeCompatCivil a;
    TimeCompatCivil b;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&b), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(b)));

    const TimeCompatCivil *const first = conv(0, &a);
    const TimeCompatCivil *const second = conv(TIME_COMPAT_TEST_DAY_S, &b);

    TEST_ASSERT_EQUAL_PTR(&a, first);
    TEST_ASSERT_EQUAL_PTR(&b, second);
    TEST_ASSERT_NOT_EQUAL(a.mday, b.mday); // the first did not follow the second
    TEST_ASSERT_EQUAL_UINT8(1u, a.mday);
    TEST_ASSERT_EQUAL_UINT8(2u, b.mday);
}

// 86400 seconds is exactly one day: 1970-01-02, a Friday.
void test_one_day_advances_one_date(void)
{
    TimeCompatCivil t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(t)));
    TEST_ASSERT_NOT_NULL(conv(TIME_COMPAT_TEST_DAY_S, &t));
    TEST_ASSERT_EQUAL_INT32(1970, t.year);
    TEST_ASSERT_EQUAL_UINT8(0u, t.month);
    TEST_ASSERT_EQUAL_UINT8(2u, t.mday);
    TEST_ASSERT_EQUAL_UINT8(5u, t.wday); // Friday
    TEST_ASSERT_EQUAL_UINT16(1u, t.yday);
}

// The last second of the first day. Thus every time field is at its maximum without the date moving.
void test_end_of_first_day(void)
{
    TimeCompatCivil t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(t)));
    TEST_ASSERT_NOT_NULL(conv(TIME_COMPAT_TEST_DAY_S - 1, &t));
    TEST_ASSERT_EQUAL_UINT8(1u, t.mday);
    TEST_ASSERT_EQUAL_UINT8(23u, t.hour);
    TEST_ASSERT_EQUAL_UINT8(59u, t.minute);
    TEST_ASSERT_EQUAL_UINT8(59u, t.second);
}

// 2^31-1: the last second that a signed 32-bit count names, 2038-01-19 03:14:07 UTC, a Tuesday.
void test_signed_32_bit_limit(void)
{
    TimeCompatCivil t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(t)));
    TEST_ASSERT_NOT_NULL(conv(2147483647, &t));
    TEST_ASSERT_EQUAL_INT32(2038, t.year);
    TEST_ASSERT_EQUAL_UINT8(0u, t.month); // January
    TEST_ASSERT_EQUAL_UINT8(19u, t.mday);
    TEST_ASSERT_EQUAL_UINT8(3u, t.hour);
    TEST_ASSERT_EQUAL_UINT8(14u, t.minute);
    TEST_ASSERT_EQUAL_UINT8(7u, t.second);
    TEST_ASSERT_EQUAL_UINT8(2u, t.wday); // Tuesday
}

// 2000 is a leap year (divisible by 400). Thus Feb 29 exists and yday counts it.
//   1970-01-01 .. 2000-01-01 = 30*365 + 7 leap days = 10957 days
//   + 31 (January) + 28 = 11016 days -> 2000-02-29, yday = 59 (0-based)
void test_leap_day_2000(void)
{
    TimeCompatCivil t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(t)));
    TEST_ASSERT_NOT_NULL(conv((embed_i64)11016 * TIME_COMPAT_TEST_DAY_S, &t));
    TEST_ASSERT_EQUAL_INT32(2000, t.year);
    TEST_ASSERT_EQUAL_UINT8(1u, t.month); // February
    TEST_ASSERT_EQUAL_UINT8(29u, t.mday);
    TEST_ASSERT_EQUAL_UINT16(59u, t.yday);
}

// A null destination is refused and not written through, and reported as null.
void test_null_destination_is_refused(void)
{
    TEST_ASSERT_NULL(conv(0, EMBED_NULL));
}
