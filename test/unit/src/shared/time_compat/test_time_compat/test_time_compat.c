// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Host tests for reentrant broken-down UTC (shared/time_compat/time_compat.h).
//
// The conversion is arithmetic on the count of days, and it calls no runtime function. It fills the CALLER's struct.
// A response is formatted from a worker thread, and a shared static would take writes from each other thread.
//
// The runtime's own conversion is the oracle: gmtime_r on POSIX, gmtime_s on the Windows CRT. A test may call the C
// library, and the library under test does not.
//
// The field conventions are C's, not this module's: tm_year counts from 1900, tm_mon from 0,
// tm_wday from Sunday, tm_yday from 0. Each expected value below is derived from the Unix epoch's
// own definition, shown in the comment that carries it.

#include "shared/time_compat/time_compat.h"
#include "memoria_operor/memoria_operor.h"

#include <stdio.h> // snprintf: the message of a case, in test code only
#include <time.h>  // gmtime_r / gmtime_s: the oracle

#include <unity.h>

static uint8_t time_compat_work[16]; // the borrow an entry takes; TimeCompat never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static struct tm *conv(time_t epoch, struct tm *dst)
{
    TimeCompatV.args.epoch = epoch;
    TimeCompatV.args.out = dst;
    TimeCompat.gmtime(time_compat_work);
    return TimeCompatV.tm_out;
}

// The conversion of the runtime: the oracle. NULL where the runtime cannot convert the instant.
static struct tm *oracle(time_t epoch, struct tm *dst)
{
#if defined(_WIN32)
    return (gmtime_s(dst, &epoch) == 0) ? dst : NULL;
#else
    return gmtime_r(&epoch, dst);
#endif
}

// Each field that the conversion writes agrees with the runtime at @p epoch.
static void agree_at(time_t epoch)
{
    struct tm got;
    struct tm want;
    TEST_ASSERT_NOT_NULL(conv(epoch, &got));
    TEST_ASSERT_NOT_NULL(oracle(epoch, &want));
    char where[48];
    (void)snprintf(where, sizeof(where), "epoch %lld", (long long)epoch);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_year, got.tm_year, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_mon, got.tm_mon, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_mday, got.tm_mday, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_hour, got.tm_hour, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_min, got.tm_min, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_sec, got.tm_sec, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_wday, got.tm_wday, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(want.tm_yday, got.tm_yday, where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, got.tm_isdst, where);
}

// From the epoch to the end of year 2999, the range that the Windows CRT converts. The step is 1 day, 1 hour, 1
// minute and 7 seconds. Thus each field and each day of the week takes each of its values, and the 400-year cycle,
// the century years and the leap days are all inside the walk.
void test_agrees_with_the_runtime_to_year_3000(void)
{
    const int64_t last = 32503679999; // 2999-12-31 23:59:59 UTC
    const int64_t step = 86400 + 3600 + 60 + 7;
    for (int64_t epoch = 0; epoch <= last; epoch += step)
    {
        agree_at((time_t)epoch);
    }
    agree_at((time_t)last);
}

// Before the epoch, where the count of days is negative and the division rounds toward minus infinity. The Windows
// CRT converts no instant before 1970. Thus there the case has no oracle, and it reports that it did not run.
void test_agrees_with_the_runtime_before_1970(void)
{
#if defined(_WIN32)
    TEST_IGNORE_MESSAGE("the Windows CRT converts no instant before 1970");
#else
    const int64_t step = 86400 + 3600 + 60 + 7;
    for (int64_t epoch = -2208988800; epoch < 0; epoch += step) // from 1900-01-01
    {
        agree_at((time_t)epoch);
    }
    agree_at((time_t)-1);
#endif
}

// Epoch 0 is 1970-01-01 00:00:00 UTC, a Thursday, by the definition of the Unix epoch.
// tm_year = 1970-1900 = 70; tm_mon = 0 (January); tm_wday = 4 (Thursday); tm_yday = 0.
void test_epoch_zero_is_the_definition(void)
{
    struct tm t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (uint8_t)(0), .bytes = (sizeof(t)));
    TEST_ASSERT_NOT_NULL(conv((time_t)0, &t));
    TEST_ASSERT_EQUAL_INT(70, t.tm_year);
    TEST_ASSERT_EQUAL_INT(0, t.tm_mon);
    TEST_ASSERT_EQUAL_INT(1, t.tm_mday);
    TEST_ASSERT_EQUAL_INT(0, t.tm_hour);
    TEST_ASSERT_EQUAL_INT(0, t.tm_min);
    TEST_ASSERT_EQUAL_INT(0, t.tm_sec);
    TEST_ASSERT_EQUAL_INT(4, t.tm_wday); // Thursday
    TEST_ASSERT_EQUAL_INT(0, t.tm_yday);
}

// The result is written into the caller's storage and reported as that same pointer, which is what
// makes it safe to call from two worker threads at once.
void test_fills_caller_storage(void)
{
    struct tm a, b;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (uint8_t)(0), .bytes = (sizeof(a)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&b), .val = (uint8_t)(0), .bytes = (sizeof(b)));

    struct tm *ra = conv((time_t)0, &a);
    struct tm *rb = conv((time_t)86400, &b);

    TEST_ASSERT_EQUAL_PTR(&a, ra);
    TEST_ASSERT_EQUAL_PTR(&b, rb);
    TEST_ASSERT_NOT_EQUAL(a.tm_mday, b.tm_mday); // the first did not follow the second
    TEST_ASSERT_EQUAL_INT(1, a.tm_mday);
    TEST_ASSERT_EQUAL_INT(2, b.tm_mday);
}

// 86400 seconds is exactly one day: 1970-01-02, a Friday.
void test_one_day_advances_one_date(void)
{
    struct tm t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (uint8_t)(0), .bytes = (sizeof(t)));
    TEST_ASSERT_NOT_NULL(conv((time_t)86400, &t));
    TEST_ASSERT_EQUAL_INT(70, t.tm_year);
    TEST_ASSERT_EQUAL_INT(0, t.tm_mon);
    TEST_ASSERT_EQUAL_INT(2, t.tm_mday);
    TEST_ASSERT_EQUAL_INT(5, t.tm_wday); // Friday
    TEST_ASSERT_EQUAL_INT(1, t.tm_yday);
}

// The last second of the first day. Thus every time field is at its maximum without the date moving.
void test_end_of_first_day(void)
{
    struct tm t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (uint8_t)(0), .bytes = (sizeof(t)));
    TEST_ASSERT_NOT_NULL(conv((time_t)86399, &t));
    TEST_ASSERT_EQUAL_INT(1, t.tm_mday);
    TEST_ASSERT_EQUAL_INT(23, t.tm_hour);
    TEST_ASSERT_EQUAL_INT(59, t.tm_min);
    TEST_ASSERT_EQUAL_INT(59, t.tm_sec);
}

// 2^31-1: the last instant a signed 32-bit time_t names, 2038-01-19 03:14:07 UTC, a Tuesday.
void test_signed_32_bit_limit(void)
{
    struct tm t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (uint8_t)(0), .bytes = (sizeof(t)));
    TEST_ASSERT_NOT_NULL(conv((time_t)2147483647, &t));
    TEST_ASSERT_EQUAL_INT(138, t.tm_year); // 2038-1900
    TEST_ASSERT_EQUAL_INT(0, t.tm_mon);    // January
    TEST_ASSERT_EQUAL_INT(19, t.tm_mday);
    TEST_ASSERT_EQUAL_INT(3, t.tm_hour);
    TEST_ASSERT_EQUAL_INT(14, t.tm_min);
    TEST_ASSERT_EQUAL_INT(7, t.tm_sec);
    TEST_ASSERT_EQUAL_INT(2, t.tm_wday); // Tuesday
}

// 2000 is a leap year (divisible by 400). Thus Feb 29 exists and tm_yday counts it.
//   1970-01-01 .. 2000-01-01 = 30*365 + 7 leap days = 10957 days
//   + 31 (January) + 28 = 11016 days -> 2000-02-29, tm_yday = 59 (0-based)
void test_leap_day_2000(void)
{
    struct tm t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&t), .val = (uint8_t)(0), .bytes = (sizeof(t)));
    TEST_ASSERT_NOT_NULL(conv((time_t)(11016 * 86400), &t));
    TEST_ASSERT_EQUAL_INT(100, t.tm_year); // 2000-1900
    TEST_ASSERT_EQUAL_INT(1, t.tm_mon);    // February
    TEST_ASSERT_EQUAL_INT(29, t.tm_mday);
    TEST_ASSERT_EQUAL_INT(59, t.tm_yday);
}

// A null destination is refused and not written through, and reported as null.
void test_null_destination_is_refused(void)
{
    TEST_ASSERT_NULL(conv((time_t)0, NULL));
}
