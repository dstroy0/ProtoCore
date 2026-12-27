// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// The calendar and the time zone of the ESP port, against fixed instants of the time zone database.

#include "ports/esp/esp_time/esp_time.h"

#include <unity.h>

#define BERLIN "CET-1CEST,M3.5.0,M10.5.0/3"
#define NEW_YORK "EST5EDT,M3.2.0,M11.1.0"
#define SYDNEY "AEST-10AEDT,M10.1.0,M4.1.0/3"
#define KOLKATA "<+0530>-5:30"

/** @brief One change of a zone: its instant, and the seconds to add to UTC before and after it. */
typedef struct
{
    const char *zone;
    embed_i64 instant;
    embed_i32 before;
    embed_i32 after;
    embed_i32 summer_after;
} ChangeCase;

static EspZone s_zone;
static EspCivil s_civil;

void setUp(void)
{
    s_zone = (EspZone){0};
    s_civil = (EspCivil){0};
}

void tearDown(void)
{
}

static void expect_civil(embed_i32 year, embed_i32 month, embed_i32 day, embed_i32 hour, embed_i32 minute,
                         embed_i32 second)
{
    TEST_ASSERT_EQUAL_INT32(year, s_civil.year);
    TEST_ASSERT_EQUAL_INT32(month, s_civil.month);
    TEST_ASSERT_EQUAL_INT32(day, s_civil.day);
    TEST_ASSERT_EQUAL_INT32(hour, s_civil.hour);
    TEST_ASSERT_EQUAL_INT32(minute, s_civil.minute);
    TEST_ASSERT_EQUAL_INT32(second, s_civil.second);
}

// The seconds that the local time of @p epoch is ahead of UTC.
static embed_i64 ahead_at(embed_i64 epoch)
{
    static const EspZone UTC = {.name = "UTC"};
    embed_i64 local = 0;

    TEST_ASSERT_TRUE(protocore_esp_civil_in(epoch, &s_zone, &s_civil));
    const embed_i32 summer = s_civil.summer;
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &UTC, &local));
    s_civil.summer = summer;
    return local - epoch;
}

void test_an_instant_has_its_fields_in_utc(void)
{
    static const struct
    {
        embed_i64 epoch;
        EspCivil fields;
    } CASES[] = {
        {0, {1970, 0, 1, 0, 0, 0, 4, 0, 0}},
        {-1, {1969, 11, 31, 23, 59, 59, 3, 364, 0}},
        {951825600, {2000, 1, 29, 12, 0, 0, 2, 59, 0}},
        {-2203891200, {1900, 2, 1, 0, 0, 0, 4, 59, 0}},
        {4107542399, {2100, 1, 28, 23, 59, 59, 0, 58, 0}},
        {2147483648, {2038, 0, 19, 3, 14, 8, 2, 18, 0}},
        {-11644473600, {1601, 0, 1, 0, 0, 0, 1, 0, 0}},
        {253402300799, {9999, 11, 31, 23, 59, 59, 5, 364, 0}},
    };

    for (embed_word at = 0u; at < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); at++)
    {
        const EspCivil *const want = &CASES[at].fields;

        TEST_ASSERT_TRUE(protocore_esp_civil(CASES[at].epoch, &s_civil));
        expect_civil(want->year, want->month, want->day, want->hour, want->minute, want->second);
        TEST_ASSERT_EQUAL_INT32(want->weekday, s_civil.weekday);
        TEST_ASSERT_EQUAL_INT32(want->yearday, s_civil.yearday);
    }
}

void test_a_year_past_its_member_changes_nothing(void)
{
    static const EspZone UTC = {.name = "UTC"};
    embed_i64 epoch = 7;

    s_civil.day = 9;
    TEST_ASSERT_FALSE(protocore_esp_civil(9223372036854775807ll / 2, &s_civil));
    TEST_ASSERT_FALSE(protocore_esp_civil((-9223372036854775807ll - 1) / 2, &s_civil));
    TEST_ASSERT_FALSE(protocore_esp_civil_in(9223372036854775807ll / 2, &UTC, &s_civil));
    TEST_ASSERT_EQUAL_INT32(9, s_civil.day);
    s_civil = (EspCivil){.year = 2147483647, .month = 12, .day = 9};
    TEST_ASSERT_FALSE(protocore_esp_epoch(&s_civil, &UTC, &epoch));
    TEST_ASSERT_EQUAL_INT32(12, s_civil.month);
    TEST_ASSERT_EQUAL_INT64(7, epoch);
}

void test_each_day_of_four_centuries_goes_there_and_back(void)
{
    static const EspZone UTC = {.name = "UTC"};

    for (embed_i64 day = -146097; day <= 146097; day++)
    {
        embed_i64 epoch = 0;

        TEST_ASSERT_TRUE(protocore_esp_civil(day * 86400 + 86399, &s_civil));
        TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &UTC, &epoch));
        TEST_ASSERT_EQUAL_INT64(day * 86400 + 86399, epoch);
    }
}

void test_a_zone_changes_at_its_instant(void)
{
    static const ChangeCase CASES[] = {
        {BERLIN, 1774746000, 3600, 7200, 1},        {BERLIN, 1792890000, 7200, 3600, 0},
        {NEW_YORK, 1772953200, -18000, -14400, 1},  {NEW_YORK, 1793512800, -14400, -18000, 0},
        {"EST5EDT", 1772953200, -18000, -14400, 1}, {"EST5EDT", 1793512800, -14400, -18000, 0},
        {SYDNEY, 1775318400, 39600, 36000, 0},      {SYDNEY, 1791043200, 36000, 39600, 1},
    };

    for (embed_word at = 0u; at < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); at++)
    {
        TEST_ASSERT_TRUE_MESSAGE(protocore_esp_zone_read(CASES[at].zone, &s_zone), CASES[at].zone);
        TEST_ASSERT_EQUAL_INT64_MESSAGE(CASES[at].before, ahead_at(CASES[at].instant - 1), CASES[at].zone);
        TEST_ASSERT_EQUAL_INT64_MESSAGE(CASES[at].after, ahead_at(CASES[at].instant), CASES[at].zone);
        TEST_ASSERT_EQUAL_INT32_MESSAGE(CASES[at].summer_after, s_civil.summer, CASES[at].zone);
    }
}

void test_a_zone_with_no_summer_time_has_one_offset(void)
{
    TEST_ASSERT_TRUE(protocore_esp_zone_read(KOLKATA, &s_zone));
    TEST_ASSERT_EQUAL_STRING("+0530", s_zone.name);
    TEST_ASSERT_EQUAL_STRING("", s_zone.summer_name);
    TEST_ASSERT_EQUAL_INT64(19800, ahead_at(1772953200));
    TEST_ASSERT_EQUAL_INT64(19800, ahead_at(1784000000));
}

void test_the_julian_and_the_counted_day_differ_after_a_leap_day(void)
{
    // 2028 is a leap year. Day J60 is 1 March, and day 59 is 29 February.
    TEST_ASSERT_TRUE(protocore_esp_zone_read("AAA0BBB,J60/0,J300/0", &s_zone));
    TEST_ASSERT_EQUAL_INT64(0, ahead_at(1835481600 - 1));
    TEST_ASSERT_EQUAL_INT64(3600, ahead_at(1835481600));
    TEST_ASSERT_TRUE(protocore_esp_zone_read("AAA0BBB,59/0,300/0", &s_zone));
    TEST_ASSERT_EQUAL_INT64(0, ahead_at(1835395200 - 1));
    TEST_ASSERT_EQUAL_INT64(3600, ahead_at(1835395200));
}

void test_a_wrong_text_gives_utc(void)
{
    static const char *const WRONG[] = {
        "",
        "CE",
        "CET",
        "CET-25",
        "CET-1:60",
        "CET-1:00:60",
        "CET-1CE",
        "CET-1CEST-",
        "CET-1CEST,",
        "CET-1CEST,M3.5.0",
        "CET-1CEST,M13.5.0,M10.5.0",
        "CET-1CEST,M3.6.0,M10.5.0",
        "CET-1CEST,M3.5.7,M10.5.0",
        "CET-1CEST,J0,J300",
        "CET-1CEST,J366,J300",
        "CET-1CEST,366,300",
        "CET-1CEST,1000,300",
        "CET-1CEST,M3.5.0/168,M10.5.0",
        "CET-1CEST,M3.5.0,M10.5.0/3x",
        "<+0530-5:30",
        "ABCDEFGHIJK0",
        "AAA0BBB,M3.5.0/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002,1",
    };

    for (embed_word at = 0u; at < EMBED_SIZEOF(WRONG) / EMBED_SIZEOF(WRONG[0]); at++)
    {
        TEST_ASSERT_FALSE_MESSAGE(protocore_esp_zone_read(WRONG[at], &s_zone), WRONG[at]);
        TEST_ASSERT_EQUAL_STRING_MESSAGE("UTC", s_zone.name, WRONG[at]);
        TEST_ASSERT_EQUAL_STRING_MESSAGE("", s_zone.summer_name, WRONG[at]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE(0, s_zone.offset, WRONG[at]);
    }
    TEST_ASSERT_FALSE(protocore_esp_zone_read(EMBED_NULL, &s_zone));
    TEST_ASSERT_EQUAL_STRING("UTC", s_zone.name);
}

void test_a_colon_in_front_and_a_summer_offset_are_read(void)
{
    TEST_ASSERT_TRUE(protocore_esp_zone_read(":AAA+1:02:03BBB-4,M3.2.0/-1,M11.1.0", &s_zone));
    TEST_ASSERT_EQUAL_INT32(3723, s_zone.offset);
    TEST_ASSERT_EQUAL_INT32(-14400, s_zone.summer_offset);
    TEST_ASSERT_EQUAL_INT32(-3600, s_zone.start.second);
    TEST_ASSERT_EQUAL_INT32(7200, s_zone.end.second);
}

void test_a_field_out_of_its_range_moves_to_the_next(void)
{
    static const EspZone UTC = {.name = "UTC"};
    embed_i64 epoch = 0;

    s_civil = (EspCivil){.year = 2025, .month = 13, .day = 32, .hour = 25, .minute = -1, .second = 61};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &UTC, &epoch));
    expect_civil(2026, 2, 5, 1, 0, 1);
    s_civil = (EspCivil){.year = 2026, .month = -1, .day = 0};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &UTC, &epoch));
    expect_civil(2025, 10, 30, 0, 0, 0);
}

void test_a_local_time_gives_its_instant(void)
{
    embed_i64 epoch = 0;

    TEST_ASSERT_TRUE(protocore_esp_zone_read(BERLIN, &s_zone));
    // The caller does not know if it is summer time
    s_civil = (EspCivil){.year = 2026, .month = 6, .day = 1, .hour = 12, .summer = -1};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &s_zone, &epoch));
    TEST_ASSERT_EQUAL_INT64(1782900000, epoch);
    TEST_ASSERT_EQUAL_INT32(1, s_civil.summer);
    s_civil = (EspCivil){.year = 2026, .month = 0, .day = 1, .hour = 12, .summer = -1};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &s_zone, &epoch));
    TEST_ASSERT_EQUAL_INT64(1767265200, epoch);
    TEST_ASSERT_EQUAL_INT32(0, s_civil.summer);
    // 02:30 on 25 October comes two times, and the member selects the first or the second
    s_civil = (EspCivil){.year = 2026, .month = 9, .day = 25, .hour = 2, .minute = 30, .summer = 1};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &s_zone, &epoch));
    TEST_ASSERT_EQUAL_INT64(1792890000 - 1800, epoch);
    s_civil = (EspCivil){.year = 2026, .month = 9, .day = 25, .hour = 2, .minute = 30, .summer = 0};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &s_zone, &epoch));
    TEST_ASSERT_EQUAL_INT64(1792890000 + 1800, epoch);
    // 02:30 on 29 March does not exist, and it is 03:30 in summer time
    s_civil = (EspCivil){.year = 2026, .month = 2, .day = 29, .hour = 2, .minute = 30, .summer = -1};
    TEST_ASSERT_TRUE(protocore_esp_epoch(&s_civil, &s_zone, &epoch));
    expect_civil(2026, 2, 29, 3, 30, 0);
    TEST_ASSERT_EQUAL_INT32(1, s_civil.summer);
}
