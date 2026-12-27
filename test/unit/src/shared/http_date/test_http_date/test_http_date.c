// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HTTP-date of RFC 9110 sec 5.6.7 (shared/http_date/http_date.h): the format and the parse.
//
// RFC 9110 sec 5.6.7 prints one example of the preferred format, and one instant in all three forms. Each other text
// here comes from the definition of the epoch, and a comment shows the arithmetic. Thus a wrong table of the days or of
// the months cannot give the same result by accident. The section states "HTTP-date is case sensitive".

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h"
#include "shared/http_date/http_date.h"

#include <unity.h>

static embed_u8 http_date_work[16]; // the borrow an entry takes; HttpDate never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Format @p epoch and return the buffer. Thus each case reads as one assertion.
static char g_out[PROTOCORE_HTTP_DATE_MAX];

static const char *fmt(embed_i64 epoch)
{
    HttpDateV.args.epoch = epoch;
    HttpDateV.args.out = g_out;
    HttpDateV.args.out_cap = (embed_u32)EMBED_SIZEOF(g_out);
    HttpDate.format(http_date_work);
    return g_out;
}

// RFC 9110 sec 5.6.7: "An example of the preferred format is
//     Sun, 06 Nov 1994 08:49:37 GMT    ; IMF-fixdate"
//
// Its epoch, from the definition of the Unix epoch alone:
//
// ```
//   1970-01-01 .. 1994-01-01 = 24 years, of which 1972/76/80/84/88/92 are leap
//                            = 24*365 + 6            = 8766 days
//   1994-01-01 .. 1994-11-06 = 31+28+31+30+31+30+31+31+30+31 = 304 days to Oct 31,
//                              +6 to Nov 6, less the 1st itself = 309 days
//   (8766 + 309) * 86400                             = 784080000
//   08:49:37 = 8*3600 + 49*60 + 37                   =     31777
//                                                      ----------
//                                                      784111777
// ```
void test_rfc9110_published_example(void)
{
    TEST_ASSERT_EQUAL_STRING("Sun, 06 Nov 1994 08:49:37 GMT", fmt((embed_i64)784111777));
}

// sec 5.6.7 fixes every field's width. Thus the whole form is 29 octets whatever the instant.
void test_form_is_fixed_width(void)
{
    (void)fmt((embed_i64)784111777);
    TEST_ASSERT_EQUAL_UINT(29u, HttpDateV.n);
    (void)fmt((embed_i64)1);
    TEST_ASSERT_EQUAL_UINT(29u, HttpDateV.n);
    (void)fmt((embed_i64)2147483647);
    TEST_ASSERT_EQUAL_UINT(29u, HttpDateV.n);
}

// One second past the epoch's own definition: 1970-01-01 00:00:00 UTC was a Thursday.
void test_one_second_past_the_epoch(void)
{
    TEST_ASSERT_EQUAL_STRING("Thu, 01 Jan 1970 00:00:01 GMT", fmt((embed_i64)1));
}

// 2^31-1: the last second that a signed 32-bit count names.
void test_signed_32_bit_limit(void)
{
    TEST_ASSERT_EQUAL_STRING("Tue, 19 Jan 2038 03:14:07 GMT", fmt((embed_i64)2147483647));
}

// Every day-name in the table, walked one 86400-second step at a time from the RFC's own Sunday.
// One anchor plus arithmetic covers all seven without a second date source to be wrong about.
void test_day_names_cycle_from_the_anchor(void)
{
    static const char *const DAY[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    for (int i = 0; i < 7; i++)
    {
        const char *s = fmt((embed_i64)(784111777 + (i * 86400)));
        char got[4] = {s[0], s[1], s[2], '\0'};
        TEST_ASSERT_EQUAL_STRING(DAY[i], got);
    }
}

// 1900 and 2100 are not leap years but 2000 is: the Gregorian century rule. Feb 29 2000 exists. Thus
// the day after it is Mar 1 - a month index that only lands right if February's length is correct.
//
//   1970-01-01 .. 2000-01-01 = 30 years, leap 1972..1996 every 4th = 7 leap days
//                            = 30*365 + 7 = 10957 days
//   +31 (January) +28 = 10957 + 59 = 11016 days to 2000-02-29
//   11016 * 86400 = 951782400
void test_leap_day_2000(void)
{
    TEST_ASSERT_EQUAL_STRING("Tue, 29 Feb 2000 00:00:00 GMT", fmt((embed_i64)951782400));
    TEST_ASSERT_EQUAL_STRING("Wed, 01 Mar 2000 00:00:00 GMT", fmt((embed_i64)(951782400 + 86400)));
}

// Epoch 0 renders empty and not 1970: the module's contract. Thus a caller that never obtained a
// wall clock emits no Date header instead of a false one.
void test_epoch_zero_renders_empty(void)
{
    TEST_ASSERT_EQUAL_STRING("", fmt((embed_i64)0));
    TEST_ASSERT_EQUAL_UINT(0u, HttpDateV.n);
}

// The year has four digits (sec 5.6.7). An instant before the year 0 or after the year 9999 has no date.
//   10000-01-01 00:00:00 = 253402300800, and one second before it is the last date.
//   0000-01-01 00:00:00 = -62167219200, and one second before it is in the year -1.
void test_a_year_past_four_digits_has_no_date(void)
{
    TEST_ASSERT_EQUAL_STRING("Fri, 31 Dec 9999 23:59:59 GMT", fmt((embed_i64)253402300799));
    TEST_ASSERT_EQUAL_STRING("", fmt((embed_i64)253402300800));
    TEST_ASSERT_EQUAL_STRING("Sat, 01 Jan 0000 00:00:00 GMT", fmt((embed_i64)-62167219200));
    TEST_ASSERT_EQUAL_STRING("", fmt((embed_i64)-62167219201));
    TEST_ASSERT_EQUAL_STRING("", fmt(9223372036854775807ll));
    TEST_ASSERT_EQUAL_UINT(0u, HttpDateV.n);
}

// A text has no terminator inside its length. Thus the parse reads no octet behind it.
void test_the_parse_stops_at_the_length_of_the_text(void)
{
    static const char ASCTIME[] = "Sun Nov  6 08:49:37 19945";
    static const struct
    {
        embed_word length;
        embed_i64 epoch;
    } ROWS[] = {{24u, (embed_i64)784111777}, {25u, 0}, {19u, -1}, {13u, -1}, {6u, -1}, {4u, -1}, {0u, -1}};
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        HttpDateV.parse_args.text = ASCTIME;
        HttpDateV.parse_args.text_len = ROWS[row].length;
        HttpDate.parse(http_date_work);
        if (ROWS[row].epoch == 0)
        {
            TEST_ASSERT_TRUE(HttpDateV.epoch > (embed_i64)253402300800); // the year 19945
            continue;
        }
        TEST_ASSERT_EQUAL_INT64(ROWS[row].epoch, HttpDateV.epoch);
    }
}

// A buffer that is one octet short gets an empty text, and not a part of a date. Half an IMF-fixdate is another
// instant, and a peer reads it as one.
void test_short_buffer_yields_empty_not_partial(void)
{
    char small[PROTOCORE_HTTP_DATE_MAX - 1];
    HttpDateV.args.epoch = (embed_i64)784111777;
    HttpDateV.args.out = small;
    HttpDateV.args.out_cap = (embed_u32)EMBED_SIZEOF(small);
    HttpDate.format(http_date_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDateV.n);
    TEST_ASSERT_EQUAL_CHAR('\0', small[0]);
}

// A EMBED_NULL destination gets no octet, and the length is 0.
void test_null_destination_is_refused(void)
{
    HttpDateV.args.epoch = (embed_i64)784111777;
    HttpDateV.args.out = EMBED_NULL;
    HttpDateV.args.out_cap = PROTOCORE_HTTP_DATE_MAX;
    HttpDate.format(http_date_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDateV.n);
}

// A zero capacity is the same refusal, with a non-null buffer.
void test_zero_capacity_is_refused(void)
{
    char one[1];
    one[0] = 'x';
    HttpDateV.args.epoch = (embed_i64)784111777;
    HttpDateV.args.out = one;
    HttpDateV.args.out_cap = 0;
    HttpDate.format(http_date_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDateV.n);
    TEST_ASSERT_EQUAL_CHAR('x', one[0]); // untouched, not terminated into
}

// The instant of the example of RFC 9110 sec 5.6.7. The case at the top of this file has its arithmetic.
#define NOV6_1994 ((embed_i64)784111777)

// The epoch that the parse reads from @p s, or -1.
static embed_i64 date_of(const char *s)
{
    HttpDateV.parse_args.text = s;
    HttpDateV.parse_args.text_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = MMGR_CARCER_MAX);
    HttpDate.parse(http_date_work);
    return HttpDateV.epoch;
}

// sec 5.6.7 prints all three formats as forms of one instant:
//
// ```
//   Sun, 06 Nov 1994 08:49:37 GMT    ; IMF-fixdate
//   Sunday, 06-Nov-94 08:49:37 GMT   ; obsolete RFC 850 format
//   Sun Nov  6 08:49:37 1994         ; ANSI C's asctime() format
// ```
//
// A recipient that parses an HTTP timestamp must accept all three HTTP-date formats. Three forms,
// one epoch.
void test_rfc9110_three_spellings_of_one_instant(void)
{
    TEST_ASSERT_EQUAL_INT64(NOV6_1994, date_of("Sun, 06 Nov 1994 08:49:37 GMT"));
    TEST_ASSERT_EQUAL_INT64(NOV6_1994, date_of("Sunday, 06-Nov-94 08:49:37 GMT"));
    TEST_ASSERT_EQUAL_INT64(NOV6_1994, date_of("Sun Nov  6 08:49:37 1994"));
}

// Three instants fixed by arithmetic on the epoch, not by a second date library.
//   epoch 0 is 1970-01-01 00:00:00 UTC by definition, a Thursday.
//   2^31-1 = 2147483647 is the last instant a signed 32-bit time_t names.
//   1970-01-01 .. 2000-01-01 = 30 years, leap 1972..1996 every 4th = 7 leap days
//                            = 30*365 + 7                                  = 10957 days
//   +31 (January) +28 (to Feb 29)                                          = 11016 days
//   11016 * 86400                                                          = 951782400
// 2000 is leap under the Gregorian century rule. Thus Feb 29 2000 exists.
void test_http_date_anchor_instants(void)
{
    TEST_ASSERT_EQUAL_INT64((embed_i64)0, date_of("Thu, 01 Jan 1970 00:00:00 GMT"));
    TEST_ASSERT_EQUAL_INT64((embed_i64)2147483647, date_of("Tue, 19 Jan 2038 03:14:07 GMT"));
    TEST_ASSERT_EQUAL_INT64((embed_i64)951782400, date_of("Tue, 29 Feb 2000 00:00:00 GMT"));
}

// sec 5.6.7 closes each field. The month is one of twelve 3-letter tokens. The time-of-day is
// hour ":" minute ":" second over 00:00:00 - 23:59:60, and the day names a calendar date. A string
// outside those is not an HTTP-date, and must not resolve to an instant. A cache that makes one up
// expires an entry at a time that the origin never named.
void test_http_date_refuses_text_that_names_no_instant(void)
{
    static const char *const BAD[] = {
        "",                              // No date at all.
        "not a date",                    // No month token.
        "Sun, 06 Xxx 1994 08:49:37 GMT", // A month outside the twelve-token choice.
        "Sun, 06 Nov 1994 08:49 GMT",    // A time-of-day without its second.
        "Sun, 32 Nov 1994 08:49:37 GMT", // November has 30 days.
        "Sun, 06 Nov 1994 24:49:37 GMT", // An hour past the stated 23 maximum.

        "Sun, 0000000006 Nov 1994 08:49:37 GMT", // A field of ten digits, past what an int holds.
        "Sun Nov  6 08:49:37 19940000001",       // An asctime year of eleven digits.
        "Sun, 06 No",                            // A month cut at the end of the text.
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT64_MESSAGE((embed_i64)-1, date_of(BAD[i]), BAD[i]);
    }
}

// A date in each form has a field that is not there, or that is out of its range.
void test_a_date_with_one_bad_field_names_no_instant(void)
{
    static const char *const BAD[] = {
        "Sun, xx Nov 1994 08:49:37 GMT",
        "Sun, 06/Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov xxxx 08:49:37 GMT",
        "Sun, 06 Nov 1994 xx:49:37 GMT",
        "Sun, 06 Nov 1994 08-49:37 GMT",
        "Sun, 06 Nov 1994 08:xx:37 GMT",
        "Sun, 06 Nov 1994 08:49:xx GMT",
        "Sun, 00 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:60:37 GMT",
        "Sun, 06 Nov 1994 08:49:61 GMT",
        "Sun",
        "Sun Nov xx 08:49:37 1994",
        "Sun Nov  6 08",
        "Sun Nov  6 08:49:37",
        " \t ",
        "Sun, 06 Nov 1994 08:49:37 GMT and a text that goes past the bound",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT64_MESSAGE((embed_i64)-1, date_of(BAD[i]), BAD[i]);
    }
    HttpDateV.parse_args.text = EMBED_NULL;
    HttpDateV.parse_args.text_len = 4u;
    HttpDate.parse(http_date_work);
    TEST_ASSERT_EQUAL_INT64((embed_i64)-1, HttpDateV.epoch);

    // The RFC 850 form with a year of four digits, and one of two digits before the epoch
    TEST_ASSERT_EQUAL_INT64(NOV6_1994, date_of("Sunday, 06-Nov-1994 08:49:37 GMT"));
    TEST_ASSERT_EQUAL_INT64((embed_i64)0, date_of("Thursday, 01-Jan-70 00:00:00 GMT"));
    TEST_ASSERT_TRUE(date_of("Tuesday, 01-Jan-69 00:00:00 GMT") > (embed_i64)3000000000);
    // A leap second is a second of its minute (sec 5.6.7), and a year before the epoch is a time below zero
    TEST_ASSERT_EQUAL_INT64(NOV6_1994 + 23, date_of("Sun, 06 Nov 1994 08:49:60 GMT"));
    TEST_ASSERT_TRUE(date_of("Sat, 01 Jan 0000 00:00:00 GMT") < 0);
}
