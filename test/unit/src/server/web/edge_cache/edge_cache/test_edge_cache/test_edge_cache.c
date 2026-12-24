// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the CDN edge-cache engine (server/web/edge_cache/edge_cache.h) and the shared
// byte-range parser it cuts 206 windows with (network_drivers/application/http_range.h).
//
// The main cases are the ones that a document prints directly:
//
// - RFC 9110 sec 5.6.7 prints one instant in all three HTTP-date forms.
// - RFC 9110 sec 14.1.2 prints four byte-range examples against a 10000-octet representation, and
//   the two satisfiability bullets.
// - RFC 9111 sec 4.2 prints the freshness predicate, and sec 4.2.3 prints the age arithmetic.
// - RFC 6234 sec 8.5 prints SHA-256("abc").
//
// Each epoch here comes from the definition of the Unix epoch, with the arithmetic shown. Thus a
// wrong month table cannot give the same result by accident.
//
// test_rfc9110_zero_length_representation FAILS against the current parser. The failure is
// intentional. RFC 9110 sec 14.1.2 states:
//
// ```
// When a selected representation has zero length, the only satisfiable form of range-spec in a
// GET request is a suffix-range with a non-zero suffix-length
// ```
//
// sec 15.5.17 limits 416 to a range set in which no range is satisfiable. For "bytes=-1" against
// a zero-length representation, http_range.c returns -1 (the 416 of the caller). The two sections
// together forbid that. The assertion comes from the RFC, and not from the parser.
//
// The L1 store cases (alloc, LRU, purge, sweep) and the cache-key form are properties: order,
// distinctness, round trip, and bounds refusal. No standard sets the internal key format of a
// cache. RFC 9110 sec 4.2.3 does set which parts of a URI compare case-insensitively. Thus that
// part of the key has a fixed rule.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/http_range/http_range.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "server/core/worker/worker.h" // protocore_plain_guard: the pool of a temporary cell
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "shared/http_date/http_date.h"

#include <unity.h>

static uint8_t httpcache_work[16]; // the borrow an entry takes; Httpcache never reads it

static uint8_t http_range_work[16]; // the borrow an entry takes; HttpRange never reads it

static uint8_t edge_cache_work[16]; // the borrow an entry takes; EdgeCache never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 9110 sec 5.6.7 prints "Sun, 06 Nov 1994 08:49:37 GMT" as the example of the preferred
// format. Its epoch, from the definition of the Unix epoch alone:
//
// ```
//   1970-01-01 .. 1994-01-01 = 24 years, of which 1972/76/80/84/88/92 are leap
//                            = 24*365 + 6                                    = 8766 days
//   1994-01-01 .. 1994-11-06 = 31+28+31+30+31+30+31+31+30+31 = 304 to Oct 31,
//                              +6 to Nov 6, less the 1st itself              =  309 days
//   (8766 + 309) * 86400                                                     = 784080000
//   08:49:37 = 8*3600 + 49*60 + 37                                           =     31777
//                                                                              ----------
//                                                                              784111777
// ```
#define NOV6_1994 ((int64_t)784111777)

static int64_t date_of(const char *s)
{
    EdgeCacheV.parse_http_date_args.s = s;
    EdgeCacheV.parse_http_date_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    EdgeCache.parse_http_date(edge_cache_work);
    return EdgeCacheV.epoch;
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
    TEST_ASSERT_EQUAL_INT64((int64_t)0, date_of("Thu, 01 Jan 1970 00:00:00 GMT"));
    TEST_ASSERT_EQUAL_INT64((int64_t)2147483647, date_of("Tue, 19 Jan 2038 03:14:07 GMT"));
    TEST_ASSERT_EQUAL_INT64((int64_t)951782400, date_of("Tue, 29 Feb 2000 00:00:00 GMT"));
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
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT64_MESSAGE((int64_t)-1, date_of(BAD[i]), BAD[i]);
    }
}

// RFC 9110 sec 14.1.2 prints these four against a representation of length 10000:
//
// ```
//   bytes=0-499    the first 500 bytes (byte offsets 0-499, inclusive)
//   bytes=500-999  the second 500 bytes
//   bytes=-500     the final 500 bytes (byte offsets 9500-9999, inclusive)
//   bytes=9500-    the same final 500 bytes
// ```
//
// The section also states that the byte positions are inclusive, and that offsets start at 0.
void test_rfc9110_published_range_examples(void)
{
    size_t s = 0;
    size_t e = 0;

    int http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=0-499", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(0u, s);
    TEST_ASSERT_EQUAL_UINT(499u, e);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=500-999", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(500u, s);
    TEST_ASSERT_EQUAL_UINT(999u, e);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=-500", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(9500u, s);
    TEST_ASSERT_EQUAL_UINT(9999u, e);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=9500-", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(9500u, s);
    TEST_ASSERT_EQUAL_UINT(9999u, e);
}

// sec 14.1.2 states both clamps. Int-range:
//
// ```
// If the last-pos value is absent, or if the value is greater than or equal to the current length
// of the representation data, the byte range is interpreted as the remainder of the
// representation (i.e., the server replaces the value of last-pos with a value that is one less
// than the current length)
// ```
//
// Thus 10000-1 = 9999. Suffix-range:
//
// ```
// If the selected representation is shorter than the specified suffix-length, the entire
// representation is used
// ```
//
// Thus bytes=-99999 of 10000 octets is 0-9999.
void test_rfc9110_last_pos_and_suffix_clamping(void)
{
    size_t s = 0;
    size_t e = 0;

    int http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=0-99999", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(0u, s);
    TEST_ASSERT_EQUAL_UINT(9999u, e);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=-99999", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(0u, s);
    TEST_ASSERT_EQUAL_UINT(9999u, e);

    // The one-byte ends of both forms: first byte, last byte.
    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=0-0", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(0u, s);
    TEST_ASSERT_EQUAL_UINT(0u, e);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=-1", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(9999u, s);
    TEST_ASSERT_EQUAL_UINT(9999u, e);
}

// sec 14.1.2:
//
// ```
// a valid bytes range-spec is satisfiable if it is either: an int-range with a first-pos that is
// less than the current length of the selected representation or a suffix-range with a non-zero
// suffix-length
// ```
//
// 10000 and 10500 are not less than 10000, and -0 has a zero suffix-length. Thus none of the three
// is satisfiable, and sec 15.5.17 puts them at 416.
void test_rfc9110_unsatisfiable_ranges(void)
{
    size_t s = 0;
    size_t e = 0;

    int http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=10000-", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(-1, http_range_n);
    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=10500-11000", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(-1, http_range_n);
    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=-0", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(-1, http_range_n);
}

// RFC 9110 sec 14.1.1: an int-range is invalid if the last-pos value is present and less than the
// first-pos. RFC 9110 sec 14.2 lets a server ignore or reject a Range header field with an invalid
// ranges-specifier. Thus both the 200 fallback (0) and the 416 (-1) conform. A send of it as a
// satisfiable window (1) does not conform. The test asserts only that.
void test_rfc9110_an_invalid_int_range_is_never_served(void)
{
    size_t s = 0;
    size_t e = 0;

    int http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=500-499", 10000, &s, &e);
    TEST_ASSERT_NOT_EQUAL(1, http_range_n);
}

// sec 14.1.2: "When a selected representation has zero length, the only satisfiable form of
// range-spec in a GET request is a suffix-range with a non-zero suffix-length."
//
// Thus, against a zero-length representation:
//
// ```
//   bytes=0-0  int-range, first-pos 0, and 0 is not less than the length 0 -> unsatisfiable, 416.
//   bytes=-1   suffix-range, suffix-length 1, non-zero -> satisfiable, and sec 15.5.17 confines
//              416 to a set where "none of the requested ranges are satisfiable". Thus 416 is not
//              an available answer. Serving it (1) or ignoring the field for a full 200 (0, sec
//              14.2 "A server MAY ignore the Range header field") both conform; -1 does not.
// ```
//
// The second assertion FAILS: http_range.c's suffix branch returns -1 whenever size == 0.
void test_rfc9110_zero_length_representation(void)
{
    size_t s = 0;
    size_t e = 0;

    int http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=0-0", 0, &s, &e);
    TEST_ASSERT_EQUAL_INT(-1, http_range_n);
    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=-1", 0, &s, &e);
    TEST_ASSERT_NOT_EQUAL(-1, http_range_n);
}

// sec 14.2: an origin server must ignore a Range header field with a range unit that it does not
// know. Also, a server may ignore the Range header field. That covers the two multi-range
// specifiers that sec 14.1.2 prints, because this parser serves one window. Text that is not a
// ranges-specifier (sec 14.1.1 grammar) is also no usable Range. To ignore it means a full 200,
// and that is the 0 return.
//
// sec 14.1: "All range unit names are case-insensitive". Thus BYTES= is the bytes unit.
void test_rfc9110_unusable_range_headers_fall_back_to_a_full_response(void)
{
    size_t s = 0;
    size_t e = 0;
    static const char *const IGNORED[] = {
        "bytes=0-0,-1",                   // Example of sec 14.1.2: first and last bytes only.
        "bytes= 0-999, 4500-5499, -1000", // Example of sec 14.1.2: first, middle and last 1000.

        "items=0-499",  // An unregistered range unit.
        "bytes=abc",    // The first-pos is 1*DIGIT.
        "bytes=",       // An empty range-set.
        "bytes=0-499x", // An octet after the end, outside the grammar.
        "0-499",        // No range-unit "=" prefix.
    };
    for (size_t i = 0; i < sizeof(IGNORED) / sizeof(IGNORED[0]); i++)
    {
        int http_range_n = HttpRange.http_parse_byte_range(http_range_work, IGNORED[i], 10000, &s, &e);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, http_range_n, IGNORED[i]);
    }
    int http_range_n = HttpRange.http_parse_byte_range(http_range_work, NULL, 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(0, http_range_n);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "BYTES=0-9", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(0u, s);
    TEST_ASSERT_EQUAL_UINT(9u, e);
}

// RFC 9110 sec 14.1.2: there is no limit to the length of content. Thus recipients must expect
// large decimal numerals, and prevent parse errors from integer conversion overflows. 23 digits
// overflow every size_t. Thus a wrap turns a past-EOF first-pos into a small in-range one, and
// serves the wrong bytes.
//
// The satisfiability bullet then decides. A first-pos that large is not
// less than 10000 (416). A last-pos that large is greater than or equal to the current length,
// and clamps to 9999.
void test_rfc9110_large_decimal_numerals_do_not_wrap(void)
{
    size_t s = 0;
    size_t e = 0;

    int http_range_n =
        HttpRange.http_parse_byte_range(http_range_work, "bytes=99999999999999999999999-", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(-1, http_range_n);

    http_range_n = HttpRange.http_parse_byte_range(http_range_work, "bytes=10-99999999999999999999999", 10000, &s, &e);
    TEST_ASSERT_EQUAL_INT(1, http_range_n);
    TEST_ASSERT_EQUAL_UINT(10u, s);
    TEST_ASSERT_EQUAL_UINT(9999u, e);
}

static const char *const HEAD = "HTTP/1.1 200 OK\r\n"
                                "ETag: \"abc123\"\r\n"
                                "Cache-Control:   max-age=60  \r\n"
                                "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                                "Content-Type: text/html\r\n"
                                "ETag: \"second\"\r\n"
                                "\r\n";

// RFC 9110 sec 5.1: field names are case-insensitive. RFC 9112 sec 5 gives the grammar
// `field-line = field-name ":" OWS field-value OWS`. The field line value does not include the
// OWS before the first non-whitespace octet, or after the last one. Thus "max-age=60" is the value
// of the line `Cache-Control:   max-age=60  `, for each case of the lookup.
//
// The status line is not a field line (RFC 9112 sec 4 puts it before the field section). Thus its
// text is not reachable as a field value.
void test_rfc9112_field_lookup_is_case_insensitive_and_ows_trimmed(void)
{
    char out[64];
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (HEAD), .cap = MMGR_CARCER_MAX);

    EdgeCacheV.header_value_args.hdrs = HEAD;
    EdgeCacheV.header_value_args.len = n;
    EdgeCacheV.header_value_args.name = "ETag";
    EdgeCacheV.header_value_args.out = out;
    EdgeCacheV.header_value_args.out_cap = sizeof(out);
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("\"abc123\"", out);
    EdgeCacheV.header_value_args.hdrs = HEAD;
    EdgeCacheV.header_value_args.len = n;
    EdgeCacheV.header_value_args.name = "cache-CONTROL";
    EdgeCacheV.header_value_args.out = out;
    EdgeCacheV.header_value_args.out_cap = sizeof(out);
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("max-age=60", out);
    EdgeCacheV.header_value_args.hdrs = HEAD;
    EdgeCacheV.header_value_args.len = n;
    EdgeCacheV.header_value_args.name = "Content-Type";
    EdgeCacheV.header_value_args.out = out;
    EdgeCacheV.header_value_args.out_cap = sizeof(out);
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("text/html", out);

    EdgeCacheV.header_value_args.hdrs = HEAD;
    EdgeCacheV.header_value_args.len = n;
    EdgeCacheV.header_value_args.name = "HTTP/1.1 200 OK";
    EdgeCacheV.header_value_args.out = out;
    EdgeCacheV.header_value_args.out_cap = sizeof(out);
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

// RFC 9110 sec 8.8.3.2 compares entity tags character by character. Thus a validator with no tail
// is a different validator, and revalidates against the wrong representation. Thus the code
// reports a value that does not fit as absent, and never truncates it. The buffer stays empty, and
// does not hold a prefix that a caller can send.
void test_field_lookup_refuses_rather_than_truncates(void)
{
    char out[64];
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (HEAD), .cap = MMGR_CARCER_MAX);

    EdgeCacheV.header_value_args.hdrs = HEAD;
    EdgeCacheV.header_value_args.len = n;
    EdgeCacheV.header_value_args.name = "X-Missing";
    EdgeCacheV.header_value_args.out = out;
    EdgeCacheV.header_value_args.out_cap = sizeof(out);
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("", out);

    char tiny[4]; // "text/html" is 9 octets
    EdgeCacheV.header_value_args.hdrs = HEAD;
    EdgeCacheV.header_value_args.len = n;
    EdgeCacheV.header_value_args.name = "Content-Type";
    EdgeCacheV.header_value_args.out = tiny;
    EdgeCacheV.header_value_args.out_cap = sizeof(tiny);
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("", tiny);
}

static void parse_cc(const char *s, protocore_cache_control *cc)
{
    HttpcacheV.control_parse_args.s = s;
    HttpcacheV.control_parse_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    HttpcacheV.control_parse_args.cc = cc;
    Httpcache.control_parse(httpcache_work);
}

// RFC 9111 sec 4.2.1 evaluates four rules, and uses the first match:
//
// ```
//   1. shared cache and s-maxage present -> its value
//   2. max-age present                   -> its value
//   3. Expires present                   -> Expires minus Date
//   4. otherwise                         -> no explicit expiration (heuristic territory)
// ```
//
// Thus the same header set gives 100 to a shared cache and 50 to a private one. max-age wins
// over an Expires that is 600 s after Date.
//
// sec 4.2: an origin server can force a cache to validate every request with an explicit
// expiration time in the past. Rule 3 is plain subtraction. Thus an Expires 100 s before Date is a
// lifetime of -100. That lifetime is explicit and already elapsed. It is not absent.
void test_rfc9111_freshness_lifetime_precedence(void)
{
    protocore_cache_control cc;
    parse_cc("public, max-age=50, s-maxage=100", &cc);
    EdgeCacheV.freshness_lifetime_args.cc = &cc;
    EdgeCacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    EdgeCacheV.freshness_lifetime_args.date_epoch = -1;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = -1;
    EdgeCache.freshness_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(100, EdgeCacheV.secs);
    EdgeCacheV.freshness_lifetime_args.cc = &cc;
    EdgeCacheV.freshness_lifetime_args.shared = EMBED_FALSE;
    EdgeCacheV.freshness_lifetime_args.date_epoch = -1;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = -1;
    EdgeCache.freshness_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(50, EdgeCacheV.secs);

    protocore_cache_control none;
    HttpcacheV.control_init_args.cc = &none;
    Httpcache.control_init(httpcache_work);
    EdgeCacheV.freshness_lifetime_args.cc = &none;
    EdgeCacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    EdgeCacheV.freshness_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = NOV6_1994 + 600;
    EdgeCache.freshness_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(600, EdgeCacheV.secs);
    EdgeCacheV.freshness_lifetime_args.cc = &none;
    EdgeCacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    EdgeCacheV.freshness_lifetime_args.date_epoch = -1;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = -1;
    EdgeCache.freshness_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(-1, EdgeCacheV.secs);

    protocore_cache_control ma;
    parse_cc("max-age=30", &ma);
    EdgeCacheV.freshness_lifetime_args.cc = &ma;
    EdgeCacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    EdgeCacheV.freshness_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = NOV6_1994 + 600;
    EdgeCache.freshness_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(30, EdgeCacheV.secs);

    EdgeCacheV.freshness_lifetime_args.cc = &none;
    EdgeCacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    EdgeCacheV.freshness_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = NOV6_1994 - 100;
    EdgeCache.freshness_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(-100, EdgeCacheV.secs);
}

// sec 4.2.2:
//
// ```
// If the response has a Last-Modified header field, caches are encouraged to use a heuristic
// expiration value that is no more than some fraction of the interval since that time. A typical
// setting of this fraction might be 10%.
//
//   86400 / 10 = 8640
//       9 / 10 = 0 (integer tenth of an interval shorter than ten seconds)
// ```
//
// A Last-Modified at or after Date names no elapsed interval. Thus there is no fraction to take and
// no heuristic is available.
void test_rfc9111_heuristic_freshness_is_a_tenth_of_the_interval(void)
{
    EdgeCacheV.heuristic_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = NOV6_1994 - 86400;
    EdgeCache.heuristic_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(8640, EdgeCacheV.secs);
    EdgeCacheV.heuristic_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = NOV6_1994 - 9;
    EdgeCache.heuristic_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(0, EdgeCacheV.secs);

    EdgeCacheV.heuristic_lifetime_args.date_epoch = -1;
    EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = NOV6_1994;
    EdgeCache.heuristic_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(-1, EdgeCacheV.secs);
    EdgeCacheV.heuristic_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = -1;
    EdgeCache.heuristic_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(-1, EdgeCacheV.secs);
    EdgeCacheV.heuristic_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = NOV6_1994;
    EdgeCache.heuristic_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(-1, EdgeCacheV.secs);
    EdgeCacheV.heuristic_lifetime_args.date_epoch = NOV6_1994;
    EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = NOV6_1994 + 10;
    EdgeCache.heuristic_lifetime(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(-1, EdgeCacheV.secs);
}

// sec 4.2.3, verbatim:
//
// ```
//   apparent_age = max(0, response_time - date_value);
//   corrected_age_value = age_value + response_delay;
//   corrected_initial_age = max(apparent_age, corrected_age_value);
// ```
//
// The age_value is 0 if not available. This engine has no request_time. Thus response_delay is 0,
// and corrected_age_value is the Age field alone.
//
// ```
//   (age 0,   Date D, response D+40) -> max(40, 0)   = 40
//   (age 500, Date D, response D+40) -> max(40, 500) = 500
//   (age 0,   Date D, response D-40) -> max(0, 0)    = 0   (negative apparent age replaced by zero)
// ```
//
// With no wall clock, there is no response_time and no apparent age. Only the Age field stays.
void test_rfc9111_corrected_initial_age(void)
{
    EdgeCacheV.initial_age_args.age_hdr = 0;
    EdgeCacheV.initial_age_args.date_epoch = NOV6_1994;
    EdgeCacheV.initial_age_args.response_time_epoch = NOV6_1994 + 40;
    EdgeCache.initial_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(40, EdgeCacheV.secs);
    EdgeCacheV.initial_age_args.age_hdr = 500;
    EdgeCacheV.initial_age_args.date_epoch = NOV6_1994;
    EdgeCacheV.initial_age_args.response_time_epoch = NOV6_1994 + 40;
    EdgeCache.initial_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(500, EdgeCacheV.secs);
    EdgeCacheV.initial_age_args.age_hdr = 0;
    EdgeCacheV.initial_age_args.date_epoch = NOV6_1994;
    EdgeCacheV.initial_age_args.response_time_epoch = NOV6_1994 - 40;
    EdgeCache.initial_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(0, EdgeCacheV.secs);

    EdgeCacheV.initial_age_args.age_hdr = 77;
    EdgeCacheV.initial_age_args.date_epoch = NOV6_1994;
    EdgeCacheV.initial_age_args.response_time_epoch = -1;
    EdgeCache.initial_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(77, EdgeCacheV.secs);
    EdgeCacheV.initial_age_args.age_hdr = -1;
    EdgeCacheV.initial_age_args.date_epoch = -1;
    EdgeCacheV.initial_age_args.response_time_epoch = -1;
    EdgeCache.initial_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(0, EdgeCacheV.secs);
}

// sec 4.2.3, verbatim:
//
// ```
//   resident_time = now - response_time;
//   current_age = corrected_initial_age + resident_time;
// ```
//
// The residency clock here is a 32-bit millisecond counter that never stops.
//
// ```
//   (11000 - 1000) ms = 10 s, initial 0  -> 10
//   ( 6000 - 1000) ms =  5 s, initial 30 -> 35
// ```
//
// The counter wraps at 2^32 ms. 0xFFFFF000 + 10000 wraps to 5904, and the unsigned difference is
// still 10000 ms. Thus residency stays 10 s, and does not increase by ~49 days.
void test_rfc9111_current_age_over_a_wrapping_millisecond_clock(void)
{
    EdgeCacheV.current_age_args.initial_age = 0;
    EdgeCacheV.current_age_args.insert_ms = 1000u;
    EdgeCacheV.current_age_args.now_ms = 11000u;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(10, EdgeCacheV.secs);
    EdgeCacheV.current_age_args.initial_age = 30;
    EdgeCacheV.current_age_args.insert_ms = 1000u;
    EdgeCacheV.current_age_args.now_ms = 6000u;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(35, EdgeCacheV.secs);
    EdgeCacheV.current_age_args.initial_age = 0;
    EdgeCacheV.current_age_args.insert_ms = 0xFFFFF000u;
    EdgeCacheV.current_age_args.now_ms = 0xFFFFF000u + 10000u;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(10, EdgeCacheV.secs);
}

// sec 1.2.2: an age past 2^31 - 1 stays at that value, and it does not wrap to a low one.
void test_rfc9111_an_age_does_not_wrap(void)
{
    EdgeCacheV.current_age_args.initial_age = INT32_MAX - 3;
    EdgeCacheV.current_age_args.insert_ms = 0u;
    EdgeCacheV.current_age_args.now_ms = 2000u;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(INT32_MAX - 1, EdgeCacheV.secs);
    EdgeCacheV.current_age_args.now_ms = 10000u;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(INT32_MAX, EdgeCacheV.secs);
}

// sec 4.2 prints the predicate `response_is_fresh = (freshness_lifetime > current_age)`. The
// test is strictly greater. Thus the edge second is stale: lifetime 60 with age 60 is 60 > 60,
// false. After that formula, the same section defines stale as a response whose age exceeds the
// lifetime. sec 4.2.1 leaves the lifetime unknown (-1) when nothing is explicit. That is
// not a fresh state.
void test_rfc9111_fresh_predicate_is_strictly_greater(void)
{
    EdgeCacheV.is_fresh_at_args.lifetime = 60;
    EdgeCacheV.is_fresh_at_args.current_age = 59;
    EdgeCache.is_fresh_at(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.is_fresh_at_args.lifetime = 60;
    EdgeCacheV.is_fresh_at_args.current_age = 60;
    EdgeCache.is_fresh_at(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.is_fresh_at_args.lifetime = 60;
    EdgeCacheV.is_fresh_at_args.current_age = 61;
    EdgeCache.is_fresh_at(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.is_fresh_at_args.lifetime = -1;
    EdgeCacheV.is_fresh_at_args.current_age = 0;
    EdgeCache.is_fresh_at(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

// RFC 9110 sec 4.2.3: the scheme and host are case-insensitive, and usually in lower case. A
// cache compares all other components case-sensitively. Thus two case forms of the host must give
// one key, and two case forms of the path must not. Any other result splits one resource across
// entries, or serves /a/B for /a/b.
//
// The layout of the key belongs to this engine, and not to a standard. The test asserts its round
// trip: the returned length is the string that it wrote. It also asserts the refusal to write a
// truncated key, because a truncated key aliases two resources.
void test_cache_key_is_canonical(void)
{
    char a[PROTOCORE_EDGE_KEY_MAX];
    char b[PROTOCORE_EDGE_KEY_MAX];

    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "Example.COM";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = a;
    EdgeCacheV.key_canon_args.out_cap = sizeof(a);
    EdgeCache.key_canon(edge_cache_work);
    size_t n = EdgeCacheV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (a), .cap = MMGR_CARCER_MAX), n);

    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "EXAMPLE.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = b;
    EdgeCacheV.key_canon_args.out_cap = sizeof(b);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_EQUAL_STRING(a, b); // host case-insensitive

    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/b";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = b;
    EdgeCacheV.key_canon_args.out_cap = sizeof(b);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (a), .other = (b), .cap = MMGR_CARCER_MAX,
                                          .ci = EMBED_FALSE))); // path case-sensitive

    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = a;
    EdgeCacheV.key_canon_args.out_cap = sizeof(a);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    EdgeCacheV.key_canon_args.method = "HEAD";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = b;
    EdgeCacheV.key_canon_args.out_cap = sizeof(b);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (a), .other = (b), .cap = MMGR_CARCER_MAX,
                                          .ci = EMBED_FALSE))); // the method is part of the key

    // With no query in the key, the two queries share one key. With the query, they get two keys.
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_FALSE;
    EdgeCacheV.key_canon_args.out = a;
    EdgeCacheV.key_canon_args.out_cap = sizeof(a);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=2";
    EdgeCacheV.key_canon_args.include_query = EMBED_FALSE;
    EdgeCacheV.key_canon_args.out = b;
    EdgeCacheV.key_canon_args.out_cap = sizeof(b);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_EQUAL_STRING(a, b);
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=1";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = a;
    EdgeCacheV.key_canon_args.out_cap = sizeof(a);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = "q=2";
    EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = b;
    EdgeCacheV.key_canon_args.out_cap = sizeof(b);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (a), .other = (b), .cap = MMGR_CARCER_MAX,
                                          .ci = EMBED_FALSE)));

    char small[8];
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "example.com";
    EdgeCacheV.key_canon_args.path = "/a/B";
    EdgeCacheV.key_canon_args.query = NULL;
    EdgeCacheV.key_canon_args.include_query = EMBED_FALSE;
    EdgeCacheV.key_canon_args.out = small;
    EdgeCacheV.key_canon_args.out_cap = sizeof(small);
    EdgeCache.key_canon(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT(0u, EdgeCacheV.n);
}

// RFC 6234 sec 8.5 prints the SHA-256 vector for TEST1 = "abc":
//
// ```
//   BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C B410FF61 F20015AD
// ```
//
// FIPS 180-4 Appendix B.1 works through the same value by hand. The digest is also the L2 dbm key.
// Thus a wrong one puts every spilled entry in the wrong place, with no error.
void test_key_digest_matches_the_published_sha256_vector(void)
{
    static const uint8_t WANT[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                     0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                     0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    static uint8_t work[PROTOCORE_SHA256_BORROW + 1];
    uint8_t got[32];

    EdgeCacheV.key_digest_args.digest_work = work;
    EdgeCacheV.key_digest_args.canon = "abc";
    EdgeCacheV.key_digest_args.len = 3;
    EdgeCacheV.key_digest_args.digest = got;
    EdgeCache.key_digest(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, got, 32);
}

static const char *lookup_accept_gzip(void *ctx, const char *name)
{
    (void)ctx;
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("accept-encoding"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0
               ? "gzip"
               : NULL;
}

static const char *lookup_accept_br(void *ctx, const char *name)
{
    (void)ctx;
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("accept-encoding"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0
               ? "br"
               : NULL;
}

static const char *lookup_nothing(void *ctx, const char *name)
{
    (void)ctx;
    (void)name;
    return NULL;
}

static const char *lookup_empty(void *ctx, const char *name)
{
    (void)ctx;
    (void)name;
    return "";
}

// RFC 9111 sec 4.1 defines the secondary key by a match, and not by a serialization. A cache can
// use a stored response again only when the request header fields of its Vary value match those of
// the original request. A header field that is absent from a request can match
// another request only if it is also absent there.
//
// Thus the serialized form must separate gzip from br, and both from an absent Accept-Encoding. It
// must also separate an absent field from a present but empty one. The test asserts those
// properties. The octets between them belong to this engine.
//
// The nominated names are field names, and RFC 9110 sec 5.1 makes them case-insensitive. Thus the
// two case forms of the Vary header select one variant. A stored response whose Vary value has a
// member '*' always fails to match. That is a refusal, and not a key.
void test_rfc9111_vary_secondary_key(void)
{
    char gzip[PROTOCORE_EDGE_VARY_MAX];
    char br[PROTOCORE_EDGE_VARY_MAX];
    char absent[PROTOCORE_EDGE_VARY_MAX];
    char present_empty[PROTOCORE_EDGE_VARY_MAX];

    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = gzip;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(gzip);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_br;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = br;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(br);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_nothing;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = absent;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(absent);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_empty;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = present_empty;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(present_empty);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);

    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (gzip), .other = (br),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (gzip), .other = (absent),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (absent), .other = (present_empty),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));

    char spelled[PROTOCORE_EDGE_VARY_MAX];
    EdgeCacheV.vary_serialize_args.vary_header = "accept-encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = spelled;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(spelled);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING(gzip, spelled);

    // No Vary nominates no field. Thus every request matches: one key, and it is empty.
    char nothing[PROTOCORE_EDGE_VARY_MAX];
    EdgeCacheV.vary_serialize_args.vary_header = NULL;
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = nothing;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(nothing);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("", nothing);
    EdgeCacheV.vary_serialize_args.vary_header = "";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = nothing;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(nothing);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("", nothing);

    EdgeCacheV.vary_serialize_args.vary_header = "*";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = nothing;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(nothing);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    // Two nominated names cannot serialize as one. If they do, the second field has no effect.
    char two[PROTOCORE_EDGE_VARY_MAX];
    char one[PROTOCORE_EDGE_VARY_MAX];
    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding, Accept";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = two;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(two);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = one;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(one);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (two), .other = (one),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));
}

static EdgeCacheStore g_store;

static EdgeEntry *store(const char *canon, const char *vary_key)
{
    EdgeCacheV.store_alloc_args.s = &g_store;
    EdgeCacheV.store_alloc_args.canon = canon;
    EdgeCacheV.store_alloc_args.vary_key = vary_key;
    EdgeCache.store_alloc(edge_cache_work);
    return EdgeCacheV.entry;
}

// Read the field @p name of @p hdrs into a cell of @p cap octets. NULL when the call gives no value.
static const char *field(const char *hdrs, const char *name, size_t cap)
{
    static char value[64];
    EdgeCacheV.header_value_args.hdrs = hdrs;
    EdgeCacheV.header_value_args.len =
        hdrs != NULL ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = hdrs, .cap = MMGR_CARCER_MAX) : 0u;
    EdgeCacheV.header_value_args.name = name;
    EdgeCacheV.header_value_args.out = value;
    EdgeCacheV.header_value_args.out_cap = cap;
    EdgeCache.header_value(edge_cache_work);
    return EdgeCacheV.ok ? value : NULL;
}

// RFC 9112 sec 2.2: a recipient can take a lone LF as the end of a line. The last line of the block can have no end,
// and a line with no colon is no field. The blank line ends the block.
void test_rfc9112_a_field_behind_each_form_of_a_line_end(void)
{
    static const char LONE[] = "HTTP/1.1 200 OK\nA: 1\njunk\nB: 2";
    TEST_ASSERT_EQUAL_STRING("1", field(LONE, "A", 64u));
    TEST_ASSERT_EQUAL_STRING("2", field(LONE, "B", 64u));
    TEST_ASSERT_NULL(field(LONE, "C", 64u));
    TEST_ASSERT_NULL(field("HTTP/1.1 200 OK\nA: 1\n\nC: 3", "C", 64u));
    TEST_ASSERT_NULL(field("HTTP/1.1 200 OK\r\nA: 1\r\n\r\nC: 3", "C", 64u));
    TEST_ASSERT_NULL(field("HTTP/1.1 200 OK", "A", 64u));

    TEST_ASSERT_NULL(field(NULL, "A", 64u));
    TEST_ASSERT_NULL(field(LONE, NULL, 64u));
    TEST_ASSERT_NULL(field(LONE, "A", 0u));
    EdgeCacheV.header_value_args.out = NULL;
    EdgeCacheV.header_value_args.out_cap = 64u;
    EdgeCache.header_value(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

static size_t key_length(const char *host, const char *query, embed_bool include_query, size_t cap)
{
    static char key[PROTOCORE_EDGE_KEY_MAX];
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = host;
    EdgeCacheV.key_canon_args.path = "/a";
    EdgeCacheV.key_canon_args.query = query;
    EdgeCacheV.key_canon_args.include_query = include_query;
    EdgeCacheV.key_canon_args.out = key;
    EdgeCacheV.key_canon_args.out_cap = cap;
    EdgeCache.key_canon(edge_cache_work);
    return EdgeCacheV.n;
}

// A key with a part cut off also names other requests. Thus each cell shorter than the key and its NUL gets no key.
void test_a_key_is_whole_or_absent(void)
{
    static const char KEY[] = "GET\nh\n/a\nq";
    for (size_t cap = 0u; cap < sizeof(KEY); cap++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, key_length("h", "q", EMBED_TRUE, cap));
    }
    TEST_ASSERT_EQUAL_size_t(sizeof(KEY) - 1u, key_length("h", "q", EMBED_TRUE, sizeof(KEY)));
    TEST_ASSERT_EQUAL_size_t(sizeof(KEY) - 3u, key_length("h", "q", EMBED_FALSE, sizeof(KEY)));
    TEST_ASSERT_EQUAL_size_t(sizeof(KEY) - 3u, key_length("h", NULL, EMBED_TRUE, sizeof(KEY)));
    TEST_ASSERT_EQUAL_size_t(sizeof(KEY) - 3u, key_length("h", "", EMBED_TRUE, sizeof(KEY)));
    TEST_ASSERT_EQUAL_size_t(0u, key_length(NULL, "q", EMBED_TRUE, sizeof(KEY)));

    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    static char values[PROTOCORE_EDGE_VARY_MAX + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = values, .val = (uint8_t)'v', .bytes = PROTOCORE_EDGE_VARY_MAX);
    TEST_ASSERT_NULL(store(KEY, values));
    TEST_ASSERT_NOT_NULL(store(KEY, NULL));
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = KEY;
    EdgeCacheV.store_lookup_args.vary_key = NULL;
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);
}

static embed_bool each_in_use(const EdgeEntry *e)
{
    (void)e;
    return EMBED_TRUE;
}

// An answer in flight reads its entry. Thus a store with each entry in use refuses a new one, and keeps those it has.
void test_a_store_with_each_entry_in_use_refuses(void)
{
    char key[] = "GET\nh\n/0";
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    for (uint32_t i = 0u; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        key[sizeof(key) - 2u] = (char)('0' + i); // Explicit cast: a letter or a digit
        TEST_ASSERT_NOT_NULL(store(key, ""));
    }
    g_store.in_use = each_in_use;
    TEST_ASSERT_NULL(store("GET\nh\n/new", ""));
    TEST_ASSERT_EQUAL_UINT32(0u, g_store.stats.evictions);
    g_store.in_use = NULL;
    TEST_ASSERT_NOT_NULL(store("GET\nh\n/new", ""));
    TEST_ASSERT_EQUAL_UINT32(1u, g_store.stats.evictions);
}

// Each of these directives alone forbids a stale answer (RFC 9111 sec 4.2.4). An entry that is not there has no
// validator, and a request with no method has no answer to store.
void test_rfc9111_each_directive_alone_forbids_a_stale_answer(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *const e = store("GET\nh\n/x", "");
    static const struct
    {
        const char *answer;
        embed_bool no_stale;
        int32_t lifetime;
    } ROWS[] = {
        {"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9\r\n\r\n", EMBED_FALSE, 9},
        {"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9, no-cache\r\n\r\n", EMBED_TRUE, 0},
        {"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9, no-store\r\n\r\n", EMBED_TRUE, 0},
        {"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9, must-revalidate\r\n\r\n", EMBED_TRUE, 9},
        {"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9, proxy-revalidate\r\n\r\n", EMBED_TRUE, 9},
        {"HTTP/1.1 304 Not Modified\r\nCache-Control: s-maxage=8\r\n\r\n", EMBED_TRUE, 8},
    };
    for (size_t k = 0u; k < sizeof(ROWS) / sizeof(ROWS[0]); k++)
    {
        EdgeCacheV.apply_304_args.e = e;
        EdgeCacheV.apply_304_args.new_hdrs = ROWS[k].answer;
        EdgeCacheV.apply_304_args.hdr_len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ROWS[k].answer, .cap = MMGR_CARCER_MAX);
        EdgeCacheV.apply_304_args.response_time_epoch = NOV6_1994;
        EdgeCacheV.apply_304_args.now_ms = 0u;
        EdgeCache.apply_304(edge_cache_work);
        TEST_ASSERT_EQUAL_MESSAGE(ROWS[k].no_stale, e->no_stale, ROWS[k].answer);
        TEST_ASSERT_EQUAL_INT32_MESSAGE(ROWS[k].lifetime, e->lifetime_s, ROWS[k].answer);
    }
    EdgeCacheV.entry_has_validator_args.e = NULL;
    EdgeCache.entry_has_validator(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    protocore_cache_control cc = {0};
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = NULL;
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = 1u;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    static char values[PROTOCORE_EDGE_VARY_MAX];
    EdgeCacheV.vary_serialize_args.vary_header = "Accept, *";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = values;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(values);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok); // RFC 9111 sec 4.1: a "*" matches no request
}

// Store and retrieve: what goes in under a (key, vary-key) pair comes back out under exactly that
// pair, and under no other. The store refuses a key that does not fit PROTOCORE_EDGE_KEY_MAX,
// because a stored prefix answers for every key with that prefix.
void test_store_alloc_and_lookup(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *a = store("GET\nexample.com\n/a", "");
    TEST_ASSERT_NOT_NULL(a);
    a->status = 200;

    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nexample.com\n/a";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_EQUAL_PTR(a, EdgeCacheV.entry);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nexample.com\n/b";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nexample.com\n/a";
    EdgeCacheV.store_lookup_args.vary_key = "gzip";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);

    EdgeEntry *b = store("GET\nexample.com\n/a", "gzip");
    TEST_ASSERT_NOT_NULL(b);
    TEST_ASSERT_TRUE(a != b);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nexample.com\n/a";
    EdgeCacheV.store_lookup_args.vary_key = "gzip";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_EQUAL_PTR(b, EdgeCacheV.entry);
    TEST_ASSERT_EQUAL_UINT32(2u, g_store.stats.stores);

    char huge[PROTOCORE_EDGE_KEY_MAX + 8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (huge), .val = (uint8_t)('k'), .bytes = (sizeof(huge) - 1));
    huge[sizeof(huge) - 1] = '\0';
    TEST_ASSERT_NULL(store(huge, ""));
}

// The eviction order is the property. With the pool full, the next store removes the entry with
// the oldest touch, and no other. A store that fills the pool exactly evicts nothing. A lookup of
// the oldest entry makes the second-oldest the victim.
void test_store_evicts_the_least_recently_used_slot(void)
{
    char key[32];
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    for (int i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        key[0] = '/';
        key[1] = (char)('0' + i);
        key[2] = '\0';
        TEST_ASSERT_NOT_NULL(store(key, ""));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, g_store.stats.evictions);

    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/0";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 100u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);

    TEST_ASSERT_NOT_NULL(store("/new", ""));
    TEST_ASSERT_EQUAL_UINT32(1u, g_store.stats.evictions);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/0";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 200u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/1";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 200u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/new";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 200u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);
}

// RFC 9111 sec 4.1: the cache can use a stored response again only when the nominated fields of
// the request match the request that stored it. The test stores two variants of one key, under
// Accept-Encoding gzip and br. A gzip request selects the gzip variant, and a br request the br
// one. A request with no Accept-Encoding selects neither. An absent header field can match another
// request only if it is also absent there.
void test_rfc9111_store_find_resolves_the_vary_variant(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    char vk[PROTOCORE_EDGE_VARY_MAX];

    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = vk;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(vk);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeEntry *g = store("GET\nexample.com\n/a", vk);
    TEST_ASSERT_NOT_NULL(g);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g->vary_names), .src = ("Accept-Encoding"),
               .bytes = (sizeof("Accept-Encoding")));

    EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_br;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = vk;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(vk);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeEntry *b = store("GET\nexample.com\n/a", vk);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b->vary_names), .src = ("Accept-Encoding"),
               .bytes = (sizeof("Accept-Encoding")));

    EdgeCacheV.store_find_args.s = &g_store;
    EdgeCacheV.store_find_args.canon = "GET\nexample.com\n/a";
    EdgeCacheV.store_find_args.lookup = lookup_accept_gzip;
    EdgeCacheV.store_find_args.ctx = NULL;
    EdgeCacheV.store_find_args.now_ms = 0u;
    EdgeCache.store_find(edge_cache_work);
    TEST_ASSERT_EQUAL_PTR(g, EdgeCacheV.entry);
    EdgeCacheV.store_find_args.s = &g_store;
    EdgeCacheV.store_find_args.canon = "GET\nexample.com\n/a";
    EdgeCacheV.store_find_args.lookup = lookup_accept_br;
    EdgeCacheV.store_find_args.ctx = NULL;
    EdgeCacheV.store_find_args.now_ms = 0u;
    EdgeCache.store_find(edge_cache_work);
    TEST_ASSERT_EQUAL_PTR(b, EdgeCacheV.entry);
    EdgeCacheV.store_find_args.s = &g_store;
    EdgeCacheV.store_find_args.canon = "GET\nexample.com\n/a";
    EdgeCacheV.store_find_args.lookup = lookup_nothing;
    EdgeCacheV.store_find_args.ctx = NULL;
    EdgeCacheV.store_find_args.now_ms = 0u;
    EdgeCache.store_find(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);
}

// A purge removes every variant of the named key, and nothing outside it. A prefix purge removes
// every key whose path starts with the prefix, and nothing outside it. The returned counts are
// the numbers removed, and the purge counter is their sum.
void test_store_purge_by_key_and_by_path_prefix(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    TEST_ASSERT_NOT_NULL(store("GET\nexample.com\n/img/a.png", ""));
    TEST_ASSERT_NOT_NULL(store("GET\nexample.com\n/img/a.png", "gzip"));
    TEST_ASSERT_NOT_NULL(store("GET\nexample.com\n/img/b.png", ""));
    TEST_ASSERT_NOT_NULL(store("GET\nexample.com\n/css/c.css", ""));

    EdgeCacheV.store_purge_args.s = &g_store;
    EdgeCacheV.store_purge_args.canon = "GET\nexample.com\n/img/a.png";
    EdgeCache.store_purge(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT32(2u, EdgeCacheV.count);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nexample.com\n/img/a.png";
    EdgeCacheV.store_lookup_args.vary_key = "gzip";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);

    EdgeCacheV.store_purge_prefix_args.s = &g_store;
    EdgeCacheV.store_purge_prefix_args.prefix = "/img/";
    EdgeCache.store_purge_prefix(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT32(1u, EdgeCacheV.count);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nexample.com\n/css/c.css";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);
    TEST_ASSERT_EQUAL_UINT32(3u, g_store.stats.purges);
}

// A lookup that misses gives no entry, and the proxy sends that result to both tests. An entry that is not there is
// not fresh and has no validator. Thus the proxy fetches the object in full (RFC 9111 sec 4).
void test_an_absent_entry_is_not_fresh_and_has_no_validator(void)
{
    EdgeCacheV.ok = EMBED_TRUE;
    EdgeCacheV.entry_fresh_args.e = NULL;
    EdgeCacheV.entry_fresh_args.now_ms = 1000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.ok = EMBED_TRUE;
    EdgeCacheV.entry_has_validator_args.e = NULL;
    EdgeCache.entry_has_validator(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

// RFC 9111 sec 4.3 lets a cache use a stale response again after a validation against the origin.
// Its sec 4.3.1 says that the preconditions come from the validators of the stored response. Thus a
// stale entry with a validator still has value. A stale entry with none needs a full fetch again.
// Thus the sweep drops exactly that set, and does not touch fresh entries.
//
// Freshness follows sec 4.2: lifetime 10 s with initial age 0 is fresh at 9 s of residency and
// stale at 10 s (10 > 10 is false).
void test_sweep_drops_only_unrevalidatable_stale_entries(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *dead = store("/dead", "");
    dead->lifetime_s = 10;
    dead->initial_age = 0;
    dead->insert_ms = 0u;

    EdgeEntry *keep = store("/keep", "");
    keep->lifetime_s = 10;
    keep->initial_age = 0;
    keep->insert_ms = 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (keep->etag), .src = ("\"v1\""), .bytes = (sizeof("\"v1\"")));

    EdgeEntry *fresh = store("/fresh", "");
    fresh->lifetime_s = 1000;
    fresh->initial_age = 0;
    fresh->insert_ms = 0u;

    EdgeCacheV.entry_fresh_args.e = dead;
    EdgeCacheV.entry_fresh_args.now_ms = 9000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.entry_fresh_args.e = dead;
    EdgeCacheV.entry_fresh_args.now_ms = 10000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.entry_has_validator_args.e = keep;
    EdgeCache.entry_has_validator(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.entry_has_validator_args.e = dead;
    EdgeCache.entry_has_validator(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeEntry dated = {.last_modified = "Thu, 01 Jan 2026 00:00:00 GMT"};
    EdgeCacheV.entry_has_validator_args.e = &dated;
    EdgeCache.entry_has_validator(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);

    EdgeCacheV.store_sweep_args.s = &g_store;
    EdgeCacheV.store_sweep_args.now_ms = 20000u;
    EdgeCache.store_sweep(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT32(1u, EdgeCacheV.count);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/dead";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/keep";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "/fresh";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NOT_NULL(EdgeCacheV.entry);
}

// RFC 9111 sec 3 lists the conditions that a cache MUST have before a store. This engine must
// apply two of its bullets in all cases. The response must not have the no-store cache directive.
// For a shared cache, the private response directive must be absent, or must let a shared cache
// store a modified response. This is a shared cache. Thus both are a hard no.
//
// RFC 9111 sec 4.1 adds that a stored response whose Vary has "*" always fails to match. Thus no
// request can select it again.
//
// The list is a set of necessary conditions, and not sufficient ones, because a cache never must
// store a response. Thus two rules are the policy of this engine, and the test asserts them as
// policy. The first is GET and 200 only: it refuses a POST or a 404, though sec 3 and RFC 9110 sec
// 15.1 permit a 404. The second is the body ceiling. The test asserts the ceiling at the boundary.
// The largest body that it can store is exactly PROTOCORE_EDGE_BODY_MAX, and it refuses one more.
void test_rfc9111_storeability(void)
{
    protocore_cache_control cc;
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = NULL;
    EdgeCacheV.is_storeable_args.vary_header = "Accept-Encoding";
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);

    protocore_cache_control ns;
    parse_cc("no-store", &ns);
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &ns;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    protocore_cache_control pv;
    parse_cc("private, max-age=60", &pv);
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &pv;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = "*";
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "POST";
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.is_storeable_args.status = 404;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = 100;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = PROTOCORE_EDGE_BODY_MAX;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.is_storeable_args.status = 200;
    EdgeCacheV.is_storeable_args.method = "GET";
    EdgeCacheV.is_storeable_args.cc = &cc;
    EdgeCacheV.is_storeable_args.vary_header = NULL;
    EdgeCacheV.is_storeable_args.body_len = PROTOCORE_EDGE_BODY_MAX + 1;
    EdgeCache.is_storeable(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

// RFC 9111 sec 4.3.1: a cache that validates MUST send the entity tags of the stored response, with
// If-Match, If-None-Match, or If-Range. It SHOULD send the Last-Modified value of that response,
// with If-Modified-Since. The section adds that both validators are usually present. An entry with
// neither has nothing to condition on. Thus it gives no lines.
//
// The line form is the field-line grammar of RFC 9112 sec 5: `field-name ":" OWS field-value OWS`.
// It has the single SP that the same section prefers, and ends with CRLF per sec 2.1. The ETag
// value keeps its quotes, because RFC 9110 sec 8.8.3 makes the DQUOTEs part of the entity-tag.
void test_rfc9111_conditional_request_carries_the_stored_validators(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *e = store("/x", "");
    char out[256];

    EdgeCacheV.build_conditional_args.e = e;
    EdgeCacheV.build_conditional_args.out = out;
    EdgeCacheV.build_conditional_args.cap = sizeof(out);
    EdgeCache.build_conditional(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT(0u, EdgeCacheV.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->etag), .src = ("\"abc123\""), .bytes = (sizeof("\"abc123\"")));
    EdgeCacheV.build_conditional_args.e = e;
    EdgeCacheV.build_conditional_args.out = out;
    EdgeCacheV.build_conditional_args.cap = sizeof(out);
    EdgeCache.build_conditional(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_EQUAL_STRING("If-None-Match: \"abc123\"\r\n", out);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->last_modified), .src = ("Sun, 06 Nov 1994 08:49:37 GMT"),
               .bytes = (sizeof("Sun, 06 Nov 1994 08:49:37 GMT")));
    EdgeCacheV.build_conditional_args.e = e;
    EdgeCacheV.build_conditional_args.out = out;
    EdgeCacheV.build_conditional_args.cap = sizeof(out);
    EdgeCache.build_conditional(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.n > 0);
    TEST_ASSERT_EQUAL_STRING("If-None-Match: \"abc123\"\r\n"
                             "If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n",
                             out);

    // A precondition cut in half asks a different question. Thus a buffer too small emits nothing.
    char small[16];
    EdgeCacheV.build_conditional_args.e = e;
    EdgeCacheV.build_conditional_args.out = small;
    EdgeCacheV.build_conditional_args.cap = sizeof(small);
    EdgeCache.build_conditional(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT(0u, EdgeCacheV.n);
}

// RFC 9111 sec 4.3.4: on a 304, the cache MUST update its header fields with those of the 304 (Not
// Modified) response, per Section 3.2. Section 3.2 replaces the values already present.
// RFC 9110 sec 15.4.5 makes the 304 carry no representation. Thus the stored content does not
// change in the update. That is the purpose of a validation.
//
// The new freshness is sec 4.2.1 rule 2 over the own Cache-Control of the 304 (max-age=120), and
// sec 4.2.3 over its Date and Age. Arrival at Date gives apparent_age 0, and no Age field gives
// age_value 0. Thus the entry starts fresh again. With "Age: 100", the corrected initial age is
// 100. Thus by sec 4.2, it is fresh while 120 > 100 + residency, and stale at 20 s of residency
// (120 > 120 is false).
void test_rfc9111_a_304_freshens_and_keeps_the_stored_content(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *e = store("/x", "");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->etag), .src = ("\"old\""), .bytes = (sizeof("\"old\"")));
    e->body_len = 3;
    e->body[0] = 'a';
    e->lifetime_s = 0;
    e->insert_ms = 0u;
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 1000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    static const char *const NOT_MODIFIED = "HTTP/1.1 304 Not Modified\r\n"
                                            "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                                            "Cache-Control: max-age=120\r\n"
                                            "ETag: \"new\"\r\n"
                                            "\r\n";
    EdgeCacheV.apply_304_args.e = e;
    EdgeCacheV.apply_304_args.new_hdrs = NOT_MODIFIED;
    EdgeCacheV.apply_304_args.hdr_len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (NOT_MODIFIED), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.apply_304_args.response_time_epoch = NOV6_1994;
    EdgeCacheV.apply_304_args.now_ms = 5000u;
    EdgeCache.apply_304(edge_cache_work);

    TEST_ASSERT_EQUAL_STRING("\"new\"", e->etag);
    TEST_ASSERT_EQUAL_INT32(120, e->lifetime_s);
    TEST_ASSERT_EQUAL_INT64(NOV6_1994, e->date_epoch);
    TEST_ASSERT_EQUAL_INT32(0, e->initial_age);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 5000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_UINT(3u, e->body_len);
    TEST_ASSERT_EQUAL_CHAR('a', (char)e->body[0]);

    static const char *const AGED = "HTTP/1.1 304 Not Modified\r\n"
                                    "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                                    "Cache-Control: max-age=120\r\n"
                                    "Age: 100\r\n"
                                    "\r\n";
    EdgeCacheV.apply_304_args.e = e;
    EdgeCacheV.apply_304_args.new_hdrs = AGED;
    EdgeCacheV.apply_304_args.hdr_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (AGED), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.apply_304_args.response_time_epoch = NOV6_1994;
    EdgeCacheV.apply_304_args.now_ms = 5000u;
    EdgeCache.apply_304(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(100, e->initial_age);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 5000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 5000u + 20000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

// RFC 9111 sec 4.2.1 rule 4 leaves the lifetime unset when nothing is explicit, and sec 4.2.2
// permits a heuristic in that case. With none of the directives, Expires or Last-Modified, there
// is nothing to compute from. Thus the engine uses its configured TTL. That is a policy value. Thus
// the test asserts it against the knob, and not against a number.
//
// Given a Last-Modified, sec 4.2.2's typical tenth applies instead: 3600 / 10 = 360.
void test_freshness_falls_back_to_the_default_ttl(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *e = store("/x", "");
    protocore_cache_control cc;
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);

    EdgeCacheV.entry_set_freshness_args.e = e;
    EdgeCacheV.entry_set_freshness_args.cc = &cc;
    EdgeCacheV.entry_set_freshness_args.shared = EMBED_TRUE;
    EdgeCacheV.entry_set_freshness_args.date_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.expires_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.last_modified_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.age_hdr = 0;
    EdgeCacheV.entry_set_freshness_args.response_time_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.now_ms = 0u;
    EdgeCache.entry_set_freshness(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_EDGE_DEFAULT_TTL_S, e->lifetime_s);

    EdgeCacheV.entry_set_freshness_args.e = e;
    EdgeCacheV.entry_set_freshness_args.cc = &cc;
    EdgeCacheV.entry_set_freshness_args.shared = EMBED_TRUE;
    EdgeCacheV.entry_set_freshness_args.date_epoch = NOV6_1994;
    EdgeCacheV.entry_set_freshness_args.expires_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.last_modified_epoch = NOV6_1994 - 3600;
    EdgeCacheV.entry_set_freshness_args.age_hdr = 0;
    EdgeCacheV.entry_set_freshness_args.response_time_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.now_ms = 0u;
    EdgeCache.entry_set_freshness(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(360, e->lifetime_s);
}

// RFC 9111 sec 4.2: to force a cache to validate every request, an origin server can set an
// explicit expiration time in the past. That shows that the response is already stale. Its sec
// 4.2.2 then forbids a heuristic: a cache must not use one when the stored response has an explicit
// expiration time. Thus an Expires 100 s before Date must store stale. It must not use the 8640 s
// tenth from its day-old Last-Modified.
//
// Expires 100 s after Date is the same rule with the sign flipped: lifetime 100 s, fresh at 99 s of
// residency and stale at 100 (100 > 100 is false).
void test_an_expires_in_the_past_stores_as_stale(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *e = store("/x", "");
    protocore_cache_control cc;
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);

    EdgeCacheV.entry_set_freshness_args.e = e;
    EdgeCacheV.entry_set_freshness_args.cc = &cc;
    EdgeCacheV.entry_set_freshness_args.shared = EMBED_TRUE;
    EdgeCacheV.entry_set_freshness_args.date_epoch = NOV6_1994;
    EdgeCacheV.entry_set_freshness_args.expires_epoch = NOV6_1994 - 100;
    EdgeCacheV.entry_set_freshness_args.last_modified_epoch = NOV6_1994 - 86400;
    EdgeCacheV.entry_set_freshness_args.age_hdr = 0;
    EdgeCacheV.entry_set_freshness_args.response_time_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.now_ms = 0u;
    EdgeCache.entry_set_freshness(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(0, e->lifetime_s);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 0u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    EdgeCacheV.entry_set_freshness_args.e = e;
    EdgeCacheV.entry_set_freshness_args.cc = &cc;
    EdgeCacheV.entry_set_freshness_args.shared = EMBED_TRUE;
    EdgeCacheV.entry_set_freshness_args.date_epoch = NOV6_1994;
    EdgeCacheV.entry_set_freshness_args.expires_epoch = NOV6_1994 + 100;
    EdgeCacheV.entry_set_freshness_args.last_modified_epoch = NOV6_1994 - 86400;
    EdgeCacheV.entry_set_freshness_args.age_hdr = 0;
    EdgeCacheV.entry_set_freshness_args.response_time_epoch = -1;
    EdgeCacheV.entry_set_freshness_args.now_ms = 0u;
    EdgeCache.entry_set_freshness(edge_cache_work);
    TEST_ASSERT_EQUAL_INT32(100, e->lifetime_s);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 99000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = 100000u;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

// The delta-seconds of @p text, or -1 when the text opens with no digit.
static long age_of(const char *text)
{
    char v[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = v, .val = 0u, .bytes = sizeof(v));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = v, .src = text, .cap = sizeof(v));
    EdgeCacheV.age_seconds_args.s = v;
    EdgeCacheV.age_seconds_args.cap = sizeof(v);
    EdgeCache.age_seconds(edge_cache_work);
    if (!EdgeCacheV.ok)
    {
        return -1L;
    }
    return EdgeCacheV.secs;
}

// RFC 9111 sec 5.1: the Age field is delta-seconds. Sec 1.2.2: a value past the greatest integer that the cache
// holds counts as that integer, here INT32_MAX. A text that opens with no digit has no age.
void test_rfc9111_age_is_delta_seconds_with_a_clamp(void)
{
    TEST_ASSERT_EQUAL_INT32(0, (int32_t)age_of("0"));
    TEST_ASSERT_EQUAL_INT32(100, (int32_t)age_of("100"));
    TEST_ASSERT_EQUAL_INT32(42, (int32_t)age_of("42, 7"));
    TEST_ASSERT_EQUAL_INT32(INT32_MAX, (int32_t)age_of("2147483647"));
    TEST_ASSERT_EQUAL_INT32(INT32_MAX, (int32_t)age_of("2147483648"));
    TEST_ASSERT_EQUAL_INT32(INT32_MAX, (int32_t)age_of("9999999999"));
    TEST_ASSERT_EQUAL_INT32(INT32_MAX, (int32_t)age_of("18446744073709551617"));
    TEST_ASSERT_EQUAL_INT32(1999999999, (int32_t)age_of("1999999999"));
    TEST_ASSERT_EQUAL_INT32(-1, (int32_t)age_of(""));
    TEST_ASSERT_EQUAL_INT32(-1, (int32_t)age_of("-5"));
    TEST_ASSERT_EQUAL_INT32(-1, (int32_t)age_of(" 5"));
}

// RFC 9111 sec 4.1: the Vary names are case-insensitive, and a cut name could equal the cut of another name. Thus a
// name past the bound of the key gives no key, and the cache does not keep the response.
void test_rfc9111_vary_name_past_the_bound_gives_no_key(void)
{
    char out[PROTOCORE_EDGE_VARY_MAX];
    EdgeCacheV.vary_serialize_args.vary_header = "X-A-Field-Name-Of-Forty-Eight-Octets-Exactly-Abc";
    EdgeCacheV.vary_serialize_args.lookup = lookup_nothing;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = out;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(out);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);

    EdgeCacheV.vary_serialize_args.vary_header = " ,ACCEPT-Encoding ,\t";
    EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
    EdgeCacheV.vary_serialize_args.ctx = NULL;
    EdgeCacheV.vary_serialize_args.out = out;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(out);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("accept-encoding\x1egzip\x1f", out);
}

// A second free of an entry does nothing. Two validations of one entry can each replace it. Each other entry stays
// in the order of the evictions, thus new entries still replace it.
void test_a_second_free_keeps_the_store_whole(void)
{
    char canon[] = "GET\nh\n/0";
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    const EdgeEntry *const freed = store("GET\nh\n/x", "");
    (void)store("GET\nh\n/y", "");
    for (uint32_t k = 0u; k < 2u; k++)
    {
        EdgeCacheV.store_free_entry_args.s = &g_store;
        EdgeCacheV.store_free_entry_args.e = freed;
        EdgeCache.store_free_entry(edge_cache_work);
    }
    for (uint32_t k = 0u; k < 2u * PROTOCORE_EDGE_CACHE_SLOTS; k++)
    {
        // Explicit cast keeps the character, because the count stays below the printable range
        canon[sizeof(canon) - 2u] = (char)('0' + (k % 64u));
        TEST_ASSERT_NOT_NULL_MESSAGE(store(canon, ""), "the store takes no new entry");
    }
    EdgeCacheV.store_lookup_args.s = &g_store;
    EdgeCacheV.store_lookup_args.canon = "GET\nh\n/y";
    EdgeCacheV.store_lookup_args.vary_key = "";
    EdgeCacheV.store_lookup_args.now_ms = 0u;
    EdgeCache.store_lookup(edge_cache_work);
    TEST_ASSERT_NULL_MESSAGE(EdgeCacheV.entry, "no new entry can replace the old one");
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
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT64_MESSAGE((int64_t)-1, date_of(BAD[i]), BAD[i]);
    }
    EdgeCacheV.parse_http_date_args.s = NULL;
    EdgeCacheV.parse_http_date_args.len = 4u;
    EdgeCache.parse_http_date(edge_cache_work);
    TEST_ASSERT_EQUAL_INT64((int64_t)-1, EdgeCacheV.epoch);

    // The RFC 850 form with a year of four digits, and one of two digits before the epoch
    TEST_ASSERT_EQUAL_INT64(NOV6_1994, date_of("Sunday, 06-Nov-1994 08:49:37 GMT"));
    TEST_ASSERT_EQUAL_INT64((int64_t)0, date_of("Thursday, 01-Jan-70 00:00:00 GMT"));
    TEST_ASSERT_TRUE(date_of("Tuesday, 01-Jan-69 00:00:00 GMT") > (int64_t)3000000000);
    // A leap second is a second of its minute (sec 5.6.7), and a year before the epoch is a time below zero
    TEST_ASSERT_EQUAL_INT64(NOV6_1994 + 23, date_of("Sun, 06 Nov 1994 08:49:60 GMT"));
    TEST_ASSERT_TRUE(date_of("Sat, 01 Jan 0000 00:00:00 GMT") < 0);
}

// Give @p e the 304 whose header block is @p hdrs.
static void apply(EdgeEntry *e, const char *hdrs, int64_t response_time)
{
    EdgeCacheV.apply_304_args.e = e;
    EdgeCacheV.apply_304_args.new_hdrs = hdrs;
    EdgeCacheV.apply_304_args.hdr_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = hdrs, .cap = MMGR_CARCER_MAX);
    EdgeCacheV.apply_304_args.response_time_epoch = response_time;
    EdgeCacheV.apply_304_args.now_ms = 0u;
    EdgeCache.apply_304(edge_cache_work);
}

// RFC 9111 sec 5.3: a cache takes an Expires that is no date, "0" above all, as a time in the past. The answer is
// stale then, with a Date and with none. The default lifetime is only for an answer with no such field.
void test_rfc9111_an_expires_that_is_no_date_is_in_the_past(void)
{
    static const char *const PAST[] = {
        "HTTP/1.1 304 Not Modified\r\nExpires: 0\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nExpires: -1\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nExpires: 0\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nExpires: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
    };
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *const e = store("GET\nh\n/x", "");
    for (size_t k = 0u; k < sizeof(PAST) / sizeof(PAST[0]); k++)
    {
        e->lifetime_s = -1;
        apply(e, PAST[k], NOV6_1994);
        TEST_ASSERT_EQUAL_INT32_MESSAGE(0, e->lifetime_s, PAST[k]);
    }
    // max-age wins over Expires (sec 5.3)
    apply(e, "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9\r\nExpires: 0\r\n\r\n", NOV6_1994);
    TEST_ASSERT_EQUAL_INT32(9, e->lifetime_s);
    // A 304 with no field at all takes the default, and keeps no lifetime that nobody knew
    e->lifetime_s = -1;
    apply(e, "HTTP/1.1 304 Not Modified\r\n\r\n", -1);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_EDGE_DEFAULT_TTL_S, e->lifetime_s);
}

// RFC 9110 sec 6.6.1: a recipient with a clock takes the time of the arrival for a Date that is not there.
void test_an_expires_with_no_date_counts_from_the_arrival(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *const e = store("GET\nh\n/x", "");
    e->lifetime_s = -1;
    apply(e, "HTTP/1.1 304 Not Modified\r\nExpires: Sun, 06 Nov 1994 08:49:47 GMT\r\n\r\n", NOV6_1994);
    TEST_ASSERT_EQUAL_INT32(10, e->lifetime_s);
}

// Sec 4.3.4 and sec 5.2: the 304 gives the stored answer its newer Cache-Control, and the client gets that one. A field
// that does not fit becomes the directive that permits the least.
void test_a_304_gives_its_cache_control(void)
{
    static char hdrs[PROTOCORE_EDGE_CCTL_MAX + 80u];
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *const e = store("GET\nh\n/x", "");
    apply(e, "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=9\r\nCache-Control: public\r\n\r\n", NOV6_1994);
    TEST_ASSERT_EQUAL_STRING("max-age=9,public", e->cache_control);
    apply(e, "HTTP/1.1 304 Not Modified\r\nAge: 1\r\n\r\n", NOV6_1994);
    TEST_ASSERT_EQUAL_STRING("max-age=9,public", e->cache_control);

    static const char LINE[] = "HTTP/1.1 304 Not Modified\r\nCache-Control: ";
    EMBED_CALL(memor.set, MemoriaCfg, .dst = hdrs, .val = 'x', .bytes = sizeof(hdrs));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdrs, .src = LINE, .bytes = sizeof(LINE) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdrs + sizeof(LINE) - 1u + PROTOCORE_EDGE_CCTL_MAX, .src = "\r\n\r\n",
               .bytes = 5u);
    apply(e, hdrs, NOV6_1994);
    TEST_ASSERT_EQUAL_STRING("no-store", e->cache_control);
}

// Sec 4.3.4: the 304 gives the stored answer its newer validators. One that does not fit leaves the stored one.
void test_a_304_gives_only_the_validators_that_fit(void)
{
    static char hdrs[400];
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *const e = store("GET\nh\n/x", "");
    e->lifetime_s = 1000;
    e->no_stale = EMBED_TRUE;
    apply(e, "HTTP/1.1 304 Not Modified\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\nAge: x\r\n\r\n", NOV6_1994);
    TEST_ASSERT_EQUAL_STRING("Sun, 06 Nov 1994 08:49:37 GMT", e->last_modified);
    TEST_ASSERT_TRUE(e->no_stale);
    TEST_ASSERT_EQUAL_INT32(0, e->initial_age);
    // The next one has no Last-Modified. The heuristic then takes the stored one: a tenth of 1000 s.
    e->lifetime_s = -1;
    apply(e, "HTTP/1.1 304 Not Modified\r\nDate: Sun, 06 Nov 1994 09:06:17 GMT\r\n\r\n", NOV6_1994 + 1000);
    TEST_ASSERT_EQUAL_INT32(100, e->lifetime_s);

    static const char *const NAMES[] = {"HTTP/1.1 304 Not Modified\r\nETag: ",
                                        "HTTP/1.1 304 Not Modified\r\nLast-Modified: "};
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->etag, .src = "\"kept\"", .cap = sizeof(e->etag));
    for (size_t k = 0u; k < 2u; k++)
    {
        const size_t name = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = NAMES[k], .cap = 64u);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = hdrs, .val = (uint8_t)'v', .bytes = name + 120u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdrs, .src = NAMES[k], .bytes = name);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdrs + name + 120u, .src = "\r\n\r\n", .bytes = 5u);
        apply(e, hdrs, NOV6_1994);
        TEST_ASSERT_EQUAL_STRING("\"kept\"", e->etag);
        TEST_ASSERT_EQUAL_STRING("Sun, 06 Nov 1994 08:49:37 GMT", e->last_modified);
    }
}

// The builders write a whole text or none. Each capacity below the length gives none.
void test_each_text_that_does_not_fit_gives_none(void)
{
    char out[256];
    size_t full = 0u;
    for (size_t cap = sizeof(out); cap > 0u; cap--)
    {
        EdgeCacheV.key_canon_args.method = "GET";
        EdgeCacheV.key_canon_args.host = "Host";
        EdgeCacheV.key_canon_args.path = "/path";
        EdgeCacheV.key_canon_args.query = "q=1";
        EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
        EdgeCacheV.key_canon_args.out = out;
        EdgeCacheV.key_canon_args.out_cap = cap;
        EdgeCache.key_canon(edge_cache_work);
        full = (cap == sizeof(out)) ? EdgeCacheV.n : full;
        TEST_ASSERT_EQUAL_size_t((cap > full) ? full : 0u, EdgeCacheV.n);
    }
    const EdgeCacheKeyCanonArgs whole = EdgeCacheV.key_canon_args;
    for (uint32_t k = 0u; k < 5u; k++)
    {
        EdgeCacheV.key_canon_args = whole;
        EdgeCacheV.key_canon_args.out_cap = (k == 4u) ? 0u : sizeof(out);
        EdgeCacheV.key_canon_args.method = (k == 0u) ? NULL : "GET";
        EdgeCacheV.key_canon_args.host = (k == 1u) ? NULL : "h";
        EdgeCacheV.key_canon_args.path = (k == 2u) ? NULL : "/";
        EdgeCacheV.key_canon_args.out = (k == 3u) ? NULL : out;
        EdgeCache.key_canon(edge_cache_work);
        TEST_ASSERT_EQUAL_size_t(0u, EdgeCacheV.n);
    }

    static const char WANT[] = "accept-encoding\x1egzip\x1f";
    for (size_t cap = sizeof(WANT); cap > 0u; cap--)
    {
        EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding";
        EdgeCacheV.vary_serialize_args.lookup = lookup_accept_gzip;
        EdgeCacheV.vary_serialize_args.out = out;
        EdgeCacheV.vary_serialize_args.out_cap = cap;
        EdgeCache.vary_serialize(edge_cache_work);
        TEST_ASSERT_EQUAL(cap == sizeof(WANT), EdgeCacheV.ok);
    }
    EdgeCacheV.vary_serialize_args.out_cap = 0u;
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    EdgeCacheV.vary_serialize_args.out = NULL;
    EdgeCacheV.vary_serialize_args.out_cap = sizeof(out);
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    // With no lookup, no request has the field
    EdgeCacheV.vary_serialize_args.out = out;
    EdgeCacheV.vary_serialize_args.lookup = NULL;
    EdgeCache.vary_serialize(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("accept-encoding\x1e\x1d", out);

    static EdgeEntry entry;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = entry.etag, .src = "\"e\"", .cap = sizeof(entry.etag));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = entry.last_modified, .src = "Sun, 06 Nov 1994 08:49:37 GMT",
               .cap = sizeof(entry.last_modified));
    EdgeCacheV.build_conditional_args.e = &entry;
    EdgeCacheV.build_conditional_args.out = out;
    for (size_t cap = sizeof(out); cap > 0u; cap--)
    {
        EdgeCacheV.build_conditional_args.cap = cap;
        EdgeCache.build_conditional(edge_cache_work);
        full = (cap == sizeof(out)) ? EdgeCacheV.n : full;
        TEST_ASSERT_EQUAL_size_t((cap > full) ? full : 0u, EdgeCacheV.n);
    }
    EdgeCacheV.build_conditional_args.cap = 0u;
    EdgeCache.build_conditional(edge_cache_work);
    TEST_ASSERT_EQUAL_size_t(0u, EdgeCacheV.n);
    EdgeCacheV.build_conditional_args.cap = sizeof(out);
    EdgeCacheV.build_conditional_args.out = NULL;
    EdgeCache.build_conditional(edge_cache_work);
    TEST_ASSERT_EQUAL_size_t(0u, EdgeCacheV.n);
}

// Read each line of the list field @p name of @p hdrs into a buffer of @p cap octets.
static const char *list_of(const char *hdrs, const char *name, size_t cap)
{
    static char out[64];
    out[0] = '\0';
    EdgeCacheV.header_list_args.hdrs = hdrs;
    EdgeCacheV.header_list_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = hdrs, .cap = MMGR_CARCER_MAX);
    EdgeCacheV.header_list_args.name = name;
    EdgeCacheV.header_list_args.out = out;
    EdgeCacheV.header_list_args.out_cap = cap;
    EdgeCache.header_list(edge_cache_work);
    return out;
}

// The last line of a block can have no line end, and a line with no colon is no field.
void test_a_header_block_with_no_last_line_end(void)
{
    TEST_ASSERT_EQUAL_STRING("a", list_of("HTTP/1.1 200 OK\nVary: a", "Vary", 64u));
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    TEST_ASSERT_EQUAL_STRING("a,b", list_of("no colon\nVary: a\nX: y\nVary: b\n\nVary: c\n", "Vary", 64u));
    (void)list_of("HTTP/1.1 200 OK", "Vary", 64u);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
    TEST_ASSERT_FALSE(EdgeCacheV.too_long);
    // The second line does not fit, first by its value and then by its comma
    for (size_t cap = 1u; cap <= sizeof("a,b"); cap++)
    {
        (void)list_of("HTTP/1.1 200 OK\r\nVary: a\r\nVary: b\r\n\r\n", "Vary", cap);
        TEST_ASSERT_EQUAL(cap < sizeof("a,b"), EdgeCacheV.too_long);
        TEST_ASSERT_EQUAL(cap == sizeof("a,b"), EdgeCacheV.ok);
    }
}

// The room that the temporary end of the plaintext pool gives in one cell.
static size_t plain_room(void)
{
    size_t lo = 0u;
    size_t hi = protocore_plain_guard()->buf_available();
    while (lo < hi)
    {
        const size_t mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_plain_guard()->temporary_buf_alloc(mid, protocore_plain_owner());
        protocore_plain_guard()->buf_release(p, protocore_plain_owner());
        if (p != NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// A pool with no cell for the Cache-Control reads no directive. The answer then counts as no-store.
void test_a_full_pool_makes_an_answer_no_store(void)
{
    static const char HDRS[] = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n\r\n";
    protocore_cache_control cc;
    EdgeCacheV.response_control_args.hdrs = HDRS;
    EdgeCacheV.response_control_args.len = sizeof(HDRS) - 1u;
    EdgeCacheV.response_control_args.cc = &cc;
    void *const hog = protocore_plain_guard()->temporary_buf_alloc(plain_room(), protocore_plain_owner());
    EdgeCache.response_control(edge_cache_work);
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    TEST_ASSERT_TRUE(cc.no_store);
    EdgeCache.response_control(edge_cache_work);
    TEST_ASSERT_FALSE(cc.no_store);
    TEST_ASSERT_EQUAL_INT32(60, cc.max_age);
}

static uint32_t s_evicted;

static void count_evicted(void *ctx, const EdgeEntry *e)
{
    (void)ctx;
    TEST_ASSERT_TRUE(e->key[0] != '\0');
    s_evicted++;
}

// The eviction gives each entry with a key to the hook, and a transient entry has none. A purge by path passes a key
// that has no path.
void test_the_store_passes_the_entries_with_no_key(void)
{
    static char long_key[PROTOCORE_EDGE_KEY_MAX + 1u];
    char canon[] = "GET\nh\n/0";
    s_evicted = 0u;
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    g_store.on_evict = count_evicted;
    EdgeEntry *const transient = store("GET\nh\n/t", NULL);
    TEST_ASSERT_EQUAL_STRING("", transient->vary_vals);
    transient->key[0] = '\0';
    for (uint32_t k = 0u; k <= PROTOCORE_EDGE_CACHE_SLOTS; k++)
    {
        // Explicit cast keeps the character, because the count stays below the printable range
        canon[sizeof(canon) - 2u] = (char)('0' + (k % 64u));
        TEST_ASSERT_NOT_NULL(store(canon, ""));
    }
    TEST_ASSERT_EQUAL_UINT32(1u, s_evicted);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_key, .val = (uint8_t)'k', .bytes = sizeof(long_key) - 1u);
    TEST_ASSERT_NULL(store(long_key, ""));

    EdgeCache.store_init(edge_cache_work);
    (void)store("GET", "");
    (void)store("GET\nh", "");
    (void)store("GET\nh\n/a", "");
    EdgeCacheV.store_purge_prefix_args.s = &g_store;
    EdgeCacheV.store_purge_prefix_args.prefix = "/";
    EdgeCache.store_purge_prefix(edge_cache_work);
    TEST_ASSERT_EQUAL_UINT32(1u, EdgeCacheV.count);
}

// RFC 9111 sec 4.1: an answer with "Vary: *" matches no request.
void test_an_entry_that_varies_by_all_matches_no_request(void)
{
    EdgeCacheV.store_init_args.s = &g_store;
    EdgeCache.store_init(edge_cache_work);
    EdgeEntry *const e = store("GET\nh\n/x", "");
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->vary_names, .src = "*", .cap = sizeof(e->vary_names));
    EdgeCacheV.store_find_args.s = &g_store;
    EdgeCacheV.store_find_args.canon = "GET\nh\n/x";
    EdgeCacheV.store_find_args.lookup = lookup_nothing;
    EdgeCache.store_find(edge_cache_work);
    TEST_ASSERT_NULL(EdgeCacheV.entry);
}
