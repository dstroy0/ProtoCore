// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HTTP delivery cores (services/file_transfer/http_delivery/http_delivery.h).
//
// The main case is test_rfc5861_worked_example. It rests on the response that RFC 5861 sec 3.1
// prints, and on the two boundaries that the documents state directly:
//
// ```
//   Cache-Control: max-age=600, stale-while-revalidate=30
// ```
//
// - The outer edge has a settled rule. RFC 5861 sec 4 says that the value of the extension is the
//   upper limit of staleness. A cache SHOULD NOT use a response that is more stale than that.
//   Its sec 4.1 works it out for max-age=600 + 1200. After age 1800 (stale for 1200 seconds), the
//   cache must write the error message through.
//
//   Its sec 3.1 says the same for the swr window: both
//   set to 600 means service from cache for up to 20 minutes, that is through age 1200. Thus age
//   max-age + window is still servable, and age max-age + window + 1 is not.
// - The inner edge has NO settled rule. That is the single second where age equals max-age, and no
//   assertion here claims it. RFC 9111 sec 4.2 says that a fresh response has an age that did not
//   yet exceed its freshness lifetime. That makes the second fresh, and RFC 9111 sec 5.2.2.1
//   agrees.
//
//   But the calculation in the same sec 4.2 makes it stale:
//   `response_is_fresh = (freshness_lifetime > current_age)`. The two readings agree that the
//   second is not past both windows. These cases assert only that. A test that picks one copies
//   it from the implementation.
//
// The Cache-Control directive names come from RFC 9111 sec 5.2.2.1 (max-age), sec 5.2.2.9 (public)
// and RFC 5861 sec 3 (stale-while-revalidate). Their arguments follow the delta-seconds rule of RFC
// 9111 sec 1.2.2 (1*DIGIT). The "public, " prefix and the directive order are the own documented
// output format of http_delivery.h, and not an RFC rule. RFC 9111 sec 5.2 leaves the list unordered.
//
// The manifest member names, their order and the array form are also the published format of
// http_delivery.h, and its @brief prints the whole document. RFC 8259 governs the string escapes.
// The tests assert as bytes only the parts that sec 7 decides. It forbids a raw octet below U+0020,
// and 0x07 has no two-character form in its ABNF. Thus \u0007 is its only form that conforms. Where
// sec 7 permits two forms, the case says so.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/file_transfer/http_delivery/http_delivery.h"

#include <unity.h>

static embed_u8 http_delivery_work[16]; // the borrow an entry takes; HttpDelivery never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 5861 sec 3.1: "Cache-Control: max-age=600, stale-while-revalidate=30" means fresh for 600 seconds. The cache can
// then serve it stale for up to 30 more seconds. Below 600, every reading agrees that the response is fresh. At 600,
// the two readings disagree, and the test asserts only "not past both windows". From 601 it is stale, and the last
// servable second is 600 + 30 = 630. Thus 631 is the first that must revalidate before the serve.
void test_rfc5861_worked_example(void)
{
    HttpDeliveryV.swr_args.age_s = 0;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_FRESH, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 1;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_FRESH, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 599;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_FRESH, HttpDeliveryV.value);

    HttpDeliveryV.swr_args.age_s = 600;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_NOT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);

    HttpDeliveryV.swr_args.age_s = 601;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 629;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 630;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 631;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 100000;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 30;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
}

// The two totals that RFC 5861 works out in full:
//
// ```
//   sec 3.1: max-age and stale-while-revalidate "both set to 600" means the response may be "served
//            from cache for up to 20 minutes" - 20 * 60 = 1200 = 600 + 600.
//   sec 4.1: max-age=600 with a 1200-second stale window, "After the age is greater than 1800
//            seconds (i.e., it has been stale for 1200 seconds), the cache must write ... through" -
//            1800 = 600 + 1200, and the write-through starts only past it.
// ```
void test_rfc5861_published_totals(void)
{
    HttpDeliveryV.swr_args.age_s = 1199;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 600;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 1200;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 600;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 1201;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 600;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);

    HttpDeliveryV.swr_args.age_s = 1799;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 1200;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 1800;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 1200;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 1801;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 1200;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
}

// What all readings of RFC 9111 sec 4.2 and sec 5.2.2.1 agree on, over the whole range of max-age. One second before
// max-age, the response is fresh. One second after it, the response is not fresh.
void test_the_second_past_max_age_is_never_fresh(void)
{
    static const embed_u32 MAX_AGE[] = {1u, 2u, 60u, 600u, 86400u, 2147483648u, 4294967294u};

    for (embed_word i = 0; i < EMBED_SIZEOF(MAX_AGE) / EMBED_SIZEOF(MAX_AGE[0]); i++)
    {
        const embed_u32 m = MAX_AGE[i];
        HttpDeliveryV.swr_args.age_s = m - 1u;
        HttpDeliveryV.swr_args.max_age_s = m;
        HttpDeliveryV.swr_args.swr_s = 10u;
        HttpDelivery.swr(http_delivery_work);
        TEST_ASSERT_EQUAL_INT(DELIVERY_FRESH, HttpDeliveryV.value);
        HttpDeliveryV.swr_args.age_s = m + 1u;
        HttpDeliveryV.swr_args.max_age_s = m;
        HttpDeliveryV.swr_args.swr_s = 10u;
        HttpDelivery.swr(http_delivery_work);
        TEST_ASSERT_NOT_EQUAL_INT(DELIVERY_FRESH, HttpDeliveryV.value);
    }
}

// RFC 5861 sec 3 gives the stale allowance a length: caches "MAY serve the response ... after it
// becomes stale, up to the indicated number of seconds". A window of zero seconds indicates no
// allowance. Thus one second past max-age must already revalidate.
void test_a_zero_stale_window_has_no_stale_band(void)
{
    HttpDeliveryV.swr_args.age_s = 599;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 0;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_FRESH, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 600;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 0;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_NOT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 601;
    HttpDeliveryV.swr_args.max_age_s = 600;
    HttpDeliveryV.swr_args.swr_s = 0;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);

    HttpDeliveryV.swr_args.age_s = 0;
    HttpDeliveryV.swr_args.max_age_s = 0;
    HttpDeliveryV.swr_args.swr_s = 0;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_NOT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = 1;
    HttpDeliveryV.swr_args.max_age_s = 0;
    HttpDeliveryV.swr_args.swr_s = 0;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
}

// Age moves the verdict in only one direction. A response that needs revalidation never gets back to fresh when it
// becomes older. The own order of the enum (FRESH 0, STALE_REVALIDATE 1, EXPIRED 2) is that progression. Thus the walk
// is a plain compare.
void test_verdict_is_monotonic_in_age(void)
{
    DeliveryVerdict prev = DELIVERY_FRESH;
    for (embed_u32 age = 0; age <= 200; age++)
    {
        HttpDeliveryV.swr_args.age_s = age;
        HttpDeliveryV.swr_args.max_age_s = 100;
        HttpDeliveryV.swr_args.swr_s = 50;
        HttpDelivery.swr(http_delivery_work);
        DeliveryVerdict v = HttpDeliveryV.value;
        TEST_ASSERT_TRUE(v >= prev);
        prev = v;
    }
    TEST_ASSERT_EQUAL_INT(DELIVERY_EXPIRED, prev);
}

// max-age + window is a sum of two 32-bit delta-seconds, and can leave the range. A fold back into 32 bits makes the
// total a small number, and both of these then read EXPIRED.
void test_the_window_sum_does_not_wrap(void)
{
    const embed_u32 huge = 0xFFFFFFFFu;
    HttpDeliveryV.swr_args.age_s = huge;
    HttpDeliveryV.swr_args.max_age_s = huge - 1u;
    HttpDeliveryV.swr_args.swr_s = 2u;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_EQUAL_INT(DELIVERY_STALE_REVALIDATE, HttpDeliveryV.value);
    HttpDeliveryV.swr_args.age_s = huge;
    HttpDeliveryV.swr_args.max_age_s = huge;
    HttpDeliveryV.swr_args.swr_s = 1u;
    HttpDelivery.swr(http_delivery_work);
    TEST_ASSERT_NOT_EQUAL_INT(DELIVERY_EXPIRED, HttpDeliveryV.value);
}

// RFC 5861 sec 3.1 prints the field value "max-age=600, stale-while-revalidate=30". The module puts the RFC 9111 sec
// 5.2.2.9 public directive in front, with the RFC 9110 sec 5.6.1 list separator.
void test_rfc5861_example_cache_control_value(void)
{
    char out[64];
    HttpDeliveryV.cache_control_args.max_age_s = 600;
    HttpDeliveryV.cache_control_args.swr_s = 30;
    HttpDeliveryV.cache_control_args.out = out;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.cache_control(http_delivery_work);
    embed_word n = HttpDeliveryV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
        .other = ("max-age=600, stale-while-revalidate=30"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_STRING("public, max-age=600, stale-while-revalidate=30", out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);
}

// The header http_delivery.h says that the module omits the swr directive when @p swr_s is 0. Both arguments are
// delta-seconds (RFC 9111 sec 1.2.2, 1*DIGIT). Thus zero renders as "0", and the largest uint32 renders with all ten of
// its digits, with no clip.
void test_cache_control_directive_forms(void)
{
    char out[80];

    HttpDeliveryV.cache_control_args.max_age_s = 3600;
    HttpDeliveryV.cache_control_args.swr_s = 0;
    HttpDeliveryV.cache_control_args.out = out;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("public, max-age=3600", out);
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("stale-while-revalidate"), .other_cap = MMGR_CARCER_MAX)));

    HttpDeliveryV.cache_control_args.max_age_s = 0;
    HttpDeliveryV.cache_control_args.swr_s = 0;
    HttpDeliveryV.cache_control_args.out = out;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("public, max-age=0", out);

    HttpDeliveryV.cache_control_args.max_age_s = 4294967295u;
    HttpDeliveryV.cache_control_args.swr_s = 4294967295u;
    HttpDeliveryV.cache_control_args.out = out;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("public, max-age=4294967295, stale-while-revalidate=4294967295", out);
}

// The module returns the value as a C string. Thus the buffer must hold the octets and the terminator. "public, " (8) +
// "max-age=" (8) + "600" (3) + ", " (2) + "stale-while-revalidate=" (23) + "30" (2) = 46 octets. Thus 47 is the
// smallest buffer that works. 46 must refuse, and not truncate.
void test_cache_control_needs_room_for_the_terminator(void)
{
    char out[64];
    char exact[47];
    char tight[46];

    HttpDeliveryV.cache_control_args.max_age_s = 600;
    HttpDeliveryV.cache_control_args.swr_s = 30;
    HttpDeliveryV.cache_control_args.out = out;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.cache_control(http_delivery_work);
    embed_word need = HttpDeliveryV.n;
    TEST_ASSERT_EQUAL_UINT(46u, need);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), need);

    HttpDeliveryV.cache_control_args.max_age_s = 600;
    HttpDeliveryV.cache_control_args.swr_s = 30;
    HttpDeliveryV.cache_control_args.out = exact;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(exact);
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(need, HttpDeliveryV.n);
    TEST_ASSERT_EQUAL_STRING(out, exact);
    HttpDeliveryV.cache_control_args.max_age_s = 600;
    HttpDeliveryV.cache_control_args.swr_s = 30;
    HttpDeliveryV.cache_control_args.out = tight;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(tight);
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);
    HttpDeliveryV.cache_control_args.max_age_s = 600;
    HttpDeliveryV.cache_control_args.swr_s = 30;
    HttpDeliveryV.cache_control_args.out = out;
    HttpDeliveryV.cache_control_args.cap = 0;
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);
    HttpDeliveryV.cache_control_args.max_age_s = 600;
    HttpDeliveryV.cache_control_args.swr_s = 30;
    HttpDeliveryV.cache_control_args.out = EMBED_NULL;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.cache_control(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);
}

// http_delivery.h publishes the whole document: {"version":"..","precache":["/a","/b",...]}. RFC 8259
// sec 4 and sec 5 make the object and array separators structural and any whitespace between them
// insignificant, and this emits none. Thus the document is that shape octet for octet.
void test_manifest_documented_shape(void)
{
    static const char *const PATHS[] = {"/", "/app.js", "/app.css"};
    char out[PROTOCORE_DELIVERY_MANIFEST_BUF];

    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 3;
    HttpDeliveryV.sw_manifest_args.version = "v1.2.3";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    embed_word n = HttpDeliveryV.n;
    TEST_ASSERT_EQUAL_STRING("{\"version\":\"v1.2.3\",\"precache\":[\"/\",\"/app.js\",\"/app.css\"]}", out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);

    HttpDeliveryV.sw_manifest_args.paths = EMBED_NULL;
    HttpDeliveryV.sw_manifest_args.n = 0;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("{\"version\":\"v1\",\"precache\":[]}", out);
}

// RFC 8259 sec 7: all Unicode characters can be inside the quotation marks, except for the characters that MUST have an
// escape. Those are the quotation mark, the reverse solidus, and the control characters (U+0000 through U+001F). Its
// grammar gives that in full as `unescaped = %x20-21 / %x23-5B / %x5D-10FFFF`.
//
// Thus no octet below 0x20 can survive into the document, for each escape form. The scan asserts that, over every
// control character that a C string can carry.
void test_manifest_leaves_no_raw_control_character(void)
{
    char ctrl[32];
    const char *paths[1];
    char out[PROTOCORE_DELIVERY_MANIFEST_BUF];

    for (unsigned c = 1; c <= 31; c++)
    {
        ctrl[c - 1u] = (char)c;
    }
    ctrl[31] = '\0';
    paths[0] = ctrl;

    HttpDeliveryV.sw_manifest_args.paths = paths;
    HttpDeliveryV.sw_manifest_args.n = 1;
    HttpDeliveryV.sw_manifest_args.version = ctrl;
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    embed_word n = HttpDeliveryV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE((unsigned char)out[i] >= 0x20u, "a raw control octet reached the JSON document");
    }
}

// The grammar of sec 7 lists two-character forms for exactly \" \\ \/ \b \f \n \r \t. 0x07 is not among them. Thus the
// six-character \u0007 is its only form that conforms: a reverse solidus, then the lower-case letter u, then four
// hexadecimal digits.
void test_manifest_escapes_a_character_with_no_short_form(void)
{
    static const char *const BELL[] = {"/\x07"};
    char out[PROTOCORE_DELIVERY_MANIFEST_BUF];

    HttpDeliveryV.sw_manifest_args.paths = BELL;
    HttpDeliveryV.sw_manifest_args.n = 1;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("{\"version\":\"v1\",\"precache\":[\"/\\u0007\"]}", out);
}

// The three characters sec 7 names outright, in the two-character forms its grammar lists. Both the
// short form and \u00XX conform for these. Thus the exact octets are the module's choice among them;
// what the RFC settles is that none of the three may appear raw.
void test_manifest_escapes_quote_solidus_and_control(void)
{
    static const char *const PATHS[] = {"/a\"b", "/c\\d", "/e\tf"};
    char out[PROTOCORE_DELIVERY_MANIFEST_BUF];

    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 3;
    HttpDeliveryV.sw_manifest_args.version = "v\n1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("{\"version\":\"v\\n1\",\"precache\":[\"/a\\\"b\",\"/c\\\\d\",\"/e\\tf\"]}", out);
}

// protocore_config.h sizes PROTOCORE_DELIVERY_MANIFEST_BUF to hold a manifest of PROTOCORE_DELIVERY_PRECACHE_MAX paths.
// Thus a full list must come back whole. It ends in the end-object octet that RFC 8259 sec 4 requires.
void test_full_precache_list_fits_the_configured_buffer(void)
{
    const char *paths[PROTOCORE_DELIVERY_PRECACHE_MAX];
    static const char NAMES[PROTOCORE_DELIVERY_PRECACHE_MAX][4] = {"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h",
                                                                   "/i", "/j", "/k", "/l", "/m", "/n", "/o", "/p"};
    char out[PROTOCORE_DELIVERY_MANIFEST_BUF];

    for (embed_word i = 0; i < PROTOCORE_DELIVERY_PRECACHE_MAX; i++)
    {
        paths[i] = NAMES[i];
    }
    HttpDeliveryV.sw_manifest_args.paths = paths;
    HttpDeliveryV.sw_manifest_args.n = PROTOCORE_DELIVERY_PRECACHE_MAX;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    embed_word n = HttpDeliveryV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);
    TEST_ASSERT_EQUAL_CHAR('{', out[0]);
    TEST_ASSERT_EQUAL_CHAR('}', out[n - 1]);
}

// A truncated document is not a JSON text (RFC 8259 sec 2: a text is one complete value). Thus the module must refuse a
// buffer too small for the whole manifest, and write nothing into it.
void test_manifest_refuses_rather_than_truncating(void)
{
    static const char *const PATHS[] = {"/aaaaaaaaaa", "/bbbbbbbbbb", "/cccccccccc"};
    char out[32];
    char big[PROTOCORE_DELIVERY_MANIFEST_BUF];
    char exact[PROTOCORE_DELIVERY_MANIFEST_BUF];

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)('Z'), .bytes = (EMBED_SIZEOF(out)));
    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 3;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);

    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 3;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = big;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(big);
    HttpDelivery.sw_manifest(http_delivery_work);
    embed_word need = HttpDeliveryV.n;
    TEST_ASSERT_TRUE(need > 0);
    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 3;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = exact;
    HttpDeliveryV.sw_manifest_args.cap = need + 1u;
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(need, HttpDeliveryV.n);
    TEST_ASSERT_EQUAL_STRING(big, exact);
    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 3;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = exact;
    HttpDeliveryV.sw_manifest_args.cap = need;
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);
}

// No destination, or paths claimed but not supplied, give a refusal, and not a partial document. A null version is not
// a refusal, because the format requires the member. Thus the module writes it with the empty string that RFC 8259 sec
// 7 permits.
void test_manifest_refuses_bad_arguments(void)
{
    static const char *const PATHS[] = {"/a"};
    char out[64];

    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 1;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = EMBED_NULL;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);
    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 1;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = 0;
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);
    HttpDeliveryV.sw_manifest_args.paths = EMBED_NULL;
    HttpDeliveryV.sw_manifest_args.n = 1;
    HttpDeliveryV.sw_manifest_args.version = "v1";
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpDeliveryV.n);

    HttpDeliveryV.sw_manifest_args.paths = PATHS;
    HttpDeliveryV.sw_manifest_args.n = 1;
    HttpDeliveryV.sw_manifest_args.version = EMBED_NULL;
    HttpDeliveryV.sw_manifest_args.out = out;
    HttpDeliveryV.sw_manifest_args.cap = EMBED_SIZEOF(out);
    HttpDelivery.sw_manifest(http_delivery_work);
    TEST_ASSERT_TRUE(HttpDeliveryV.n > 0);
    TEST_ASSERT_EQUAL_STRING("{\"version\":\"\",\"precache\":[\"/a\"]}", out);
}

// A build without the route installer has no HTTP surface. Thus the installer answers no and registers nothing.
// MinGW does not resolve a reference to a definition that is only weak. Thus the case runs only off Windows.
void test_serve_without_the_route_installer_registers_nothing(void)
{
#if !defined(_WIN32)
    static const char *const PATHS[] = {"/a"};
    HttpDeliveryV.serve_sw_args.paths = PATHS;
    HttpDeliveryV.serve_sw_args.n = 1u;
    HttpDeliveryV.serve_sw_args.version = "v1";
    HttpDeliveryV.ok = EMBED_TRUE;
    HttpDelivery.serve_sw(http_delivery_work);
    TEST_ASSERT_FALSE(HttpDeliveryV.ok);
#else
    TEST_IGNORE_MESSAGE("MinGW does not resolve a reference to a definition that is only weak");
#endif
}
