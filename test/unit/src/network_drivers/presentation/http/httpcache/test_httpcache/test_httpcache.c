// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Cache-Control directive builder / parser / freshness helper
// (network_drivers/presentation/http/httpcache/httpcache.h).
//
// RFC 9111 sec 4.2.1 states the freshness-lifetime rule as an ordered "first match" list. Every cache between this
// origin and the client evaluates that same list.
//
// The main case is test_rfc9111_4_2_1_first_match. It walks the four bullets in order, and pins which one wins where
// two apply. An s-maxage that loses to max-age on a shared cache silently doubles the TTL that a CDN keeps.
//
// The parser cases use sec 5.2. A token identifies each directive, and the compare is case-insensitive. An optional
// argument can use both token and `quoted-string` syntax. A cache must have exactly that tolerance.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"

#include <unity.h>

static embed_u8 httpcache_work[16]; // the borrow an entry takes; Httpcache never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_buf[256];

static const char *build(const protocore_cache_control *cc)
{
    g_buf[0] = 0;
    HttpcacheV.control_build_args.buf = g_buf;
    HttpcacheV.control_build_args.cap = EMBED_SIZEOF(g_buf);
    HttpcacheV.control_build_args.cc = cc;
    Httpcache.control_build(httpcache_work);
    (void)HttpcacheV.n;
    return g_buf;
}

// RFC 9111 sec 4.2.1: the rules, in order. The first match wins:
//   1. shared cache + s-maxage present -> its value
//   2. max-age present                 -> its value
//   3. Expires minus Date              -> that difference
//   4. otherwise no explicit expiration
void test_rfc9111_4_2_1_first_match(void)
{
    protocore_cache_control cc;

    // Bullet 1 beats bullet 2, but only on a shared cache.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.s_maxage = 600;
    cc.max_age = 60;
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(600, (int)HttpcacheV.value);
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_FALSE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(60, (int)HttpcacheV.value);

    // Bullet 2 beats bullet 3.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.max_age = 60;
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(60, (int)HttpcacheV.value);
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_FALSE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(60, (int)HttpcacheV.value);

    // Bullet 3 applies when neither directive is present.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(3600, (int)HttpcacheV.value);

    // Bullet 4: nothing explicit. Thus the call tells the caller to apply a heuristic (sec 4.2.2).
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = -1;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(-1, (int)HttpcacheV.value);
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_FALSE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = -1;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(-1, (int)HttpcacheV.value);

    // The directive max-age=0 is present, and not absent. It means "stale immediately", and never "fall through".
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.max_age = 0;
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_FALSE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(0, (int)HttpcacheV.value);

    // s-maxage=0 on a shared cache, likewise.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.s_maxage = 0;
    cc.max_age = 60;
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = 3600;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(0, (int)HttpcacheV.value);
}

// sec 1.2.2: "delta-seconds = 1*DIGIT ... a non-negative integer". Absent is -1 here. Thus a fresh
// set carries no directive at all and builds to nothing.
void test_init_is_an_empty_directive_set(void)
{
    protocore_cache_control cc;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cc), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(cc)));
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);

    TEST_ASSERT_FALSE(cc.cc_public);
    TEST_ASSERT_FALSE(cc.cc_private);
    TEST_ASSERT_FALSE(cc.no_store);
    TEST_ASSERT_FALSE(cc.no_cache);
    TEST_ASSERT_FALSE(cc.no_transform);
    TEST_ASSERT_FALSE(cc.must_revalidate);
    TEST_ASSERT_FALSE(cc.proxy_revalidate);
    TEST_ASSERT_FALSE(cc.must_understand);
    TEST_ASSERT_FALSE(cc.cc_immutable);
    TEST_ASSERT_FALSE(cc.only_if_cached);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_age);
    TEST_ASSERT_EQUAL_INT32(-1, cc.s_maxage);
    TEST_ASSERT_EQUAL_INT32(-1, cc.stale_while_revalidate);
    TEST_ASSERT_EQUAL_INT32(-1, cc.stale_if_error);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_stale);
    TEST_ASSERT_EQUAL_INT32(-1, cc.min_fresh);

    // Nothing set means nothing to send: 0 and not an empty header value.
    HttpcacheV.control_build_args.buf = g_buf;
    HttpcacheV.control_build_args.cap = EMBED_SIZEOF(g_buf);
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpcacheV.n);
}

// RFC 9111 sec 5.2: "Cache-Control = #cache-directive". The RFC 9110 sec 5.6.1 list rule uses commas, with optional
// whitespace. Sec 5.2.1.1 forbids the quoted form of a number, as max-age in quotation marks, in output.
//
// Each expected string writes the directive names that sec 5.2.1 / 5.2.2, RFC 8246 and RFC 5861 define. They come in
// this module's documented stable emission order. The list rule itself fixes the separator, and not the order.
void test_build_emits_the_grammar(void)
{
    protocore_cache_control cc;

    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.no_store = EMBED_TRUE;
    TEST_ASSERT_EQUAL_STRING("no-store", build(&cc));

    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.cc_public = EMBED_TRUE;
    cc.max_age = 31536000;
    cc.cc_immutable = EMBED_TRUE;
    TEST_ASSERT_EQUAL_STRING("public, max-age=31536000, immutable", build(&cc));

    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.cc_private = EMBED_TRUE;
    cc.no_cache = EMBED_TRUE;
    cc.must_revalidate = EMBED_TRUE;
    TEST_ASSERT_EQUAL_STRING("private, no-cache, must-revalidate", build(&cc));

    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.cc_public = EMBED_TRUE;
    cc.max_age = 0;
    TEST_ASSERT_EQUAL_STRING("public, max-age=0", build(&cc));

    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.no_transform = EMBED_TRUE;
    cc.must_understand = EMBED_TRUE;
    cc.proxy_revalidate = EMBED_TRUE;
    TEST_ASSERT_EQUAL_STRING("proxy-revalidate, no-transform, must-understand", build(&cc));

    // The RFC 5861 extensions.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.max_age = 60;
    cc.stale_while_revalidate = 30;
    cc.stale_if_error = 86400;
    TEST_ASSERT_EQUAL_STRING("max-age=60, stale-while-revalidate=30, stale-if-error=86400", build(&cc));

    // The request-side directives of sec 5.2.1.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.only_if_cached = EMBED_TRUE;
    cc.max_stale = 10;
    cc.min_fresh = 5;
    TEST_ASSERT_EQUAL_STRING("only-if-cached, max-stale=10, min-fresh=5", build(&cc));

    // Sec 5.2.1.2: a max-stale with no value means that the client accepts a stale response of any age. That is the
    // bare token, which this module writes as -2.
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.max_stale = -2;
    TEST_ASSERT_EQUAL_STRING("max-stale", build(&cc));
}

// The returned byte count is the length of the value that the call wrote. A NUL ends the value at exactly that offset.
void test_build_reports_its_own_length(void)
{
    protocore_cache_control cc;
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.cc_public = EMBED_TRUE;
    cc.max_age = 31536000;
    cc.cc_immutable = EMBED_TRUE;

    HttpcacheV.control_build_args.buf = g_buf;
    HttpcacheV.control_build_args.cap = EMBED_SIZEOF(g_buf);
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    embed_word n = HttpcacheV.n;
    TEST_ASSERT_EQUAL_UINT(
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("public, max-age=31536000, immutable"), .cap = MMGR_CARCER_MAX),
        n);
    TEST_ASSERT_EQUAL_CHAR('\0', g_buf[n]);
}

// Sec 5.2: a token identifies each directive, and the compare is case-insensitive. The argument can use both token and
// `quoted-string` syntax, and the list rule allows OWS.
void test_parse_is_tolerant_as_sec_5_2_requires(void)
{
    protocore_cache_control cc;
    static const char MIXED[] = "PUBLIC,  Max-Age=\"600\" , IMMUTABLE";
    HttpcacheV.control_parse_args.s = MIXED;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(MIXED) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_TRUE(cc.cc_public);
    TEST_ASSERT_TRUE(cc.cc_immutable);
    TEST_ASSERT_EQUAL_INT32(600, cc.max_age);

    // sec 5.2.3: a cache ignores a directive that it does not understand, and does not report an error.
    static const char UNKNOWN[] = "surrogate-control=foo, max-age=42, x-nonsense";
    HttpcacheV.control_parse_args.s = UNKNOWN;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(UNKNOWN) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(42, cc.max_age);
    TEST_ASSERT_FALSE(cc.cc_public);

    // Nothing known at all: false, and the set stays at its defaults.
    static const char NONE[] = "x-nonsense, another-thing=1";
    HttpcacheV.control_parse_args.s = NONE;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(NONE) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_FALSE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_age);

    // The call refuses a EMBED_NULL value, and does not read it.
    HttpcacheV.control_parse_args.s = EMBED_NULL;
    HttpcacheV.control_parse_args.len = 10;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_FALSE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_age);
}

// sec 5.2.1.2: max-stale with a value versus max-stale bare are different requests. Thus the parser
// has to keep them apart. -1 absent, -2 bare, >= 0 the delta-seconds.
void test_parse_separates_bare_max_stale_from_valued(void)
{
    protocore_cache_control cc;

    static const char BARE[] = "max-stale";
    HttpcacheV.control_parse_args.s = BARE;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(BARE) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(-2, cc.max_stale);

    static const char VALUED[] = "max-stale=10";
    HttpcacheV.control_parse_args.s = VALUED;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(VALUED) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(10, cc.max_stale);

    static const char OTHER[] = "min-fresh=5";
    HttpcacheV.control_parse_args.s = OTHER;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(OTHER) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_stale);
    TEST_ASSERT_EQUAL_INT32(5, cc.min_fresh);
}

// Sec 1.2.2: a cache can receive a delta-seconds value greater than the greatest integer it can represent. The cache
// MUST then use 2147483648 (2^31), or the greatest positive integer that it can conveniently represent. The field is
// embed_i32. Thus that ceiling is 2147483647.
void test_delta_seconds_saturates_rather_than_wrapping(void)
{
    protocore_cache_control cc;

    static const char OVERSIZE[] = "max-age=99999999999999999999";
    HttpcacheV.control_parse_args.s = OVERSIZE;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(OVERSIZE) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(2147483647, cc.max_age);

    // The value 2^31-1 itself survives unchanged. Thus the clamp does not eat a legal value.
    static const char TOP[] = "max-age=2147483647";
    HttpcacheV.control_parse_args.s = TOP;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(TOP) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(2147483647, cc.max_age);

    // 2^31 itself is one past what the field holds and saturates to the same ceiling.
    static const char OVER[] = "max-age=2147483648";
    HttpcacheV.control_parse_args.s = OVER;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(OVER) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(2147483647, cc.max_age);

    // "max-age" with no digits carries no delta-seconds at all.
    static const char NODIGITS[] = "max-age=";
    HttpcacheV.control_parse_args.s = NODIGITS;
    HttpcacheV.control_parse_args.len = EMBED_SIZEOF(NODIGITS) - 1;
    HttpcacheV.control_parse_args.cc = &cc;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_age);
}

// Build then parse recovers the same directive set: the identity every downstream cache relies on.
void test_build_parse_round_trip(void)
{
    protocore_cache_control out;
    HttpcacheV.control_init_args.cc = &out;
    Httpcache.control_init(httpcache_work);
    out.cc_public = EMBED_TRUE;
    out.no_transform = EMBED_TRUE;
    out.must_revalidate = EMBED_TRUE;
    out.proxy_revalidate = EMBED_TRUE;
    out.must_understand = EMBED_TRUE;
    out.cc_immutable = EMBED_TRUE;
    out.max_age = 300;
    out.s_maxage = 900;
    out.stale_while_revalidate = 60;
    out.stale_if_error = 120;

    HttpcacheV.control_build_args.buf = g_buf;
    HttpcacheV.control_build_args.cap = EMBED_SIZEOF(g_buf);
    HttpcacheV.control_build_args.cc = &out;
    Httpcache.control_build(httpcache_work);
    embed_word n = HttpcacheV.n;
    TEST_ASSERT_TRUE(n > 0);

    protocore_cache_control in;
    HttpcacheV.control_parse_args.s = g_buf;
    HttpcacheV.control_parse_args.len = n;
    HttpcacheV.control_parse_args.cc = &in;
    Httpcache.control_parse(httpcache_work);
    TEST_ASSERT_TRUE(HttpcacheV.ok);
    TEST_ASSERT_TRUE(in.cc_public);
    TEST_ASSERT_TRUE(in.no_transform);
    TEST_ASSERT_TRUE(in.must_revalidate);
    TEST_ASSERT_TRUE(in.proxy_revalidate);
    TEST_ASSERT_TRUE(in.must_understand);
    TEST_ASSERT_TRUE(in.cc_immutable);
    TEST_ASSERT_EQUAL_INT32(300, in.max_age);
    TEST_ASSERT_EQUAL_INT32(900, in.s_maxage);
    TEST_ASSERT_EQUAL_INT32(60, in.stale_while_revalidate);
    TEST_ASSERT_EQUAL_INT32(120, in.stale_if_error);
    TEST_ASSERT_FALSE(in.no_store);
    TEST_ASSERT_FALSE(in.cc_private);
}

// The presets are the same directive sets a route would assemble by hand.
void test_presets_match_their_documented_directives(void)
{
    protocore_cache_control cc;

    // RFC 8246: "immutable" tells a cache not to revalidate while fresh.
    HttpcacheV.immutable_asset_args.cc = &cc;
    HttpcacheV.immutable_asset_args.max_age = 31536000u;
    Httpcache.immutable_asset(httpcache_work);
    TEST_ASSERT_EQUAL_STRING("public, max-age=31536000, immutable", build(&cc));

    HttpcacheV.revalidatable_args.cc = &cc;
    HttpcacheV.revalidatable_args.max_age = 60u;
    HttpcacheV.revalidatable_args.stale_while_revalidate = 30;
    Httpcache.revalidatable(httpcache_work);
    TEST_ASSERT_EQUAL_STRING("public, max-age=60, stale-while-revalidate=30", build(&cc));

    // A negative stale-while-revalidate means "do not emit the directive".
    HttpcacheV.revalidatable_args.cc = &cc;
    HttpcacheV.revalidatable_args.max_age = 60u;
    HttpcacheV.revalidatable_args.stale_while_revalidate = -1;
    Httpcache.revalidatable(httpcache_work);
    TEST_ASSERT_EQUAL_STRING("public, max-age=60", build(&cc));

    HttpcacheV.no_store_args.cc = &cc;
    Httpcache.no_store(httpcache_work);
    TEST_ASSERT_EQUAL_STRING("no-store", build(&cc));

    HttpcacheV.shared_args.cc = &cc;
    HttpcacheV.shared_args.max_age = 60u;
    HttpcacheV.shared_args.s_maxage = 600u;
    Httpcache.shared(httpcache_work);
    TEST_ASSERT_EQUAL_STRING("public, max-age=60, s-maxage=600", build(&cc));
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_TRUE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = -1;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(600, (int)HttpcacheV.value);
    HttpcacheV.freshness_lifetime_args.cc = &cc;
    HttpcacheV.freshness_lifetime_args.shared = EMBED_FALSE;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = -1;
    Httpcache.freshness_lifetime(httpcache_work);
    TEST_ASSERT_EQUAL_INT(60, (int)HttpcacheV.value);

    // Each preset starts from an empty set. Thus a reused struct carries nothing across.
    HttpcacheV.immutable_asset_args.cc = &cc;
    HttpcacheV.immutable_asset_args.max_age = 10u;
    Httpcache.immutable_asset(httpcache_work);
    HttpcacheV.no_store_args.cc = &cc;
    Httpcache.no_store(httpcache_work);
    TEST_ASSERT_FALSE(cc.cc_public);
    TEST_ASSERT_FALSE(cc.cc_immutable);
    TEST_ASSERT_EQUAL_INT32(-1, cc.max_age);
}

// A destination too small for the whole value gets nothing. A truncated Cache-Control is a different set of directives,
// and a cache would act on it.
void test_build_refuses_a_short_buffer(void)
{
    protocore_cache_control cc;
    HttpcacheV.immutable_asset_args.cc = &cc;
    HttpcacheV.immutable_asset_args.max_age = 31536000u;
    Httpcache.immutable_asset(httpcache_work);
    const embed_word want =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("public, max-age=31536000, immutable"), .cap = MMGR_CARCER_MAX);

    char small[8];
    small[0] = 'x';
    HttpcacheV.control_build_args.buf = small;
    HttpcacheV.control_build_args.cap = EMBED_SIZEOF(small);
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpcacheV.n);

    // One octet short of value + NUL is still a refusal; exactly enough is not.
    char exact[64];
    HttpcacheV.control_build_args.buf = exact;
    HttpcacheV.control_build_args.cap = want;
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpcacheV.n);
    HttpcacheV.control_build_args.buf = exact;
    HttpcacheV.control_build_args.cap = want + 1;
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(want, HttpcacheV.n);
    TEST_ASSERT_EQUAL_STRING("public, max-age=31536000, immutable", exact);

    HttpcacheV.control_build_args.buf = EMBED_NULL;
    HttpcacheV.control_build_args.cap = 64;
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpcacheV.n);
    HttpcacheV.control_build_args.buf = exact;
    HttpcacheV.control_build_args.cap = 0;
    HttpcacheV.control_build_args.cc = &cc;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpcacheV.n);
}

static protocore_cache_control g_cc;

// Parse @p list into g_cc. True where the parser knows one directive of it.
static embed_bool parse(const char *list)
{
    HttpcacheV.control_parse_args.s = list;
    HttpcacheV.control_parse_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = list, .cap = MMGR_CARCER_MAX);
    HttpcacheV.control_parse_args.cc = &g_cc;
    Httpcache.control_parse(httpcache_work);
    return HttpcacheV.ok;
}

// RFC 9111 sec 5.2: cache-directive = token [ "=" ( token / `quoted-string` ) ]. A comma in a `quoted-string` is a part
// of the argument, also behind a quoted-pair. Thus no text of an argument is a directive.
void test_rfc9111_a_comma_in_a_quoted_string_ends_no_directive(void)
{
    TEST_ASSERT_TRUE(parse("private=\"x-a, max-age=999, public\", max-age=5"));
    TEST_ASSERT_TRUE(g_cc.cc_private);
    TEST_ASSERT_FALSE(g_cc.cc_public);
    TEST_ASSERT_EQUAL_INT32(5, g_cc.max_age);
    TEST_ASSERT_TRUE(parse("no-cache=\"a\\\", no-store\", max-age=6"));
    TEST_ASSERT_TRUE(g_cc.no_cache);
    TEST_ASSERT_FALSE(g_cc.no_store);
    TEST_ASSERT_EQUAL_INT32(6, g_cc.max_age);
}

// A quote with no partner hides no directive behind it.
void test_a_quote_with_no_partner_hides_no_directive(void)
{
    TEST_ASSERT_TRUE(parse("private=\"x, no-store, max-age=7"));
    TEST_ASSERT_TRUE(g_cc.cc_private);
    TEST_ASSERT_TRUE(g_cc.no_store);
    TEST_ASSERT_EQUAL_INT32(7, g_cc.max_age);
    TEST_ASSERT_FALSE(parse("x=\""));
    TEST_ASSERT_FALSE(parse("x=\"\\"));
}

// Spaces and tabs go at each side of a name and of a list. A name must be whole: a longer one and a shorter one are
// other names. A list of separators alone has no directive.
void test_the_edges_of_a_directive(void)
{
    TEST_ASSERT_TRUE(parse("\tno-store\t , \t only-if-cached ,"));
    TEST_ASSERT_TRUE(g_cc.no_store);
    TEST_ASSERT_TRUE(g_cc.only_if_cached);
    TEST_ASSERT_TRUE(parse("max-age \t=5"));
    TEST_ASSERT_EQUAL_INT32(5, g_cc.max_age);
    TEST_ASSERT_FALSE(parse("publicx, publi, =5, \t=6"));
    TEST_ASSERT_FALSE(g_cc.cc_public);
    TEST_ASSERT_FALSE(parse(" ,\t, "));
    TEST_ASSERT_FALSE(parse(""));
}

// A number ends at the first octet that is no digit. An argument with no digit gives no number.
void test_the_edges_of_a_number(void)
{
    TEST_ASSERT_TRUE(parse("max-age=\"\t 12\""));
    TEST_ASSERT_EQUAL_INT32(12, g_cc.max_age);
    TEST_ASSERT_TRUE(parse("max-age=12a, s-maxage=3 4"));
    TEST_ASSERT_EQUAL_INT32(12, g_cc.max_age);
    TEST_ASSERT_EQUAL_INT32(3, g_cc.s_maxage);
    TEST_ASSERT_TRUE(parse("max-age, s-maxage=, min-fresh=\"\", stale-if-error=x"));
    TEST_ASSERT_EQUAL_INT32(-1, g_cc.max_age);
    TEST_ASSERT_EQUAL_INT32(-1, g_cc.s_maxage);
    TEST_ASSERT_EQUAL_INT32(-1, g_cc.min_fresh);
    TEST_ASSERT_EQUAL_INT32(-1, g_cc.stale_if_error);
}

// Each capacity below the whole text and its NUL gives nothing, wherever the text gets cut.
void test_build_refuses_each_short_buffer(void)
{
    protocore_cache_control cc;
    HttpcacheV.control_init_args.cc = &cc;
    Httpcache.control_init(httpcache_work);
    cc.cc_public = EMBED_TRUE;
    cc.max_age = 31536000;
    cc.stale_while_revalidate = 0;
    const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = build(&cc), .cap = EMBED_SIZEOF(g_buf));
    TEST_ASSERT_TRUE(whole > 0u);
    for (embed_word cap = 0u; cap <= whole + 1u; cap++)
    {
        HttpcacheV.control_build_args.buf = g_buf;
        HttpcacheV.control_build_args.cap = cap;
        HttpcacheV.control_build_args.cc = &cc;
        Httpcache.control_build(httpcache_work);
        TEST_ASSERT_EQUAL_UINT(cap > whole ? whole : 0u, HttpcacheV.n);
    }
    HttpcacheV.control_build_args.cap = EMBED_SIZEOF(g_buf);
    HttpcacheV.control_build_args.cc = EMBED_NULL;
    Httpcache.control_build(httpcache_work);
    TEST_ASSERT_EQUAL_UINT(0u, HttpcacheV.n);
}

// RFC 9111 sec 1.2.2: a time past 2147483647 is 2147483647.
void test_rfc9111_presets_saturate_their_times(void)
{
    HttpcacheV.immutable_asset_args.cc = &g_cc;
    HttpcacheV.immutable_asset_args.max_age = 0xFFFFFFFFu;
    Httpcache.immutable_asset(httpcache_work);
    TEST_ASSERT_EQUAL_INT32(2147483647, g_cc.max_age);
    HttpcacheV.revalidatable_args.cc = &g_cc;
    HttpcacheV.revalidatable_args.max_age = 2147483648u;
    HttpcacheV.revalidatable_args.stale_while_revalidate = -1;
    Httpcache.revalidatable(httpcache_work);
    TEST_ASSERT_EQUAL_INT32(2147483647, g_cc.max_age);
    HttpcacheV.shared_args.cc = &g_cc;
    HttpcacheV.shared_args.max_age = 0xFFFFFFFFu;
    HttpcacheV.shared_args.s_maxage = 0xFFFFFFFFu;
    Httpcache.shared(httpcache_work);
    TEST_ASSERT_EQUAL_INT32(2147483647, g_cc.max_age);
    TEST_ASSERT_EQUAL_INT32(2147483647, g_cc.s_maxage);
}
