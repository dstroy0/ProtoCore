// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for single-page-app routing and conditional UI streaming (server/web/spa_router/spa_router.h).
//
// No standard governs "serve the shell or serve the file". RFC 3986 sec 3.3 defines a path as
// segments with "/" between them. Thus only the LAST segment can carry a filename. Apart from that,
// these expectations are PROPERTIES, and this comment says so and gives no false citation.
//
// The main one is test_stream_output_is_chunk_size_independent. The streamer resumes mid-fragment.
// Thus the same fragment set must give byte-identical output for each drain size. The sizes go from
// one octet at a time to one buffer larger than the whole page. A resume that loses or repeats an octet shows at
// no single buffer size, and it corrupts the page at each other size.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/web/spa_router/spa_router.h"

#include <unity.h>

static embed_u8 spa_router_work[16]; // the borrow an entry takes; SpaRouter never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// --- extension detection (RFC 3986 sec 3.3: path = *( "/" segment )) -----------------------------

// The dot must be in the last segment, after its first octet, with at least one octet after it.
void test_extension_lives_in_the_last_segment(void)
{
    static const char *const HAS[] = {
        "/app.js", "/assets/style.css", "/dir/file.min.js", "index.html", "/a/b/c.png",
    };
    static const char *const HAS_NOT[] = {
        "/devices/42",  // no dot at all
        "/",            //
        "",             //
        "/v1.2/status", // the dot is in an earlier segment
        "/.hidden",     // the dot opens the segment
        "/dir/.env",    //
        "/trailing.",   // nothing follows the dot
        "/a.b/c",       //
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(HAS) / EMBED_SIZEOF(HAS[0]); i++)
    {
        SpaRouterV.has_extension_args.path = HAS[i];
        SpaRouter.has_extension(spa_router_work);
        TEST_ASSERT_TRUE_MESSAGE(SpaRouterV.ok, HAS[i]);
    }
    for (embed_word i = 0; i < EMBED_SIZEOF(HAS_NOT) / EMBED_SIZEOF(HAS_NOT[0]); i++)
    {
        SpaRouterV.has_extension_args.path = HAS_NOT[i];
        SpaRouter.has_extension(spa_router_work);
        TEST_ASSERT_FALSE_MESSAGE(SpaRouterV.ok, HAS_NOT[i]);
    }
    SpaRouterV.has_extension_args.path = EMBED_NULL;
    SpaRouter.has_extension(spa_router_work);
    TEST_ASSERT_FALSE(SpaRouterV.ok);
}

// --- the routing decision -------------------------------------------------------------------------

// "/" and "" are the app entry point. Thus they serve the shell, and the router looks for no file.
void test_root_serves_the_shell(void)
{
    SpaRouterV.route_args.path = "/";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
    SpaRouterV.route_args.path = "";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
    SpaRouterV.route_args.path = EMBED_NULL;
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
}

// The router tests the API prefix before the extension rule. Thus an endpoint that ends in a dotted
// segment still reaches its handler, and the router does not look for it on the filesystem.
void test_api_prefix_passes_through(void)
{
    SpaRouterV.route_args.path = "/api/state";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_PASSTHROUGH, SpaRouterV.action);
    SpaRouterV.route_args.path = "/api/";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_PASSTHROUGH, SpaRouterV.action);
    SpaRouterV.route_args.path = "/api/v1/device.json";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_PASSTHROUGH, SpaRouterV.action);
    // A path that only shares a leading substring with the prefix is not under it.
    SpaRouterV.route_args.path = "/apiary";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
    // No prefix configured: nothing passes through.
    SpaRouterV.route_args.path = "/api/state";
    SpaRouterV.route_args.api_prefix = EMBED_NULL;
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
    SpaRouterV.route_args.path = "/api/state";
    SpaRouterV.route_args.api_prefix = "";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
}

// An extensionless path is a client route the browser's own router owns; anything with an extension
// is a real file on disk.
void test_client_routes_get_the_shell_and_assets_get_the_file(void)
{
    SpaRouterV.route_args.path = "/dashboard";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
    SpaRouterV.route_args.path = "/devices/42";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
    SpaRouterV.route_args.path = "/app.js";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_FILE, SpaRouterV.action);
    SpaRouterV.route_args.path = "/assets/style.css";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_FILE, SpaRouterV.action);
    // A path without its leading slash routes by its extension too.
    SpaRouterV.route_args.path = "app.js";
    SpaRouterV.route_args.api_prefix = "/api/";
    SpaRouter.route(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_FILE, SpaRouterV.action);
}

// A stream begin with no stream to set up does nothing.
void test_a_stream_begin_without_a_stream_does_nothing(void)
{
    SpaRouterV.ui_stream_begin_args.s = EMBED_NULL;
    SpaRouterV.ui_stream_begin_args.frags = EMBED_NULL;
    SpaRouterV.ui_stream_begin_args.count = 0u;
    SpaRouterV.ui_stream_begin_args.ctx = EMBED_NULL;
    SpaRouter.ui_stream_begin(spa_router_work);
    TEST_ASSERT_NULL(SpaRouterV.ui_stream_begin_args.s);
}

// --- the fallback HMI -----------------------------------------------------------------------------

static protocore_spa_ctx healthy(void)
{
    protocore_spa_ctx c;
    c.api_prefix = "/api/";
    c.shell_available = EMBED_TRUE;
    c.client_scripting = EMBED_TRUE;
    c.degraded = EMBED_FALSE;
    return c;
}

// With everything healthy the extended router makes exactly the same decisions as the plain one.
void test_route_ex_matches_plain_route_when_healthy(void)
{
    protocore_spa_ctx c = healthy();
    static const char *const PATHS[] = {"/", "/dashboard", "/app.js", "/api/state", "/devices/42"};
    for (embed_word i = 0; i < EMBED_SIZEOF(PATHS) / EMBED_SIZEOF(PATHS[0]); i++)
    {
        // The case keeps the plain decision before the extended one runs: both report through
        // SpaRouter.action. Thus one expression of both compares the second with itself.
        SpaRouterV.route_args.path = PATHS[i];
        SpaRouterV.route_args.api_prefix = "/api/";
        SpaRouter.route(spa_router_work);
        const protocore_spa_action plain = SpaRouterV.action;
        SpaRouterV.route_ex_args.path = PATHS[i];
        SpaRouterV.route_ex_args.ctx = &c;
        SpaRouter.route_ex(spa_router_work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(plain, SpaRouterV.action, PATHS[i]);
    }
    // A null context degrades to the no-prefix plain route.
    SpaRouterV.route_ex_args.path = "/api/state";
    SpaRouterV.route_ex_args.ctx = EMBED_NULL;
    SpaRouter.route_ex(spa_router_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_SHELL, SpaRouterV.action);
}

// Each of the three conditions on its own turns a shell decision into the no-JS control page. No
// condition changes the asset or API decisions.
void test_only_the_shell_decision_degrades(void)
{
    protocore_spa_ctx no_shell = healthy();
    no_shell.shell_available = EMBED_FALSE;
    protocore_spa_ctx no_js = healthy();
    no_js.client_scripting = EMBED_FALSE;
    protocore_spa_ctx degraded = healthy();
    degraded.degraded = EMBED_TRUE;

    const protocore_spa_ctx *CASES[3] = {&no_shell, &no_js, &degraded};
    for (int i = 0; i < 3; i++)
    {
        SpaRouterV.route_ex_args.path = "/";
        SpaRouterV.route_ex_args.ctx = CASES[i];
        SpaRouter.route_ex(spa_router_work);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_FALLBACK, SpaRouterV.action);
        SpaRouterV.route_ex_args.path = "/dashboard";
        SpaRouterV.route_ex_args.ctx = CASES[i];
        SpaRouter.route_ex(spa_router_work);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_FALLBACK, SpaRouterV.action);
        SpaRouterV.route_ex_args.path = "/app.js";
        SpaRouterV.route_ex_args.ctx = CASES[i];
        SpaRouter.route_ex(spa_router_work);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_SERVE_FILE, SpaRouterV.action);
        SpaRouterV.route_ex_args.path = "/api/state";
        SpaRouterV.route_ex_args.ctx = CASES[i];
        SpaRouter.route_ex(spa_router_work);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_SPA_PASSTHROUGH, SpaRouterV.action);
    }
}

// --- conditional UI streaming ---------------------------------------------------------------------

static embed_bool always_false(void *ctx)
{
    (void)ctx;
    return EMBED_FALSE;
}

static embed_bool flag_is_set(void *ctx)
{
    return *(const int *)ctx != 0;
}

static const protocore_ui_fragment PAGE[] = {
    {"head", "<html><body>", EMBED_NULL},
    {"alarm", "<div id=alarm>TRIP</div>", always_false},
    {"status", "<div id=status>RUN</div>", EMBED_NULL},
    {"tail", "</body></html>", EMBED_NULL},
};

// Drain the whole stream through a @p cap-sized buffer into @p out; return the total length.
static embed_word drain(const protocore_ui_fragment *frags, embed_word count, void *ctx, embed_word cap, char *out,
                        embed_word out_cap)
{
    protocore_ui_stream s;
    char chunk[64];
    embed_word total = 0;
    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = frags;
    SpaRouterV.ui_stream_begin_args.count = count;
    SpaRouterV.ui_stream_begin_args.ctx = ctx;
    SpaRouter.ui_stream_begin(spa_router_work);
    for (;;)
    {
        // The done test goes into a local and not into the loop condition. The loop evaluates its
        // condition again on each pass, and the namespace reports through one member.
        SpaRouterV.ui_stream_done_args.s = &s;
        SpaRouter.ui_stream_done(spa_router_work);
        const embed_bool done = SpaRouterV.ok;
        if (done)
        {
            break;
        }
        SpaRouterV.ui_stream_next_args.s = &s;
        SpaRouterV.ui_stream_next_args.out = chunk;
        SpaRouterV.ui_stream_next_args.cap = cap;
        SpaRouter.ui_stream_next(spa_router_work);
        embed_word n = SpaRouterV.n;
        if (n == 0)
        {
            break;
        }
        TEST_ASSERT_TRUE(total + n < out_cap);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + total), .src = (chunk), .bytes = (n));
        total += n;
    }
    out[total] = '\0';
    return total;
}

// The stream resumes mid-fragment. Thus the concatenation is the same for every buffer size from one
// octet up to more than the whole page.
void test_stream_output_is_chunk_size_independent(void)
{
    char whole[512];
    embed_word n = drain(PAGE, 4, EMBED_NULL, 64, whole, EMBED_SIZEOF(whole));
    TEST_ASSERT_EQUAL_STRING("<html><body><div id=status>RUN</div></body></html>", whole);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg,
                                      .src = ("<html><body><div id=status>RUN</div></body></html>"),
                                      .cap = MMGR_CARCER_MAX),
                           n);

    for (embed_word cap = 1; cap <= 64; cap++)
    {
        char got[512];
        embed_word m = drain(PAGE, 4, EMBED_NULL, cap, got, EMBED_SIZEOF(got));
        TEST_ASSERT_EQUAL_UINT(n, m);
        TEST_ASSERT_EQUAL_STRING(whole, got);
    }
}

// A predicate runs when the stream reaches its fragment, and not once at begin(). Thus the fragments
// after a change of state mid-render show that change.
void test_predicates_run_as_the_stream_reaches_them(void)
{
    static int flag;
    static const protocore_ui_fragment FRAGS[] = {
        {"a", "AAAA", EMBED_NULL},
        {"b", "BBBB", flag_is_set},
    };

    flag = 0;
    char off[64];
    TEST_ASSERT_EQUAL_UINT(4u, drain(FRAGS, 2, &flag, 64, off, EMBED_SIZEOF(off)));
    TEST_ASSERT_EQUAL_STRING("AAAA", off);

    // Emit the first fragment, flip the flag, then continue: the stream now includes the second fragment.
    protocore_ui_stream s;
    char buf[64];
    flag = 0;
    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = FRAGS;
    SpaRouterV.ui_stream_begin_args.count = 2;
    SpaRouterV.ui_stream_begin_args.ctx = &flag;
    SpaRouter.ui_stream_begin(spa_router_work);
    SpaRouterV.ui_stream_next_args.s = &s;
    SpaRouterV.ui_stream_next_args.out = buf;
    SpaRouterV.ui_stream_next_args.cap = 4;
    SpaRouter.ui_stream_next(spa_router_work);
    embed_word n = SpaRouterV.n;
    TEST_ASSERT_EQUAL_UINT(4u, n);
    flag = 1;
    SpaRouterV.ui_stream_next_args.s = &s;
    SpaRouterV.ui_stream_next_args.out = buf;
    SpaRouterV.ui_stream_next_args.cap = 64;
    SpaRouter.ui_stream_next(spa_router_work);
    embed_word m = SpaRouterV.n;
    TEST_ASSERT_EQUAL_UINT(4u, m);
    TEST_ASSERT_EQUAL_MEMORY("BBBB", buf, 4);
    SpaRouterV.ui_stream_done_args.s = &s;
    SpaRouter.ui_stream_done(spa_router_work);
    TEST_ASSERT_TRUE(SpaRouterV.ok);
}

// A fragment set with nothing to emit finishes without ever writing an octet.
void test_empty_and_all_skipped_streams_finish_immediately(void)
{
    protocore_ui_stream s;
    char buf[32];

    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = PAGE;
    SpaRouterV.ui_stream_begin_args.count = 0;
    SpaRouterV.ui_stream_begin_args.ctx = EMBED_NULL;
    SpaRouter.ui_stream_begin(spa_router_work);
    SpaRouterV.ui_stream_done_args.s = &s;
    SpaRouter.ui_stream_done(spa_router_work);
    TEST_ASSERT_TRUE(SpaRouterV.ok);
    SpaRouterV.ui_stream_next_args.s = &s;
    SpaRouterV.ui_stream_next_args.out = buf;
    SpaRouterV.ui_stream_next_args.cap = EMBED_SIZEOF(buf);
    SpaRouter.ui_stream_next(spa_router_work);
    TEST_ASSERT_EQUAL_UINT(0u, SpaRouterV.n);

    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = EMBED_NULL;
    SpaRouterV.ui_stream_begin_args.count = 4;
    SpaRouterV.ui_stream_begin_args.ctx = EMBED_NULL;
    SpaRouter.ui_stream_begin(spa_router_work);
    SpaRouterV.ui_stream_done_args.s = &s;
    SpaRouter.ui_stream_done(spa_router_work);
    TEST_ASSERT_TRUE(SpaRouterV.ok);

    static const protocore_ui_fragment NONE[] = {
        {"a", "AAAA", always_false},
        {"b", "BBBB", always_false},
    };
    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = NONE;
    SpaRouterV.ui_stream_begin_args.count = 2;
    SpaRouterV.ui_stream_begin_args.ctx = EMBED_NULL;
    SpaRouter.ui_stream_begin(spa_router_work);
    SpaRouterV.ui_stream_done_args.s = &s;
    SpaRouter.ui_stream_done(spa_router_work);
    TEST_ASSERT_FALSE(SpaRouterV.ok);
    SpaRouterV.ui_stream_next_args.s = &s;
    SpaRouterV.ui_stream_next_args.out = buf;
    SpaRouterV.ui_stream_next_args.cap = EMBED_SIZEOF(buf);
    SpaRouter.ui_stream_next(spa_router_work);
    TEST_ASSERT_EQUAL_UINT(0u, SpaRouterV.n);
    SpaRouterV.ui_stream_done_args.s = &s;
    SpaRouter.ui_stream_done(spa_router_work);
    TEST_ASSERT_TRUE(SpaRouterV.ok);
}

// The stream skips a fragment whose html pointer is null, as for a false predicate, and does not
// dereference it.
void test_null_fragment_body_is_skipped(void)
{
    static const protocore_ui_fragment FRAGS[] = {
        {"a", EMBED_NULL, EMBED_NULL},
        {"b", "BBBB", EMBED_NULL},
    };
    char got[32];
    TEST_ASSERT_EQUAL_UINT(4u, drain(FRAGS, 2, EMBED_NULL, 32, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_STRING("BBBB", got);
}

// A null destination or a zero capacity writes nothing and reports nothing written.
void test_stream_refuses_bad_arguments(void)
{
    protocore_ui_stream s;
    char buf[8];
    buf[0] = 'x';
    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = PAGE;
    SpaRouterV.ui_stream_begin_args.count = 4;
    SpaRouterV.ui_stream_begin_args.ctx = EMBED_NULL;
    SpaRouter.ui_stream_begin(spa_router_work);
    SpaRouterV.ui_stream_next_args.s = &s;
    SpaRouterV.ui_stream_next_args.out = EMBED_NULL;
    SpaRouterV.ui_stream_next_args.cap = EMBED_SIZEOF(buf);
    SpaRouter.ui_stream_next(spa_router_work);
    TEST_ASSERT_EQUAL_UINT(0u, SpaRouterV.n);
    SpaRouterV.ui_stream_next_args.s = &s;
    SpaRouterV.ui_stream_next_args.out = buf;
    SpaRouterV.ui_stream_next_args.cap = 0;
    SpaRouter.ui_stream_next(spa_router_work);
    TEST_ASSERT_EQUAL_UINT(0u, SpaRouterV.n);
    TEST_ASSERT_EQUAL_CHAR('x', buf[0]);
    SpaRouterV.ui_stream_next_args.s = EMBED_NULL;
    SpaRouterV.ui_stream_next_args.out = buf;
    SpaRouterV.ui_stream_next_args.cap = EMBED_SIZEOF(buf);
    SpaRouter.ui_stream_next(spa_router_work);
    TEST_ASSERT_EQUAL_UINT(0u, SpaRouterV.n);
    SpaRouterV.ui_stream_done_args.s = EMBED_NULL;
    SpaRouter.ui_stream_done(spa_router_work);
    TEST_ASSERT_TRUE(SpaRouterV.ok);
}
