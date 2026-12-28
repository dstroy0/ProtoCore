// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include "server/core/worker/worker.h"
#include <unity.h>

static embed_bool g_called;

static void h_ok(embed_u8 slot, HttpReq *req)
{
    (void)req;
    g_called = EMBED_TRUE;
    send_text(slot, 200, "text/plain", "ok");
}

void setUp()
{
    protocore_server_reset();
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        conn_pool[i].pcb = protocore_net_host_pcb();
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());
    tcp_capture_reset();
    g_called = EMBED_FALSE;
}

void tearDown()
{
    tcp_capture_disable();
}

static embed_bool hit(const char *method, const char *path)
{
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    g_called = EMBED_FALSE;
    char req[160];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
                     .spec = (const mmgr_field[]){MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ") - 1u), " "},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\n\r\n") - 1u),
                                                   " HTTP/1.1\r\n\r\n"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(path))},
                     .nvals = 2u));
    push_str(0, req);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return g_called;
}

void test_numeric_class_plus()
{
    on_regex("/sensor/[0-9]+", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/sensor/42"));
    TEST_ASSERT_TRUE(hit("GET", "/sensor/7"));
    TEST_ASSERT_FALSE(hit("GET", "/sensor/abc"));
    TEST_ASSERT_FALSE(hit("GET", "/sensor/"));
    TEST_ASSERT_FALSE(hit("GET", "/sensor/4a"));
}

void test_dot_star_matches_rest()
{
    on_regex("/files/.*", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/files/"));
    TEST_ASSERT_TRUE(hit("GET", "/files/a"));
    TEST_ASSERT_TRUE(hit("GET", "/files/deep/a/b"));
    TEST_ASSERT_FALSE(hit("GET", "/other"));
}

void test_escaped_dot_extension()
{
    on_regex("/img/.+\\.png", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/img/cat.png"));
    TEST_ASSERT_FALSE(hit("GET", "/img/cat.jpg"));
    TEST_ASSERT_FALSE(hit("GET", "/img/.png"));
}

void test_optional_quantifier()
{
    on_regex("/colou?r", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/color"));
    TEST_ASSERT_TRUE(hit("GET", "/colour"));
    TEST_ASSERT_FALSE(hit("GET", "/colouur"));
}

void test_range_class_only()
{
    on_regex("/[a-z]+", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/abc"));
    TEST_ASSERT_FALSE(hit("GET", "/ABC"));
    TEST_ASSERT_FALSE(hit("GET", "/a1"));
}

void test_negated_class()
{
    on_regex("/x[^/]+", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/xabc"));
    TEST_ASSERT_FALSE(hit("GET", "/x/"));
}

void test_anchored_full_match()
{
    on_regex("/api/v[12]", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/api/v1"));
    TEST_ASSERT_TRUE(hit("GET", "/api/v2"));
    TEST_ASSERT_FALSE(hit("GET", "/api/v3"));
    TEST_ASSERT_FALSE(hit("GET", "/api/v12"));
    TEST_ASSERT_FALSE(hit("GET", "/api/v1/x"));
}

void test_method_still_enforced()
{
    on_regex("/sensor/[0-9]+", HTTP_GET, h_ok);

    TEST_ASSERT_FALSE(hit("POST", "/sensor/42"));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("405"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_pathological_pattern_terminates_no_match()
{

    on_regex("/a*a*a*a*a*b", HTTP_GET, h_ok);
    TEST_ASSERT_FALSE(hit("GET", "/aaaaaaaaaaaaaaaaaaaaaaaac"));
}

void test_escape_class_digit()
{
    on_regex("/d/\\d+", HTTP_GET, h_ok);
    on_regex("/D/\\D+", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/d/42"));
    TEST_ASSERT_FALSE(hit("GET", "/d/x"));
    TEST_ASSERT_TRUE(hit("GET", "/D/abc"));
    TEST_ASSERT_FALSE(hit("GET", "/D/123"));
}

void test_escape_class_word()
{
    on_regex("/w/\\w+", HTTP_GET, h_ok);
    on_regex("/W/\\W+", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/w/ab_9"));
    TEST_ASSERT_FALSE(hit("GET", "/w/--"));
    TEST_ASSERT_TRUE(hit("GET", "/W/---"));
    TEST_ASSERT_FALSE(hit("GET", "/W/abc"));
}

void test_escape_class_space()
{
    on_regex("/s/\\S+", HTTP_GET, h_ok);
    on_regex("/z/\\sx", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/s/abc"));
    TEST_ASSERT_FALSE(hit("GET", "/z/qx"));
}

void test_class_escaped_members()
{
    on_regex("/c/[\\.]+", HTTP_GET, h_ok);
    on_regex("/r/[0-\\9]+", HTTP_GET, h_ok);
    TEST_ASSERT_TRUE(hit("GET", "/c/..."));
    TEST_ASSERT_FALSE(hit("GET", "/c/x"));
    TEST_ASSERT_TRUE(hit("GET", "/r/507"));
    TEST_ASSERT_FALSE(hit("GET", "/r/9a"));
}

void test_trailing_backslash_atom()
{
    TEST_ASSERT_TRUE(regex_match("a", "a"));
    TEST_ASSERT_FALSE(regex_match("a\\", "a"));
    TEST_ASSERT_FALSE(regex_match("a\\", "ab"));
}

void test_class_leading_bracket_is_literal()
{
    TEST_ASSERT_TRUE(regex_match("[]]", "]"));
    TEST_ASSERT_FALSE(regex_match("[]]", "x"));
    TEST_ASSERT_TRUE(regex_match("[^]]", "x"));
    TEST_ASSERT_FALSE(regex_match("[^]]", "]"));
}

void test_class_unterminated_fails_closed()
{
    TEST_ASSERT_TRUE(regex_match("[abc", "a"));
    TEST_ASSERT_TRUE(regex_match("[abc", "b"));
    TEST_ASSERT_FALSE(regex_match("[abc", "c"));
    TEST_ASSERT_FALSE(regex_match("[abc", "x"));
}

void test_class_trailing_backslash_in_body()
{
    TEST_ASSERT_TRUE(regex_match("[a\\", "a"));
    TEST_ASSERT_FALSE(regex_match("[a\\", "\\"));
}

void test_class_escaped_bound_at_end()
{
    TEST_ASSERT_TRUE(regex_match("[a\\]", "a"));
    TEST_ASSERT_TRUE(regex_match("[a\\]", "\\"));
    TEST_ASSERT_FALSE(regex_match("[a\\]", "b"));
}

void test_empty_class_matches_nothing()
{
    TEST_ASSERT_FALSE(regex_match("[]", "x"));
    TEST_ASSERT_FALSE(regex_match("[]", "]"));
    TEST_ASSERT_FALSE(regex_match("[]", ""));
}

void test_class_trailing_dash_is_literal()
{
    TEST_ASSERT_TRUE(regex_match("[a-]+", "a-a"));
    TEST_ASSERT_TRUE(regex_match("[a-]+", "-"));
    TEST_ASSERT_FALSE(regex_match("[a-]+", "b"));
}

void test_class_two_ranges()
{
    TEST_ASSERT_TRUE(regex_match("[a-z0-9]+", "a1"));
    TEST_ASSERT_TRUE(regex_match("[a-z0-9]+", "9z"));
    TEST_ASSERT_FALSE(regex_match("[a-z0-9]+", "-"));
}

void test_escape_class_digit_low_edge()
{
    TEST_ASSERT_FALSE(regex_match("\\d", "-"));
    TEST_ASSERT_FALSE(regex_match("\\d", "x"));
    TEST_ASSERT_TRUE(regex_match("\\D", "-"));
    TEST_ASSERT_TRUE(regex_match("\\d", "5"));
    TEST_ASSERT_FALSE(regex_match("\\D", "5"));
}

void test_escape_class_word_edges()
{
    TEST_ASSERT_TRUE(regex_match("\\w", "A"));
    TEST_ASSERT_TRUE(regex_match("\\w", "9"));
    TEST_ASSERT_TRUE(regex_match("\\w", "_"));
    TEST_ASSERT_FALSE(regex_match("\\w", "~"));
    TEST_ASSERT_FALSE(regex_match("\\w", "-"));
    TEST_ASSERT_FALSE(regex_match("\\W", "A"));
    TEST_ASSERT_FALSE(regex_match("\\W", "9"));
    TEST_ASSERT_FALSE(regex_match("\\W", "_"));
    TEST_ASSERT_TRUE(regex_match("\\W", "~"));
    TEST_ASSERT_TRUE(regex_match("\\W", "-"));
}

void test_escape_class_space_direct()
{
    TEST_ASSERT_TRUE(regex_match("\\s", " "));
    TEST_ASSERT_TRUE(regex_match("\\s", "\t"));
    TEST_ASSERT_FALSE(regex_match("\\s", "q"));
    TEST_ASSERT_FALSE(regex_match("\\S", " "));
    TEST_ASSERT_FALSE(regex_match("\\S", "\t"));
    TEST_ASSERT_TRUE(regex_match("\\S", "q"));
}

// The longest path that a request can have, with a pattern that takes each character and then goes back.
void test_the_longest_path()
{
    static char path[MAX_PATH_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = 'a', .bytes = MAX_PATH_LEN - 1u);
    path[MAX_PATH_LEN - 1u] = 0;
    TEST_ASSERT_TRUE(regex_match(".*", path));
    TEST_ASSERT_TRUE(regex_match(".*aaa", path));
    TEST_ASSERT_TRUE(regex_match("a+a?.*", path));
    TEST_ASSERT_FALSE(regex_match(".*b", path));
}

// The cell of a match has MAX_PATH_LEN places. A text that needs more of them does not match.
void test_a_text_with_more_places_than_the_cell()
{
    static char text[MAX_PATH_LEN + 2u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text, .val = 'a', .bytes = MAX_PATH_LEN + 1u);
    text[MAX_PATH_LEN] = 0;
    TEST_ASSERT_TRUE(regex_match(".*", text));
    text[MAX_PATH_LEN] = 'a';
    TEST_ASSERT_FALSE(regex_match(".*", text));
}

// With no room for its cell, a match fails closed. The match after it has the room again.
void test_a_full_pool_matches_nothing()
{
    TEST_ASSERT_TRUE(regex_match("a", "a"));
    void *held[32];
    embed_word count = 0u;
    for (embed_word size = protocore_plain_guard()->buf_available(); size >= 16u && count < 32u;)
    {
        held[count] = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
        if (held[count] != EMBED_NULL)
        {
            count++;
        }
        else
        {
            size /= 2u;
        }
    }
    const embed_bool matched = regex_match("a", "a");
    while (count > 0u)
    {
        count--;
        protocore_plain_guard()->buf_release(held[count], protocore_plain_owner());
    }
    TEST_ASSERT_FALSE(matched);
    TEST_ASSERT_TRUE(regex_match("a", "a"));
}
