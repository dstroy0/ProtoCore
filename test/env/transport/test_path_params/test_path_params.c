// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/transport/tcp/common/common.h"
#include "protocore.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_bool g_called;
static char g_a[32], g_b[32];
static embed_bool g_found_a, g_found_b, g_found_missing;

static void copy_param(const HttpReq *req, const char *key, char *out, embed_word n, embed_bool *found)
{
    const char *http_parser_text = HttpParser.get_param(protocore_http_parser_span(), req, key);
    const char *v = http_parser_text;
    *found = (v != EMBED_NULL);
    if (v)
    {
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (out), .src = (v), .cap = (n));
        out[n - 1] = '\0';
    }
    else
    {
        out[0] = '\0';
    }
}

static void h_one(embed_u8 slot, HttpReq *req)
{
    g_called = EMBED_TRUE;
    copy_param(req, "id", g_a, EMBED_SIZEOF(g_a), &g_found_a);
    char dummy[8];
    copy_param(req, "nope", dummy, EMBED_SIZEOF(dummy), &g_found_missing);
    send_text(slot, 200, "text/plain", "ok");
}

static void h_two(embed_u8 slot, HttpReq *req)
{
    g_called = EMBED_TRUE;
    copy_param(req, "uid", g_a, EMBED_SIZEOF(g_a), &g_found_a);
    copy_param(req, "pid", g_b, EMBED_SIZEOF(g_b), &g_found_b);
    send_text(slot, 200, "text/plain", "ok");
}

static void h_exact(embed_u8 slot, HttpReq *req)
{
    (void)req;
    g_called = EMBED_TRUE;
    send_text(slot, 200, "text/plain", "exact");
}

void setUp()
{
    protocore_server_reset();
    g_called = g_found_a = g_found_b = g_found_missing = EMBED_FALSE;
    g_a[0] = g_b[0] = '\0';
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
}

void tearDown()
{
    tcp_capture_disable();
}

static void feed_and_handle(embed_u8 slot, const char *req_str)
{
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

void test_single_param_captured()
{
    on_http("/users/:id", HTTP_GET, h_one);
    feed_and_handle(0, "GET /users/42 HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_TRUE(g_found_a);
    TEST_ASSERT_EQUAL_STRING("42", g_a);
}

void test_multiple_params_captured()
{
    on_http("/users/:uid/posts/:pid", HTTP_GET, h_two);
    feed_and_handle(0, "GET /users/7/posts/99 HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_EQUAL_STRING("7", g_a);
    TEST_ASSERT_EQUAL_STRING("99", g_b);
}

void test_missing_param_returns_null()
{
    on_http("/users/:id", HTTP_GET, h_one);
    feed_and_handle(0, "GET /users/42 HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(g_found_missing);
}

void test_literal_segment_mismatch_404()
{
    on_http("/users/:id", HTTP_GET, h_one);
    feed_and_handle(0, "GET /accounts/42 HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_extra_segment_does_not_match()
{
    on_http("/users/:id", HTTP_GET, h_one);
    feed_and_handle(0, "GET /users/42/extra HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_empty_param_value_does_not_match()
{
    on_http("/users/:id", HTTP_GET, h_one);
    feed_and_handle(0, "GET /users/ HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_exact_route_still_matches()
{
    on_http("/health", HTTP_GET, h_exact);
    feed_and_handle(0, "GET /health HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("exact"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_param_route_wrong_method_405()
{
    on_http("/users/:id", HTTP_GET, h_one);
    feed_and_handle(0, "POST /users/42 HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("405"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}
