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

static const char *resolver(const char *name)
{
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("name"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        return "World";
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("x"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        return "1";
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("y"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        return "2";
    }
    return EMBED_NULL;
}

static void h_basic(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_template(slot, 200, "text/html", "Hello {{name}}!", resolver);
}
static void h_multi(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_template(slot, 200, "text/plain", "{{x}}+{{y}}", resolver);
}
static void h_unknown(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_template(slot, 200, "text/plain", "a{{zzz}}b", resolver);
}
static void h_unterm(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_template(slot, 200, "text/plain", "a {{ b", resolver);
}
static void h_null(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_template(slot, 200, "text/plain", "x{{name}}y", EMBED_NULL);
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

void test_basic_substitution()
{
    on_http("/t", HTTP_GET, h_basic);
    feed_and_handle(0, "GET /t HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Hello World!"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 12"), .other_cap = MMGR_CARCER_MAX)));
}

void test_multiple_placeholders()
{
    on_http("/t", HTTP_GET, h_multi);
    feed_and_handle(0, "GET /t HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("1+2"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 3"), .other_cap = MMGR_CARCER_MAX)));
}

void test_unknown_placeholder_is_empty()
{
    on_http("/t", HTTP_GET, h_unknown);
    feed_and_handle(0, "GET /t HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();

    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\nab"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("zzz"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 2"), .other_cap = MMGR_CARCER_MAX)));
}

void test_unterminated_placeholder_is_literal()
{
    on_http("/t", HTTP_GET, h_unterm);
    feed_and_handle(0, "GET /t HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("a {{ b"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 6"), .other_cap = MMGR_CARCER_MAX)));
}

void test_null_resolver_empties_all()
{
    on_http("/t", HTTP_GET, h_null);
    feed_and_handle(0, "GET /t HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\nxy"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 2"), .other_cap = MMGR_CARCER_MAX)));
}

void test_head_suppresses_body_keeps_length()
{
    on_http("/t", HTTP_GET, h_basic);
    feed_and_handle(0, "HEAD /t HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 12"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Hello World!"), .other_cap = MMGR_CARCER_MAX)));
}
