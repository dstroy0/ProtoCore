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

static void diag_handler(embed_u8 slot, HttpReq *req)
{
    (void)req;
    diag(slot);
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

void test_diag_serves_build_info_json()
{
    on_http("/diag", HTTP_GET, diag_handler);
    push_str(0, "GET /diag HTTP/1.1\r\nHost: x\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();

    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("application/json"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"lib\":\"ProtoCore\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"features\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"config\""), .other_cap = MMGR_CARCER_MAX)));
}

void test_diag_json_braces_balanced()
{
    on_http("/diag2", HTTP_GET, diag_handler);
    push_str(0, "GET /diag2 HTTP/1.1\r\nHost: x\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    const char *j = tcp_captured();
    int depth = 0, min_depth = 0;
    for (const char *p = j; *p; p++)
    {
        if (*p == '{')
        {
            depth++;
        }
        else if (*p == '}')
        {
            depth--;
        }
        if (depth < min_depth)
        {
            min_depth = depth;
        }
    }
    TEST_ASSERT_EQUAL_INT(0, depth);
    TEST_ASSERT_EQUAL_INT(0, min_depth);
}

// With no room for the document in the pool, the client gets a 503 and no part of a document.
void test_diag_with_a_full_pool_is_a_503()
{
    const MinimumSecurityGuard *const guard = protocore_plain_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 512u, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(taken);
    diag(0);
    guard->buf_release(taken, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                    .cap = PROTOCORE_NET_HOST_TXCAP, .other = " 503 ",
                                    .other_cap = EMBED_SIZEOF(" 503 "), .ci = EMBED_FALSE));
}
