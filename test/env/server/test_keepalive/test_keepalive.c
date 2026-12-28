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

static int handler_calls = 0;

static void handle_ok(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_calls++;
    send_text(slot_id, 200, "text/plain", "OK");
}

void setUp()
{
    protocore_server_reset();
    on_http("/res", HTTP_GET, handle_ok);
    handler_calls = 0;
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        conn_pool[i].pcb = protocore_net_host_pcb();
        HttpConnV.slot = i;
        HttpConn.conn_open(protocore_http_conn_span());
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

// RFC 9112 sec 9.3: "HTTP implementations SHOULD support persistent connections."
void test_http11_default_keeps_alive()
{
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_NOT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
}

// RFC 9112 sec 9.6: "A server that receives a "close" connection option MUST initiate closure of the connection (see
// below) after it sends the final response to the request that contained the "close" connection option."
//
// RFC 9112 sec 9.6: "A server that sends a "close" connection option MUST initiate closure of the connection (see
// below) after it sends the response containing the "close" connection option."
//
// RFC 9112 sec 9.6: "The server SHOULD send a "close" connection option in its final response on that connection." RFC
// 9112 sec 9.6: "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the "close"
// connection option when it intends to close a connection."
void test_http11_explicit_close()
{
    feed_and_handle(0, "GET /res HTTP/1.1\r\nConnection: close\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

void test_http10_default_closes()
{
    feed_and_handle(0, "GET /res HTTP/1.0\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_http10_explicit_keepalive()
{
    feed_and_handle(0, "GET /res HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_connection_token_list_close()
{

    feed_and_handle(0, "GET /res HTTP/1.1\r\nConnection: keep-alive, close\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_two_sequential_requests_same_slot()
{
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL(1, handler_calls);
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    tcp_capture_reset();
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL(2, handler_calls);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_pipelined_requests()
{

    push_str(0, "GET /res HTTP/1.1\r\n\r\nGET /res HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    for (int i = 0; i < 4; i++)
    {
        handle();
    }
    TEST_ASSERT_EQUAL(2, handler_calls);
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

// RFC 9112 sec 9.6, after a "close" option of the client or of the server: "The server MUST NOT process any further
// requests received on that connection."
void test_a_request_behind_a_close_gets_no_answer(void)
{
    feed_and_handle(0, "GET /res HTTP/1.1\r\nConnection: close\r\n\r\nGET /res HTTP/1.1\r\n\r\n");
    handle();
    handle();
    TEST_ASSERT_EQUAL_INT(1, handler_calls);
}

void test_404_still_keeps_alive()
{

    feed_and_handle(0, "GET /nope HTTP/1.1\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("404"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_max_requests_cap_closes()
{

    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    tcp_capture_reset();
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    tcp_capture_reset();
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(3, handler_calls);
}

void test_fresh_connection_resets_count()
{

    for (int i = 0; i < 3; i++)
    {
        tcp_capture_reset();
        feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    }
    // The close finishes on the ACK of the last octet, which the peer sends when the wire runs.
    host_peer_pump();
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.conn_open(protocore_http_conn_span());

    tcp_capture_reset();
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_conn_token_ws_and_bare_keepalive()
{
    feed_and_handle(0, "GET /res HTTP/1.1\r\nConnection: keep-alive , close\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));

    // Entry 0 closed the connection that entry 1 shares with it. Thus entry 1 takes a fresh one.
    conn_pool[1].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    feed_and_handle(1, "GET /res HTTP/1.1\r\nConnection: keep-alive\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[1].state));
}

void test_conn_token_delimiter_runs_and_trailing_ows()
{

    feed_and_handle(0, "GET /res HTTP/1.1\r\nConnection: , \tkeep-alive\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    tcp_capture_reset();
    feed_and_handle(1, "GET /res HTTP/1.1\r\nConnection: keep-alive \t, \r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[1].state));

    tcp_capture_reset();
    feed_and_handle(2, "GET /res HTTP/1.1\r\nConnection: xlose\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[2].state));
}
