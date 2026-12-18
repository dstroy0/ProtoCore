// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ntp_service/ntp_service.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "protocore.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static void h_one_header(uint8_t slot, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot, "X-Custom", "hello");
    send_text(slot, 200, "text/plain", "ok");
}

static void h_two_headers(uint8_t slot, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot, "X-One", "1");
    proto_add_response_header(slot, "X-Two", "2");
    send_text(slot, 200, "text/plain", "ok");
}

static void h_cookie(uint8_t slot, HttpReq *req)
{
    (void)req;
    set_cookie(slot, "session", "abc123", NULL);
    send_text(slot, 200, "text/plain", "ok");
}

static void h_cookie_attrs(uint8_t slot, HttpReq *req)
{
    (void)req;
    set_cookie(slot, "session", "abc123", "Path=/; HttpOnly; Max-Age=3600");
    send_text(slot, 200, "text/plain", "ok");
}

static void h_header_empty(uint8_t slot, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot, "X-Empty", "yes");
    send_empty(slot, 204);
}

static void h_header_redirect(uint8_t slot, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot, "X-Redir", "yes");
    redirect(slot, 302, "/elsewhere");
}

static void h_plain(uint8_t slot, HttpReq *req)
{
    (void)req;
    send_text(slot, 200, "text/plain", "ok");
}

static void h_clear(uint8_t slot, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot, "X-Gone", "1");
    clear_response_headers(slot);
    send_text(slot, 200, "text/plain", "ok");
}

static void h_oversized(uint8_t slot, HttpReq *req)
{
    (void)req;
    static char big[EXTRA_HDR_BUF_SIZE + 64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (uint8_t)('A'), .bytes = (sizeof(big) - 1));
    big[sizeof(big) - 1] = '\0';
    proto_add_response_header(slot, "X-Big", big);
    proto_add_response_header(slot, "X-Small", "ok");
    send_text(slot, 200, "text/plain", "ok");
}

void setUp()
{
    protocore_server_reset();
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (uint8_t)i;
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
    NtpServiceV.set_test_epoch_args.epoch = 0;
    NtpService.set_test_epoch(protocore_ntp_service_span());
}

void tearDown()
{
    tcp_capture_disable();
    NtpServiceV.set_test_epoch_args.epoch = 0;
    NtpService.set_test_epoch(protocore_ntp_service_span());
}

static void feed_and_handle(uint8_t slot, const char *req_str)
{
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

void test_single_custom_header_present()
{
    on_http("/h", HTTP_GET, h_one_header);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Custom: hello\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_multiple_custom_headers_present()
{
    on_http("/h", HTTP_GET, h_two_headers);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-One: 1\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Two: 2\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_set_cookie_basic()
{
    on_http("/h", HTTP_GET, h_cookie);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Set-Cookie: session=abc123\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_set_cookie_with_attrs()
{
    on_http("/h", HTTP_GET, h_cookie_attrs);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Set-Cookie: session=abc123; Path=/; HttpOnly; Max-Age=3600\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_custom_header_on_send_empty()
{
    on_http("/h", HTTP_GET, h_header_empty);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                    .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("204"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Empty: yes\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_custom_header_on_redirect()
{
    on_http("/h", HTTP_GET, h_header_redirect);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Location: /elsewhere\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Redir: yes\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_headers_do_not_leak_across_requests()
{
    on_http("/h", HTTP_GET, h_one_header);
    on_http("/p", HTTP_GET, h_plain);

    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Custom: hello\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));

    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();

    feed_and_handle(0, "GET /p HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                 .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Custom"),
                                                 .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_clear_response_headers()
{
    on_http("/h", HTTP_GET, h_clear);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                 .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Gone"),
                                                 .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_oversized_header_dropped_whole()
{
    on_http("/h", HTTP_GET, h_oversized);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");

    TEST_ASSERT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                 .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Big"),
                                                 .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("X-Small: ok\r\n"),
                                                     .other_cap = MMGR_CARCER_MAX)));
}

void test_date_header_emitted_when_time_set()
{
    NtpServiceV.set_test_epoch_args.epoch = 784111777;
    NtpService.set_test_epoch(protocore_ntp_service_span());
    on_http("/h", HTTP_GET, h_plain);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_date_header_omitted_when_clockless()
{
    NtpServiceV.set_test_epoch_args.epoch = 0;
    NtpService.set_test_epoch(protocore_ntp_service_span());
    on_http("/h", HTTP_GET, h_plain);
    feed_and_handle(0, "GET /h HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                     .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                     .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                 .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Date:"),
                                                 .other_cap = MMGR_CARCER_MAX)));
}

void test_ntp_host_seam_accessors()
{

    NtpServiceV.begin_args.tz = "UTC0";
    NtpServiceV.begin_args.server1 = "a.pool.ntp.org";
    NtpServiceV.begin_args.server2 = "b.pool.ntp.org";
    NtpService.begin(protocore_ntp_service_span());
    TEST_ASSERT_FALSE(NtpServiceV.ok);
    NtpServiceV.set_test_epoch_args.epoch = 0;
    NtpService.set_test_epoch(protocore_ntp_service_span());
    NtpService.synced(protocore_ntp_service_span());
    TEST_ASSERT_FALSE(NtpServiceV.ok);
    NtpService.epoch(protocore_ntp_service_span());
    TEST_ASSERT_EQUAL_INT(0, (long)NtpServiceV.value);
    NtpService.time_source(protocore_ntp_service_span());
    TEST_ASSERT_EQUAL_UINT32(0, NtpServiceV.ms);
    NtpServiceV.set_test_epoch_args.epoch = 784111777;
    NtpService.set_test_epoch(protocore_ntp_service_span());
    NtpService.synced(protocore_ntp_service_span());
    TEST_ASSERT_TRUE(NtpServiceV.ok);
    NtpService.epoch(protocore_ntp_service_span());
    TEST_ASSERT_EQUAL_INT(784111777, (long)NtpServiceV.value);
    NtpService.time_source(protocore_ntp_service_span());
    TEST_ASSERT_EQUAL_UINT32(784111777, NtpServiceV.ms);

    // The rendering these asserted through protocore_ntp_http_date is HttpClock's now, and
    // test_http_clock covers it - including the epoch that will not break down. What is left
    // here is the seam this case is named for: what the NTP client reports, which is the input
    // to that rendering and not the rendering itself.
    NtpServiceV.set_test_epoch_args.epoch = 0;
    NtpService.set_test_epoch(protocore_ntp_service_span());
    NtpService.epoch(protocore_ntp_service_span());
    TEST_ASSERT_EQUAL_INT(0, (long)NtpServiceV.value);
}
