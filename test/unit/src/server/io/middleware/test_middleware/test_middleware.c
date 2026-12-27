// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "host_peer.h"          // the client side of a connection
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // the receive callback of the stack
#include "protocore.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_bool g_handler_called;
static int g_log_count;
static char g_order[16];
static embed_word g_order_len;

static void order_push(char c)
{
    if (g_order_len + 1 < EMBED_SIZEOF(g_order))
    {
        g_order[g_order_len++] = c;
        g_order[g_order_len] = '\0';
    }
}

static void arm_slot(embed_u8 slot)
{
    conn_pool[slot] = (TcpConn){0};
    conn_pool[slot].id = slot;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
               .value = CONN_ACTIVE);
    conn_pool[slot].proto = PROTO_HTTP;
    conn_pool[slot].pcb = protocore_net_host_pcb();
    HttpConnV.slot = slot;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
}

static const char *do_req(embed_u8 slot, const char *req_str)
{
    arm_slot(slot);
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return tcp_captured();
}

static void h_ok(embed_u8 slot, HttpReq *req)
{
    (void)req;
    g_handler_called = EMBED_TRUE;
    send_text(slot, 200, "text/plain", "OK");
}

static MwResult mw_pass(embed_u8 slot, HttpReq *req)
{
    (void)slot;
    (void)req;
    g_log_count++;
    return MW_NEXT;
}

static MwResult mw_inject_header(embed_u8 slot, HttpReq *req)
{
    (void)req;
    proto_add_response_header(slot, "X-MW", "1");
    return MW_NEXT;
}

static MwResult mw_block(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_text(slot, 403, "text/plain", "Forbidden");
    return MW_HALT;
}

static MwResult mw_order_a(embed_u8 slot, HttpReq *req)
{
    (void)slot;
    (void)req;
    order_push('A');
    return MW_NEXT;
}
static MwResult mw_order_b(embed_u8 slot, HttpReq *req)
{
    (void)slot;
    (void)req;
    order_push('B');
    return MW_NEXT;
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

    g_handler_called = EMBED_FALSE;
    g_log_count = 0;
    g_order[0] = '\0';
    g_order_len = 0;
    set_millis(0);
}

void tearDown()
{
    tcp_capture_disable();
}

void test_middleware_runs_then_handler()
{
    use(mw_pass);
    on_http("/t", HTTP_GET, h_ok);
    const char *r = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(1, g_log_count);
    TEST_ASSERT_TRUE(g_handler_called);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
}

void test_middleware_runs_for_unmatched_route()
{

    use(mw_pass);
    const char *r = do_req(0, "GET /missing HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(1, g_log_count);
    TEST_ASSERT_FALSE(g_handler_called);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                           .other = ("404 Not Found"), .other_cap = MMGR_CARCER_MAX)));
}

void test_middleware_can_inject_response_header()
{
    use(mw_inject_header);
    on_http("/t", HTTP_GET, h_ok);
    const char *r = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                           .other = ("X-MW: 1\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
}

void test_middleware_halt_short_circuits_handler()
{
    use(mw_block);
    on_http("/t", HTTP_GET, h_ok);
    const char *r = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                           .other = ("403 Forbidden"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_FALSE(g_handler_called);
}

void test_middleware_runs_in_registration_order()
{
    use(mw_order_a);
    use(mw_order_b);
    on_http("/t", HTTP_GET, h_ok);
    do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_STRING("AB", g_order);
}

void test_use_respects_capacity_cap()
{

    for (int i = 0; i < MAX_MIDDLEWARE + 3; i++)
    {
        use(mw_pass);
    }
    on_http("/t", HTTP_GET, h_ok);
    do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(MAX_MIDDLEWARE, g_log_count);
    TEST_ASSERT_TRUE(g_handler_called);
}

void test_rate_limit_allows_then_rejects()
{
    enable_rate_limit(2, 1000);
    on_http("/t", HTTP_GET, h_ok);

    const char *r1 = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r1), .cap = MMGR_CARCER_MAX,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    const char *r2 = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r2), .cap = MMGR_CARCER_MAX,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));

    const char *r3 = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r3), .cap = MMGR_CARCER_MAX,
                                           .other = ("429 Too Many Requests"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r3), .cap = MMGR_CARCER_MAX,
                                           .other = ("Retry-After: 1\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_rate_limit_window_resets()
{
    enable_rate_limit(2, 1000);
    on_http("/t", HTTP_GET, h_ok);

    do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    const char *over = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (over), .cap = MMGR_CARCER_MAX,
                                           .other = ("429"), .other_cap = MMGR_CARCER_MAX)));

    set_millis(1000);
    const char *after = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (after), .cap = MMGR_CARCER_MAX,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
}

void test_rate_limit_disabled_by_default()
{
    on_http("/t", HTTP_GET, h_ok);
    for (int i = 0; i < 5; i++)
    {
        const char *r = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
        TEST_ASSERT_NOT_NULL(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                               .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    }
}

void test_use_rejects_null_middleware()
{
    use(EMBED_NULL);
    use(mw_pass);
    on_http("/t", HTTP_GET, h_ok);
    do_req(0, "GET /t HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(1, g_log_count);
    TEST_ASSERT_TRUE(g_handler_called);
}

void test_rate_limit_zero_window_disables()
{
    enable_rate_limit(1, 0);
    on_http("/t", HTTP_GET, h_ok);
    for (int i = 0; i < 5; i++)
    {
        const char *r = do_req(0, "GET /t HTTP/1.1\r\n\r\n");
        TEST_ASSERT_NOT_NULL(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX,
                                               .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    }
}

static void h_session(embed_u8 slot, HttpReq *req)
{
    (void)req;
    set_cookie(slot, "session", "of-the-first-client", EMBED_NULL);
    send_text(slot, 200, "text/plain", "OK");
}

static embed_bool answer_has(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                      .other = text, .other_cap = MMGR_CARCER_MAX);
}

// A request that the parser refuses, or that does not come to its end, has no dispatch. Its answer must not have the
// headers that a handler queued for the client that had the connection before.
void test_a_refusal_has_no_header_of_the_client_before(void)
{
    static char long_path[MAX_PATH_LEN + 32u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_path, .val = (embed_u8)'p', .bytes = EMBED_SIZEOF(long_path) - 1u);
    on_http("/login", HTTP_GET, h_session);
    static const char *const LOGIN = "GET /login HTTP/1.1\r\nHost: x\r\n\r\n";
    static const char *const REFUSED[] = {"400 Bad Request", "413 Payload Too Large", "414 URI Too Long",
                                          "408 Request Timeout"};
    for (embed_word row = 0u; row < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); row++)
    {
        (void)do_req(0, LOGIN);
        TEST_ASSERT_TRUE(answer_has("Set-Cookie: session=of-the-first-client\r\n"));
        arm_slot(0);
        switch (row)
        {
        case 0u:
            push_str(0, "GET / HTTP/1.1\rx");
            break;
        case 1u:
            push_str(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\n\r\n");
            break;
        case 2u:
            push_str(0, "GET /");
            push_str(0, long_path);
            push_str(0, " HTTP/1.1\r\n\r\n");
            break;
        default:
            push_str(0, "GET / HTTP/1.1\r\n");
            http_req_start_ms[0] = 1u;
            set_millis(1u + PROTOCORE_REQUEST_TIMEOUT_MS);
            conn_pool[0].last_activity_ms = 1u + PROTOCORE_REQUEST_TIMEOUT_MS;
            break;
        }
        HttpConnV.slot = 0;
        HttpConn.parse(protocore_http_conn_span());
        handle();
        TEST_ASSERT_TRUE_MESSAGE(answer_has(REFUSED[row]), REFUSED[row]);
        TEST_ASSERT_FALSE_MESSAGE(answer_has("Set-Cookie"), REFUSED[row]);
        // The client reads the answer and closes. The entry is then free for the next client.
        (void)lowlevel_recv_cb(&conn_pool[0], conn_pool[0].pcb, EMBED_NULL, PROTOCORE_NET_OK); // the FIN of the client
        TEST_ASSERT_EQUAL_MESSAGE(
            CONN_FREE,
            (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].state),
            REFUSED[row]);
    }
}
