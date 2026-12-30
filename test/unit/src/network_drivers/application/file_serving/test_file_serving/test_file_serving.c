// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "mnt_mock.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // lowlevel_err_cb: a reset of the peer
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/core/worker/worker.h" // protocore_plain_guard: the pool of a temporary cell
#include "server/storage/mnt/mnt.h"

#include "network_drivers/presentation/http/websocket/websocket.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const protocore_mnt_backend *g_fs;
static embed_bool handler_called = EMBED_FALSE;

static void handle_html(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_called = EMBED_TRUE;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = "/index.html";
    FileServingV.serve_file_args.content_type = "text/html";
    FileServing.serve_file(protocore_file_serving_span());
}

static void handle_js(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_called = EMBED_TRUE;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = "/app.js";
    FileServingV.serve_file_args.content_type = "application/javascript";
    FileServing.serve_file(protocore_file_serving_span());
}

static void handle_missing(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_called = EMBED_TRUE;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = "/missing.txt";
    FileServingV.serve_file_args.content_type = "text/plain";
    FileServing.serve_file(protocore_file_serving_span());
}

void setUp()
{
    protocore_server_reset();
    handler_called = EMBED_FALSE;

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

    mock_mnt_reset();

    MntV.args.backend = mock_mnt();
    Mnt.mount(mnt_work);
    tcp_capture_reset();
}

void tearDown()
{
    tcp_capture_disable();
    mock_mnt_clear();
}

static void feed_and_handle(embed_u8 slot, const char *req_str)
{
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

void test_missing_file_returns_404()
{
    on_http("/page", HTTP_GET, handle_missing);
    mock_mnt_clear();
    feed_and_handle(0, "GET /page HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_existing_file_returns_200()
{
    on_http("/page", HTTP_GET, handle_html);
    mock_mnt_set_text("<html><body>Hello</body></html>");
    feed_and_handle(0, "GET /page HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_response_includes_content_type_html()
{
    on_http("/page", HTTP_GET, handle_html);
    mock_mnt_set_text("<html></html>");
    feed_and_handle(0, "GET /page HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Type: text/html"), .other_cap = MMGR_CARCER_MAX)));
}

void test_response_includes_content_type_js()
{
    on_http("/app", HTTP_GET, handle_js);
    mock_mnt_set_text("console.log('hello');");
    feed_and_handle(0, "GET /app HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Type: application/javascript"), .other_cap = MMGR_CARCER_MAX)));
}

void test_content_length_matches_file_size()
{
    on_http("/page", HTTP_GET, handle_html);
    const char *body = "Hello, World!";
    mock_mnt_set_text(body);
    embed_word expected_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX);

    feed_and_handle(0, "GET /page HTTP/1.1\r\n\r\n");

    char expected_cl[64];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(expected_cl),
                     .cap = (embed_word)(EMBED_SIZEOF(expected_cl)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Content-Length: ") - 1u),
                                                   "Content-Length: "},
                                                  MMGR_U64,
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)expected_len))}, .nvals = 1u));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = (expected_cl),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_file_body_is_sent()
{
    on_http("/page", HTTP_GET, handle_html);
    const char *body = "<h1>Test Page</h1>";
    mock_mnt_set_text(body);
    feed_and_handle(0, "GET /page HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = (body),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

static embed_bool other_called = EMBED_FALSE;
static const char *cur_ctype = EMBED_NULL;
static const char *cur_path = EMBED_NULL;

static void h_empty(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = "/empty.txt";
    FileServingV.serve_file_args.content_type = "text/plain";
    FileServing.serve_file(protocore_file_serving_span());
}

static void h_big(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = "/big.bin";
    FileServingV.serve_file_args.content_type = "application/octet-stream";
    FileServing.serve_file(protocore_file_serving_span());
}

static void h_other(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    other_called = EMBED_TRUE;
    send_text(slot_id, 200, "text/plain", "other");
}

static void h_case(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = cur_path;
    FileServingV.serve_file_args.content_type = cur_ctype;
    FileServing.serve_file(protocore_file_serving_span());
}

static void h_f(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    const protocore_mnt_backend *fs = mock_mnt();
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = fs;
    FileServingV.serve_file_args.fs_path = "/f.txt";
    FileServingV.serve_file_args.content_type = "text/plain";
    FileServing.serve_file(protocore_file_serving_span());
}

// Polls the server until the file on @p slot is out. The peer acknowledges each segment between two polls, and the
// send storage of the stack takes the next part of the body.
static void serve_until_done(embed_u8 slot)
{
    for (unsigned poll = 0u; poll < 256u; poll++)
    {
        FileServingV.holds_slot_args.slot = slot;
        FileServing.holds_slot(protocore_file_serving_span());
        if (!FileServingV.ok)
        {
            return;
        }
        host_peer_pump();
        handle();
    }
}

void test_empty_file_returns_200_with_zero_length()
{
    on_http("/empty", HTTP_GET, h_empty);
    embed_u8 zero_data[] = {0};
    mock_mnt_set(zero_data, 0);

    feed_and_handle(0, "GET /empty HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 0"), .other_cap = MMGR_CARCER_MAX)));
}

void test_large_file_body_fully_sent()
{

#define BIG_N 16000
    static embed_u8 big[BIG_N];
    for (embed_word i = 0; i < BIG_N; i++)
    {
        big[i] = (embed_u8)('A' + (i % 26));
    }

    on_http("/big", HTTP_GET, h_big);
    mock_mnt_set(big, BIG_N);

    feed_and_handle(0, "GET /big HTTP/1.1\r\n\r\n");
    // The body is larger than the send storage of the stack, and goes out over several polls.
    serve_until_done(0);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    char expected_cl[64];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(expected_cl),
                     .cap = (embed_word)(EMBED_SIZEOF(expected_cl)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Content-Length: ") - 1u),
                                                   "Content-Length: "},
                                                  MMGR_U64,
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)BIG_N))}, .nvals = 1u));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = (expected_cl),
                                                            .other_cap = MMGR_CARCER_MAX)));

    const char *cap = tcp_captured();
    const char *body =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (cap), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(body);
    body += 4;
    embed_word body_len = tcp_captured_len() - (embed_word)(body - cap);
    TEST_ASSERT_EQUAL_size_t(BIG_N, body_len);
    for (embed_word i = 0; i < BIG_N; i++)
    {
        TEST_ASSERT_EQUAL_UINT8((embed_u8)('A' + (i % 26)), (embed_u8)body[i]);
    }
}

void test_serve_file_does_not_affect_other_routes()
{
    on_http("/other", HTTP_GET, h_other);
    on_http("/file", HTTP_GET, handle_html);

    mock_mnt_set_text("<html/>");
    feed_and_handle(0, "GET /other HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(other_called);
    TEST_ASSERT_FALSE(handler_called);
}

void test_multiple_content_types()
{
    static const struct
    {
        const char *path;
        const char *ctype;
        const char *body;
    } cases[] = {
        {"/page.html", "text/html", "<html/>"},
        {"/style.css", "text/css", "body{}"},
        {"/data.json", "application/json", "{}"},
        {"/app.js", "text/javascript", "var x=1;"},
    };

    for (embed_word i = 0; i < 4; i++)
    {
        cur_ctype = cases[i].ctype;
        cur_path = cases[i].path;

        protocore_server_reset();
        conn_pool[0] = (TcpConn){0};
        conn_pool[0].id = 0;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
                   .value = CONN_ACTIVE);
        conn_pool[0].proto = PROTO_HTTP;
        conn_pool[0].pcb = protocore_net_host_pcb();
        HttpConnV.slot = 0;
        HttpConn.reset(protocore_http_conn_span());
        tcp_capture_reset();

        on_http(cur_path, HTTP_GET, h_case);

        mock_mnt_set_text(cases[i].body);
        char req_str[128];
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req_str), .cap = (embed_word)(EMBED_SIZEOF(req_str)),
                         .spec =
                             (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET ") - 1u), "GET "},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\n\r\n") - 1u),
                                                   " HTTP/1.1\r\n\r\n"},
                                                  MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(cases[i].path))}, .nvals = 1u));
        feed_and_handle(0, req_str);

        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                               .other_cap = MMGR_CARCER_MAX)),
            "expected 200 OK");
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = (cases[i].ctype),
                                               .other_cap = MMGR_CARCER_MAX)),
            "expected content-type in response");
    }
}

static void rearm(embed_u8 slot)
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

void test_serve_static_root_join_variants()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/a.txt", "AAA", 0);
    mock_mnt_add_text("/b.txt", "BBB", 0);
    mock_mnt_add_text("/www/c.txt", "CCC", 0);

    FileServingV.serve_static_args.url_prefix = "/ts";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www/";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /ts/a.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("AAA"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    FileServingV.serve_static_args.url_prefix = "/nr";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = EMBED_NULL;
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /nr/b.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("BBB"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    FileServingV.serve_static_args.url_prefix = "/ns";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /ns/c.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("CCC"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    mock_mnt_reset();
}

void test_serve_static_empty_prefix_mount()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/any.txt", "anything", 0);
    FileServingV.serve_static_args.url_prefix = "";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /any.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("anything"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_serve_static_directory_and_overlong_path()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/docs/index.html", "<i>docs</i>", 0);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /docs/ HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("<i>docs</i>"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    static char longroot[255];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longroot), .val = (embed_u8)('r'), .bytes = (EMBED_SIZEOF(longroot) - 1));
    longroot[0] = '/';
    longroot[EMBED_SIZEOF(longroot) - 1] = '\0';
    FileServingV.serve_static_args.url_prefix = "/lp";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = longroot;
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /lp/x HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

// RFC 3986 sec 2.1: a browser sends a space in a name as %20. A bad escape and a hidden ".." get a 404.
void test_serve_static_reads_the_escapes_of_a_path()
{
    static const char *const BAD[] = {"GET /esc/a%2 HTTP/1.1\r\nHost: x\r\n\r\n",
                                      "GET /esc/my%20page.htm%00.png HTTP/1.1\r\nHost: x\r\n\r\n",
                                      "GET /esc/%2e%2e/my%20page.htm HTTP/1.1\r\nHost: x\r\n\r\n"};
    mock_mnt_reset();
    mock_mnt_add_text("/www/my page.htm", "page", 0);
    mock_mnt_add_text("/my page.htm", "root", 0);
    FileServingV.serve_static_args.url_prefix = "/esc";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /esc/my%20page.htm HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "200 OK", .other_cap = MMGR_CARCER_MAX));
    for (unsigned k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        rearm(0);
        feed_and_handle(0, BAD[k]);
        TEST_ASSERT_TRUE_MESSAGE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(),
                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = "404 ",
                                            .other_cap = MMGR_CARCER_MAX),
                                 BAD[k]);
    }
}

void test_serve_static_gzip_negotiation_misses()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/app.js", "console.log(2)", 0);
    mock_mnt_add_text("/www/app.js.gz", "GZ", 0);
    mock_mnt_add_text("/www/plain.txt", "plain body", 0);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    feed_and_handle(0, "GET /app.js HTTP/1.1\r\nHost: x\r\nAccept-Encoding: deflate, br\r\n\r\n");
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Encoding: gzip"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("console.log(2)"), .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    feed_and_handle(0, "GET /plain.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n");
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Encoding: gzip"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("plain body"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_serve_static_head_and_cors_headers()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/page.html", "<html>body</html>", 0);
    set_cors("*");
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    feed_and_handle(0, "HEAD /page.html HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 17"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin: *"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("<html>body</html>"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    embed_word n = tcp_captured_len();
    TEST_ASSERT_TRUE(n > 4);
    TEST_ASSERT_EQUAL_STRING("\r\n\r\n", tcp_captured() + n - 4);

    rearm(0);
    feed_and_handle(0, "GET /page.html HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin: *"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("<html>body</html>"), .other_cap = MMGR_CARCER_MAX)));

    set_cors("");
    mock_mnt_reset();
}

void test_serve_static_inm_non_matching_forms()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/p.html", "123456789012345", 1000);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    feed_and_handle(0, "GET /p.html HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("ETag: \"f-3e8-0\""), .other_cap = MMGR_CARCER_MAX)));

    static const char *misses[] = {
        "\"nope\",",
        "\"a\",\t\"b\"",
        "Wxyz",
        "bare-token",
        "\"unterminated",
        "\"f-3e9\"",
        "\"f-3e8-1\"", // the same length, and another version
        // The comma and the tag behind it are text of the first tag
        "\042a, \042f-3e8-0\042",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(misses) / EMBED_SIZEOF(misses[0]); i++)
    {
        rearm(0);
        char req[200];
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
                         .spec =
                             (const mmgr_field[]){
                                 {MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("GET /p.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: ") - 1u),
                                  "GET /p.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: "},
                                 MMGR_STR,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                 MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(misses[i]))}, .nvals = 1u));
        feed_and_handle(0, req);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("HTTP/1.1 200 OK"),
                                               .other_cap = MMGR_CARCER_MAX)),
            misses[i]);
    }

    rearm(0);
    feed_and_handle(0, "GET /p.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: W/\"f-3e8-0\"\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_file_send_pump_connection_lost_midtransfer()
{
    mock_mnt_reset();
    static const embed_word N = 9000;
    static embed_u8 big[BIG_N];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('Z'), .bytes = (BIG_N));
    mock_mnt_add("/www/big.bin", big, BIG_N, 0u);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    // The body is larger than the send storage of the stack. Thus the first poll leaves the transfer open.
    feed_and_handle(0, "GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    FileServingV.holds_slot_args.slot = 0;
    FileServing.holds_slot(protocore_file_serving_span());
    TEST_ASSERT_TRUE(FileServingV.ok);
    const embed_word sent_before_loss = tcp_captured_len();

    conn_pool[0].pcb = EMBED_NULL;
    handle();
    FileServingV.holds_slot_args.slot = 0;
    FileServing.holds_slot(protocore_file_serving_span());
    TEST_ASSERT_FALSE(FileServingV.ok);
    // No octet of the body goes out after the loss.
    TEST_ASSERT_EQUAL_size_t(sent_before_loss, tcp_captured_len());

    mock_mnt_reset();
}

// The peer resets the connection while the body goes out. The end of the connection closes the file, and the entry can
// take the next request.
void test_a_reset_closes_the_file_of_the_transfer()
{
    static embed_u8 big[BIG_N];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = (embed_u8)'Z', .bytes = BIG_N);
    on_http("/big", HTTP_GET, h_big);
    mock_mnt_set(big, BIG_N);
    feed_and_handle(0, "GET /big HTTP/1.1\r\n\r\n");
    FileServingV.holds_slot_args.slot = 0;
    FileServing.holds_slot(protocore_file_serving_span());
    TEST_ASSERT_TRUE(FileServingV.ok);

    lowlevel_err_cb(&conn_pool[0], PROTOCORE_NET_ERR_ABRT);
    handle();
    FileServingV.holds_slot_args.slot = 0;
    FileServing.holds_slot(protocore_file_serving_span());
    TEST_ASSERT_FALSE(FileServingV.ok);
}

void stress_serve_file_50_requests()
{
    const char *body = "stress body";
    mock_mnt_set_text(body);
    on_http("/f", HTTP_GET, handle_html);

    for (int i = 0; i < 50; i++)
    {
        embed_u8 slot = (embed_u8)(i % MAX_CONNS);
        conn_pool[slot] = (TcpConn){0};
        conn_pool[slot].id = slot;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
                   .value = CONN_ACTIVE);
        conn_pool[slot].proto = PROTO_HTTP;
        conn_pool[slot].pcb = protocore_net_host_pcb();
        HttpConnV.slot = slot;
        HttpConn.reset(protocore_http_conn_span());
        tcp_capture_reset();
        handler_called = EMBED_FALSE;

        push_str(slot, "GET /f HTTP/1.1\r\n\r\n");
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        handle();

        TEST_ASSERT_TRUE_MESSAGE(handler_called, "handler not called");
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                               .other_cap = MMGR_CARCER_MAX)),
            "not 200");
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = (body),
                                               .other_cap = MMGR_CARCER_MAX)),
            "body missing");
    }
}

void stress_alternate_missing_and_found()
{
    on_http("/f", HTTP_GET, h_f);

    for (int i = 0; i < 40; i++)
    {
        embed_u8 slot = (embed_u8)(i % MAX_CONNS);
        conn_pool[slot] = (TcpConn){0};
        conn_pool[slot].id = slot;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
                   .value = CONN_ACTIVE);
        conn_pool[slot].proto = PROTO_HTTP;
        conn_pool[slot].pcb = protocore_net_host_pcb();
        HttpConnV.slot = slot;
        HttpConn.reset(protocore_http_conn_span());
        tcp_capture_reset();

        if (i % 2 == 0)
        {
            mock_mnt_set_text("content");
        }
        else
        {
            mock_mnt_clear();
        }

        push_str(slot, "GET /f HTTP/1.1\r\n\r\n");
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        handle();

        if (i % 2 == 0)
        {
            TEST_ASSERT_NOT_NULL_MESSAGE(
                ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                   .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200"),
                                                   .other_cap = MMGR_CARCER_MAX)),
                "expected 200");
        }
        else
        {
            TEST_ASSERT_NOT_NULL_MESSAGE(
                ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                   .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                   .other_cap = MMGR_CARCER_MAX)),
                "expected 404");
        }
    }
}

static void inject_header(embed_u8 slot, const char *key, const char *val)
{
    HttpReq *r = &http_pool[slot];
    TEST_ASSERT_TRUE(r->header_count < MAX_HEADERS);
    Header *h = &r->headers[r->header_count++];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(h->key), .cap = (embed_word)(EMBED_SIZEOF(h->key)),
                     .spec = (const mmgr_field[]){MMGR_STR, MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(key))}, .nvals = 1u));
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(h->val), .cap = (embed_word)(EMBED_SIZEOF(h->val)),
                     .spec = (const mmgr_field[]){MMGR_STR, MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(val))}, .nvals = 1u));
}

void test_inm_leading_ows_still_matches()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/p.html", "123456789012345", 1000);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    push_str(0, "GET /p.html HTTP/1.1\r\nHost: x\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    inject_header(0, "If-None-Match", " \t\"f-3e8-0\"");
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_inm_list_separators_reach_later_tag()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/p.html", "123456789012345", 1000);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /p.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: , \"a\" , \"f-3e8-0\"\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

// RFC 9110 sec 8.8.3: opaque-tag = DQUOTE *etagc DQUOTE, and a comma is an etagc.
void test_rfc9110_a_tag_with_a_comma_is_one_tag()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/p.html", "123456789012345", 1000);
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /p.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"a,b\", \"f-3e8-0\"\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_conditional_304_carries_cors_block()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/p.html", "123456789012345", 1000);
    set_cors("*");
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    feed_and_handle(0, "GET /p.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"f-3e8-0\"\r\n\r\n");
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin: *\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("ETag: \"f-3e8-0\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("123456789012345"), .other_cap = MMGR_CARCER_MAX)));

    set_cors("");
    mock_mnt_reset();
}

void test_serve_static_overlong_prefix_registers_nothing()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/index.html", "<i>root</i>", 0);

    char prefix[MAX_PATH_LEN + 8];
    prefix[0] = '/';
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (prefix + 1), .val = (embed_u8)('p'), .bytes = (EMBED_SIZEOF(prefix) - 2));
    prefix[EMBED_SIZEOF(prefix) - 1] = '\0';
    FileServingV.serve_static_args.url_prefix = prefix;
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    char req[MAX_PATH_LEN + 64];
    char path[MAX_PATH_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (path), .src = (prefix), .bytes = (MAX_PATH_LEN - 1));
    path[MAX_PATH_LEN - 1] = '\0';
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET ") - 1u), "GET "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\n\r\n") - 1u),
                                      " HTTP/1.1\r\nHost: x\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path))}, .nvals = 1u));
    feed_and_handle(0, req);
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("<i>root</i>"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_serve_static_param_mount_shorter_than_pattern()
{
    mock_mnt_reset();
    mock_mnt_add_text("/www/index.html", "<i>idx</i>", 0);
    FileServingV.serve_static_args.url_prefix = "/a/:b";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /a/x HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("<i>idx</i>"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_serve_static_trailing_slash_root_bare_prefix()
{
    mock_mnt_reset();
    mock_mnt_add_text("/root/index.html", "<i>bare</i>", 0);
    FileServingV.serve_static_args.url_prefix = "/s";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = "/root/";
    FileServing.serve_static(protocore_file_serving_span());
    feed_and_handle(0, "GET /s HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("<i>bare</i>"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

void test_serve_static_joined_path_overflow_is_404()
{
    mock_mnt_reset();
    static char longroot[201];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longroot), .val = (embed_u8)('r'), .bytes = (EMBED_SIZEOF(longroot) - 1));
    longroot[0] = '/';
    longroot[EMBED_SIZEOF(longroot) - 1] = '\0';
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = g_fs;
    FileServingV.serve_static_args.fs_root = longroot;
    FileServing.serve_static(protocore_file_serving_span());

    char req[128];
    char sub[60];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (sub), .val = (embed_u8)('s'), .bytes = (EMBED_SIZEOF(sub) - 1));
    sub[EMBED_SIZEOF(sub) - 1] = '\0';
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET /") - 1u), "GET /"},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\n\r\n") - 1u),
                                      " HTTP/1.1\r\nHost: x\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(sub))}, .nvals = 1u));
    feed_and_handle(0, req);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    mock_mnt_reset();
}

// ---------------------------------------------------------------------------
// The conditions, the forms and the end of an answer
// ---------------------------------------------------------------------------

// Sun, 06 Nov 1994 08:49:37 GMT, the example of RFC 9110 sec 5.6.7. In hexadecimal it is 2ebc98a1.
#define CHANGE_TIME 784111777u
#define CHANGE_DATE "Sun, 06 Nov 1994 08:49:37 GMT"

static embed_bool answer_has(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                      .other = text, .other_cap = MMGR_CARCER_MAX);
}

static embed_bool connection_is_active(void)
{
    return EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].state) == CONN_ACTIVE;
}

static embed_bool transfer_goes_on(void)
{
    FileServingV.holds_slot_args.slot = 0;
    FileServing.holds_slot(protocore_file_serving_span());
    return FileServingV.ok;
}

// Send @p request, which ends behind the name of a field, with the value @p value and the end of the head.
static void ask_with(const char *request, const char *value)
{
    rearm(0);
    push_str(0, request);
    push_str(0, value);
    feed_and_handle(0, "\r\n\r\n");
}

static void static_www(void)
{
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = EMBED_NULL;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
}

// RFC 9110 sec 13.1.5: a client that continues a download names the form of the file that it has. The rest of another
// form does not go with it. Thus only a strong match gives a 206.
void test_rfc9110_s13_1_5_a_range_is_for_the_file_of_its_if_range(void)
{
    static const struct
    {
        const char *value;
        const char *status;
    } ROWS[] = {
        {"\"a-2ebc98a1-0\"", "206 Partial Content"},
        {CHANGE_DATE, "206 Partial Content"},
        {"\"a-2ebc98a2-0\"", "200 OK"},
        {"W/\"a-2ebc98a1-0\"", "200 OK"},
        {"Sun, 06 Nov 1994 08:49:38 GMT", "200 OK"},
        {"", "200 OK"},
    };
    mock_mnt_add_text("/www/part.bin", "0123456789", CHANGE_TIME);
    mock_mnt_add_text("/www/undated.bin", "0123456789", 0u);
    static_www();
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        ask_with("GET /part.bin HTTP/1.1\r\nRange: bytes=4-6\r\nIf-Range: ", ROWS[row].value);
        TEST_ASSERT_TRUE_MESSAGE(answer_has(ROWS[row].status), ROWS[row].value);
    }
    ask_with("GET /part.bin HTTP/1.1\r\nRange: ", "bytes=4-6");
    TEST_ASSERT_TRUE(answer_has("Content-Range: bytes 4-6/10\r\n"));
    TEST_ASSERT_TRUE(answer_has("\r\n\r\n456"));

    // The tag of a file with no time does not change with the file. Thus no part of it goes out for an If-Range.
    ask_with("GET /undated.bin HTTP/1.1\r\nRange: bytes=4-6\r\nIf-Range: ", "\"a-0-0\"");
    TEST_ASSERT_TRUE(answer_has("200 OK"));

    // Sec 13.2.2: the If-None-Match comes before the Range
    ask_with("GET /part.bin HTTP/1.1\r\nRange: bytes=4-6\r\nIf-None-Match: ", "\"a-2ebc98a1-0\"");
    TEST_ASSERT_TRUE(answer_has("304 Not Modified"));
    TEST_ASSERT_FALSE(answer_has("Content-Range"));
    ask_with("GET /part.bin HTTP/1.1\r\nRange: ", "bytes=90-");
    TEST_ASSERT_TRUE(answer_has("416 Range Not Satisfiable"));
    TEST_ASSERT_TRUE(answer_has("Content-Range: bytes */10\r\n"));
}

// RFC 9110 sec 5.6.7: a recipient takes the three forms of a date. Sec 13.1.3: a text that is no date is no condition.
void test_rfc9110_s13_1_3_a_date_of_each_form_is_a_condition(void)
{
    static const struct
    {
        const char *value;
        const char *status;
    } ROWS[] = {
        {CHANGE_DATE, "304 Not Modified"},
        {"Sunday, 06-Nov-94 08:49:37 GMT", "304 Not Modified"},
        {"Sun Nov  6 08:49:37 1994", "304 Not Modified"},
        {"Mon, 07 Nov 1994 00:00:00 GMT", "304 Not Modified"},
        {"Sun, 06 Nov 1994 08:49:36 GMT", "200 OK"},
        {"Sat, 05 Nov 1994 23:59:59 GMT", "200 OK"},
        {"0", "200 OK"},
    };
    mock_mnt_add_text("/www/dated.txt", "text", CHANGE_TIME);
    mock_mnt_add_text("/www/undated.txt", "text", 0u);
    static_www();
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        ask_with("GET /dated.txt HTTP/1.1\r\nIf-Modified-Since: ", ROWS[row].value);
        TEST_ASSERT_TRUE_MESSAGE(answer_has(ROWS[row].status), ROWS[row].value);
        TEST_ASSERT_TRUE(answer_has("Last-Modified: " CHANGE_DATE "\r\n"));
    }
    ask_with("GET /undated.txt HTTP/1.1\r\nIf-Modified-Since: ", CHANGE_DATE);
    TEST_ASSERT_TRUE(answer_has("200 OK"));
    TEST_ASSERT_FALSE(answer_has("Last-Modified"));
}

// RFC 9110 sec 12.5.3: a weight of 0 refuses a coding, and a star stands for each coding with no name in the field. Sec
// 12.5.5: the Vary goes on each form, because a cache must not give one form to each client. Sec 8.8.3.3: each form has
// a tag of its own.
void test_rfc9110_s12_5_3_the_gzip_form_goes_to_a_client_that_takes_it(void)
{
    static const struct
    {
        const char *value;
        embed_bool gzip;
    } ROWS[] = {
        {"gzip", EMBED_TRUE},
        {"GZip", EMBED_TRUE},
        {"x-gzip", EMBED_TRUE},
        {"*", EMBED_TRUE},
        {"gzip;q=0.5", EMBED_TRUE},
        {"gzip;q=", EMBED_TRUE},
        {"deflate, gzip;q=1.0", EMBED_TRUE},
        {"gzip;q=0", EMBED_FALSE},
        {"gzip; Q=0.000 , br", EMBED_FALSE},
        {"*;q=0", EMBED_FALSE},
        {"gzip;q=0, *", EMBED_FALSE},
        {"gzipp", EMBED_FALSE},
        {"gzi", EMBED_FALSE},
        {"zstd", EMBED_FALSE},
        {"br, , ;q=1, ", EMBED_FALSE},
    };
    mock_mnt_add_text("/www/app.js", "the plain text", CHANGE_TIME);
    mock_mnt_add_text("/www/app.js.gz", "the gzip form!", CHANGE_TIME);
    static_www();
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        ask_with("GET /app.js HTTP/1.1\r\nAccept-Encoding: ", ROWS[row].value);
        TEST_ASSERT_EQUAL_MESSAGE(ROWS[row].gzip, answer_has("Content-Encoding: gzip\r\n"), ROWS[row].value);
        TEST_ASSERT_TRUE(answer_has(ROWS[row].gzip ? "the gzip form!" : "the plain text"));
        TEST_ASSERT_TRUE(answer_has(ROWS[row].gzip ? "ETag: \"e-2ebc98a1-0-gz\"\r\n" : "ETag: \"e-2ebc98a1-0\"\r\n"));
        TEST_ASSERT_TRUE(answer_has("Vary: Accept-Encoding\r\n"));
    }
    // A handler that names its file makes no choice
    on_http("/page", HTTP_GET, handle_html);
    mock_mnt_add_text("/index.html", "page", 0u);
    rearm(0);
    feed_and_handle(0, "GET /page HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(answer_has("Vary"));
}

static char g_long_type[RESP_HDR_BUF_SIZE + 1u];

static void handle_long_type(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = EMBED_NULL;
    FileServingV.serve_file_args.fs_path = "/index.html";
    FileServingV.serve_file_args.content_type = g_long_type;
    FileServing.serve_file(protocore_file_serving_span());
}

static void handle_long_redirect(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    redirect(slot_id, 302, g_long_type);
}

static void handle_no_content(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_empty(slot_id, 204);
}

static void handle_own_header(embed_u8 slot_id, HttpReq *req)
{
    proto_add_response_header(slot_id, "X-Frame-Options", "DENY");
    handle_html(slot_id, req);
}

// A head that does not fit gives a 500 and the end of the connection. The body does not go out with no head.
void test_a_head_that_does_not_fit_is_a_500(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_long_type, .val = (embed_u8)'t',
               .bytes = EMBED_SIZEOF(g_long_type) - 1u);
    mock_mnt_add_text("/index.html", "the body", 0u);
    on_http("/type", HTTP_GET, handle_long_type);
    on_http("/to", HTTP_GET, handle_long_redirect);
    static const char *const REQUESTS[2] = {"GET /type HTTP/1.1\r\n\r\n", "GET /to HTTP/1.1\r\n\r\n"};
    for (embed_word row = 0u; row < 2u; row++)
    {
        rearm(0);
        feed_and_handle(0, REQUESTS[row]);
        TEST_ASSERT_TRUE(answer_has("HTTP/1.1 500 Internal Server Error\r\n"));
        TEST_ASSERT_FALSE(answer_has("the body"));
        TEST_ASSERT_FALSE(connection_is_active());
        TEST_ASSERT_FALSE(transfer_goes_on());
    }
}

// A file answer has the headers that the handler added. RFC 9110 sec 8.6: a 204 has no Content-Length.
void test_the_head_of_a_file_and_of_a_204(void)
{
    mock_mnt_add_text("/index.html", "the body", 0u);
    on_http("/own", HTTP_GET, handle_own_header);
    on_http("/none", HTTP_GET, handle_no_content);
    feed_and_handle(0, "GET /own HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("X-Frame-Options: DENY\r\n"));
    TEST_ASSERT_TRUE(answer_has("the body"));
    rearm(0);
    feed_and_handle(0, "GET /none HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("204 No Content\r\n"));
    TEST_ASSERT_FALSE(answer_has("Content-Length"));
}

// RFC 9112 sec 6.3: a body that is shorter than its Content-Length has its end at the close of the connection.
void test_a_file_that_ends_early_closes_the_connection(void)
{
    mock_mnt_add_text("/www/cut.bin", "0123456789", 0u);
    static_www();
    mock_mnt_read_limit(0u);
    feed_and_handle(0, "GET /cut.bin HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("Content-Length: 10\r\n"));
    TEST_ASSERT_FALSE(answer_has("0123"));
    TEST_ASSERT_FALSE(transfer_goes_on());
    TEST_ASSERT_FALSE(connection_is_active());
}

static embed_bool no_stat(const char *path, protocore_mnt_stat *out)
{
    (void)path;
    (void)out;
    return EMBED_FALSE;
}

static embed_bool no_seek(int handle, embed_u64 off)
{
    (void)handle;
    (void)off;
    return EMBED_FALSE;
}

// The read of the store that mount_with mounts.
static int (*s_read)(int handle, void *buf, embed_word n) = mock_mnt_read;

// The peer resets connection 0 while the store works. Each later write on the connection then fails.
static embed_bool stat_and_reset(const char *path, protocore_mnt_stat *out)
{
    const embed_bool found = mock_mnt_stat(path, out);
    host_peer_reset(host_peer_conn_of(conn_pool[0].pcb));
    return found;
}

static int read_and_reset(int handle, void *buf, embed_word n)
{
    const int count = mock_mnt_read(handle, buf, n);
    host_peer_reset(host_peer_conn_of(conn_pool[0].pcb));
    return count;
}

// Mount the store of the fixture with another stat and another seek.
static void mount_with(embed_bool (*stat)(const char *, protocore_mnt_stat *), embed_bool (*seek)(int, embed_u64))
{
    static protocore_mnt_backend backend;
    backend = g_mock_mnt_backend;
    backend.read = s_read;
    backend.stat = stat;
    backend.seek = seek;
    MntV.args.backend = &backend;
    Mnt.mount(mnt_work);
}

// A store that does not know the size of a file serves no file. A store that cannot seek ignores a Range, and it cannot
// read again the octets that the stack did not take.
void test_a_store_with_no_stat_or_no_seek(void)
{
    static embed_u8 large[3000];
    mock_mnt_add_text("/www/part.bin", "0123456789", CHANGE_TIME);
    mock_mnt_add("/www/large.bin", large, EMBED_SIZEOF(large), 0u);
    static_www();
    mount_with(no_stat, mock_mnt_seek);
    feed_and_handle(0, "GET /part.bin HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("404 Not Found"));

    mount_with(mock_mnt_stat, no_seek);
    ask_with("GET /part.bin HTTP/1.1\r\nRange: ", "bytes=4-6");
    TEST_ASSERT_TRUE(answer_has("200 OK"));
    TEST_ASSERT_TRUE(answer_has("0123456789"));

    rearm(0);
    s_read = read_and_reset;
    mount_with(mock_mnt_stat, no_seek);
    feed_and_handle(0, "GET /large.bin HTTP/1.1\r\n\r\n");
    s_read = mock_mnt_read;
    TEST_ASSERT_FALSE(transfer_goes_on());
    TEST_ASSERT_FALSE(connection_is_active());
}

// The stack takes no octet of the head. The body does not go out without it, and the connection closes.
void test_a_head_that_the_stack_refuses_ends_the_connection(void)
{
    mock_mnt_add_text("/www/part.bin", "0123456789", 0u);
    static_www();
    rearm(0);
    mount_with(stat_and_reset, mock_mnt_seek);
    feed_and_handle(0, "GET /part.bin HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(answer_has("0123456789"));
    TEST_ASSERT_FALSE(transfer_goes_on());
    TEST_ASSERT_FALSE(connection_is_active());
    // A pump with no transfer sends nothing
    tcp_capture_reset();
    FileServingV.file_send_pump_args.slot_id = 0u;
    FileServing.file_send_pump(protocore_file_serving_span());
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
}

// The client did not read the last answer, and the send storage has no room for a head. The request stays, and its
// answer goes out when the client reads.
void test_a_request_stays_until_the_head_has_room(void)
{
    mock_mnt_add_text("/www/part.bin", "0123456789", 0u);
    static_www();
    rearm(0);
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, RESP_HDR_BUF_SIZE - 1u));
    feed_and_handle(0, "GET /part.bin HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_TRUE(connection_is_active());
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    host_peer_pump();
    handle();
    TEST_ASSERT_TRUE(answer_has("200 OK"));
    TEST_ASSERT_TRUE(answer_has("0123456789"));
}

// The path of a request and the texts of an answer need a cell of the pool. A full pool gives a 503.
void test_a_full_pool_serves_no_file(void)
{
    static void *cells[512];
    static const char *const REQUESTS[2] = {"GET /part.bin HTTP/1.1\r\n\r\n", "GET /page HTTP/1.1\r\n\r\n"};
    mock_mnt_add_text("/www/part.bin", "0123456789", 0u);
    mock_mnt_add_text("/index.html", "0123456789", 0u);
    on_http("/page", HTTP_GET, handle_html);
    static_www();
    for (embed_word row = 0u; row < 2u; row++)
    {
        embed_word taken = 0u;
        for (embed_word size = 16384u; size >= 16u; size /= 2u)
        {
            void *cell = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
            while (cell != EMBED_NULL && taken < EMBED_SIZEOF(cells) / EMBED_SIZEOF(cells[0]) - 1u)
            {
                cells[taken] = cell;
                taken++;
                cell = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
            }
            if (cell != EMBED_NULL)
            {
                protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
            }
        }
        rearm(0);
        feed_and_handle(0, REQUESTS[row]);
        const embed_bool refused = answer_has("503 Service Unavailable");
        while (taken > 0u)
        {
            taken--;
            protocore_plain_guard()->buf_release(cells[taken], protocore_plain_owner());
        }
        TEST_ASSERT_TRUE_MESSAGE(refused, REQUESTS[row]);
    }
}

// A second store with one file. The handle of its open file is 5.
static const char SECOND_TEXT[] = "from the second store";
static embed_word s_second_at;
static unsigned s_second_closed;

static embed_bool second_stat(const char *path, protocore_mnt_stat *out)
{
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = path, .other = "/www/one.txt",
                    .cap = EMBED_SIZEOF("/www/one.txt"), .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    *out = (protocore_mnt_stat){.size = EMBED_SIZEOF(SECOND_TEXT) - 1u, .mtime = 5u};
    return EMBED_TRUE;
}
static embed_bool second_exists(const char *path)
{
    protocore_mnt_stat st;
    return second_stat(path, &st);
}
static int second_open(const char *path, int mode)
{
    s_second_at = 0u;
    return (mode == PROTOCORE_MNT_READ && second_exists(path)) ? 5 : -1;
}
static int second_read(int handle, void *buf, embed_word n)
{
    TEST_ASSERT_EQUAL_INT(5, handle);
    const embed_word left = EMBED_SIZEOF(SECOND_TEXT) - 1u - s_second_at;
    const embed_word part = left < n ? left : n;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = SECOND_TEXT + s_second_at, .bytes = part);
    s_second_at += part;
    // Explicit cast keeps a count under the size of the text
    return (int)part;
}
static embed_bool second_close(int handle)
{
    TEST_ASSERT_EQUAL_INT(5, handle);
    s_second_closed++;
    return EMBED_TRUE;
}

// A mount and a serve_file() name their store. The file comes from that store, and not from the mounted one.
static void test_a_file_comes_from_the_store_of_its_mount(void)
{
    static protocore_mnt_backend second;
    second = *mock_mnt();
    second.stat = second_stat;
    second.exists = second_exists;
    second.open = second_open;
    second.read = second_read;
    second.close = second_close;
    mock_mnt_add_text("/www/one.txt", "from the mounted store", 0);
    s_second_closed = 0u;
    FileServingV.serve_static_args.url_prefix = "/second";
    FileServingV.serve_static_args.file_sys = &second;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    FileServingV.serve_static_args.url_prefix = "/mounted";
    FileServingV.serve_static_args.file_sys = mock_mnt();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    feed_and_handle(0, "GET /second/one.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = SECOND_TEXT, .other_cap = EMBED_SIZEOF(SECOND_TEXT), .ci = EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT(1u, s_second_closed);
    rearm(0);
    feed_and_handle(0, "GET /mounted/one.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "from the mounted store", .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE));
    rearm(0);
    feed_and_handle(0, "GET /second/two.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "404", .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE));
}

int main()
{
    UNITY_BEGIN();

    RUN_TEST(test_a_request_stays_until_the_head_has_room);
    RUN_TEST(test_missing_file_returns_404);
    RUN_TEST(test_existing_file_returns_200);
    RUN_TEST(test_response_includes_content_type_html);
    RUN_TEST(test_response_includes_content_type_js);
    RUN_TEST(test_content_length_matches_file_size);
    RUN_TEST(test_file_body_is_sent);
    RUN_TEST(test_empty_file_returns_200_with_zero_length);
    RUN_TEST(test_large_file_body_fully_sent);
    RUN_TEST(test_serve_file_does_not_affect_other_routes);
    RUN_TEST(test_multiple_content_types);
    RUN_TEST(test_serve_static_root_join_variants);
    RUN_TEST(test_serve_static_empty_prefix_mount);
    RUN_TEST(test_serve_static_directory_and_overlong_path);
    RUN_TEST(test_serve_static_reads_the_escapes_of_a_path);
    RUN_TEST(test_serve_static_gzip_negotiation_misses);
    RUN_TEST(test_serve_static_head_and_cors_headers);
    RUN_TEST(test_serve_static_inm_non_matching_forms);
    RUN_TEST(test_file_send_pump_connection_lost_midtransfer);
    RUN_TEST(test_a_reset_closes_the_file_of_the_transfer);

    RUN_TEST(test_inm_leading_ows_still_matches);
    RUN_TEST(test_inm_list_separators_reach_later_tag);
    RUN_TEST(test_rfc9110_a_tag_with_a_comma_is_one_tag);
    RUN_TEST(test_conditional_304_carries_cors_block);
    RUN_TEST(test_serve_static_overlong_prefix_registers_nothing);
    RUN_TEST(test_serve_static_param_mount_shorter_than_pattern);
    RUN_TEST(test_serve_static_trailing_slash_root_bare_prefix);
    RUN_TEST(test_serve_static_joined_path_overflow_is_404);

    RUN_TEST(stress_serve_file_50_requests);
    RUN_TEST(stress_alternate_missing_and_found);
    RUN_TEST(test_rfc9110_s13_1_5_a_range_is_for_the_file_of_its_if_range);
    RUN_TEST(test_rfc9110_s13_1_3_a_date_of_each_form_is_a_condition);
    RUN_TEST(test_rfc9110_s12_5_3_the_gzip_form_goes_to_a_client_that_takes_it);
    RUN_TEST(test_a_head_that_does_not_fit_is_a_500);
    RUN_TEST(test_the_head_of_a_file_and_of_a_204);
    RUN_TEST(test_a_file_that_ends_early_closes_the_connection);
    RUN_TEST(test_a_store_with_no_stat_or_no_seek);
    RUN_TEST(test_a_head_that_the_stack_refuses_ends_the_connection);
    RUN_TEST(test_a_full_pool_serves_no_file);
    RUN_TEST(test_a_file_comes_from_the_store_of_its_mount);

    return UNITY_END();
}
