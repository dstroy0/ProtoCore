// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "flash_mock.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "rx_feed.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/storage/mnt/mnt.h"
#include "shared/octets/octets.h"
#include <unity.h>

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

// The SSE pool, reached through its namespace: set the members a call takes, invoke it, read the
// outcome off the same handle.
static SseConn *sse_alloc(embed_u8 slot, const char *path)
{
    SseV.slot = slot;
    SseV.route.path = path;
    Sse.alloc(protocore_sse_span());
    return SseV.conn;
}

static SseConn *sse_find(embed_u8 slot)
{
    SseV.slot = slot;
    Sse.find(protocore_sse_span());
    return SseV.conn;
}

static void sse_free(embed_u8 slot)
{
    SseV.slot = slot;
    Sse.free(protocore_sse_span());
}

static int sse_format(char *buf, embed_word cap, const char *data, const char *event, const char *event_id)
{
    SseV.out.buf = buf;
    SseV.out.cap = cap;
    SseV.event_args.data = data;
    SseV.event_args.event = event;
    SseV.event_args.event_id = event_id;
    Sse.format(protocore_sse_span());
    return SseV.n;
}

static embed_bool sse_write(SseConn *stream, const char *data, const char *event, const char *event_id)
{
    SseV.stream = stream;
    SseV.event_args.data = data;
    SseV.event_args.event = event;
    SseV.event_args.event_id = event_id;
    Sse.write(protocore_sse_span());
    return SseV.ok;
}

static embed_bool handler_called;
static embed_u8 handler_slot;

static void record_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_called = EMBED_TRUE;
    handler_slot = slot_id;
}

static void arm_slot(embed_u8 slot, const char *raw)
{
    conn_pool[slot] = (TcpConn){0};
    conn_pool[slot].id = slot;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
               .value = CONN_ACTIVE);
    conn_pool[slot].proto = PROTO_HTTP;
    conn_pool[slot].pcb = EMBED_NULL;

    TcpConn *s = &conn_pool[slot];
    for (embed_word i = 0; raw[i]; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)raw[i]));
    }
    HttpConnV.slot = slot;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
}

#define MARK_MAX 8
static int g_mark[MARK_MAX];

#define MARK_HANDLER(n)                                                                                                \
    static void mark##n(embed_u8 id, HttpReq *req)                                                                     \
    {                                                                                                                  \
        (void)id;                                                                                                      \
        (void)req;                                                                                                     \
        g_mark[n]++;                                                                                                   \
    }
MARK_HANDLER(0)
MARK_HANDLER(1)
MARK_HANDLER(2)
MARK_HANDLER(3)
MARK_HANDLER(4)
MARK_HANDLER(5)
MARK_HANDLER(6)
MARK_HANDLER(7)

static void fail_handler(embed_u8 id, HttpReq *req)
{
    (void)id;
    (void)req;
    TEST_FAIL_MESSAGE("handler must not be called for Transfer-Encoding request");
}

static void reset_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    g_mark[0]++;
    HttpConnV.slot = slot_id;
    HttpConn.reset(protocore_http_conn_span());
}

static char g_body_seen[32];
static void body_handler(embed_u8 id, HttpReq *req)
{
    (void)id;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_body_seen), .src = ((const char *)req->body),
               .cap = (EMBED_SIZEOF(g_body_seen)));
}

static char g_query_seen[48];
static void query_handler(embed_u8 id, HttpReq *req)
{
    (void)id;
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), req, "id");
    const char *v = http_parser_text;
    if (v)
    {
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_query_seen), .src = (v),
                   .cap = (EMBED_SIZEOF(g_query_seen)));
    }
}

static char g_header_seen[48];
static void header_handler(embed_u8 id, HttpReq *req)
{
    (void)id;
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "X-Token");
    const char *v = http_parser_text;
    if (v)
    {
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_header_seen), .src = (v),
                   .cap = (EMBED_SIZEOF(g_header_seen)));
    }
}

static void hello_handler(embed_u8 id, HttpReq *req)
{
    (void)req;
    send_text(id, 200, "text/plain", "hello");
}

static void stats_handler(embed_u8 id, HttpReq *req)
{
    (void)req;
    stats(id);
}

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_mark), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_mark)));
    set_millis(0);
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
    handler_called = EMBED_FALSE;
    handler_slot = 255;
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());
    protocore_server_reset();
}

void tearDown(void)
{
}

void test_fn_on_registers_and_dispatches(void)
{
    on_http("/ping", HTTP_GET, record_handler);
    arm_slot(0, "GET /ping HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_fn_on_path_copied_null_terminated(void)
{

    char path[MAX_PATH_LEN + 4];
    path[0] = '/';
    for (int i = 1; i < MAX_PATH_LEN - 1; i++)
    {
        path[i] = 'a';
    }
    path[MAX_PATH_LEN - 1] = '\0';
    on_http(path, HTTP_GET, record_handler);
    arm_slot(0, "GET /a HTTP/1.1\r\n\r\n");
    handle();
    TEST_PASS();
}

void test_fn_on_table_full_extra_routes_dropped(void)
{

    for (int i = 0; i < MAX_ROUTES + 5; i++)
    {
        on_http("/x", HTTP_GET, record_handler);
    }
    arm_slot(0, "GET /x HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_fn_on_same_path_different_methods_are_distinct(void)
{
    on_http("/r", HTTP_GET, mark0);
    on_http("/r", HTTP_POST, mark1);

    arm_slot(0, "GET /r HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_mark[0]);
    TEST_ASSERT_EQUAL_INT(0, g_mark[1]);

    arm_slot(0, "POST /r HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_mark[1]);
}

void test_fn_on_not_found_called_when_no_match(void)
{
    on_not_found(record_handler);
    arm_slot(0, "GET /nowhere HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_fn_on_not_found_not_called_when_match_exists(void)
{
    on_http("/here", HTTP_GET, record_handler);
    on_not_found(mark0);
    arm_slot(0, "GET /here HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_EQUAL_INT(0, g_mark[0]);
}

void test_fn_set_cors_options_preflight_clears_slot(void)
{
    set_cors("*");
    arm_slot(0, "OPTIONS /x HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_fn_set_cors_empty_string_disables(void)
{
    set_cors("*");
    set_cors("");
    on_http("/x", HTTP_OPTIONS, record_handler);
    arm_slot(0, "OPTIONS /x HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_wrong_method_does_not_match(void)
{
    on_http("/r", HTTP_POST, record_handler);
    arm_slot(0, "GET /r HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_FALSE(handler_called);
}

void test_wrong_path_does_not_match(void)
{
    on_http("/right", HTTP_GET, record_handler);
    arm_slot(0, "GET /wrong HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_FALSE(handler_called);
}

void test_all_http_methods_dispatched(void)
{
    on_http("/get", HTTP_GET, mark0);
    on_http("/post", HTTP_POST, mark1);
    on_http("/put", HTTP_PUT, mark2);
    on_http("/delete", HTTP_DELETE, mark3);
    on_http("/patch", HTTP_PATCH, mark4);
    on_http("/head", HTTP_HEAD, mark5);
    on_http("/options", HTTP_OPTIONS, mark6);

    arm_slot(0, "GET /get HTTP/1.1\r\n\r\n");
    handle();
    arm_slot(0, "POST /post HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    handle();
    arm_slot(0, "PUT /put HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    handle();
    arm_slot(0, "DELETE /delete HTTP/1.1\r\n\r\n");
    handle();
    arm_slot(0, "PATCH /patch HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    handle();
    arm_slot(0, "HEAD /head HTTP/1.1\r\n\r\n");
    handle();
    arm_slot(0, "OPTIONS /options HTTP/1.1\r\n\r\n");
    handle();

    for (int i = 0; i < 7; i++)
    {
        TEST_ASSERT_EQUAL_MESSAGE(1, g_mark[i], "method not dispatched");
    }
}

void test_root_path_matches_exactly(void)
{
    on_http("/", HTTP_GET, record_handler);
    arm_slot(0, "GET / HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_root_path_does_not_match_subpath(void)
{
    on_http("/", HTTP_GET, record_handler);
    arm_slot(0, "GET /other HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_FALSE(handler_called);
}

void test_wildcard_matches_any_suffix(void)
{
    on_http("/api/*", HTTP_GET, record_handler);
    arm_slot(0, "GET /api/users/42 HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_wildcard_does_not_match_unrelated_prefix(void)
{
    on_http("/api/*", HTTP_GET, record_handler);
    arm_slot(0, "GET /other/path HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_FALSE(handler_called);
}

void test_exact_route_wins_when_registered_first(void)
{
    on_http("/api/status", HTTP_GET, mark0);
    on_http("/api/*", HTTP_GET, record_handler);
    arm_slot(0, "GET /api/status HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_mark[0]);
    TEST_ASSERT_FALSE(handler_called);
}

void test_slot_not_stuck_in_complete_after_handle(void)
{
    on_http("/free", HTTP_GET, record_handler);
    arm_slot(0, "GET /free HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_parse_error_slot_auto_reset(void)
{
    push_str(0, "BAD(METHOD /path HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
    handle();
    TEST_ASSERT_NOT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_handler_reads_body(void)
{
    g_body_seen[0] = '\0';
    on_http("/body", HTTP_POST, body_handler);
    arm_slot(0, "POST /body HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
    handle();
    TEST_ASSERT_EQUAL_STRING("hello", g_body_seen);
}

void test_handler_reads_query_param(void)
{
    g_query_seen[0] = '\0';
    on_http("/q", HTTP_GET, query_handler);
    arm_slot(0, "GET /q?id=42 HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_STRING("42", g_query_seen);
}

void test_handler_reads_header(void)
{
    g_header_seen[0] = '\0';
    on_http("/h", HTTP_GET, header_handler);
    arm_slot(0, "GET /h HTTP/1.1\r\nX-Token: secret\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_STRING("secret", g_header_seen);
}

void test_wildcard_before_exact_wildcard_wins(void)
{
    on_http("/api/*", HTTP_GET, mark0);
    on_http("/api/status", HTTP_GET, mark1);
    arm_slot(0, "GET /api/status HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_mark[0]);
    TEST_ASSERT_EQUAL_INT(0, g_mark[1]);
}

void stress_last_route_dispatched_in_full_table(void)
{
    for (int i = 0; i < MAX_ROUTES - 1; i++)
    {
        char path[16];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(path), .cap = (embed_word)(EMBED_SIZEOF(path)),
            .spec =
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/r") - 1u), "/r"}, MMGR_I64, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        on_http(path, HTTP_GET, mark7);
    }
    on_http("/last", HTTP_GET, mark0);

    arm_slot(0, "GET /last HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL(1, g_mark[0]);
}

void stress_sequential_requests_no_state_leak(void)
{
    on_http("/seq", HTTP_GET, mark0);

    for (int i = 0; i < 50; i++)
    {
        arm_slot(0, "GET /seq HTTP/1.1\r\n\r\n");
        handle();
    }
    TEST_ASSERT_EQUAL(50, g_mark[0]);
}

void stress_all_slots_dispatched_simultaneously(void)
{
    on_http("/s0", HTTP_GET, mark0);
    on_http("/s1", HTTP_GET, mark1);
    on_http("/s2", HTTP_GET, mark2);
    on_http("/s3", HTTP_GET, mark3);

    arm_slot(0, "GET /s0 HTTP/1.1\r\n\r\n");
    arm_slot(1, "GET /s1 HTTP/1.1\r\n\r\n");
    arm_slot(2, "GET /s2 HTTP/1.1\r\n\r\n");
    arm_slot(3, "GET /s3 HTTP/1.1\r\n\r\n");

    handle();

    for (int i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL_MESSAGE(1, g_mark[i], "slot not dispatched");
    }
}

void stress_wildcard_matches_many_paths(void)
{
    on_http("/api/*", HTTP_GET, mark0);

    const char *paths[] = {
        "GET /api/users HTTP/1.1\r\n\r\n",
        "GET /api/devices HTTP/1.1\r\n\r\n",
        "GET /api/status/health HTTP/1.1\r\n\r\n",
        "GET /api/ HTTP/1.1\r\n\r\n",
        "GET /api/a HTTP/1.1\r\n\r\n",
        "GET /api/b/c/d HTTP/1.1\r\n\r\n",
        "GET /api/1 HTTP/1.1\r\n\r\n",
        "GET /api/2 HTTP/1.1\r\n\r\n",
        "GET /api/3 HTTP/1.1\r\n\r\n",
        "GET /api/long/nested/path HTTP/1.1\r\n\r\n",
    };
    for (int i = 0; i < 10; i++)
    {
        arm_slot(0, paths[i]);
        handle();
    }
    TEST_ASSERT_EQUAL(10, g_mark[0]);
}

void stress_handle_with_no_complete_slots_is_nop(void)
{
    on_http("/x", HTTP_GET, record_handler);

    for (int i = 0; i < 20; i++)
    {
        handle();
    }
    TEST_ASSERT_FALSE(handler_called);
}

void race_slot_complete_between_handle_calls(void)
{
    on_http("/late", HTTP_GET, mark0);

    handle();
    TEST_ASSERT_EQUAL_INT(0, g_mark[0]);

    arm_slot(0, "GET /late HTTP/1.1\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_mark[0]);
}

void race_conn_freed_after_parse_complete(void)
{
    on_http("/r", HTTP_GET, record_handler);

    arm_slot(0, "GET /r HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    conn_pool[0].pcb = EMBED_NULL;

    handle();
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void race_double_handle_no_double_dispatch(void)
{
    on_http("/dd", HTTP_GET, mark0);

    arm_slot(0, "GET /dd HTTP/1.1\r\n\r\n");
    handle();
    handle();

    TEST_ASSERT_EQUAL(1, g_mark[0]);
}

void race_error_and_valid_slot_in_same_handle(void)
{
    on_http("/ok", HTTP_GET, mark0);

    push_str(0, "BAD(METHOD /path HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);

    arm_slot(1, "GET /ok HTTP/1.1\r\n\r\n");

    handle();

    TEST_ASSERT_NOT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_INT(1, g_mark[0]);
}

void race_callback_manually_resets_slot(void)
{
    on_http("/mr", HTTP_GET, reset_handler);

    arm_slot(0, "GET /mr HTTP/1.1\r\n\r\n");
    handle();

    TEST_ASSERT_EQUAL_INT(1, g_mark[0]);
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
}

void test_uri_too_long_auto_resets_slot(void)
{

    char req[MAX_PATH_LEN + 64];
    int idx = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (req + idx), .src = ("GET /"), .bytes = (5));
    idx += 5;
    for (int i = 0; i < MAX_PATH_LEN; i++)
    {
        req[idx++] = 'a';
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (req + idx), .src = (" HTTP/1.1\r\n\r\n"), .bytes = (13));
    idx += 13;
    req[idx] = '\0';

    push_str(0, req);
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_URI_TOO_LONG, http_pool[0].parse_state);

    handle();
    TEST_ASSERT_NOT_EQUAL(PARSE_URI_TOO_LONG, http_pool[0].parse_state);
}

// RFC 9112 sec 2.2: for octets that do not match the grammar, "the server SHOULD respond with a 400 (Bad Request)
// response and close the connection." RFC 9112 sec 3.2: "Recipients of an invalid request-line SHOULD respond with
// either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect".
//
// RFC 9112 sec 2.2: "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR
// with SP before processing the element".
//
// RFC 9112 sec 2.2: "A recipient that receives whitespace between the start-line and the first header field MUST either
// reject the message as invalid or consume each whitespace-preceded line".
//
// RFC 9112 sec 3.2: "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect".
//
// RFC 9112 sec 5.1: "A server MUST reject, with a response status code of 400 (Bad Request), any received request
// message that contains whitespace between a header field name and colon."
//
// RFC 9112 sec 5.2: "A server that receives an obs-fold in a request message that is not within a "message/http"
// container MUST either reject the message by sending a 400 (Bad Request)".
//
// RFC 9112 sec 6.3: "If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad
// Request) status code and then close the connection." RFC 9112 sec 6.3: "If a message is received without
// Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the
// recipient MUST treat it as an unrecoverable error".
//
// RFC 9112 sec 6.1, on a request with both frames: "the server MUST close the connection after responding to such a
// request to avoid the potential attacks."
//
// RFC 9112 sec 9.6: "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the "close"
// connection option when it intends to close a connection."
void test_rfc9112_a_request_with_an_error_gets_400_and_a_close(void)
{
    static const char *const BAD[] = {
        "GET /data  HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET data HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost: x\r\nA: b\rc\r\n\r\n",
        "GET /data HTTP/1.1\r\n Host: x\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost : x\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost: x\r\nA: b\r\n c\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost: x y\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost: x\r\nContent-Length: 1x\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET /data HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n",
    };
    on_http("/data", HTTP_GET, fail_handler);
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        tcp_capture_reset();
        arm_slot(0, BAD[i]);
        conn_pool[0].pcb = protocore_net_host_pcb();
        handle();
        TEST_ASSERT_TRUE_MESSAGE(EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = tcp_captured(),
                                            .other = "HTTP/1.1 400 Bad Request\r\n", .cap = MMGR_CARCER_MAX,
                                            .ci = EMBED_FALSE),
                                 BAD[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                                .cap = PROTOCORE_NET_HOST_TXCAP, .other = "Connection: close\r\n",
                                                .other_cap = MMGR_CARCER_MAX),
                                     BAD[i]);
        tcp_capture_disable();
    }
}

static int g_no_body_code;
static embed_word one_part(embed_u8 *buf, embed_word cap, void *ctx)
{
    embed_bool *const sent = (embed_bool *)ctx;
    if (*sent || cap == 0u)
    {
        return 0u;
    }
    *sent = EMBED_TRUE;
    buf[0] = (embed_u8)'x';
    return 1u;
}
static embed_bool g_part_sent;
static const char *no_value(const char *name)
{
    (void)name;
    return "x";
}
static void text_with_a_status(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_text(slot, g_no_body_code, "text/plain", "body");
}
static void template_with_a_status(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_template(slot, g_no_body_code, "text/plain", "body {{a}}", no_value);
}
static void chunks_with_a_status(embed_u8 slot, HttpReq *req)
{
    (void)req;
    g_part_sent = EMBED_FALSE;
    send_chunked(slot, g_no_body_code, "text/plain", one_part, &g_part_sent);
}

static embed_bool answer_has(const char *text)
{
    return (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                   .other = text, .other_cap = MMGR_CARCER_MAX) != EMBED_NULL);
}

// RFC 9112 sec 6.1: "A server MUST NOT send a Transfer-Encoding header field in any response with a status code of 1xx
// (Informational) or 204 (No Content)." RFC 9110 sec 8.6, 15.3.6 and 15.4.5: a 204 has no Content-Length, a 304 has no
// content, and a 205 has a length of zero. The answer then ends at its empty line.
void test_rfc9112_6_1_a_status_with_no_content_has_no_body(void)
{
    static const int CODES[] = {204, 304, 205};
    static const char *const PATHS[] = {"GET /t1 HTTP/1.1\r\nHost: x\r\n\r\n", "GET /t2 HTTP/1.1\r\nHost: x\r\n\r\n",
                                        "GET /t3 HTTP/1.1\r\nHost: x\r\n\r\n"};
    on_http("/t1", HTTP_GET, text_with_a_status);
    on_http("/t2", HTTP_GET, template_with_a_status);
    on_http("/t3", HTTP_GET, chunks_with_a_status);
    for (int i = 0; i < 9; i++)
    {
        g_no_body_code = CODES[i / 3];
        tcp_capture_reset();
        arm_slot(0, PATHS[i % 3]);
        conn_pool[0].pcb = protocore_net_host_pcb();
        handle();
        handle();
        TEST_ASSERT_FALSE(answer_has("Transfer-Encoding"));
        TEST_ASSERT_EQUAL(g_no_body_code == 205, answer_has("Content-Length: 0\r\n"));
        const embed_word len = tcp_captured_len();
        TEST_ASSERT_GREATER_THAN(4, len);
        TEST_ASSERT_EQUAL_MEMORY("\r\n\r\n", tcp_captured() + len - 4u, 4u);
        TEST_ASSERT_FALSE(answer_has("body"));
        tcp_capture_disable();
    }
}

// RFC 9112 sec 6.1: "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request
// indicates HTTP/1.1 (or later minor revisions)." The end of the connection then ends the body. RFC 9110 sec 6.2: the
// status line has the version of the server.
void test_rfc9112_6_1_an_http10_client_gets_no_chunks(void)
{
    g_no_body_code = 200;
    on_http("/t3", HTTP_GET, chunks_with_a_status);
    tcp_capture_reset();
    arm_slot(0, "GET /t3 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    handle();
    handle();
    TEST_ASSERT_TRUE(answer_has("HTTP/1.1 200 OK\r\n"));
    TEST_ASSERT_TRUE(answer_has("Connection: close\r\n"));
    TEST_ASSERT_TRUE(answer_has("\r\n\r\nx"));
    TEST_ASSERT_FALSE(answer_has("Transfer-Encoding"));
    TEST_ASSERT_FALSE(answer_has("Content-Length"));
    tcp_capture_disable();
}

void test_redirect_emits_location_and_status(void)
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    redirect(0, 301, "/index.html");
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 301 Moved Permanently"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Location: /index.html\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 0\r\n"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_redirect_invalid_code_defaults_to_302(void)
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    redirect(0, 200, "/elsewhere");
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 302 Found"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_mime_type_detection(void)
{
    TEST_ASSERT_EQUAL_STRING("text/html", mime_type("/index.html"));
    TEST_ASSERT_EQUAL_STRING("text/css", mime_type("/css/site.css"));
    TEST_ASSERT_EQUAL_STRING("application/javascript", mime_type("/app.JS"));
    TEST_ASSERT_EQUAL_STRING("application/json", mime_type("/api/data.json"));
    TEST_ASSERT_EQUAL_STRING("image/svg+xml", mime_type("logo.svg"));
    TEST_ASSERT_EQUAL_STRING("image/png", mime_type("a.b.c.png"));

    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/file.unknownext"));
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/noext"));
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/dir.with.dot/file"));
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type(EMBED_NULL));
}

void test_serve_static_file_and_mime(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char css[] = "body{color:red}";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/style.css", css));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET /style.css HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Type: text/css"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("body{color:red}"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_cache_control(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char css[] = "body{color:red}";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/style.css", css));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    set_cache_control("max-age=3600");
    arm_slot(0, "GET /style.css HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Cache-Control: max-age=3600"), .other_cap = MMGR_CARCER_MAX)));

    set_cache_control("");
    arm_slot(0, "GET /style.css HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Cache-Control:"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_index_fallback(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char html[] = "<h1>home</h1>";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/index.html", html));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Type: text/html"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<h1>home</h1>"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_gzip_when_accepted(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char gzbody[] = "\x1f\x8b"
                                 "FAKEGZIP";
    TEST_ASSERT_TRUE(flash_mock_write_file("/www/app.js.gz", gzbody, EMBED_SIZEOF(gzbody) - 1));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET /app.js HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, deflate\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Type: application/javascript"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Encoding: gzip"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_wildcard_and_route_full(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char js[] = "x=1;";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/app.js", js));
    FileServingV.serve_static_args.url_prefix = "/assets*";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET /assets/app.js HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));

    for (int i = 0; i < MAX_ROUTES + 3; i++)
    {
        FileServingV.serve_static_args.url_prefix = "/s";
        FileServingV.serve_static_args.file_sys = flash_mock();
        FileServingV.serve_static_args.fs_root = "/www";
        FileServing.serve_static(protocore_file_serving_span());
    }
}

static void hdr_guard_handler(embed_u8 id, HttpReq *req)
{
    (void)req;
    static char big[512];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('a'), .bytes = (EMBED_SIZEOF(big) - 1));
    big[EMBED_SIZEOF(big) - 1] = '\0';
    set_cookie(id, "toobig", big, EMBED_NULL);
    proto_add_response_header(id, "X-Ok", "1");
    send_text(id, 200, "text/plain", "ok");
}

void test_response_header_cookie_guards(void)
{
    proto_add_response_header(MAX_CONNS, "X", "y");
    proto_add_response_header(0, EMBED_NULL, "y");
    set_cookie(MAX_CONNS, "s", "1", EMBED_NULL);
    set_cookie(0, EMBED_NULL, "1", EMBED_NULL);
    clear_response_headers(MAX_CONNS);

    on_http("/hdrtest", HTTP_GET, hdr_guard_handler);
    arm_slot(0, "GET /hdrtest HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("X-Ok: 1"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("toobig"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_no_gzip_when_not_accepted(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char js[] = "console.log(1)";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/app.js", js));
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/app.js.gz", "GZIPPED"));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET /app.js HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Encoding: gzip"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("console.log(1)"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_traversal_not_leaked(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text("/secret", "topsecret"));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET /../secret HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("topsecret"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_missing_is_404(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/exists.txt", "hi"));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "GET /nope.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("404"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_etag_conditional_get(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text_at("/www/page.html", "<html>hi</html>", 1000));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out1 = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out1), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    const char *etp =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out1), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("ETag: "), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(etp);
    char etag[40];
    etp += 6;
    embed_word i = 0;
    while (etp[i] && etp[i] != '\r' && i < EMBED_SIZEOF(etag) - 1)
    {
        etag[i] = etp[i];
        i++;
    }
    etag[i] = '\0';

    char req[160];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
                     .spec =
                         (const mmgr_field[]){
                             {MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: ") - 1u),
                              "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: "},
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                             MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(etag))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out2 = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out2), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out2), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = (etag), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out2), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_inm_star_list_weak(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text_at("/www/page.html", "<html>hi</html>", 1000));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out1 = tcp_captured();
    tcp_capture_disable();
    const char *etp =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out1), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("ETag: "), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(etp);
    char etag[40];
    etp += 6;
    embed_word i = 0;
    while (etp[i] && etp[i] != '\r' && i < EMBED_SIZEOF(etag) - 1)
    {
        etag[i] = etp[i];
        i++;
    }
    etag[i] = '\0';

    char req[200];

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();

    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
                     .spec =
                         (const mmgr_field[]){
                             {MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: W/") - 1u),
                              "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: W/"},
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                             MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(etag))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();

    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"nope\", ") - 1u),
                 "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"nope\", "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(etag))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"a\", \"b\"\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"nope\", \r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_serve_static_last_modified_conditional_get(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text_at("/www/page.html", "<html>hi</html>", 1000));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    const char *LM = "Thu, 01 Jan 1970 00:16:40 GMT";
    char req[200];
    const char *o;

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Last-Modified: Thu, 01 Jan 1970 00:16:40 GMT\r\n"), .other_cap = MMGR_CARCER_MAX)));

    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: ") - 1u),
                 "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(LM))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Thu, 01 Jan 1970 00:16:39 GMT\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Fri, 02 Jan 1970 00:00:00 GMT\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));

    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: "
                                          "\"deadbeef\"\r\nIf-Modified-Since: ") -
                             1u),
                 "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"deadbeef\"\r\nIf-Modified-Since: "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(LM))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_ims_field_comparisons(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text_at("/www/page.html", "<html>hi</html>", 1000));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    const char *ims[] = {
        "Fri, 01 Jan 1971 00:16:40 GMT",
        "Sun, 01 Feb 1970 00:16:40 GMT",
        "Thu, 01 Jan 1970 01:16:40 GMT",
        "Thu, 01 Jan 1970 00:17:40 GMT",
    };
    char req[200];
    for (embed_word i = 0; i < EMBED_SIZEOF(ims) / EMBED_SIZEOF(ims[0]); i++)
    {
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
            .spec =
                (const mmgr_field[]){
                    {MMGR_FK_LIT, 0u,
                     (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: ") - 1u),
                     "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: "},
                    MMGR_STR,
                    {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                    MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(ims[i]))}, .nvals = 1u));
        arm_slot(0, req);
        conn_pool[0].pcb = protocore_net_host_pcb();
        tcp_capture_reset();
        handle();
        const char *o = tcp_captured();
        tcp_capture_disable();
        TEST_ASSERT_NOT_NULL((
            (char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                              .other = ("304 Not Modified"), .other_cap = MMGR_CARCER_MAX)));
        TEST_ASSERT_NULL((
            (char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                              .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));
    }

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Wed, 01 Jan 1969 00:16:40 GMT\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_no_timestamp(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/page.html", "<html>hi</html>"));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Last-Modified:"), .other_cap = MMGR_CARCER_MAX)));

    arm_slot(0, "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Thu, 01 Jan 2099 00:00:00 GMT\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    o = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_static_if_modified_since_malformed(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text_at("/www/page.html", "<html>hi</html>", 1000));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    const char *bad[] = {
        "not a date",
        "Thu, 01",
        "Thu, 01 ebM 1970 00:00:00 GMT",
        "Thu, 01 Xyz 1970 00:00:00 GMT",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        char req[200];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
            .spec =
                (const mmgr_field[]){
                    {MMGR_FK_LIT, 0u,
                     (embed_u16)(EMBED_SIZEOF("GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: ") - 1u),
                     "GET /page.html HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: "},
                    MMGR_STR,
                    {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                    MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(bad[i]))}, .nvals = 1u));
        arm_slot(0, req);
        conn_pool[0].pcb = protocore_net_host_pcb();
        tcp_capture_reset();
        handle();
        const char *o = tcp_captured();
        tcp_capture_disable();
        TEST_ASSERT_NOT_NULL((
            (char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                              .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
        TEST_ASSERT_NOT_NULL((
            (char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (o), .cap = PROTOCORE_NET_HOST_TXCAP,
                                              .other = ("<html>hi</html>"), .other_cap = MMGR_CARCER_MAX)));
    }
}

static char g_log_method[8];
static char g_log_path[64];
static int g_log_status;
static int g_log_bytes;
static int g_log_calls;
static void capture_log(const char *m, const char *p, int s, int b)
{
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_log_method), .src = (m), .cap = (EMBED_SIZEOF(g_log_method)));
    g_log_method[EMBED_SIZEOF(g_log_method) - 1] = '\0';
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_log_path), .src = (p), .cap = (EMBED_SIZEOF(g_log_path)));
    g_log_path[EMBED_SIZEOF(g_log_path) - 1] = '\0';
    g_log_status = s;
    g_log_bytes = b;
    g_log_calls++;
}

void test_request_log_hook_fires(void)
{
    g_log_calls = 0;
    on_request_log(capture_log);
    on_http("/hi", HTTP_GET, hello_handler);
    arm_slot(0, "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_log_calls);
    TEST_ASSERT_EQUAL_STRING("GET", g_log_method);
    TEST_ASSERT_EQUAL_STRING("/hi", g_log_path);
    TEST_ASSERT_EQUAL_INT(200, g_log_status);
    TEST_ASSERT_EQUAL_INT(5, g_log_bytes);
    on_request_log(EMBED_NULL);
}

void test_stats_endpoint_emits_json(void)
{
    on_http("/stats", HTTP_GET, stats_handler);
    arm_slot(0, "GET /stats HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("application/json"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"uptime_ms\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"requests\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"http_2xx\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"http_4xx\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"active_conns\""), .other_cap = MMGR_CARCER_MAX)));
}

#if PROTOCORE_ENABLE_METRICS

void test_metrics_emits_prometheus(void)
{
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    metrics(0);
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("text/plain; version=0.0.4"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("# TYPE protocore_http_requests_total counter"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("protocore_http_responses_total{class=\"2xx\"}"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("protocore_free_heap_bytes"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("protocore_uptime_seconds"), .other_cap = MMGR_CARCER_MAX)));

    const char *body =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(body);
    body += 4;
    int samples = 0;
    for (const char *ln = body; *ln;)
    {
        const char *eol = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (ln),
                                                             .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('\n')));
        embed_word len =
            eol ? (embed_word)(eol - ln) : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ln), .cap = MMGR_CARCER_MAX);
        while (len && (ln[len - 1] == '\r' || ln[len - 1] == ' '))
        {
            len--;
        }
        if (len && ln[0] != '#')
        {

            const char *sp = EMBED_NULL;
            for (embed_word i = 0; i < len; i++)
            {
                if (ln[i] == ' ')
                {
                    sp = ln + i;
                }
            }
            TEST_ASSERT_NOT_NULL_MESSAGE(sp, "metric sample line has no value separator");
            TEST_ASSERT_TRUE_MESSAGE((embed_word)(sp - ln) + 1 < len, "metric sample line has an empty value");
            samples++;
        }
        if (!eol)
        {
            break;
        }
        ln = eol + 1;
    }
    TEST_ASSERT_TRUE_MESSAGE(samples >= 11, "expected every metric placeholder to emit a sample");
    tcp_capture_disable();
}
#endif

#if PROTOCORE_ENABLE_SSE

void test_sse_broadcast_after_upgrade_matches_path(void)
{
    on_sse("/events", EMBED_NULL);

    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    push_str(0, "GET /events HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());

    tcp_capture_reset();
    handle();
    protocore_sse_broadcast("/events", "hello", "msg", EMBED_NULL);
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("text/event-stream"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("data: hello"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}
#endif

#if PROTOCORE_ENABLE_WEBSOCKET

void test_ws_send_api(void)
{
    Ws.init(protocore_ws_span());
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);

    tcp_capture_reset();
    ws_send_text(MAX_WS_CONNS, "x");
    ws_send_text(1, "x");
    ws_send_binary(MAX_WS_CONNS, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    tcp_capture_reset();
    ws_send_text(0, "hello");
    TEST_ASSERT_TRUE(tcp_captured_len() >= 2);
    TEST_ASSERT_EQUAL_HEX8(0x81, (embed_u8)tcp_captured()[0]);

    tcp_capture_reset();
    const embed_u8 payload[3] = {1, 2, 3};
    ws_send_binary(0, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_TRUE(tcp_captured_len() >= 2);
    TEST_ASSERT_EQUAL_HEX8(0x82, (embed_u8)tcp_captured()[0]);

    ws->parse_state = WS_CLOSED;
    tcp_capture_reset();
    ws_send_text(0, "nope");
    ws_send_binary(0, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    ws->parse_state = WS_HEADER1;

    tcp_capture_reset();
    ws_disconnect(MAX_WS_CONNS);
    ws_disconnect(0);
    TEST_ASSERT_TRUE(tcp_captured_len() >= 2);
    TEST_ASSERT_EQUAL_HEX8(0x88, (embed_u8)tcp_captured()[0]);
    tcp_capture_disable();
}
#endif

#if PROTOCORE_ENABLE_SSE

void test_sse_send_api(void)
{
    Sse.init(protocore_sse_span());
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_NOT_NULL(sse);

    tcp_capture_reset();
    protocore_sse_send(MAX_SSE_CONNS, "x", EMBED_NULL, EMBED_NULL);
    protocore_sse_send(1, "x", EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    tcp_capture_reset();
    protocore_sse_send(0, "hi", "msg", "42");
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("event: msg"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("id: 42"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("data: hi"), .other_cap = MMGR_CARCER_MAX)));

    tcp_capture_reset();
    protocore_sse_broadcast("/other", "skip", EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    tcp_capture_disable();
}
#endif

typedef struct
{
    int code;
    const char *reason;
} StatusCase;

void test_status_text_reason_phrases(void)
{
    static const StatusCase cases[] = {
        {201, "Created"},
        {206, "Partial Content"},
        {303, "See Other"},
        {304, "Not Modified"},
        {307, "Temporary Redirect"},
        {308, "Permanent Redirect"},
        {401, "Unauthorized"},
        {405, "Method Not Allowed"},
        {408, "Request Timeout"},
        {409, "Conflict"},
        {413, "Payload Too Large"},
        {414, "URI Too Long"},
        {416, "Range Not Satisfiable"},
        {429, "Too Many Requests"},
        {500, "Internal Server Error"},
        {501, "Not Implemented"},
        {502, "Bad Gateway"},
        {503, "Service Unavailable"},
        {999, "Unknown"},
#if PROTOCORE_ENABLE_WEBDAV
        {207, "Multi-Status"},
        {412, "Precondition Failed"},
        {423, "Locked"},
#endif
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        conn_pool[0] = (TcpConn){0};
        conn_pool[0].id = 0;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
                   .value = CONN_ACTIVE);
        conn_pool[0].proto = PROTO_HTTP;
        conn_pool[0].pcb = protocore_net_host_pcb();
        HttpConnV.slot = 0;
        HttpConn.reset(protocore_http_conn_span());
        tcp_capture_reset();
        send_text(0, cases[i].code, "text/plain", "x");
        char want[48];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(want), .cap = (embed_word)(EMBED_SIZEOF(want)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("HTTP/1.1 ") - 1u), "HTTP/1.1 "},
                                         MMGR_I64,
                                         {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ") - 1u), " "},
                                         MMGR_STR,
                                         MMGR_END},
            .vals =
                (const mmgr_fval[]){MMGR_VI64((embed_i64)(cases[i].code)), MMGR_VSTR((const char *)(cases[i].reason))},
            .nvals = 2u));
        TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                                .cap = PROTOCORE_NET_HOST_TXCAP, .other = (want),
                                                                .other_cap = MMGR_CARCER_MAX)));
    }
    tcp_capture_disable();
}

void test_send_binary_body_with_nul(void)
{
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    const embed_u8 body[] = {0x00, 0x00, 0x00, 0x00, 0x05, 'h', 'e', 0x00, 'l', 'o'};
    tcp_capture_reset();
    send_bin(0, 200, "application/grpc-web+proto", body, EMBED_SIZEOF(body));
    const char *out = tcp_captured();
    embed_word out_len = tcp_captured_len();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HTTP/1.1 200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Type: application/grpc-web+proto\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 10\r\n"), .other_cap = MMGR_CARCER_MAX)));
    embed_word hdr_end = 0;
    for (embed_word i = 0; i + 4 <= out_len; i++)
    {
        if (((int)protocore_octets_eq(out + i, "\r\n\r\n", 4)))
        {
            hdr_end = i + 4;
            break;
        }
    }
    TEST_ASSERT_TRUE(hdr_end > 0);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(body), (unsigned)(out_len - hdr_end));
    TEST_ASSERT_EQUAL_INT(0, ((int)(protocore_octets_eq(out + hdr_end, body, EMBED_SIZEOF(body)) ? 0 : 1)));
}

void test_allow_header_lists_methods(void)
{
    on_http("/m", HTTP_PATCH, record_handler);
    on_http("/m", HTTP_OPTIONS, record_handler);
    on_http("/m", HTTP_HEAD, record_handler);
    on_http("/m", HTTP_PUT, record_handler);
    on_http("/m", HTTP_METHOD_UNKNOWN, record_handler);
    arm_slot(0, "DELETE /m HTTP/1.1\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("405"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("PATCH"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("OPTIONS"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HEAD"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("PUT"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_listen_and_begin(void)
{

    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_NO_LISTENERS, proto_begin(EMBED_NULL));

    for (int i = 0; i < MAX_LISTENERS; i++)
    {
        TEST_ASSERT_EQUAL_INT32(i, listen((embed_u16)(9100 + i), PROTO_HTTP));
    }
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTENER_FULL, listen(9999, PROTO_HTTP));

    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, proto_begin(EMBED_NULL));
    TcpListener.stop_all(protocore_tcp_listener_span());
}

void test_begin_port_convenience(void)
{
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http((embed_u16)8080, EMBED_NULL));
    TcpListener.stop_all(protocore_tcp_listener_span());

    for (int i = 0; i < MAX_LISTENERS; i++)
    {
        listen((embed_u16)(9300 + i), PROTO_HTTP);
    }
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTENER_FULL, begin_http((embed_u16)9999, EMBED_NULL));
}

void test_restart_and_stop(void)
{

    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_NO_LISTENERS, restart(EMBED_NULL));

    TEST_ASSERT_EQUAL_INT32(0, listen((embed_u16)9500, PROTO_HTTP));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, proto_begin(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, restart(EMBED_NULL));

    stop();
    stop();
    TcpListener.stop_all(protocore_tcp_listener_span());
}

void test_route_registration_variants_table_full(void)
{
    for (int i = 0; i < MAX_ROUTES; i++)
    {
        on_http("/x", HTTP_GET, record_handler);
    }

    on_http_iface("/i", HTTP_GET, record_handler, PROTOCORE_IF_WIFI_STA);
    on_regex("/re.*", HTTP_GET, record_handler);
#if PROTOCORE_ENABLE_AUTH
    on_http_auth("/a", HTTP_GET, record_handler, "realm", "u", "p", EMBED_FALSE);
#endif
#if PROTOCORE_ENABLE_WEBSOCKET
    on_ws("/ws", EMBED_NULL, EMBED_NULL, EMBED_NULL);
#endif
#if PROTOCORE_ENABLE_SSE
    on_sse("/sse", EMBED_NULL);
#endif

    arm_slot(0, "GET /i HTTP/1.1\r\n\r\n");
    handler_called = EMBED_FALSE;
    handle();
    TEST_ASSERT_FALSE(handler_called);
}

void test_send_family_slot_and_conn_gone_guards(void)
{
    redirect(MAX_CONNS, 302, "/x");
    send_template(MAX_CONNS, 200, "text/html", "hi", EMBED_NULL);
    send_chunked(MAX_CONNS, 200, "text/plain", EMBED_NULL, EMBED_NULL);

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    conn_pool[0].pcb = EMBED_NULL;
    redirect(0, 302, "/x");
    send_template(0, 200, "text/html", "hi", EMBED_NULL);
    send_chunked(0, 200, "text/plain", EMBED_NULL, EMBED_NULL);
    TEST_PASS();
}

void test_redirect_response_and_code_normalization(void)
{
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    redirect(0, 307, "/new");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("307 Temporary Redirect"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Location: /new"), .other_cap = MMGR_CARCER_MAX)));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    redirect(0, 200, "/z");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("302 Found"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_request_error_paths_te_method_ws(void)
{
    on_http("/only-get", HTTP_GET, record_handler);
#if PROTOCORE_ENABLE_WEBSOCKET
    on_ws("/ws", EMBED_NULL, EMBED_NULL, EMBED_NULL);
#endif

    arm_slot(0, "POST /only-get HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("405"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Allow:"),
                                                            .other_cap = MMGR_CARCER_MAX)));

#if PROTOCORE_ENABLE_WEBSOCKET

    arm_slot(0, "GET /ws HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    arm_slot(0, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 12\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("426"),
                                                            .other_cap = MMGR_CARCER_MAX)));
#endif
    tcp_capture_disable();
}

void test_ws_sse_upgrade_failure_paths(void)
{
#if PROTOCORE_ENABLE_WEBSOCKET
    on_ws("/ws", EMBED_NULL, EMBED_NULL, EMBED_NULL);

    arm_slot(0, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGVzdA==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    arm_slot(0, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    Ws.init(protocore_ws_span());
    tcp_capture_disable();
#endif
}

void test_response_headers_that_do_not_fit_are_refused(void)
{

    char bigct[800];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bigct), .val = (embed_u8)('a'), .bytes = (750));
    bigct[750] = '\0';
    arm_slot(0, "GET /x HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    send_text(0, 200, bigct, "ok");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("HTTP/1.1 500"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Connection: close"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("\r\n\r\n"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("aaaa"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();

    char midct[600];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (midct), .val = (embed_u8)('b'), .bytes = (500));
    midct[500] = '\0';
    char hv[250];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hv), .val = (embed_u8)('c'), .bytes = (240));
    hv[240] = '\0';
    arm_slot(0, "GET /y HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    proto_add_response_header(0, "X-Big", hv);
    tcp_capture_reset();
    send_text(0, 200, midct, "ok");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("HTTP/1.1 500"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("\r\n\r\n"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

static void live_slot(embed_u8 slot)
{
    conn_pool[slot] = (TcpConn){0};
    conn_pool[slot].id = slot;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
               .value = CONN_ACTIVE);
    conn_pool[slot].proto = PROTO_HTTP;
    conn_pool[slot].pcb = protocore_net_host_pcb();
    HttpConnV.slot = slot;
    HttpConn.reset(protocore_http_conn_span());
    http_pool[slot].version = HTTP_11;
}

static QueryParam g_seen_params[MAX_PATH_PARAMS];
static embed_u8 g_seen_param_count;
static void capture_params_handler(embed_u8 id, HttpReq *req)
{
    (void)id;
    handler_called = EMBED_TRUE;
    g_seen_param_count = req->path_param_count;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_seen_params), .src = (req->path_params),
               .bytes = (EMBED_SIZEOF(g_seen_params)));
}

void test_stats_counters_ignore_sub_200_status(void)
{
    live_slot(0);
    send_text(0, 100, "text/plain", "x");

    live_slot(1);
    tcp_capture_reset();
    stats(1);
    const char *out = tcp_captured();
    tcp_capture_disable();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"requests\":1"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"http_2xx\":0"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"http_4xx\":0"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\"http_5xx\":0"), .other_cap = MMGR_CARCER_MAX)));
}

void test_response_trailer_cors_block_and_null_disable(void)
{
    set_cors("https://a.example");
    live_slot(0);
    tcp_capture_reset();
    send_text(0, 200, "text/plain", "ok");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin: https://a.example\r\n"), .other_cap = MMGR_CARCER_MAX)));

    set_cors(EMBED_NULL);
    live_slot(0);
    tcp_capture_reset();
    send_text(0, 200, "text/plain", "ok");
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_cache_control_null_clears_header(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char body[] = "x";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/c.txt", body));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());

    set_cache_control("max-age=60");
    set_cache_control(EMBED_NULL);
    arm_slot(0, "GET /c.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Cache-Control"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
}

void test_empty_route_pattern_matches_nothing(void)
{
    on_http("", HTTP_GET, record_handler);
    arm_slot(0, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_path_param_capture_limits(void)
{
    on_http("/q/:a/:b/:c/:d/:e", HTTP_GET, capture_params_handler);
    arm_slot(0, "GET /q/1/2/3/4/5 HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    handle();
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_EQUAL_UINT8(MAX_PATH_PARAMS, g_seen_param_count);
    TEST_ASSERT_EQUAL_STRING("4", g_seen_params[3].val);

    handler_called = EMBED_FALSE;
    on_http("/k/:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", HTTP_GET, capture_params_handler);
    char req[160];
    char big[60];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('v'), .bytes = (EMBED_SIZEOF(big) - 1));
    big[EMBED_SIZEOF(big) - 1] = '\0';
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET /k/") - 1u), "GET /k/"},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\n\r\n") - 1u),
                                      " HTTP/1.1\r\nHost: x\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(big))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    handle();
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_EQUAL_UINT(
        QUERY_KEY_LEN - 1,
        (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_seen_params[0].key), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_UINT(
        QUERY_VAL_LEN - 1,
        (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_seen_params[0].val), .cap = MMGR_CARCER_MAX));
}

void test_path_param_segment_mismatches(void)
{
    on_http("/p1/:a", HTTP_GET, record_handler);
    on_http("/p2/:a", HTTP_GET, record_handler);
    on_http("/p3/:a", HTTP_GET, record_handler);
    on_http("//:a", HTTP_GET, capture_params_handler);

    const char *misses[] = {
        "GET /p1 HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /p2/x/y HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /p9/x HTTP/1.1\r\nHost: x\r\n\r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(misses) / EMBED_SIZEOF(misses[0]); i++)
    {
        handler_called = EMBED_FALSE;
        arm_slot(0, misses[i]);
        conn_pool[0].pcb = protocore_net_host_pcb();
        tcp_capture_reset();
        handle();
        TEST_ASSERT_FALSE_MESSAGE(handler_called, misses[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                               .other_cap = MMGR_CARCER_MAX)),
            misses[i]);
    }

    handler_called = EMBED_FALSE;
    arm_slot(0, "GET //v HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    handle();
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_EQUAL_STRING("v", g_seen_params[0].val);
    tcp_capture_disable();
}

void test_worker_owner_filter_skips_foreign_slot(void)
{
    on_http("/own", HTTP_GET, record_handler);
    arm_slot(1, "GET /own HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[1].owner = 1;
    handle();
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[1].parse_state);

    conn_pool[1].owner = 0;
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_slot_poll_requires_registered_handler_with_poll(void)
{
    on_http("/pp", HTTP_GET, record_handler);
    arm_slot(0, "GET /pp HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].proto = PROTO_TELNET;
    handle();
    TEST_ASSERT_FALSE(handler_called);

    static const ProtoHandler no_poll = {EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL};
    ProtocolsV.proto = PROTO_TELNET;
    ProtocolsV.h = &no_poll;
    Protocols.add(protocore_session_span());
    handle();
    TEST_ASSERT_FALSE(handler_called);

    ProtocolsV.proto = PROTO_TELNET;
    ProtocolsV.h = EMBED_NULL;
    Protocols.add(protocore_session_span());
    conn_pool[0].proto = PROTO_HTTP;
    handle();
    TEST_ASSERT_TRUE(handler_called);
}

void test_entity_too_large_auto_413(void)
{
    on_http("/big", HTTP_POST, record_handler);
    arm_slot(0, "POST /big HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    TEST_ASSERT_EQUAL(PARSE_ENTITY_TOO_LARGE, http_pool[0].parse_state);
    tcp_capture_reset();
    handle();
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("413 Payload Too Large"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_allow_header_dedupes_repeated_method(void)
{
    on_http("/dup", HTTP_POST, record_handler);
    on_http("/dup", HTTP_POST, record_handler);
    arm_slot(0, "GET /dup HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Allow: POST\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("POST, POST"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_error_close_head_and_dead_connection(void)
{
    on_http("/po", HTTP_POST, record_handler);

    arm_slot(0, "HEAD /po HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("405 Method Not Allowed"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\nMethod Not Allowed"), .other_cap = MMGR_CARCER_MAX)));

    arm_slot(0, "GET /po HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
               .value = CONN_CLOSING);
    tcp_capture_reset();
    handle();
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    arm_slot(0, "GET /po HTTP/1.1\r\nHost: x\r\n\r\n");
    tcp_capture_reset();
    handle();
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    tcp_capture_disable();
}

// RFC 9112 sec 7.1: the handler gets the data of a chunked body. Sec 6.1: a coding that this server does not decode
// gets 501, and a method longer than each method of this server gets it too (sec 3).
void test_the_transfer_codings_of_a_request(void)
{
    g_body_seen[0] = '\0';
    on_http("/te", HTTP_POST, body_handler);
    arm_slot(0, "POST /te HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    handle();
    TEST_ASSERT_EQUAL_STRING("hello", g_body_seen);

    static const char *const unknown[] = {
        "POST /te HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "TOOLONGMETHODNAME /te HTTP/1.1\r\nHost: x\r\n\r\n",
    };
    for (int i = 0; i < 2; i++)
    {
        g_body_seen[0] = '\0';
        tcp_capture_reset();
        arm_slot(0, unknown[i]);
        conn_pool[0].pcb = protocore_net_host_pcb();
        handle();
        TEST_ASSERT_EQUAL_STRING("", g_body_seen);
        TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = "HTTP/1.1 501 Not Implemented",
                                        .other_cap = MMGR_CARCER_MAX));
        tcp_capture_disable();
    }
}

void test_static_mount_rejects_non_get_methods(void)
{
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
    static const char body[] = "hi";
    TEST_ASSERT_TRUE(flash_mock_write_text("/www/a.txt", body));
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = flash_mock();
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    arm_slot(0, "POST /a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("405"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Allow: GET, HEAD\r\n"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
    flash_mock_format();
    MntV.args.backend = flash_mock();
    Mnt.mount(mnt_work);
}

void test_send_null_payload_and_slot_bounds(void)
{
    live_slot(0);
    tcp_capture_reset();
    send_text(CONN_POOL_SLOTS, 200, "text/plain", "x");
    send_empty(CONN_POOL_SLOTS, 204);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    tcp_capture_reset();
    send_text(0, 200, "text/plain", (const char *)EMBED_NULL);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 0\r\n"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_send_body_framing_paths(void)
{

    live_slot(0);
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(http_pool[0].method),
        .cap = (embed_word)(EMBED_SIZEOF(http_pool[0].method)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("HEAD") - 1u), "HEAD"}, MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    tcp_capture_reset();
    send_text(0, 200, "text/plain", "abcdef");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 6\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("abcdef"),
                                                        .other_cap = MMGR_CARCER_MAX)));

    live_slot(0);
    tcp_capture_reset();
    send_text(0, 200, "text/plain", "");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 0\r\n"), .other_cap = MMGR_CARCER_MAX)));

    static char big[RESP_HDR_BUF_SIZE + 64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('B'), .bytes = (EMBED_SIZEOF(big) - 1));
    big[EMBED_SIZEOF(big) - 1] = '\0';
    live_slot(0);
    tcp_capture_reset();
    send_text(0, 200, "text/plain", big);
    const char *out = tcp_captured();
    char want[40];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(want), .cap = (embed_word)(EMBED_SIZEOF(want)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Content-Length: ") - 1u),
                                                   "Content-Length: "},
                                                  MMGR_U64,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n") - 1u), "\r\n"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)(EMBED_SIZEOF(big) - 1)))},
                     .nvals = 1u));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = (want), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(
        EMBED_SIZEOF(big) - 1,
        (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg,
                             .src = (((char *)(embed_address)EMBED_CALL(
                                         cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                         .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)) +
                                     4),
                             .cap = MMGR_CARCER_MAX));
    tcp_capture_disable();
}

void test_send_empty_and_redirect_dead_connection_guards(void)
{
    live_slot(0);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
               .value = CONN_CLOSING);
    tcp_capture_reset();
    send_empty(0, 204);
    redirect(0, 302, "/x");
    send_text(0, 200, "text/plain", "x");
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    live_slot(0);
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    send_empty(0, 204);
    redirect(0, 302, "/x");
    send_text(0, 200, "text/plain", "x");
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    tcp_capture_disable();
}

static const char *tmpl_resolver(const char *name)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("who"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0
               ? "world"
               : EMBED_NULL;
}

void test_send_template_placeholder_edges(void)
{
    live_slot(0);
    tcp_capture_reset();
    send_template(0, 200, "text/plain", "a{{0123456789012345678901234567890123}}b", tmpl_resolver);
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("a{{0123456789012345678901234567890123}}b"), .other_cap = MMGR_CARCER_MAX)));

    live_slot(0);
    tcp_capture_reset();
    send_template(0, 200, "text/plain", "", tmpl_resolver);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 0\r\n"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_send_chunked_without_source(void)
{
    live_slot(0);
    tcp_capture_reset();
    send_chunked(0, 200, "text/plain", EMBED_NULL, EMBED_NULL);
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Transfer-Encoding: chunked\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    tcp_capture_disable();
}

static int g_chunk_calls;
static embed_word chunk_src_fill(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)ctx;
    if (g_chunk_calls++ >= 2)
    {
        return 0;
    }
    embed_word n = cap < 40 ? cap : 40;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)('q'), .bytes = (n));
    return n;
}

void test_chunked_pump_small_window_and_connection_lost(void)
{
    // The head of this response, measured on one whole exchange of it.
    g_chunk_calls = 0;
    live_slot(0);
    tcp_capture_reset();
    send_chunked(0, 200, "text/plain", chunk_src_fill, EMBED_NULL);
    const char *const head_end = ((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("\r\n\r\n"),
        .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(head_end);
    const embed_u16 head_len = (embed_u16)(head_end + 4 - tcp_captured());
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));

    // A small window: the peer holds its ACKs back, and the send storage takes the head and 64 octets, one framed chunk
    // of 40. The rest waits for room, and the response ends once the peer acknowledges.
    g_chunk_calls = 0;
    live_slot(0);
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, (embed_u16)(head_len + 64u)));
    tcp_capture_reset();
    send_chunked(0, 200, "text/plain", chunk_src_fill, EMBED_NULL);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Transfer-Encoding: chunked\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("28\r\nqqqq"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    for (unsigned poll = 0u; poll < 16u && protocore_resp_holds_slot(0); poll++)
    {
        host_peer_pump();
        handle();
    }
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));

    // No room past the head: the response holds the entry, and the loss of the connection ends it.
    g_chunk_calls = 0;
    live_slot(0);
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, head_len));
    tcp_capture_reset();
    send_chunked(0, 200, "text/plain", chunk_src_fill, EMBED_NULL);
    TEST_ASSERT_TRUE(protocore_resp_holds_slot(0));

    protocore_pcb *const lost = conn_pool[0].pcb;
    conn_pool[0].pcb = EMBED_NULL;
    handle();
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("qqqq"),
                                                        .other_cap = MMGR_CARCER_MAX)));

    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(lost), EMBED_FALSE);
}

void test_response_header_null_value_empty_attrs_and_overflow(void)
{
    live_slot(0);
    clear_response_headers(0);
    proto_add_response_header(0, "X-Keep", "1");
    proto_add_response_header(0, "X-Null", EMBED_NULL);
    set_cookie(0, "c-null", EMBED_NULL, EMBED_NULL);
    set_cookie(0, "sid", "abc", "");

    char filler[EXTRA_HDR_BUF_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (filler), .val = (embed_u8)('f'), .bytes = (EMBED_SIZEOF(filler) - 1));
    filler[EMBED_SIZEOF(filler) - 1] = '\0';
    proto_add_response_header(0, "X-Too-Big", filler);
    set_cookie(0, "big", filler, EMBED_NULL);

    tcp_capture_reset();
    send_text(0, 200, "text/plain", "ok");
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("X-Keep: 1\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Set-Cookie: sid=abc\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("X-Null"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("c-null"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("X-Too-Big"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("ffff"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}

void test_mime_type_extension_edges(void)
{
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/file."));
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/a.7z"));
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/a.jsx"));
    TEST_ASSERT_EQUAL_STRING("application/octet-stream", mime_type("/a.h"));
    TEST_ASSERT_EQUAL_STRING("font/woff2", mime_type("/a.WOFF2"));
}

#if PROTOCORE_ENABLE_WEBSOCKET

static void push_ws_text_frame(embed_u8 slot, const char *text)
{
    const embed_u8 mask[4] = {0x11, 0x22, 0x33, 0x44};
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    embed_u8 hdr[6] = {0x81, (embed_u8)(0x80 | n), mask[0], mask[1], mask[2], mask[3]};
    TcpConn *c = &conn_pool[slot];
    for (embed_word i = 0; i < EMBED_SIZEOF(hdr); i++)
    {
        rx_put(c, (embed_u8)(hdr[i]));
    }
    for (embed_word i = 0; i < n; i++)
    {
        rx_put(c, (embed_u8)((embed_u8)(text[i] ^ mask[i % 4])));
    }
}

static void ws_upgrade_slot0(const char *path)
{
    char req[220];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET ") - 1u), "GET "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: "
                                          "Upgrade\r\nSec-WebSocket-Key: "
                                          "dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n") -
                             1u),
                 " HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                 "dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path))}, .nvals = 1u));
    arm_slot(0, req);
    conn_pool[0].pcb = protocore_net_host_pcb();
    handle();
}

void test_ws_upgrade_without_connect_handler(void)
{
    Ws.init(protocore_ws_span());
    on_ws("/wsn", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    tcp_capture_reset();
    ws_upgrade_slot0("/wsn");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("101 Switching Protocols"), .other_cap = MMGR_CARCER_MAX)));
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
    tcp_capture_disable();
    Ws.init(protocore_ws_span());
}

void test_ws_dispatch_without_message_or_close_handler(void)
{
    Ws.init(protocore_ws_span());
    on_http("/plain", HTTP_GET, record_handler);
    on_ws("/wsq", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    ws_upgrade_slot0("/wsq");
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);

    push_ws_text_frame(0, "hi");
    handle();
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
    TEST_ASSERT_NOT_EQUAL(WS_FRAME_READY, ws->parse_state);

    ws->parse_state = WS_ERROR;
    handle();
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
    Ws.init(protocore_ws_span());
}

static unsigned g_ws_first;  // the messages of the route "/wsa"
static unsigned g_ws_second; // the messages of the route "/wsb"
static unsigned g_ws_closed; // the closes of the route "/wsb"

static void ws_first_message(embed_u8 ws_id)
{
    (void)ws_id;
    g_ws_first++;
}

static void ws_second_message(embed_u8 ws_id)
{
    g_ws_second++;
    if (ws_pool[ws_id].buf[0] == 'q')
    {
        ws_disconnect(ws_id);
    }
}

static void ws_second_close(embed_u8 ws_id)
{
    (void)ws_id;
    g_ws_closed++;
}

// Each message goes to the handler of the route that the connection came in on. Several messages can come in one
// segment, and each of them gets to the handler. A handler that ends the connection gets no later message.
void test_ws_each_message_goes_to_its_own_route(void)
{
    Ws.init(protocore_ws_span());
    g_ws_first = 0u;
    g_ws_second = 0u;
    g_ws_closed = 0u;
    on_ws("/wsa", EMBED_NULL, ws_first_message, EMBED_NULL);
    on_ws("/wsb", EMBED_NULL, ws_second_message, ws_second_close);
    ws_upgrade_slot0("/wsb");
    push_ws_text_frame(0, "one");
    push_ws_text_frame(0, "two");
    push_ws_text_frame(0, "three");
    handle();
    TEST_ASSERT_EQUAL_UINT(0u, g_ws_first);
    TEST_ASSERT_EQUAL_UINT(3u, g_ws_second);
    TEST_ASSERT_EQUAL_UINT(0u, g_ws_closed);

    push_ws_text_frame(0, "quit");
    push_ws_text_frame(0, "late");
    handle();
    TEST_ASSERT_EQUAL_UINT(4u, g_ws_second);
    TEST_ASSERT_EQUAL_UINT(1u, g_ws_closed);
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
    Ws.init(protocore_ws_span());
}

// RFC 6455 sec 4.2.2: a server that cannot take the connection refuses the handshake with an HTTP status. No 101 goes
// out before that.
void test_ws_upgrade_with_a_full_table_gets_503(void)
{
    Ws.init(protocore_ws_span());
    for (embed_u8 i = 0u; i < MAX_WS_CONNS; i++)
    {
        WsV.slot = (embed_u8)(i + 1u);
        Ws.alloc(protocore_ws_span());
        TEST_ASSERT_NOT_NULL(WsV.found);
    }
    on_ws("/wsfull", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    tcp_capture_reset();
    ws_upgrade_slot0("/wsfull");
    TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                    .cap = PROTOCORE_NET_HOST_TXCAP, .other = "HTTP/1.1 503 ",
                                    .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "101 Switching", .other_cap = MMGR_CARCER_MAX));
    tcp_capture_disable();

    // A connection with no channel has no connect to run.
    WsV.slot = 0;
    Ws.channel_open(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
    Ws.init(protocore_ws_span());
}

#define WS_ASK "GET /wso HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
#define WS_KEY "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
#define WS_VERSION "Sec-WebSocket-Version: 13\r\n"

static embed_bool handshake_gets(const char *request, const char *status)
{
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    arm_slot(0, request);
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    const embed_bool got =
        (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = status, .other_cap = MMGR_CARCER_MAX) != EMBED_NULL);
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    return got;
}

// RFC 6455 sec 4.2.1: "A |Connection| header field that includes the token "Upgrade", treated as an ASCII
// case-insensitive value." The token can be in the second one of two Connection fields (RFC 9110 sec 5.3).
void test_a_websocket_opens_with_two_connection_fields(void)
{
    on_ws("/wso", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    static const char TWO[] = "GET /wso HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n"
                              "Connection: upgrade\r\n" WS_KEY WS_VERSION "\r\n";
    static const char NONE[] =
        "GET /wso HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n" WS_KEY WS_VERSION "\r\n";
    TEST_ASSERT_TRUE(handshake_gets(TWO, "HTTP/1.1 101 Switching Protocols\r\n"));
    TEST_ASSERT_TRUE(handshake_gets(NONE, "HTTP/1.1 400 Bad Request\r\n"));
    tcp_capture_disable();
}

// RFC 6455 sec 4.2.2: "If the server chooses to accept the incoming connection, it MUST reply with a valid HTTP
// response indicating the following."
//
// RFC 6455 sec 4.2.2: "if the server does not wish to agree to one of the suggested subprotocols, it MUST NOT send
// back a |Sec-WebSocket-Protocol| header field in its response"
//
// RFC 6455 sec 4.2.2: "Extensions not listed by the client MUST NOT be listed."
void test_rfc6455_the_answer_names_nothing_that_the_server_does_not_have(void)
{
    on_ws("/wso", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    static const char ASK[] = WS_ASK WS_KEY WS_VERSION "Sec-WebSocket-Protocol: chat\r\n"
                                                       "Sec-WebSocket-Extensions: x-other\r\n\r\n";
    TEST_ASSERT_TRUE(handshake_gets(ASK, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"));
    TEST_ASSERT_TRUE(handshake_gets(ASK, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    TEST_ASSERT_FALSE(handshake_gets(ASK, "Sec-WebSocket-Protocol"));
    TEST_ASSERT_FALSE(handshake_gets(ASK, "Sec-WebSocket-Extensions"));
    tcp_capture_disable();
}

// The handshake of a browser has more fields than the table, and its key is behind them.
void test_a_browser_opens_a_websocket_with_a_full_header_table(void)
{
    static const char BROWSER[] =
        "GET /wso HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nPragma: no-cache\r\n"
        "Cache-Control: no-cache\r\nUser-Agent: Mozilla/5.0\r\nUpgrade: websocket\r\n"
        "Origin: http://x\r\n" WS_VERSION "Accept-Encoding: gzip, deflate\r\n"
        "Accept-Language: en\r\nCookie: a=b\r\n" WS_KEY "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
    on_ws("/wso", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_TRUE(handshake_gets(BROWSER, "101 Switching Protocols"));
    TEST_ASSERT_TRUE(set_ws_origin("http://x"));
    TEST_ASSERT_TRUE(handshake_gets(BROWSER, "101 Switching Protocols"));
    TEST_ASSERT_TRUE(set_ws_origin("http://y"));
    TEST_ASSERT_TRUE(handshake_gets(BROWSER, "403"));
    TEST_ASSERT_TRUE(set_ws_origin(EMBED_NULL));
    tcp_capture_disable();
}

// RFC 6455 sec 10.2: "If the origin indicated is unacceptable to the server, then it SHOULD respond to the WebSocket
// handshake with a reply containing HTTP 403 Forbidden status code."
//
// RFC 6455 sec 10.2: "Servers that are not intended to process input from any web page but only for certain sites
// SHOULD verify the |Origin| field is an origin they expect."
//
// RFC 6455 sec 4.2.2: "If the server does not wish to accept this connection, it MUST return an appropriate HTTP
// error code (e.g., 403 Forbidden) and abort the WebSocket handshake described in this section."
void test_rfc6455_a_page_of_another_site_opens_no_websocket(void)
{
    on_ws("/wso", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_TRUE(set_ws_origin("https://a.example  http://b.example:81"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: https://a.example\r\n\r\n", "101"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: http://b.example:81\r\n\r\n", "101"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: https://a.example.evil\r\n\r\n", "403"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: https://a.exampl\r\n\r\n", "403"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: null\r\n\r\n", "403"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: \r\n\r\n", "403"));
    TEST_ASSERT_TRUE_MESSAGE(handshake_gets(WS_ASK WS_KEY WS_VERSION "\r\n", "101"), "no browser sent it");
    TEST_ASSERT_TRUE_MESSAGE(
        handshake_gets(WS_ASK WS_KEY WS_VERSION "X-1: 1\r\nX-2: 2\r\nX-3: 3\r\nOrigin: https://evil\r\n\r\n", "403"),
        "the table had no room for the origin");
    // An origin that the parser would cut can match no handshake
    TEST_ASSERT_FALSE(set_ws_origin("http://b https://a-name-that-is-too-long-for-the-value-of-one-field.example"));
    TEST_ASSERT_TRUE(set_ws_origin(""));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: https://evil\r\n\r\n", "101"));
    tcp_capture_disable();
}

// RFC 6455 sec 11.3.1: "The |Sec-WebSocket-Key| header field MUST NOT appear more than once in an HTTP request."
//
// RFC 6455 sec 11.3.5: "the |Sec-WebSocket-Version| header field MUST NOT appear more than once in an HTTP request."
//
// RFC 6455 sec 10.7: "If the invalid data is sent during the WebSocket handshake, the server SHOULD return an
// appropriate HTTP [RFC2616] status code."
void test_rfc6455_a_repeated_field_ends_the_handshake(void)
{
    on_ws("/wso", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "\r\n", "101"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_KEY WS_VERSION "\r\n", "400"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION WS_VERSION "\r\n", "400"));
    TEST_ASSERT_TRUE(handshake_gets(WS_ASK WS_KEY WS_VERSION "Origin: http://a\r\nOrigin: http://b\r\n\r\n", "400"));
    tcp_capture_disable();
}

// RFC 6455 sec 4.2.2: "If this version does not match a version understood by the server, the server MUST abort the
// WebSocket handshake described in this section and instead send an appropriate HTTP error code"
//
// RFC 6455 sec 4.4: "If the server doesn't support the requested version, it MUST respond with a
// |Sec-WebSocket-Version| header field"
void test_ws_upgrade_handshake_gate(void)
{
    on_ws("/wsg", EMBED_NULL, EMBED_NULL, EMBED_NULL);
    const char *bad[] = {
        "POST /wsg HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        "GET /wsg HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\r\n",
        "GET /wsg HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
        "GET /wsg HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n\r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        arm_slot(0, bad[i]);
        conn_pool[0].pcb = protocore_net_host_pcb();
        tcp_capture_reset();
        handle();
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                               .other_cap = MMGR_CARCER_MAX)),
            bad[i]);
    }

    arm_slot(0, "GET /wsg HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("426 Upgrade Required"), .other_cap = MMGR_CARCER_MAX)));
    tcp_capture_disable();
}
#endif

void test_upgrade_entry_points_on_dead_slot(void)
{
#if PROTOCORE_ENABLE_WEBSOCKET
    arm_slot(0, "GET /w HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    ws_send_version_required(0);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);

    arm_slot(0, "GET /w HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT(400, ws_do_upgrade(protocore_http_span(), 0, &http_pool[0], 0));
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
#endif
#if PROTOCORE_ENABLE_SSE
    arm_slot(0, "GET /e HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    TEST_ASSERT_FALSE(protocore_sse_do_upgrade(protocore_http_span(), 0, &http_pool[0], 0));
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
#endif
    tcp_capture_disable();
}

#if PROTOCORE_ENABLE_SSE
// A full table of streams refuses the request with a 503, and no 200 goes out before that.
void test_sse_request_with_a_full_table_gets_503(void)
{
    Sse.init(protocore_sse_span());
    for (embed_u8 i = 0u; i < MAX_SSE_CONNS; i++)
    {
        TEST_ASSERT_NOT_NULL(sse_alloc((embed_u8)(i + 1u), "/full"));
    }
    on_sse("/full", EMBED_NULL);
    arm_slot(0, "GET /full HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                    .cap = PROTOCORE_NET_HOST_TXCAP, .other = "HTTP/1.1 503 ",
                                    .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "200 OK", .other_cap = MMGR_CARCER_MAX));
    tcp_capture_disable();

    // A connection with no stream has no connect to run.
    SseV.slot = 0;
    Sse.stream_open(protocore_sse_span());
    TEST_ASSERT_FALSE(SseV.ok);
    Sse.init(protocore_sse_span());
}

static embed_u8 g_sse_connected_id;
static int g_sse_connect_calls;
static void sse_on_connect(embed_u8 id)
{
    g_sse_connected_id = id;
    g_sse_connect_calls++;
}

void test_sse_upgrade_fires_connect_handler(void)
{
    Sse.init(protocore_sse_span());
    g_sse_connect_calls = 0;
    g_sse_connected_id = 0xFF;
    on_sse("/evh", sse_on_connect);
    arm_slot(0, "GET /evh HTTP/1.1\r\nHost: x\r\n\r\n");
    conn_pool[0].pcb = protocore_net_host_pcb();
    tcp_capture_reset();
    handle();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("text/event-stream"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_INT(1, g_sse_connect_calls);
    TEST_ASSERT_NOT_NULL(sse_find(0));
    TEST_ASSERT_EQUAL_UINT8(sse_find(0)->protocore_sse_id, g_sse_connected_id);
    tcp_capture_disable();
    Sse.init(protocore_sse_span());
}

void test_sse_send_on_dead_slot_writes_nothing(void)
{
    Sse.init(protocore_sse_span());
    live_slot(0);
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_NOT_NULL(sse);
    conn_pool[0].pcb = EMBED_NULL;

    tcp_capture_reset();
    protocore_sse_send(sse->protocore_sse_id, "x", EMBED_NULL, EMBED_NULL);
    protocore_sse_broadcast("/events", "x", EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    tcp_capture_disable();
    Sse.init(protocore_sse_span());
}
#endif

#if PROTOCORE_ENABLE_WEBSOCKET

// RFC 6455 sec 5.5.1: "The application MUST NOT send any more data frames after sending a Close frame."
void test_ws_send_api_inactive_error_state_and_dead_slot(void)
{
    Ws.init(protocore_ws_span());
    live_slot(0);
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);

    // An open connection sends both types. Thus the silence below comes from the state.
    tcp_capture_reset();
    ws_send_text(ws->ws_id, "yes");
    TEST_ASSERT_EQUAL_size_t(5, tcp_captured_len());
    ws_send_binary(ws->ws_id, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_size_t(8, tcp_captured_len());

    tcp_capture_reset();
    ws_send_binary(1, (const embed_u8 *)"x", 1);
    ws_disconnect(1);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    ws->parse_state = WS_ERROR;
    tcp_capture_reset();
    ws_send_text(ws->ws_id, "nope");
    ws_send_binary(ws->ws_id, (const embed_u8 *)"x", 1);
    ws_disconnect(ws->ws_id);
    ws->parse_state = WS_CLOSED;
    ws_send_text(ws->ws_id, "nope");
    ws_disconnect(ws->ws_id);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());

    ws->parse_state = WS_HEADER1;
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    ws_send_text(ws->ws_id, "nope");
    ws_send_binary(ws->ws_id, (const embed_u8 *)"x", 1);
    ws_disconnect(ws->ws_id);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    tcp_capture_disable();
    Ws.init(protocore_ws_span());
}
#endif

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_response_headers_that_do_not_fit_are_refused);
    RUN_TEST(test_restart_and_stop);
    RUN_TEST(test_route_registration_variants_table_full);
    RUN_TEST(test_send_family_slot_and_conn_gone_guards);
    RUN_TEST(test_send_binary_body_with_nul);
    RUN_TEST(test_redirect_response_and_code_normalization);
    RUN_TEST(test_request_error_paths_te_method_ws);
    RUN_TEST(test_ws_sse_upgrade_failure_paths);
#if PROTOCORE_ENABLE_SSE
#endif

    RUN_TEST(test_handler_reads_body);
    RUN_TEST(test_handler_reads_query_param);
    RUN_TEST(test_handler_reads_header);
    RUN_TEST(test_wildcard_before_exact_wildcard_wins);

    RUN_TEST(test_fn_on_registers_and_dispatches);
    RUN_TEST(test_fn_on_path_copied_null_terminated);
    RUN_TEST(test_fn_on_table_full_extra_routes_dropped);
    RUN_TEST(test_fn_on_same_path_different_methods_are_distinct);

    RUN_TEST(test_fn_on_not_found_called_when_no_match);
    RUN_TEST(test_fn_on_not_found_not_called_when_match_exists);

    RUN_TEST(test_fn_set_cors_options_preflight_clears_slot);
    RUN_TEST(test_fn_set_cors_empty_string_disables);

    RUN_TEST(test_wrong_method_does_not_match);
    RUN_TEST(test_wrong_path_does_not_match);
    RUN_TEST(test_all_http_methods_dispatched);
    RUN_TEST(test_root_path_matches_exactly);
    RUN_TEST(test_root_path_does_not_match_subpath);
    RUN_TEST(test_wildcard_matches_any_suffix);
    RUN_TEST(test_wildcard_does_not_match_unrelated_prefix);
    RUN_TEST(test_exact_route_wins_when_registered_first);
    RUN_TEST(test_slot_not_stuck_in_complete_after_handle);
    RUN_TEST(test_parse_error_slot_auto_reset);

    RUN_TEST(stress_last_route_dispatched_in_full_table);
    RUN_TEST(stress_sequential_requests_no_state_leak);
    RUN_TEST(stress_all_slots_dispatched_simultaneously);
    RUN_TEST(stress_wildcard_matches_many_paths);
    RUN_TEST(stress_handle_with_no_complete_slots_is_nop);

    RUN_TEST(race_slot_complete_between_handle_calls);
    RUN_TEST(race_conn_freed_after_parse_complete);
    RUN_TEST(race_double_handle_no_double_dispatch);
    RUN_TEST(race_error_and_valid_slot_in_same_handle);
    RUN_TEST(race_callback_manually_resets_slot);

    RUN_TEST(test_uri_too_long_auto_resets_slot);

    RUN_TEST(test_rfc9112_a_request_with_an_error_gets_400_and_a_close);

    RUN_TEST(test_rfc9112_6_1_a_status_with_no_content_has_no_body);
    RUN_TEST(test_rfc9112_6_1_an_http10_client_gets_no_chunks);
    RUN_TEST(test_redirect_emits_location_and_status);
    RUN_TEST(test_redirect_invalid_code_defaults_to_302);
    RUN_TEST(test_mime_type_detection);

    RUN_TEST(test_serve_static_file_and_mime);
    RUN_TEST(test_serve_static_wildcard_and_route_full);
    RUN_TEST(test_response_header_cookie_guards);
    RUN_TEST(test_serve_static_index_fallback);
    RUN_TEST(test_serve_static_gzip_when_accepted);
    RUN_TEST(test_serve_static_no_gzip_when_not_accepted);
    RUN_TEST(test_serve_static_traversal_not_leaked);
    RUN_TEST(test_serve_static_missing_is_404);
    RUN_TEST(test_serve_static_etag_conditional_get);
    RUN_TEST(test_serve_static_inm_star_list_weak);
    RUN_TEST(test_serve_static_last_modified_conditional_get);
    RUN_TEST(test_serve_static_ims_field_comparisons);
    RUN_TEST(test_serve_static_no_timestamp);
    RUN_TEST(test_serve_static_if_modified_since_malformed);
    RUN_TEST(test_serve_static_cache_control);

    RUN_TEST(test_request_log_hook_fires);
    RUN_TEST(test_stats_endpoint_emits_json);
    RUN_TEST(test_status_text_reason_phrases);
    RUN_TEST(test_allow_header_lists_methods);
    RUN_TEST(test_listen_and_begin);
    RUN_TEST(test_begin_port_convenience);

#if PROTOCORE_ENABLE_WEBSOCKET
    RUN_TEST(test_ws_send_api);
#endif
#if PROTOCORE_ENABLE_SSE
    RUN_TEST(test_sse_broadcast_after_upgrade_matches_path);
    RUN_TEST(test_sse_send_api);
#endif
#if PROTOCORE_ENABLE_METRICS
    RUN_TEST(test_metrics_emits_prometheus);
#endif

    RUN_TEST(test_stats_counters_ignore_sub_200_status);
    RUN_TEST(test_response_trailer_cors_block_and_null_disable);
    RUN_TEST(test_cache_control_null_clears_header);
    RUN_TEST(test_empty_route_pattern_matches_nothing);
    RUN_TEST(test_path_param_capture_limits);
    RUN_TEST(test_path_param_segment_mismatches);
    RUN_TEST(test_worker_owner_filter_skips_foreign_slot);
    RUN_TEST(test_slot_poll_requires_registered_handler_with_poll);
    RUN_TEST(test_entity_too_large_auto_413);
    RUN_TEST(test_allow_header_dedupes_repeated_method);
    RUN_TEST(test_error_close_head_and_dead_connection);
    RUN_TEST(test_the_transfer_codings_of_a_request);
    RUN_TEST(test_static_mount_rejects_non_get_methods);
    RUN_TEST(test_send_null_payload_and_slot_bounds);
    RUN_TEST(test_send_body_framing_paths);
    RUN_TEST(test_send_empty_and_redirect_dead_connection_guards);

    RUN_TEST(test_send_template_placeholder_edges);
    RUN_TEST(test_send_chunked_without_source);
    RUN_TEST(test_chunked_pump_small_window_and_connection_lost);
    RUN_TEST(test_response_header_null_value_empty_attrs_and_overflow);
    RUN_TEST(test_mime_type_extension_edges);

#if PROTOCORE_ENABLE_WEBSOCKET
    RUN_TEST(test_ws_upgrade_without_connect_handler);
    RUN_TEST(test_ws_dispatch_without_message_or_close_handler);
    RUN_TEST(test_ws_upgrade_with_a_full_table_gets_503);
    RUN_TEST(test_ws_each_message_goes_to_its_own_route);
    RUN_TEST(test_ws_upgrade_handshake_gate);
    RUN_TEST(test_a_browser_opens_a_websocket_with_a_full_header_table);
    RUN_TEST(test_rfc6455_the_answer_names_nothing_that_the_server_does_not_have);
    RUN_TEST(test_a_websocket_opens_with_two_connection_fields);
    RUN_TEST(test_rfc6455_a_page_of_another_site_opens_no_websocket);
    RUN_TEST(test_rfc6455_a_repeated_field_ends_the_handshake);
    RUN_TEST(test_ws_send_api_inactive_error_state_and_dead_slot);
#endif
#if PROTOCORE_ENABLE_SSE
    RUN_TEST(test_sse_request_with_a_full_table_gets_503);
#endif
    RUN_TEST(test_upgrade_entry_points_on_dead_slot);
#if PROTOCORE_ENABLE_SSE
    RUN_TEST(test_sse_upgrade_fires_connect_handler);
    RUN_TEST(test_sse_send_on_dead_slot_writes_nothing);
#endif

    return UNITY_END();
}
