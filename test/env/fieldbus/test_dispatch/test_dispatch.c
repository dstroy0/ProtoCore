// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "verba_scribo/verba_scribo.h"

#include "rx_feed.h"
#include <unity.h>
#if PROTOCORE_ENABLE_CSRF
#include "network_drivers/transport/tcp/tcp.h"
#include "server/security/csrf/csrf.h"

#endif

static embed_bool handler_called = EMBED_FALSE;

static void handle_ok(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_called = EMBED_TRUE;
    send_text(slot_id, 200, "text/plain", "OK");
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
    tcp_capture_reset();
#if PROTOCORE_ENABLE_CSRF

    static const embed_u8 protocore_csrf_key[16] = {0x53, 0x65, 0x63, 0x72, 0x65, 0x74, 0x4b, 0x65,
                                                    0x79, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36};
    CsrfV.secret_args.secret = protocore_csrf_key;
    CsrfV.secret_args.len = EMBED_SIZEOF(protocore_csrf_key);
    Csrf.set_secret(protocore_csrf_span());
#endif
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

static void feed_unsafe(embed_u8 slot, const char *method, const char *path)
{
    char reqbuf[256];
#if PROTOCORE_ENABLE_CSRF
    char tok[CSRF_TOKEN_BUF];
    CsrfV.issue_args.out = tok;
    CsrfV.issue_args.cap = EMBED_SIZEOF(tok);
    Csrf.issue(protocore_csrf_span());
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(reqbuf), .cap = (embed_word)(EMBED_SIZEOF(reqbuf)),
        .spec = (const mmgr_field[]){MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ") - 1u), " "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nX-CSRF-Token: ") - 1u),
                                      " HTTP/1.1\r\nX-CSRF-Token: "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(path)),
                                    MMGR_VSTR((const char *)(tok))},
        .nvals = 3u));
#else
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(reqbuf), .cap = (embed_word)(EMBED_SIZEOF(reqbuf)),
                     .spec = (const mmgr_field[]){MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ") - 1u), " "},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\n\r\n") - 1u),
                                                   " HTTP/1.1\r\n\r\n"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(path))},
                     .nvals = 2u));
#endif
    feed_and_handle(slot, reqbuf);
}

void test_method_mismatch_returns_405()
{
    on_http("/res", HTTP_POST, handle_ok);
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("405 Method Not Allowed"), .other_cap = MMGR_CARCER_MAX)));
}

void test_405_includes_allow_header()
{
    on_http("/res", HTTP_POST, handle_ok);
    feed_unsafe(0, "DELETE", "/res");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Allow: POST"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_405_allow_lists_all_methods_for_path()
{
    on_http("/res", HTTP_POST, handle_ok);
    on_http("/res", HTTP_DELETE, handle_ok);
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("405"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("POST"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("DELETE"), .other_cap = MMGR_CARCER_MAX)));
}

void test_unknown_path_still_404_not_405()
{
    on_http("/res", HTTP_POST, handle_ok);
    feed_and_handle(0, "GET /nope HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_unknown_method_returns_501()
{
    on_http("/res", HTTP_GET, handle_ok);
    feed_and_handle(0, "FOO /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("501 Not Implemented"), .other_cap = MMGR_CARCER_MAX)));
}

void test_unknown_method_not_treated_as_get()
{

    on_http("/res", HTTP_GET, handle_ok);
    feed_and_handle(0, "XGET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
}

void test_head_runs_get_handler_without_body()
{
    on_http("/res", HTTP_GET, handle_ok);
    feed_and_handle(0, "HEAD /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 2"), .other_cap = MMGR_CARCER_MAX)));

    const char *sep =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(sep);
    TEST_ASSERT_EQUAL_STRING("\r\n\r\n", sep);
}

void test_get_route_advertises_head_in_allow()
{
    on_http("/res", HTTP_GET, handle_ok);
    feed_unsafe(0, "POST", "/res");
    const char *resp = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("405"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("GET"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("HEAD"), .other_cap = MMGR_CARCER_MAX)));
}

void test_head_on_post_only_route_405()
{
    on_http("/res", HTTP_POST, handle_ok);
    feed_and_handle(0, "HEAD /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("405"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

#if PROTOCORE_ENABLE_WEBSOCKET

void test_http_parse_skips_ws_upgraded_slot()
{
    WsV.slot = 2;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);

    const embed_u8 frame[] = {0x81, 0x85, 0x01, 0x02, 0x03, 0x04, 0x41, 0x43, 0x42, 0x45, 0x44};
    TcpConn *c = &conn_pool[2];
    for (embed_word i = 0; i < EMBED_SIZEOF(frame); i++)
    {
        rx_put(c, (embed_u8)(frame[i]));
    }
    const embed_word waiting_before = rx_used(c);

    HttpConnV.slot = 2;
    HttpConn.parse(protocore_http_conn_span());

    TEST_ASSERT_EQUAL_size_t(waiting_before, rx_used(c));
    WsV.slot = 2;
    Ws.free(protocore_ws_span());
}
#endif

void test_correct_method_still_dispatches()
{
    on_http("/res", HTTP_GET, handle_ok);
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

#if PROTOCORE_REQUEST_TIMEOUT_MS > 0

void test_slowloris_incomplete_request_reaped_past_deadline()
{
    on_http("/res", HTTP_GET, handle_ok);
    http_req_start_ms[0] = 1;
    push_str(0, "GET /res HTTP/1.1\r\nHost: x\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    // Only entry 0 takes part. Each other entry holds the connection of entry 0 too. The idle sweep would reap it at
    // the new time, with a reset of that connection. Thus each other entry goes.
    for (embed_u8 i = 1u; i < MAX_CONNS; i++)
    {
        conn_pool[i].pcb = EMBED_NULL;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_FREE);
    }
    set_millis(1 + PROTOCORE_REQUEST_TIMEOUT_MS);

    conn_pool[0].last_activity_ms = 1 + PROTOCORE_REQUEST_TIMEOUT_MS;
    handle();

    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("408 Request Timeout"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: close\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(0, (int)http_req_start_ms[0]);
    TEST_ASSERT_FALSE(handler_called);
}

void test_incomplete_request_survives_before_deadline()
{
    on_http("/res", HTTP_GET, handle_ok);
    http_req_start_ms[0] = 1;
    push_str(0, "GET /res HTTP/1.1\r\nHost: x\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());

    set_millis(PROTOCORE_REQUEST_TIMEOUT_MS);
    conn_pool[0].last_activity_ms = PROTOCORE_REQUEST_TIMEOUT_MS;
    handle();

    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("408"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_NOT_EQUAL(0, (int)http_req_start_ms[0]);
}

void test_completed_slow_request_not_reaped()
{

    on_http("/res", HTTP_GET, handle_ok);
    // The setup gives each connection an activity time of 0. At a later time, the idle sweep ends the connection before
    // its request gets to the handler.
    set_millis(1);
    http_req_start_ms[0] = 1;
    feed_and_handle(0, "GET /res HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_EQUAL(0, (int)http_req_start_ms[0]);

    tcp_capture_reset();
    set_millis(1 + PROTOCORE_REQUEST_TIMEOUT_MS + 1);
    handle();
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("408"),
                                                        .other_cap = MMGR_CARCER_MAX)));
}

void test_streaming_body_upload_not_reaped_past_deadline()
{

    on_http("/res", HTTP_POST, handle_ok);
    http_req_start_ms[0] = 1;
    http_pool[0].parse_state = PARSE_BODY;
    http_pool[0].content_length = 100000;
    http_pool[0].body_bytes_read = 10;
    set_millis(1 + PROTOCORE_REQUEST_TIMEOUT_MS + 5000);
    conn_pool[0].last_activity_ms = 1 + PROTOCORE_REQUEST_TIMEOUT_MS + 5000;
    handle();

    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("408"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}
#endif

// A method that does not fit leaves the Allow list as it was, and the list always ends in a NUL.
void test_an_allow_list_with_no_room_keeps_its_text(void)
{
    char list[8] = "";
    HttpV.allow.buf = list;
    HttpV.allow.cap = 4u;
    HttpV.method_args.token = "DELETE";
    Http.allow_append(protocore_http_span());
    TEST_ASSERT_EQUAL_STRING("", list);

    HttpV.allow.cap = EMBED_SIZEOF(list);
    HttpV.method_args.token = "GET";
    Http.allow_append(protocore_http_span());
    TEST_ASSERT_EQUAL_STRING("GET", list);
    HttpV.method_args.token = "POST";
    Http.allow_append(protocore_http_span());
    TEST_ASSERT_EQUAL_STRING("GET", list);
}

static void ws_message(embed_u8 ws_id)
{
    (void)ws_id;
}

// RFC 6455 sec 4.2.2 step 4: a service that is not available gets an HTTP error, and the handshake stops.
//
// RFC 6455 sec 4.2.2: "If the requested service is not available, the server MUST send an appropriate HTTP error code
// (such as 404 Not Found) and abort the WebSocket handshake."
void test_a_websocket_route_with_no_handler_set_is_not_found(void)
{
    set_millis(1); // the connections of setUp have no activity yet, and a later time makes them idle
    WsV.route.on_connect = EMBED_NULL;
    WsV.route.on_message = ws_message;
    WsV.route.on_close = EMBED_NULL;
    for (embed_u32 i = 0u; i < MAX_ROUTES; i++)
    {
        Ws.route_add(protocore_ws_span());
        TEST_ASSERT_NOT_EQUAL_UINT8(PROTOCORE_WS_NONE, WsV.u8);
    }
    on_ws("/ws", EMBED_NULL, ws_message, EMBED_NULL); // the table of handler sets has no room for this one
    feed_and_handle(0, "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                       "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                    .cap = PROTOCORE_NET_HOST_TXCAP, .other = "404 Not Found",
                                    .other_cap = MMGR_CARCER_MAX));
}

#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_WS_DEFLATE

static embed_bool upgrade_takes(const char *offer)
{
    static char request[384];
    embed_word at = 0u;
    static const char HEAD[] = "GET /wsd HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                               "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                               "Sec-WebSocket-Extensions: ";
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = request, .cap = EMBED_SIZEOF(request), .at = at,
                    .text = HEAD);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = request, .cap = EMBED_SIZEOF(request), .at = at,
                    .text = offer);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = request, .cap = EMBED_SIZEOF(request), .at = at,
                    .text = "\r\n\r\n");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = request, .cap = EMBED_SIZEOF(request), .at = at);
    Ws.init(protocore_ws_span());
    on_ws("/wsd", EMBED_NULL, ws_message, EMBED_NULL);
    tcp_capture_reset();
    feed_and_handle(0, request);
    TEST_ASSERT_NOT_NULL_MESSAGE(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = "101 Switching Protocols",
                                            .other_cap = MMGR_CARCER_MAX),
                                 offer);
    const embed_bool taken =
        (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "permessage-deflate", .other_cap = MMGR_CARCER_MAX) != EMBED_NULL);
    Ws.init(protocore_ws_span());
    return taken;
}

// RFC 6455 sec 9: "A server MUST NOT respond with any extension not requested by the client."
//
// RFC 7692 sec 7.1.2.1: a server that takes an offer with server_max_window_bits answers with that parameter. This
// server has one size of window. Thus it does not take such an offer. It does not
// take an offer whose end the parser cut.
void test_a_compression_offer_that_the_server_can_obey(void)
{
    set_millis(1);
    static const char *const TAKEN[] = {
        "permessage-deflate",
        "permessage-deflate; client_max_window_bits",
        "a, permessage-deflate ;client_max_window_bits",
    };
    static const char *const LEFT[] = {
        "x-permessage-deflate",
        "permessage-deflate-frame",
        "foo; mode=permessage-deflate",
        "permessage-deflate; server_max_window_bits=10",
        "permessage-deflate; client_no_context_takeover; server_max_window_bits=10",
    };
    for (embed_word index = 0u; index < EMBED_SIZEOF(TAKEN) / EMBED_SIZEOF(TAKEN[0]); index++)
    {
        TEST_ASSERT_TRUE_MESSAGE(upgrade_takes(TAKEN[index]), TAKEN[index]);
    }
    for (embed_word index = 0u; index < EMBED_SIZEOF(LEFT) / EMBED_SIZEOF(LEFT[0]); index++)
    {
        TEST_ASSERT_FALSE_MESSAGE(upgrade_takes(LEFT[index]), LEFT[index]);
    }
}

#endif

#if PROTOCORE_ENABLE_CSRF

static embed_bool answer_has(const char *text)
{
    return (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                   .other = text, .other_cap = MMGR_CARCER_MAX) != EMBED_NULL);
}

// The endpoint gives the token two times: in the body for the script, and in the cookie.
void test_the_csrf_endpoint_gives_a_token(void)
{
    feed_and_handle(0, "GET /csrf HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("200 OK"));
    TEST_ASSERT_TRUE(answer_has("{\"token\":\""));
    TEST_ASSERT_TRUE(answer_has("Set-Cookie: csrf="));
    TEST_ASSERT_TRUE(answer_has("SameSite=Strict"));
}

void test_the_csrf_endpoint_with_no_secret_answers_500(void)
{
    CsrfV.secret_args.secret = EMBED_NULL;
    Csrf.set_secret(protocore_csrf_span());
    feed_and_handle(0, "GET /csrf HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("500"));
    TEST_ASSERT_TRUE(answer_has("CSRF unavailable"));
}

// Each method that changes state needs a token that the server signed. Without one the handler does not run.
void test_a_method_that_changes_state_needs_a_csrf_token(void)
{
    static const char *const REFUSED[] = {
        "POST /res HTTP/1.1\r\n\r\n",
        "PUT /res HTTP/1.1\r\nX-CSRF-Token: forged\r\n\r\n",
        "PATCH /res HTTP/1.1\r\nX-CSRF-Token: 0102.0304\r\n\r\n",
        "DELETE /res HTTP/1.1\r\n\r\n",
    };
    static const HttpMethod METHODS[] = {HTTP_POST, HTTP_PUT, HTTP_PATCH, HTTP_DELETE};
    static const char *const NAMES[] = {"POST", "PUT", "PATCH", "DELETE"};
    for (embed_word row = 0u; row < EMBED_SIZEOF(METHODS) / EMBED_SIZEOF(METHODS[0]); row++)
    {
        setUp();
        on_http("/res", METHODS[row], handle_ok);
        feed_and_handle(0, REFUSED[row]);
        TEST_ASSERT_TRUE_MESSAGE(answer_has("403 Forbidden"), NAMES[row]);
        TEST_ASSERT_FALSE_MESSAGE(handler_called, NAMES[row]);

        setUp();
        on_http("/res", METHODS[row], handle_ok);
        feed_unsafe(0, NAMES[row], "/res");
        TEST_ASSERT_TRUE_MESSAGE(handler_called, NAMES[row]);
    }
}
#endif

int main()
{
    UNITY_BEGIN();
    RUN_TEST(test_method_mismatch_returns_405);
    RUN_TEST(test_405_includes_allow_header);
    RUN_TEST(test_405_allow_lists_all_methods_for_path);
    RUN_TEST(test_unknown_path_still_404_not_405);
    RUN_TEST(test_unknown_method_returns_501);
    RUN_TEST(test_unknown_method_not_treated_as_get);
    RUN_TEST(test_head_runs_get_handler_without_body);
    RUN_TEST(test_get_route_advertises_head_in_allow);
    RUN_TEST(test_head_on_post_only_route_405);
#if PROTOCORE_ENABLE_WEBSOCKET
    RUN_TEST(test_http_parse_skips_ws_upgraded_slot);
#endif
    RUN_TEST(test_correct_method_still_dispatches);
#if PROTOCORE_REQUEST_TIMEOUT_MS > 0
    RUN_TEST(test_slowloris_incomplete_request_reaped_past_deadline);
    RUN_TEST(test_incomplete_request_survives_before_deadline);
    RUN_TEST(test_completed_slow_request_not_reaped);
    RUN_TEST(test_streaming_body_upload_not_reaped_past_deadline);
#endif
    RUN_TEST(test_an_allow_list_with_no_room_keeps_its_text);
    RUN_TEST(test_a_websocket_route_with_no_handler_set_is_not_found);
#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_WS_DEFLATE
    RUN_TEST(test_a_compression_offer_that_the_server_can_obey);
#endif
#if PROTOCORE_ENABLE_CSRF
    RUN_TEST(test_the_csrf_endpoint_gives_a_token);
    RUN_TEST(test_the_csrf_endpoint_with_no_secret_answers_500);
    RUN_TEST(test_a_method_that_changes_state_needs_a_csrf_token);
#endif
    return UNITY_END();
}
