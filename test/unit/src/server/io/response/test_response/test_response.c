// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file test_response.c
 * @brief The way of an answer to the client: over a response sink, and over the transport.
 *
 * The suite stands in for the sink of HTTP/2 and HTTP/3. It records the head, the body and the end, and it sets the
 * room. The cases with no sink use the host stack.
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "rx_feed.h"
#include "server/core/worker/worker.h" // protocore_plain_guard: the pool of a kept body
#include "unity.h"

#define BODY_MAX 9000u

// What the stand-in sink got, and how it answers.
typedef struct
{
    char head[RESP_HDR_BUF_SIZE + 1u];
    embed_u8 body[BODY_MAX];
    embed_word body_len;
    embed_word room;
    unsigned heads;
    unsigned parts;
    unsigned ends;
    // The calls of body that succeed, before one fails
    unsigned parts_taken;
    HttpRespEnd how;
    // The head or a part had the end mark
    embed_bool last;
    // The stream ended
    embed_bool gone;
    embed_bool head_fails;
    // The connection has the request of another stream
    embed_bool other;
} Taken;
static Taken g_taken;

static embed_bool take_head(embed_u8 slot, const char *text, embed_word len, embed_bool last)
{
    (void)slot;
    g_taken.heads++;
    if (g_taken.head_fails)
    {
        return EMBED_FALSE;
    }
    TEST_ASSERT_LESS_OR_EQUAL_size_t(RESP_HDR_BUF_SIZE, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_taken.head, .src = text, .bytes = len);
    g_taken.head[len] = '\0';
    g_taken.last = last;
    return EMBED_TRUE;
}

static embed_bool take_room(embed_u8 slot, embed_word *octets)
{
    (void)slot;
    *octets = g_taken.gone ? 0u : g_taken.room;
    return !g_taken.gone;
}

static embed_bool take_body(embed_u8 slot, const void *octets, embed_word len, embed_bool last)
{
    (void)slot;
    if (g_taken.parts == g_taken.parts_taken)
    {
        return EMBED_FALSE;
    }
    g_taken.parts++;
    TEST_ASSERT_LESS_OR_EQUAL_size_t(g_taken.room, len);
    TEST_ASSERT_LESS_OR_EQUAL_size_t(EMBED_SIZEOF(g_taken.body) - g_taken.body_len, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_taken.body + g_taken.body_len, .src = octets, .bytes = len);
    g_taken.body_len += len;
    g_taken.last = last;
    return EMBED_TRUE;
}

static embed_bool take_end(embed_u8 slot, HttpRespEnd how)
{
    (void)slot;
    g_taken.ends++;
    g_taken.how = how;
    return !g_taken.other;
}

static const HttpRespSink SINK = {.head = take_head, .room = take_room, .body = take_body, .end = take_end};

static int g_status;
static int g_logged;
static void log_status(const char *method, const char *path, int status, int body_len)
{
    (void)method;
    (void)path;
    g_status = status;
    g_logged = body_len;
}

static embed_u8 g_body[BODY_MAX];

void setUp(void)
{
    protocore_server_reset();
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        conn_pool[slot] = (TcpConn){0};
        conn_pool[slot].id = slot;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
                   .value = CONN_ACTIVE);
        conn_pool[slot].proto = PROTO_HTTP;
        conn_pool[slot].pcb = protocore_net_host_pcb();
        HttpConnV.slot = slot;
        HttpConn.reset(protocore_http_conn_span());
        http_resp_sink[slot] = EMBED_NULL;
    }
    tcp_capture_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_taken, .val = 0u, .bytes = EMBED_SIZEOF(g_taken));
    g_taken.room = 4096u;
    g_taken.parts_taken = 1000u;
    for (embed_word at = 0u; at < EMBED_SIZEOF(g_body); at++)
    {
        g_body[at] = (embed_u8)('a' + at % 26u); // explicit cast: a letter of the pattern
    }
    g_status = 0;
    g_logged = -1;
    on_request_log(log_status);
}

void tearDown(void)
{
    http_resp_sink[0] = EMBED_NULL;
    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
}

// Put a request with @p text on connection 0. The connection then has the sink.
static void request_set(const char *text)
{
    push_str(0, text);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
    http_resp_sink[0] = &SINK;
}

static embed_bool head_has(const char *text)
{
    return (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = g_taken.head, .cap = EMBED_SIZEOF(g_taken.head),
                                   .other = text, .other_cap = 128u, .ci = EMBED_FALSE) != EMBED_NULL);
}

static void expect_body(embed_word len)
{
    TEST_ASSERT_EQUAL_size_t(len, g_taken.body_len);
    TEST_ASSERT_EQUAL_MEMORY(g_body, g_taken.body, len);
}

// Pump the answer until it is out, as the poll loop does.
static unsigned pump_all(void)
{
    unsigned turns = 0u;
    while (protocore_resp_holds_slot(0) && turns < 100u)
    {
        protocore_http_answer_pump(0);
        turns++;
    }
    return turns;
}

// A whole answer has one head with each header of the application, its body, and one end.
void test_a_sink_gets_the_whole_answer(void)
{
    request_set("GET / HTTP/1.1\r\n\r\n");
    proto_add_response_header(0, "X-Own", "1");
    set_cookie(0, "id", "7", EMBED_NULL);
    send_text(0, 200, "text/plain", "abc");
    TEST_ASSERT_TRUE(head_has("HTTP/1.1 200 OK\r\n"));
    TEST_ASSERT_TRUE(head_has("X-Own: 1\r\n"));
    TEST_ASSERT_TRUE(head_has("Set-Cookie: id=7\r\n"));
    TEST_ASSERT_TRUE(head_has("Content-Length: 3\r\n"));
    TEST_ASSERT_FALSE(head_has("Connection:"));
    expect_body(3u);
    TEST_ASSERT_TRUE(g_taken.last);
    TEST_ASSERT_EQUAL_UINT(1u, g_taken.ends);
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_WHOLE, (int)g_taken.how);
    TEST_ASSERT_EQUAL_INT(200, g_status);
    TEST_ASSERT_EQUAL_INT(3, g_logged);
    TEST_ASSERT_EQUAL_INT(PARSE_METHOD, (int)http_pool[0].parse_state);
}

// A protocol that sends its interim heads itself gives no call for them. The answer of the connection then stays whole.
void test_a_sink_with_no_interim_call_gets_no_head(void)
{
    request_set("GET / HTTP/1.1\r\n\r\n");
    protocore_resp_continue(0);
    TEST_ASSERT_EQUAL_UINT(0u, g_taken.heads);
    send_text(0, 200, "text/plain", "abc");
    TEST_ASSERT_EQUAL_UINT(1u, g_taken.heads);
}

// An answer with no body, a redirect and an answer to HEAD end with their head.
void test_a_head_alone_ends_the_answer(void)
{
    request_set("GET / HTTP/1.1\r\n\r\n");
    send_empty(0, 204);
    TEST_ASSERT_TRUE(g_taken.last);
    redirect(0, 302, "/next");
    TEST_ASSERT_TRUE(head_has("Location: /next\r\n"));
    TEST_ASSERT_TRUE(g_taken.last);
    http_resp_sink[0] = EMBED_NULL;
    request_set("HEAD / HTTP/1.1\r\n\r\n");
    send_text(0, 200, "text/plain", "abc");
    TEST_ASSERT_TRUE(head_has("Content-Length: 3\r\n"));
    TEST_ASSERT_TRUE(g_taken.last);
    TEST_ASSERT_EQUAL_size_t(0u, g_taken.body_len);
    TEST_ASSERT_EQUAL_UINT(3u, g_taken.ends);
}

// The room is smaller than the body. The rest stays in memory after the call, and the poll loop sends it.
void test_a_body_past_the_room_goes_out_later(void)
{
    static embed_u8 own[BODY_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = own, .src = g_body, .bytes = EMBED_SIZEOF(own));
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.room = 1000u;
    send_bin(0, 200, "text/plain", own, 5000u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = own, .val = 0u,
               .bytes = EMBED_SIZEOF(own)); // the caller uses its buffer again
    TEST_ASSERT_TRUE(protocore_http_answer_held(0));
    TEST_ASSERT_FALSE(g_taken.last);
    TEST_ASSERT_EQUAL_UINT(0u, g_taken.ends);
    g_taken.room = 0u;
    const embed_word before = g_taken.body_len;
    protocore_http_answer_pump(0);
    TEST_ASSERT_EQUAL_size_t(before, g_taken.body_len);
    g_taken.room = 1000u;
    (void)pump_all();
    TEST_ASSERT_FALSE(protocore_http_answer_held(0));
    expect_body(5000u);
    TEST_ASSERT_TRUE(g_taken.last);
    TEST_ASSERT_EQUAL_UINT(1u, g_taken.ends);
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_WHOLE, (int)g_taken.how);
    TEST_ASSERT_EQUAL_INT(5000, g_logged);
    protocore_http_answer_pump(0); // no answer: no effect
    TEST_ASSERT_EQUAL_UINT(1u, g_taken.ends);
}

// The client ends the stream while its answer goes out. The server drops the rest, and the connection stays.
void test_a_stream_that_ends_cuts_the_answer(void)
{
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.room = 1000u;
    send_bin(0, 200, "text/plain", g_body, 5000u);
    g_taken.gone = EMBED_TRUE;
    protocore_http_answer_pump(0);
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_CUT, (int)g_taken.how);
    TEST_ASSERT_EQUAL_INT(
        CONN_ACTIVE, (int)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].state));
    // The stream ends before the head.
    http_resp_sink[0] = EMBED_NULL;
    request_set("GET / HTTP/1.1\r\n\r\n");
    const unsigned heads = g_taken.heads;
    send_bin(0, 200, "text/plain", g_body, 10u);
    TEST_ASSERT_EQUAL_UINT(heads, g_taken.heads);
    TEST_ASSERT_EQUAL_UINT(2u, g_taken.ends);
}

// A part or a head that does not go out cuts the answer.
void test_a_part_that_fails_cuts_the_answer(void)
{
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.room = 1000u;
    g_taken.parts_taken = 2u;
    send_bin(0, 200, "text/plain", g_body, 5000u);
    (void)pump_all();
    TEST_ASSERT_EQUAL_UINT(2u, g_taken.parts);
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_CUT, (int)g_taken.how);
    http_resp_sink[0] = EMBED_NULL;
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.head_fails = EMBED_TRUE;
    send_bin(0, 200, "text/plain", g_body, 5000u);
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_CUT, (int)g_taken.how);
}

// The connection has the request of another stream when the answer ends. That request stays.
void test_the_next_request_stays_at_the_end_of_an_answer(void)
{
    request_set("GET /next HTTP/1.1\r\n\r\n");
    g_taken.other = EMBED_TRUE;
    send_text(0, 200, "text/plain", "abc");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_INT(0, g_status);
    protocore_resp_close(0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_CUT, (int)g_taken.how);
    TEST_ASSERT_TRUE(protocore_resp_needs_http11(0));
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_NEEDS_HTTP11, (int)g_taken.how);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
    g_taken.other = EMBED_FALSE;
    protocore_resp_close(0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_WHOLE, (int)g_taken.how);
    TEST_ASSERT_EQUAL_INT(PARSE_METHOD, (int)http_pool[0].parse_state);
}

// With no memory for the rest of the body, the client gets a 500 and not a part of the body.
void test_a_body_with_no_memory_is_an_error(void)
{
    embed_u8 *cells[64];
    embed_word count = 0u;
    embed_word size = 65536u;
    while (size >= 64u && count < EMBED_SIZEOF(cells) / EMBED_SIZEOF(cells[0]))
    {
        cells[count] = (embed_u8 *)protocore_plain_guard()->persistent_buf_alloc(size, protocore_plain_owner());
        if (cells[count] == EMBED_NULL)
        {
            size /= 2u;
        }
        else
        {
            count++;
        }
    }
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.room = 1000u;
    send_bin(0, 200, "text/plain", g_body, 5000u);
    const embed_bool refused = head_has("HTTP/1.1 500 ");
    http_resp_sink[0] = EMBED_NULL;
    request_set("GET / HTTP/1.1\r\n\r\n");
    send_template(0, 200, "text/plain", (const char *)"a long text with no placeholder, which needs its own cell of 64",
                  EMBED_NULL);
    while (count > 0u)
    {
        count--;
        protocore_plain_guard()->buf_release(cells[count], protocore_plain_owner());
    }
    TEST_ASSERT_TRUE(refused);
    TEST_ASSERT_TRUE(head_has("HTTP/1.1 500 "));
    TEST_ASSERT_EQUAL_size_t(0u, g_taken.body_len);
    TEST_ASSERT_EQUAL_INT(500, g_status);
}

static embed_word g_made;
static embed_word source_pattern(embed_u8 *buf, embed_word cap, void *ctx)
{
    const embed_word total = *(const embed_word *)ctx;
    const embed_word left = total - g_made;
    const embed_word take = left < cap ? left : cap;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = g_body + g_made, .bytes = take);
    g_made += take;
    return take;
}

// RFC 9113 sec 8.2.2 and RFC 9114 sec 4.1: no chunk framing goes to a sink, and the end of the stream ends the body.
void test_a_chunked_answer_has_no_frame_in_a_sink(void)
{
    static embed_word total = 3000u;
    g_made = 0u;
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.room = 700u;
    send_chunked(0, 200, "text/plain", source_pattern, &total);
    (void)pump_all();
    TEST_ASSERT_FALSE(head_has("Transfer-Encoding"));
    expect_body(total);
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_WHOLE, (int)g_taken.how);
    TEST_ASSERT_EQUAL_INT(3000, g_logged);
    // A part that does not go out cuts the body, because the source does not make it again.
    g_made = 0u;
    http_resp_sink[0] = EMBED_NULL;
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.parts_taken = g_taken.parts + 1u;
    send_chunked(0, 200, "text/plain", source_pattern, &total);
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    TEST_ASSERT_EQUAL_INT(HTTP_RESP_CUT, (int)g_taken.how);
}

static unsigned g_calls;
static const char *value_changes(const char *name)
{
    (void)name;
    g_calls++;
    return g_calls == 1u ? "one" : "three";
}

static const char *value_long(const char *name)
{
    (void)name;
    return "value";
}

// A template has each value in its place. A name with no end, and one that is too long, go out as text.
void test_a_template_goes_to_a_sink(void)
{
    static const char LONG[] = "{{name_that_is_longer_than_the_bound_of_a_name}}";
    request_set("GET / HTTP/1.1\r\n\r\n");
    send_template(0, 200, "text/plain", "a {{x}} b {{y", value_long);
    TEST_ASSERT_TRUE(head_has("Content-Length: 13\r\n"));
    TEST_ASSERT_EQUAL_MEMORY("a value b {{y", g_taken.body, 13u);
    g_taken.body_len = 0u;
    send_template(0, 200, "text/plain", LONG, value_long);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(LONG) - 1u, g_taken.body_len);
    TEST_ASSERT_EQUAL_MEMORY(LONG, g_taken.body, EMBED_SIZEOF(LONG) - 1u);
    g_taken.body_len = 0u;
    send_template(0, 200, "text/plain", "", value_long);
    TEST_ASSERT_EQUAL_size_t(0u, g_taken.body_len);
    // The two walks must give one length. If not, the answer is an error.
    g_calls = 0u;
    send_template(0, 200, "text/plain", "{{x}}", value_changes);
    TEST_ASSERT_TRUE(head_has("HTTP/1.1 500 "));
}

// A body cannot change its connection: a new client gets nothing of the answer to the client before it.
void test_a_new_connection_gets_no_old_body(void)
{
    request_set("GET / HTTP/1.1\r\n\r\n");
    g_taken.room = 1000u;
    send_bin(0, 200, "text/plain", g_body, 5000u);
    TEST_ASSERT_TRUE(protocore_resp_holds_slot(0));
    conn_pool[0].serial++;
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
}

// With no sink, an HTTP/1.1 body that is larger than the send storage goes out as the client reads.
void test_an_http11_body_past_the_send_storage_is_whole(void)
{
    static const embed_u8 *text;
    push_str(0, "GET / HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 1200u));
    send_bin(0, 200, "text/plain", g_body, EMBED_SIZEOF(g_body));
    TEST_ASSERT_TRUE(protocore_resp_holds_slot(0));
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    for (unsigned turn = 0u; turn < 256u && protocore_resp_holds_slot(0); turn++)
    {
        host_peer_pump();
        protocore_http_answer_pump(0);
    }
    host_peer_pump();
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    TEST_ASSERT_EQUAL_INT((int)EMBED_SIZEOF(g_body), g_logged);
    text = (const embed_u8 *)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(),
                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = "\r\n\r\n", .other_cap = 5u,
                                        .ci = EMBED_FALSE);
    TEST_ASSERT_NOT_NULL(text);
    TEST_ASSERT_EQUAL_MEMORY(g_body, text + 4u, 2000u);
}
