// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "shared/hex/hex.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_u8 hex_work[16]; // the borrow an entry takes; Hex never reads it

static int g_log_status;
static int g_log_len;
static void log_cb(const char *method, const char *path, int status, int body_len)
{
    (void)method;
    (void)path;
    g_log_status = status;
    g_log_len = body_len;
}

static int g_step;

static embed_word src_hello(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)cap;
    (void)ctx;
    if (g_step++ == 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = ("hello"), .bytes = (5));
        return 5;
    }
    return 0;
}
static embed_word src_multi(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)cap;
    (void)ctx;
    if (g_step == 0)
    {
        g_step = 1;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = ("ab"), .bytes = (2));
        return 2;
    }
    if (g_step == 1)
    {
        g_step = 2;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = ("cdef"), .bytes = (4));
        return 4;
    }
    return 0;
}
static embed_word src_printf(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)ctx;
    if (g_step++ == 0)
    {
        return (embed_word)((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap),
            .spec =
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("x=") - 1u), "x="}, MMGR_I64, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(42))}, .nvals = 1u));
    }
    return 0;
}
static embed_word src_ok(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)cap;
    (void)ctx;
    if (g_step++ == 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = ("ok"), .bytes = (2));
        return 2;
    }
    return 0;
}
static embed_word src_empty(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)buf;
    (void)cap;
    (void)ctx;
    return 0;
}
static embed_word src_two5(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)cap;
    (void)ctx;
    if (g_step == 0)
    {
        g_step = 1;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = ("hello"), .bytes = (5));
        return 5;
    }
    if (g_step == 1)
    {
        g_step = 2;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = ("world"), .bytes = (5));
        return 5;
    }
    return 0;
}

static const int BIG_TOTAL = 16000;
static embed_word src_big(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)ctx;
    embed_word produced = (embed_word)g_step;
    if (produced >= (embed_word)BIG_TOTAL)
    {
        return 0;
    }
    embed_word n = (embed_word)BIG_TOTAL - produced;
    if (n > cap)
    {
        n = cap;
    }
    for (embed_word i = 0; i < n; i++)
    {
        buf[i] = (embed_u8)('A' + ((produced + i) % 26));
    }
    g_step += (int)n;
    return n;
}

static embed_word src_overreport(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)ctx;
    if (g_step++ == 0)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)('Z'), .bytes = (cap));
        return cap + 100;
    }
    return 0;
}

static void h_hello(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "text/plain", src_hello, EMBED_NULL);
}
static void h_multi(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "text/plain", src_multi, EMBED_NULL);
}
static void h_printf(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "text/plain", src_printf, EMBED_NULL);
}
static void h_ok(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "text/plain", src_ok, EMBED_NULL);
}
static void h_empty(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "text/plain", src_empty, EMBED_NULL);
}
static void h_two5(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "text/plain", src_two5, EMBED_NULL);
}
static void h_big(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "application/octet-stream", src_big, EMBED_NULL);
}
static void h_overreport(embed_u8 s, HttpReq *r)
{
    (void)r;
    send_chunked(s, 200, "application/octet-stream", src_overreport, EMBED_NULL);
}
static void h_with_hdr(embed_u8 s, HttpReq *r)
{
    (void)r;
    proto_add_response_header(s, "X-Stream", "1");
    send_chunked(s, 200, "text/plain", src_hello, EMBED_NULL);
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
    g_log_status = 0;
    g_log_len = -1;
    g_step = 0;
}

void tearDown()
{
    // The peer acknowledges what it kept back. The capture stops first. Thus the next case starts from an empty one.
    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
}

static void feed_and_handle(embed_u8 slot, const char *req_str)
{
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

// Polls the server until the response on @p slot is out. The peer acknowledges each segment between two polls, and
// the send storage of the stack takes the next part of the body.
static void serve_until_done(embed_u8 slot)
{
    for (unsigned poll = 0u; poll < 256u && protocore_resp_holds_slot(slot); poll++)
    {
        host_peer_pump();
        handle();
    }
}

void test_headers_announce_chunked_no_content_length()
{
    on_http("/c", HTTP_GET, h_hello);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Transfer-Encoding: chunked\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length"), .other_cap = MMGR_CARCER_MAX)));
}

void test_single_chunk_framing()
{
    on_http("/c", HTTP_GET, h_hello);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();

    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("5\r\nhello\r\n0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_multiple_chunks_in_order()
{
    on_http("/c", HTTP_GET, h_multi);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("2\r\nab\r\n4\r\ncdef\r\n0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_printf_chunk()
{
    on_http("/c", HTTP_GET, h_printf);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("4\r\nx=42\r\n0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_single_piece_then_terminator()
{
    on_http("/c", HTTP_GET, h_ok);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();

    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("2\r\nok\r\n0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_empty_body_is_just_terminator()
{
    on_http("/c", HTTP_GET, h_empty);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    const char *body =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(body);

    TEST_ASSERT_EQUAL_STRING("\r\n\r\n0\r\n\r\n", body);
}

void test_large_chunked_body_not_truncated()
{
    on_request_log(log_cb);
    on_http("/c", HTTP_GET, h_big);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    serve_until_done(0);
    const char *r = tcp_captured();

    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_INT(200, g_log_status);
    TEST_ASSERT_EQUAL_INT(BIG_TOTAL, g_log_len);
}

void test_head_sends_headers_only()
{
    on_http("/c", HTTP_GET, h_hello);
    feed_and_handle(0, "HEAD /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Transfer-Encoding: chunked\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("hello"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_custom_header_injected_into_chunked()
{
    on_http("/c", HTTP_GET, h_with_hdr);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("X-Stream: 1\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("5\r\nhello\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_log_hook_reports_total_body_length()
{
    on_request_log(log_cb);
    on_http("/c", HTTP_GET, h_two5);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(200, g_log_status);
    TEST_ASSERT_EQUAL_INT(10, g_log_len);
}

void test_http10_falls_back_to_close_delimited()
{
    on_http("/c", HTTP_GET, h_multi);
    feed_and_handle(0, "GET /c HTTP/1.0\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Transfer-Encoding"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: close\r\n"), .other_cap = MMGR_CARCER_MAX)));

    const char *body =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(body);
    TEST_ASSERT_EQUAL_STRING("\r\n\r\nabcdef", body);
}

void test_http10_large_body_not_truncated()
{
    on_request_log(log_cb);
    on_http("/c", HTTP_GET, h_big);
    feed_and_handle(0, "GET /c HTTP/1.0\r\n\r\n");
    serve_until_done(0);
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Transfer-Encoding"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_INT(200, g_log_status);
    TEST_ASSERT_EQUAL_INT(BIG_TOTAL, g_log_len);
}

void test_chunked_backpressure_resumes_across_polls()
{
    on_http("/c", HTTP_GET, h_two5);
    // The head of this response, measured on one whole exchange of it.
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *const head_end = ((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("\r\n\r\n"),
        .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(head_end);
    const embed_u16 head_len = (embed_u16)(head_end + 4 - tcp_captured());
    tcp_capture_reset();
    g_step = 0;
    // Each entry of the pool is active. Thus the response closed the connection. Entry 0 takes a connection again, as
    // setUp gives it one.
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    // The peer holds its ACKs back, and the send storage takes the head and 8 octets more. A chunk frame needs 12.
    // The poll starts no request with so little room. Thus the case calls the handler of the route.
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, (embed_u16)(head_len + 8u)));
    push_str(0, "GET /c HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    h_two5(0, &http_pool[0]);
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Transfer-Encoding: chunked\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("hello"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));

    // The peer acknowledges each octet, and the storage takes the chunks.
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    handle();
    r = tcp_captured();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_chunked_source_overreport_clamped()
{
    on_request_log(log_cb);
    on_http("/c", HTTP_GET, h_overreport);
    feed_and_handle(0, "GET /c HTTP/1.1\r\n\r\n");
    const char *r = tcp_captured();

    char expect_sz[16];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(expect_sz), .cap = (embed_word)(EMBED_SIZEOF(expect_sz)),
                     .spec = (const mmgr_field[]){{MMGR_FK_HEX, 0u, 0u, EMBED_NULL},
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n") - 1u), "\r\n"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VHEX((embed_u64)((unsigned)CHUNK_BUF_SIZE))}, .nvals = 1u));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = (expect_sz), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("0\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_INT(CHUNK_BUF_SIZE, g_log_len);
}

void test_hex_u32_size_line()
{
    char out[8];
    HexV.args.v = 0;
    HexV.io.out = out;
    Hex.u32(hex_work);
    TEST_ASSERT_EQUAL_size_t(1, (embed_word)HexV.u8);
    TEST_ASSERT_EQUAL_HEX8('0', out[0]);

    const embed_u32 vals[] = {1, 0xF, 0x10, 0x5A0, 0xFFFF, 0x12345, 0xFFFFFFFFu};
    for (embed_word i = 0; i < EMBED_SIZEOF(vals) / EMBED_SIZEOF(vals[0]); i++)
    {
        char ref[16];
        int rn = ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(ref), .cap = (embed_word)(EMBED_SIZEOF(ref)),
                                  .spec = (const mmgr_field[]){{MMGR_FK_HEX, 0u, 0u, EMBED_NULL}, MMGR_END},
                                  .vals = (const mmgr_fval[]){MMGR_VHEX((embed_u64)((unsigned)vals[i]))}, .nvals = 1u));
        HexV.args.v = vals[i];
        HexV.io.out = out;
        Hex.u32(hex_work);
        TEST_ASSERT_EQUAL_size_t((embed_word)rn, (embed_word)HexV.u8);
        TEST_ASSERT_EQUAL_MEMORY(ref, out, (embed_word)HexV.u8);
    }
}
