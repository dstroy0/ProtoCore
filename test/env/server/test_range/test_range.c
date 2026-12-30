// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "flash_mock.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static protocore_mnt_backend s_store; // the filesystem, where a case can change one call

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const char FILE_DATA[] = "0123456789ABCDEFGHIJ";

static void serve_data(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = &s_store;
    FileServingV.serve_file_args.fs_path = "/data.bin";
    FileServingV.serve_file_args.content_type = "application/octet-stream";
    FileServing.serve_file(protocore_file_serving_span());
}

static void serve_data_conn_gone(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    conn_pool[slot_id].pcb = EMBED_NULL;
    FileServingV.serve_file_args.slot_id = slot_id;
    FileServingV.serve_file_args.file_sys = &s_store;
    FileServingV.serve_file_args.fs_path = "/data.bin";
    FileServingV.serve_file_args.content_type = "application/octet-stream";
    FileServing.serve_file(protocore_file_serving_span());
}

void setUp()
{
    protocore_server_reset();
    on_http("/data", HTTP_GET, serve_data);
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
    flash_mock_format();
    s_store = *flash_mock();
    MntV.args.backend = &s_store;
    Mnt.mount(mnt_work);
    TEST_ASSERT_TRUE(flash_mock_write_text("/data.bin", FILE_DATA));
    tcp_capture_reset();
}

void tearDown()
{
    // The peer acknowledges what it kept back. The capture stops first. Thus the next case starts from an empty one.
    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
}

static const char *body_ptr()
{
    const char *sep = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                         .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("\r\n\r\n"),
                                                         .other_cap = MMGR_CARCER_MAX));
    return sep ? sep + 4 : EMBED_NULL;
}

static embed_word body_len()
{
    const char *b = body_ptr();
    if (!b)
    {
        return 0;
    }
    return tcp_captured_len() - (embed_word)(b - tcp_captured());
}

static void request(const char *range_hdr)
{
    char req[128];
    if (range_hdr)
    {
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
            .spec =
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET /data HTTP/1.1\r\nRange: ") - 1u),
                                      "GET /data HTTP/1.1\r\nRange: "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                     MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(range_hdr))}, .nvals = 1u));
    }
    else
    {
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET /data HTTP/1.1\r\n\r\n") - 1u),
                                          "GET /data HTTP/1.1\r\n\r\n"},
                                         MMGR_END},
            .vals = EMBED_NULL, .nvals = 0u));
    }
    push_str(0, req);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

// The octets of the head of the response to a plain request, measured on one whole exchange of it.
static embed_u16 head_len(void)
{
    request(EMBED_NULL);
    const char *const body = body_ptr();
    TEST_ASSERT_NOT_NULL(body);
    const embed_u16 len = (embed_u16)(body - tcp_captured());
    tcp_capture_reset();
    return len;
}

void test_no_range_full_200()
{
    request(EMBED_NULL);
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Accept-Ranges: bytes"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Connection: keep-alive"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(20, body_len());
    TEST_ASSERT_EQUAL_MEMORY(FILE_DATA, body_ptr(), 20);
}

void test_range_prefix()
{
    request("bytes=0-3");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206 Partial Content"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range: bytes 0-3/20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 4"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(4, body_len());
    TEST_ASSERT_EQUAL_MEMORY("0123", body_ptr(), 4);
}

void test_range_open_ended()
{
    request("bytes=5-");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206 Partial Content"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range: bytes 5-19/20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 15"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(15, body_len());
    TEST_ASSERT_EQUAL_MEMORY("56789ABCDEFGHIJ", body_ptr(), 15);
}

void test_range_suffix()
{
    request("bytes=-4");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206 Partial Content"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range: bytes 16-19/20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(4, body_len());
    TEST_ASSERT_EQUAL_MEMORY("GHIJ", body_ptr(), 4);
}

void test_range_single_byte()
{
    request("bytes=2-2");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Range: bytes 2-2/20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(1, body_len());
    TEST_ASSERT_EQUAL_MEMORY("2", body_ptr(), 1);
}

void test_range_clamped_to_eof()
{
    request("bytes=10-999");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("206 Partial Content"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Range: bytes 10-19/20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(10, body_len());
    TEST_ASSERT_EQUAL_MEMORY("ABCDEFGHIJ", body_ptr(), 10);
}

void test_range_unsatisfiable_416()
{
    request("bytes=100-200");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("416 Range Not Satisfiable"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range: bytes */20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
}

void test_malformed_range_ignored()
{
    request("bytes=abc");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(20, body_len());
}

void test_multirange_falls_back_to_200()
{
    request("bytes=0-1,5-6");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(20, body_len());
}

void test_range_overflow_start_unsatisfiable()
{
    request("bytes=99999999999999999999999-");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("416 Range Not Satisfiable"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
}

void test_range_overflow_end_clamps()
{
    request("bytes=0-99999999999999999999999");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206 Partial Content"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range: bytes 0-19/20"), .other_cap = MMGR_CARCER_MAX)));
}

void test_range_suffix_zero_unsatisfiable()
{
    request("bytes=-0");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("416 Range Not Satisfiable"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 9110 sec 14.2: GET is the only method that has a Range. A HEAD tells of the whole file.
void test_rfc9110_s14_2_a_head_ignores_a_range()
{
    push_str(0, "HEAD /data HTTP/1.1\r\nRange: bytes=0-3\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    const char *r = tcp_captured();
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = r, .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "200 OK", .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = r, .cap = PROTOCORE_NET_HOST_TXCAP,
                                .other = "Content-Length: 20\r\n", .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_FALSE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = r, .cap = PROTOCORE_NET_HOST_TXCAP,
                                 .other = "Content-Range", .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_UINT(0, body_len());
}

void test_file_send_backpressure_resumes_across_polls()
{
    // The peer holds its ACKs back, and the send storage takes only the head of the response. The poll starts no
    // request with so little room. Thus the case calls the handler of the route.
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, head_len()));
    push_str(0, "GET /data HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    serve_data(0, &http_pool[0]);
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(0, body_len());

    // The peer acknowledges each octet, and the storage takes the body.
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    handle();
    TEST_ASSERT_EQUAL_UINT(20, body_len());
    TEST_ASSERT_EQUAL_MEMORY(FILE_DATA, body_ptr(), 20);
}

void test_file_send_write_fails_then_retries()
{
    // A body of more octets than the room that the send storage has.
    static char large[3001];
    for (embed_word i = 0; i < 3000u; i++)
    {
        large[i] = (char)('A' + (i % 26u));
    }
    large[3000] = '\0';
    TEST_ASSERT_TRUE(flash_mock_write_text("/data.bin", large));

    // The send storage has room for the head and for the first part of the body. The next part finds none.
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, RESP_HDR_BUF_SIZE + 100u));
    request(EMBED_NULL);
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 3000"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_TRUE(body_len() > 0u);
    TEST_ASSERT_TRUE(body_len() < 3000u);

    // The peer acknowledges each segment, and the next polls write the rest of the body again.
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    for (unsigned poll = 0u; poll < 16u && body_len() < 3000u; poll++)
    {
        handle();
    }
    TEST_ASSERT_EQUAL_UINT(3000, body_len());
    TEST_ASSERT_EQUAL_MEMORY(large, body_ptr(), 3000);
}

// The store gives 8 octets of the file, and then it has a fault.
static int short_read(int handle, void *buf, embed_word n)
{
    static embed_word left = 8u;
    const embed_word part = n < left ? n : left;
    left -= part;
    return part == 0u ? -1 : flash_mock()->read(handle, buf, part);
}

void test_file_send_short_read_stops()
{
    s_store.read = short_read;
    request(EMBED_NULL);
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 20"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(8, body_len());
    TEST_ASSERT_EQUAL_MEMORY(FILE_DATA, body_ptr(), 8);
    // The Content-Length told of 20 octets. The close tells the client that the rest does not come (RFC 9112 sec 6.3).
    TEST_ASSERT_NOT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                             .word = &conn_pool[0].state));
}

void test_range_trailing_garbage_ignored()
{
    request("bytes=0-3 x");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_UINT(20, body_len());
}

void test_range_start_after_end_unsatisfiable()
{
    request("bytes=5-2");
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("416 Range Not Satisfiable"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 9110 sec 14.1.2: a suffix-range with a length above zero is satisfiable for a file of no octets. Thus a 416 is
// wrong here. No byte range names zero octets, and sec 14.2 lets a server ignore a Range. Thus the whole empty file
// goes out with a 200.
void test_range_suffix_on_empty_file()
{
    TEST_ASSERT_TRUE(flash_mock_write_text("/data.bin", ""));
    request("bytes=-4");
    const char *r = tcp_captured();
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("416 Range Not Satisfiable"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("206"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
}

void test_serve_file_connection_gone()
{
    on_http("/gone", HTTP_GET, serve_data_conn_gone);
    push_str(0, "GET /gone HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                        .other_cap = MMGR_CARCER_MAX)));
}

void test_unsatisfiable_range_416_carries_cors()
{
    set_cors("*");
    push_str(0, "GET /data HTTP/1.1\r\nHost: x\r\nRange: bytes=100-200\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("416 Range Not Satisfiable"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Range: bytes */20\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin: *\r\n"), .other_cap = MMGR_CARCER_MAX)));
    set_cors("");
}
