// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "host_peer.h"          // host_peer_pump: one pass of the stack before the capture starts
#include "mnt_mock.h"
#include "network_drivers/application/upload_service/upload_service.h"
#include "network_drivers/presentation/http/sse/sse.h"
#include "network_drivers/presentation/http/websocket/websocket.h"
#include "network_drivers/presentation/presentation.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/storage/mnt/mnt.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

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
        HttpConnV.slot = (embed_u8)i;
        HttpConn.reset(protocore_http_conn_span());
    }
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());
    mock_mnt_reset();
    MntV.args.backend = mock_mnt();
    Mnt.mount(mnt_work);
    // The next pass of the stack writes its RFC 7217 key into the new store. The capture then holds only the upload.
    host_peer_pump();
    mock_mnt_write_reset();
    tcp_capture_reset();
}

void tearDown()
{
    tcp_capture_disable();
}

void test_upload_streams_body_to_file()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");

    char body[200];
    for (int i = 0; i < (int)EMBED_SIZEOF(body); i++)
    {
        body[i] = (char)('A' + (i % 26));
    }
    embed_word blen = EMBED_SIZEOF(body);

    char req[400];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF("POST /upload HTTP/1.1\r\nContent-Length: ") - 1u),
                                      "POST /upload HTTP/1.1\r\nContent-Length: "},
                                     MMGR_U64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)blen))}, .nvals = 1u));
    push_bytes(0, req, (embed_word)hn);
    push_bytes(0, body, blen);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();

    TEST_ASSERT_EQUAL_UINT(blen, mock_mnt_written());
    TEST_ASSERT_EQUAL_MEMORY(body, mock_mnt_wdata(), blen);
    embed_word upload_service_n = UploadService.last_size(protocore_upload_service_span());
    TEST_ASSERT_EQUAL_UINT(blen, upload_service_n);

    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    char expect[24];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(expect), .cap = (embed_word)(EMBED_SIZEOF(expect)),
                     .spec = (const mmgr_field[]){MMGR_U64,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes") - 1u), " bytes"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)blen))}, .nvals = 1u));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = (expect), .other_cap = MMGR_CARCER_MAX)));
}

void test_small_body_single_chunk()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    const char *body = "tiny";
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("POST /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\n") - 1u),
                                  "POST /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\n"},
                                 MMGR_STR,
                                 MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(body))}, .nvals = 1u));
    push_bytes(0, req, (embed_word)hn);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(4, mock_mnt_written());
    TEST_ASSERT_EQUAL_MEMORY("tiny", mock_mnt_wdata(), 4);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_empty_body_not_streamed()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("POST /upload HTTP/1.1\r\nContent-Length: 0\r\n\r\n") - 1u),
                                  "POST /upload HTTP/1.1\r\nContent-Length: 0\r\n\r\n"},
                                 MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    push_bytes(0, req, (embed_word)hn);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();

    TEST_ASSERT_EQUAL_UINT(0, mock_mnt_written());
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_non_post_body_rejected_by_begin()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("PUT /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata") - 1u),
                 "PUT /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata"},
                MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    push_bytes(0, req, (embed_word)hn);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(0, mock_mnt_written());
}

void test_wrong_path_rejected_by_begin()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF("POST /nope HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata") -
                                                  1u),
                                      "POST /nope HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata"},
                                     MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    push_bytes(0, req, (embed_word)hn);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(0, mock_mnt_written());
}

void test_open_failure_replies_500()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    mock_mnt_fail_open("/dest.bin");
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello") - 1u),
                 "POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"},
                MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    push_bytes(0, req, (embed_word)hn);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(0, mock_mnt_written());
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("500"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("upload failed"), .other_cap = MMGR_CARCER_MAX)));
}

void test_null_dest_replies_500()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", EMBED_NULL);
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello") - 1u),
                 "POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"},
                MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    push_bytes(0, req, (embed_word)hn);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(0, mock_mnt_written());
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("500"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_write_failure_replies_500()
{
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    mock_mnt_write_fill(8192 - 32);

    char body[128];
    for (int i = 0; i < (int)EMBED_SIZEOF(body); i++)
    {
        body[i] = (char)('A' + (i % 26));
    }
    char req[128];
    int hn = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF("POST /upload HTTP/1.1\r\nContent-Length: 128\r\n\r\n") -
                                                  1u),
                                      "POST /upload HTTP/1.1\r\nContent-Length: 128\r\n\r\n"},
                                     MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    push_bytes(0, req, (embed_word)hn);
    push_bytes(0, body, EMBED_SIZEOF(body));
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();

    embed_word upload_service_n = UploadService.last_size(protocore_upload_service_span());
    TEST_ASSERT_EQUAL_UINT(0, upload_service_n);
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("500"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("upload failed"), .other_cap = MMGR_CARCER_MAX)));
}

// Give @p text and then @p count octets of @p fill to connection @p slot, and let the server work.
static void sends(embed_u8 slot, const char *text, embed_word count, embed_u8 fill)
{
    push_str(slot, text);
    for (embed_word at = 0u; at < count; at++)
    {
        push_bytes(slot, &fill, 1u);
    }
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

static embed_bool answered(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = (const char *)tcp_captured(), .cap = tcp_captured_len() + 1u,
                      .other = text, .other_cap = MMGR_CARCER_MAX);
}

static unsigned g_closes;
static embed_bool counted_close(int handle)
{
    g_closes++;
    mock_mnt_close(handle);
    return EMBED_TRUE;
}

// One request owns the file. Another client that uploads at the same time gets a 503, and the file has no octet of it.
void test_two_uploads_do_not_mix()
{
    conn_pool[1].pcb = host_peer_test_open(); // the entries share one connection of the host, and the 503 closes it
    TEST_ASSERT_NOT_NULL(conn_pool[1].pcb);
    tcp_capture_reset();
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    sends(0u, "POST /upload HTTP/1.1\r\nContent-Length: 200\r\n\r\n", 100u, (embed_u8)'A');
    sends(1u, "POST /upload HTTP/1.1\r\nContent-Length: 100\r\n\r\n", 100u, (embed_u8)'B');
    TEST_ASSERT_TRUE(answered("HTTP/1.1 503 "));
    sends(0u, "", 100u, (embed_u8)'A');
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT(200u, mock_mnt_written());
    TEST_ASSERT_EACH_EQUAL_UINT8('A', mock_mnt_wdata(), 200u);
}

// A connection that ends in the middle of an upload closes the file. The end of another one does not.
void test_a_lost_connection_closes_the_file()
{
    static protocore_mnt_backend store;
    store = *mock_mnt();
    store.close = counted_close;
    MntV.args.backend = &store;
    Mnt.mount(mnt_work);
    g_closes = 0u;
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    sends(0u, "POST /upload HTTP/1.1\r\nContent-Length: 200\r\n\r\n", 100u, (embed_u8)'A');
    sends(1u, "POST /upload HTTP/1.1\r\nContent-Length: 200\r\n\r\n", 100u, (embed_u8)'B');
    HttpConnV.slot = 1u;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_UINT(0u, g_closes);
    HttpConnV.slot = 0u;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_UINT(1u, g_closes);
    mock_mnt_write_reset();
    sends(1u, "POST /upload HTTP/1.1\r\nContent-Length: 100\r\n\r\n", 100u, (embed_u8)'C');
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT(2u, g_closes);
    TEST_ASSERT_EACH_EQUAL_UINT8('C', mock_mnt_wdata(), 100u);
}

static embed_bool failed_close(int handle)
{
    (void)mock_mnt_close(handle);
    return EMBED_FALSE;
}

// A store can take each octet and lose the last ones at the close. The client then gets an error, and no 200.
void test_a_close_that_fails_is_an_upload_that_fails()
{
    static protocore_mnt_backend store;
    store = *mock_mnt();
    store.close = failed_close;
    MntV.args.backend = &store;
    Mnt.mount(mnt_work);
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    sends(0u, "POST /upload HTTP/1.1\r\nContent-Length: 100\r\n\r\n", 100u, (embed_u8)'A');
    TEST_ASSERT_TRUE(answered("HTTP/1.1 500 "));
}

// The whole body came, and the connection ended before the handler ran. The next upload closes the file of the old one.
void test_an_upload_with_no_answer_leaves_its_file_to_the_next_one()
{
    static protocore_mnt_backend store;
    static const char HEAD[] = "POST /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\nAAAA";
    store = *mock_mnt();
    store.close = counted_close;
    MntV.args.backend = &store;
    Mnt.mount(mnt_work);
    g_closes = 0u;
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    push_str(0u, HEAD);
    HttpConnV.slot = 0u;
    HttpConn.parse(protocore_http_conn_span());
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_UINT(0u, g_closes);
    sends(1u, HEAD, 0u, 0u);
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT(2u, g_closes);
}

void test_an_upload_with_no_store_replies_500()
{
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    UploadService.begin(protocore_upload_service_span(), "/upload", "/dest.bin");
    sends(0u, "POST /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\n", 4u, (embed_u8)'A');
    TEST_ASSERT_TRUE(answered("HTTP/1.1 500 "));
}
