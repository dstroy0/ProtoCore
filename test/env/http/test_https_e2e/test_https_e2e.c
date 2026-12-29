// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// HTTPS from the wire to the route handler (RFC 8446, RFC 9112). The server runs whole: the stack, the TLS listener,
// the session layer, the HTTP parser and the routes. The other end is a TLS client of the same library, over a TCP
// connection of the host peer.
//
// The suite covers what a browser does. It sends a request in one large record, or in several records. It sends two
// requests on one connection, and a close_notify right behind a request. A connection that fails ends with the fatal
// alert, then the FIN of the server. A restart leaves nothing of an old connection.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "protocore_net_host.h"
#include "server/clock/clock.h"

#include <unity.h>

// RFC 8032 sec 7.1 TEST 1: the seed and the public key of the server.
static const embed_u8 SERVER_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                         0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                         0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                        0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                        0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

#define HTTPS_PORT 443u
#define HTTP_PORT 80u
#define CLIENT_ROOM 4096u

static TlsConn g_client;
static TlsConnConfig g_client_config;
static embed_u8 g_scalar[32];
static embed_u8 g_random[32];
static embed_u8 g_out[CLIENT_ROOM];
static char g_reply[CLIENT_ROOM]; // the application data that the client opened
static embed_word g_reply_length;
static int g_connection;
static unsigned g_calls;
static embed_word g_body_length;
static embed_u8 g_alert[2]; // the last alert that the client opened

// What the handlers of the two WebSocket routes saw: index 0 for "/first" and index 1 for "/second".
static unsigned g_messages[2];
static unsigned g_closes[2];

static void hello_handler(embed_u8 slot, HttpReq *request)
{
    g_calls++;
    g_body_length = request->body_len;
    send_text(slot, 200, "text/plain", "hello from https");
}

static void first_message(embed_u8 ws_id)
{
    g_messages[0]++;
    ws_send_text(ws_id, (const char *)ws_pool[ws_id].buf);
}

static void second_message(embed_u8 ws_id)
{
    g_messages[1]++;
    ws_disconnect(ws_id);
}

static void first_close(embed_u8 ws_id)
{
    (void)ws_id;
    g_closes[0]++;
}

static void second_close(embed_u8 ws_id)
{
    (void)ws_id;
    g_closes[1]++;
}

void setUp(void)
{
    host_peer_begin();
    protocore_server_reset();
    g_calls = 0u;
    g_body_length = 0u;
    g_reply_length = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_alert, .val = 0xFF, .bytes = EMBED_SIZEOF(g_alert));
    on_http("/hello", HTTP_GET, hello_handler);
    on_http("/hello", HTTP_POST, hello_handler);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_messages, .val = 0u, .bytes = EMBED_SIZEOF(g_messages));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_closes, .val = 0u, .bytes = EMBED_SIZEOF(g_closes));
    on_ws("/first", EMBED_NULL, first_message, first_close);
    on_ws("/second", EMBED_NULL, second_message, second_close);
}

void tearDown(void)
{
    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
    stop();
}

// One pass of the network and of the server.
static void pass(void)
{
    host_peer_pump();
    service_once(0);
    host_peer_pump();
}

static embed_word record_length(const embed_u8 *record)
{
    return 5u + (((embed_word)record[3] << 8) | record[4]);
}

// The client opens each record that the server sent since the last capture reset.
static void client_reads(void)
{
    embed_word length = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&length);
    embed_word at = 0u;
    while (at < length)
    {
        const embed_word record = record_length(sent + at);
        TEST_ASSERT_LESS_OR_EQUAL_size_t(length, at + record);
        static embed_u8 opened[CLIENT_ROOM];
        TlsCiphertext info;
        TlsRecordV.key.keys = &g_client.ap_rx;
        TlsRecordV.sealed.rec = sent + at;
        TlsRecordV.sealed.rec_len = record;
        TlsRecordV.sealed.info = &info;
        TlsRecordV.out_args.out = opened;
        TlsRecordV.out_args.out_cap = EMBED_SIZEOF(opened);
        TlsRecord.unprotect(EMBED_NULL);
        TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "a record of the server did not open");
        if (info.content_type == PROTOCORE_TLS_CT_ALERT)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_alert, .src = opened, .bytes = EMBED_SIZEOF(g_alert));
        }
        else
        {
            TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_APPLICATION_DATA, info.content_type);
            TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(g_reply) - g_reply_length, info.pt_len);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_reply + g_reply_length, .src = opened, .bytes = info.pt_len);
            g_reply_length += info.pt_len;
        }
        at += record;
    }
    g_reply[g_reply_length] = '\0';
    tcp_capture_reset();
}

static embed_bool reply_has(const char *text)
{
    return (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = g_reply, .cap = EMBED_SIZEOF(g_reply),
                                   .other = text, .other_cap = 64u) != EMBED_NULL);
}

// The client connects and completes the handshake.
static void client_connects(void)
{
    g_connection = host_peer_connect(HTTPS_PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, g_connection);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_scalar, .val = 0x33u, .bytes = EMBED_SIZEOF(g_scalar));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_random, .val = 0x5Au, .bytes = EMBED_SIZEOF(g_random));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_client_config, .val = 0u, .bytes = EMBED_SIZEOF(g_client_config));
    g_client_config.ephemeral_priv = g_scalar;
    g_client_config.random = g_random;
    g_client_config.peer_pub = SERVER_PUB;
    g_client_config.hostname = "example.com";
    TlsConnectionV.conn = &g_client;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_client_config;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    TlsConnectionV.out_args.out = g_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word hello = TlsConnectionV.n;
    TEST_ASSERT_GREATER_THAN_size_t(0u, hello);
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(hello, host_peer_send(g_connection, g_out, hello));
    pass();

    embed_word length = 0u;
    const embed_u8 *const flight = protocore_net_host_sent(&length);
    TEST_ASSERT_GREATER_THAN_size_t(0u, length);
    embed_word finished = 0u;
    for (embed_word at = 0u; at < length;)
    {
        const embed_word record = record_length(flight + at);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_client.rx + g_client.rx_held, .src = flight + at, .bytes = record);
        TlsConnectionV.conn = &g_client;
        TlsConnectionV.io.rx_len = record;
        TlsConnectionV.out_args.out = g_out;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_out);
        TlsConnection.process(EMBED_NULL);
        TEST_ASSERT_GREATER_OR_EQUAL_INT(0, TlsConnectionV.i32);
        finished = (embed_word)TlsConnectionV.i32;
        at += record;
    }
    TEST_ASSERT_GREATER_THAN_size_t(0u, finished);
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(finished, host_peer_send(g_connection, g_out, finished));
    pass();
    tcp_capture_reset(); // a server with tickets sends one here
}

// The server listens on the HTTPS port, and the client connects to it.
static void https_connects(void)
{
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_tls(HTTPS_PORT, SERVER_PUB, 32u, SERVER_SEED, 32u, EMBED_NULL));
    pass();
    client_connects();
}

// The client sends @p octets in one record of the inner type @p type.
static void client_sends(embed_u8 type, const void *octets, embed_word length)
{
    TlsRecordV.key.keys = &g_client.ap_tx;
    TlsRecordV.content_type = type;
    TlsRecordV.sealed.pt = (const embed_u8 *)octets;
    TlsRecordV.sealed.pt_len = length;
    TlsRecordV.out_args.out = g_out;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_out);
    TlsRecord.protect(EMBED_NULL);
    TEST_ASSERT_GREATER_THAN_size_t(0u, TlsRecordV.n);
    TEST_ASSERT_EQUAL_size_t(TlsRecordV.n, host_peer_send(g_connection, g_out, TlsRecordV.n));
}

static embed_word text_length(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = CLIENT_ROOM);
}

// A request of the size that a browser sends: more than 500 octets of header fields, all in one record.
static const char LARGE_REQUEST[] =
    "GET /hello HTTP/1.1\r\n"
    "Host: example.com\r\n"
    "Connection: keep-alive\r\n"
    "Upgrade-Insecure-Requests: 1\r\n"
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n"
    "Sec-Fetch-Site: none\r\n"
    "Sec-Fetch-Mode: navigate\r\n"
    "Sec-Fetch-Dest: document\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cookie: a=0123456789012345678901234567890123456789; b=0123456789012345678901234567890123456789; "
    "c=0123456789012345678901234567890123456789; d=0123456789012345678901234567890123456789\r\n"
    "\r\n";

void test_a_request_in_one_large_record_gets_its_answer(void)
{
    https_connects();
    TEST_ASSERT_GREATER_THAN_size_t(500u, EMBED_SIZEOF(LARGE_REQUEST));
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, EMBED_SIZEOF(LARGE_REQUEST) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 200"));
    TEST_ASSERT_TRUE(reply_has("hello from https"));

    // The connection stays, and a second request on it gets its answer too
    g_reply_length = 0u;
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, EMBED_SIZEOF(LARGE_REQUEST) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(2u, g_calls);
    TEST_ASSERT_TRUE(reply_has("hello from https"));
}

// RFC 9112 sec 9.3.2: a client "MAY 'pipeline' its requests (i.e., send multiple requests without waiting for each
// response)", and the server "MUST send the corresponding responses in the same order that the requests were received."
// The requests share one record, or a record ends in the middle of the second one.
void test_requests_in_one_record_get_their_answers(void)
{
    static const char THREE[] = "POST /hello HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nab"
                                "POST /hello HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
                                "3\r\ncde\r\n0\r\n\r\n"
                                "POST /hello HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nfghi";
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, THREE, EMBED_SIZEOF(THREE) - 1u);
    static const embed_word lengths[] = {2u, 3u, 4u};
    for (unsigned i = 0; i < 3u; i++)
    {
        g_reply_length = 0u;
        pass();
        client_reads();
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_calls);
        TEST_ASSERT_EQUAL_size_t(lengths[i], g_body_length);
        TEST_ASSERT_TRUE(reply_has("hello from https"));
    }

    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, THREE, 70u);
    pass();
    TEST_ASSERT_EQUAL_UINT(4u, g_calls);
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, THREE + 70, EMBED_SIZEOF(THREE) - 1u - 70u);
    pass();
    pass();
    TEST_ASSERT_EQUAL_UINT(6u, g_calls);
    TEST_ASSERT_EQUAL_size_t(4u, g_body_length);
}

// RFC 9110 sec 10.1.1: a client that waits for the 100 (Continue) gets it with no content, and then the final answer.
void test_a_client_that_waits_gets_a_continue(void)
{
    static const char HEAD[] = "POST /hello HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n";
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, HEAD, EMBED_SIZEOF(HEAD) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 100 Continue\r\n\r\n"));

    g_reply_length = 0u;
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, "hello", 5u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_EQUAL_size_t(5u, g_body_length);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 200"));
    TEST_ASSERT_FALSE(reply_has("HTTP/1.1 100"));
}

// The clock of a target reads 0 at the start, and again at each wrap of its 32 bits. A connection that begins in that
// millisecond gets its answer, and no 408 (RFC 9110 sec 15.5.9).
void test_a_connection_at_a_clock_of_zero_gets_its_answer(void)
{
    set_millis(0u);
    Clock.millis(Clock.internal);
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, EMBED_SIZEOF(LARGE_REQUEST) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 200"));
}

void test_a_post_with_its_body_in_another_record_gets_its_answer(void)
{
    static const char HEAD[] = "POST /hello HTTP/1.1\r\nHost: example.com\r\nContent-Length: 300\r\n\r\n";
    static char body[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = body, .val = 'b', .bytes = EMBED_SIZEOF(body));
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, HEAD, text_length(HEAD));
    pass();
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, body, EMBED_SIZEOF(body));
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(body), g_body_length);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 200"));
}

// Sends @p length octets on the connection, in parts that the window of the server takes. The server runs between them.
static void client_streams(const embed_u8 *octets, embed_word length)
{
    embed_word at = 0u;
    for (embed_word turn = 0u; at < length && turn < 4096u; turn++)
    {
        const embed_word window = host_peer_window(g_connection);
        const embed_word left = length - at;
        embed_word part = window < left ? window : left;
        part = part < 1000u ? part : 1000u; // one segment
        if (part != 0u)
        {
            at += host_peer_send(g_connection, octets + at, part);
        }
        pass();
    }
    TEST_ASSERT_EQUAL_size_t_MESSAGE(length, at, "the server stopped the upload");
}

// RFC 9112 sec 9.6: a client uploads more than the server takes, in records of the largest size. The server reads all
// of it, and the client gets the 413 and then the close_notify.
//
// RFC 9112 sec 9.3: "A server MUST read the entire request message body or close the connection after sending its
// response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request."
void test_a_refused_upload_of_many_records_gets_its_answer(void)
{
    static const char HEAD[] = "POST /hello HTTP/1.1\r\nHost: example.com\r\nContent-Length: 50000\r\n\r\n";
    static embed_u8 text[PROTOCORE_TLS_MAX_PLAINTEXT];
    static embed_u8 record[PROTOCORE_TLS_MAX_PLAINTEXT + 22u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text, .val = 'b', .bytes = EMBED_SIZEOF(text));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    https_connects();
    for (embed_word count = 0u; count < 3u; count++)
    {
        TlsRecordV.key.keys = &g_client.ap_tx;
        TlsRecordV.content_type = PROTOCORE_TLS_CT_APPLICATION_DATA;
        TlsRecordV.sealed.pt = text;
        TlsRecordV.sealed.pt_len = EMBED_SIZEOF(text);
        TlsRecordV.out_args.out = record;
        TlsRecordV.out_args.out_cap = EMBED_SIZEOF(record);
        TlsRecord.protect(EMBED_NULL);
        TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(record), TlsRecordV.n);
        client_streams(record, EMBED_SIZEOF(record));
    }
    client_reads();
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 413"));
    host_peer_close(g_connection);
    pass();
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT8(0u, g_alert[1]); // close_notify
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}

// A server that closes a connection itself leaves the entry with no start time of a request. If not, the next client on
// the entry gets a 408 at once.
void test_a_refusal_leaves_no_start_time_for_the_next_client(void)
{
    static const char HEAD[] = "POST /hello HTTP/1.1\r\nHost: example.com\r\nContent-Length: 50000\r\n\r\n";
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, HEAD, text_length(HEAD));
    pass();
    client_reads();
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 413"));
    host_peer_close(g_connection);
    pass();
    pass();
    set_millis(millis() + 2u * PROTOCORE_REQUEST_TIMEOUT_MS);
    Clock.millis(Clock.internal);
    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
    g_reply_length = 0u;
    client_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, 30u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_size_t(0u, g_reply_length);
}

// A restart ends a connection in the middle of its request. The next client gets the same pool entry. It must find no
// TLS keys of the old connection there, and no start time of the old request.
void test_a_restart_leaves_nothing_of_the_old_connection(void)
{
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, 30u);
    pass();
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    set_millis(millis() + 2u * PROTOCORE_REQUEST_TIMEOUT_MS);
    Clock.millis(Clock.internal);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, restart(EMBED_NULL));
    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
    pass();
    client_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, EMBED_SIZEOF(LARGE_REQUEST) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_TRUE(reply_has("HTTP/1.1 200"));
}

// A client that resets its connection leaves no TLS state behind. The next client gets the entry, and its answer.
void test_a_reset_of_the_client_gives_the_entry_back(void)
{
    https_connects();
    TEST_ASSERT_TRUE(protocore_tls_established(0));
    host_peer_reset(g_connection);
    pass();
    pass();
    TEST_ASSERT_FALSE(protocore_tls_established(0));
    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
    client_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, EMBED_SIZEOF(LARGE_REQUEST) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
}

// RFC 8446 sec 6.1: a client that sends its close_notify right behind the request still reads the answer.
void test_a_close_notify_behind_the_request_still_draws_the_answer(void)
{
    static const embed_u8 CLOSE_NOTIFY[2] = {1u, 0u};
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, LARGE_REQUEST, EMBED_SIZEOF(LARGE_REQUEST) - 1u);
    client_sends(PROTOCORE_TLS_CT_ALERT, CLOSE_NOTIFY, EMBED_SIZEOF(CLOSE_NOTIFY));
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_TRUE(reply_has("hello from https"));
}

// RFC 8446 sec 5.2 and sec 6.2: a forged record ends the connection with a fatal bad_record_mac. The FIN of the server
// comes behind the alert. A reset instead lets the stack of the client throw the alert away.
void test_a_forged_record_ends_with_the_alert_and_a_fin(void)
{
    static const embed_u8 FORGED[26] = {0x17, 0x03, 0x03, 0x00, 0x15};
    https_connects();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(FORGED), host_peer_send(g_connection, FORGED, EMBED_SIZEOF(FORGED)));
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT8(2u, g_alert[0]);
    TEST_ASSERT_EQUAL_UINT8(20u, g_alert[1]);
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
}

// The same end for a handshake that fails, in the clear.
void test_a_failed_handshake_ends_with_the_alert_and_a_fin(void)
{
    static const embed_u8 EARLY[6] = {0x17, 0x03, 0x03, 0x00, 0x01, 0xAA}; // application data ahead of the hello
    static const embed_u8 FATAL[7] = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 10u};
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_tls(HTTPS_PORT, SERVER_PUB, 32u, SERVER_SEED, 32u, EMBED_NULL));
    pass();
    g_connection = host_peer_connect(HTTPS_PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, g_connection);
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(EARLY), host_peer_send(g_connection, EARLY, EMBED_SIZEOF(EARLY)));
    pass();
    embed_word length = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&length);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(FATAL), length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FATAL, sent, EMBED_SIZEOF(FATAL));
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}

// The handshake of RFC 6455 sec 1.3 on the route @p request_line, in one record.
static void wss_connects(const char *request_line)
{
    static const char REST[] = "Host: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    https_connects();
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, request_line, text_length(request_line));
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, REST, EMBED_SIZEOF(REST) - 1u);
    pass();
    client_reads();
    TEST_ASSERT_TRUE(reply_has("101 Switching Protocols"));
    TEST_ASSERT_TRUE(reply_has("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    g_reply_length = 0u;
}

// Writes one frame of a client at @p out: the first octet @p head, a mask of zeros, and @p length octets of @p value.
// RFC 6455 sec 5.3: a client masks each frame. The length of the frame.
static embed_word client_frame(embed_u8 *out, embed_u8 head, char value, embed_word length)
{
    embed_word at = 0u;
    out[at++] = head;
    if (length > 125u)
    {
        out[at++] = 0x80u | 126u;
        out[at++] = (embed_u8)(length >> 8);
        out[at++] = (embed_u8)length;
    }
    else
    {
        out[at++] = (embed_u8)(0x80u | length);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out + at, .val = 0u, .bytes = 4u);
    at += 4u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out + at, .val = value, .bytes = length);
    return at + length;
}

#define WS_TEXT 0x81u  // FIN and the opcode of a text frame
#define WS_CLOSE 0x88u // FIN and the opcode of a Close frame

// One record can carry several frames, and one frame can go over the read buffer of the server. Each message gets its
// answer.
void test_a_wss_record_with_two_messages_gets_two_answers(void)
{
    static embed_u8 frames[400];
    wss_connects("GET /first HTTP/1.1\r\n");
    embed_word length = client_frame(frames, WS_TEXT, 'a', 300u);
    length += client_frame(frames + length, WS_TEXT, 'b', 2u);
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, frames, length);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(2u, g_messages[0]);
    static const embed_u8 LONG_HEAD[4] = {0x81u, 126u, 0x01u, 0x2Cu};
    static const embed_u8 SHORT_REPLY[4] = {0x81u, 2u, 'b', 'b'};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(LONG_HEAD) + 300u + EMBED_SIZEOF(SHORT_REPLY), g_reply_length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LONG_HEAD, g_reply, EMBED_SIZEOF(LONG_HEAD));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHORT_REPLY, g_reply + EMBED_SIZEOF(LONG_HEAD) + 300u, EMBED_SIZEOF(SHORT_REPLY));
    TEST_ASSERT_FALSE(host_peer_fin_seen(g_connection));
}

// The start of an HTTPS server takes a credential and an entry of the listener table. It opens nothing when it does
// not have the two.
void test_a_start_with_no_credential_or_no_entry_opens_nothing(void)
{
    static const embed_u8 KEY[32] = {1u};
    protocore_server_reset();
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTEN_FAILED,
                            begin_tls(8443u, KEY, EMBED_SIZEOF(KEY), KEY, 16u, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_NO_LISTENERS, proto_begin(EMBED_NULL));
    for (embed_word at = 0u; at < MAX_LISTENERS; at++)
    {
        TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, listen_tls((embed_u16)(8443u + at))); // explicit cast: a small number
    }
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTENER_FULL, listen_tls(9443u));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTENER_FULL,
                            begin_tls(9443u, KEY, EMBED_SIZEOF(KEY), KEY, EMBED_SIZEOF(KEY), EMBED_NULL));
    protocore_server_reset();
}

// This build has no X.509. Thus the install takes the 32 octets of a raw key alone.
void test_a_certificate_needs_the_x509_feature(void)
{
    static const embed_u8 CERTIFICATE[33] = {0x30, 0x1f};
    static const embed_u8 SEED[32] = {0u};
    TEST_ASSERT_FALSE(protocore_tls_global_init(CERTIFICATE, EMBED_SIZEOF(CERTIFICATE), SEED, EMBED_SIZEOF(SEED)));
}

// A listener with no TLS in the same build: the ring holds plain octets. Thus the poll reads the next request of a
// segment, and the frames of a WebSocket, without a record layer.
void test_a_plain_listener_of_a_tls_build_reads_plain_octets(void)
{
    static const char TWO_REQUESTS[] = "GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
                                       "GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n";
    static const char UPGRADE[] = "GET /first HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
                                  "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                  "Sec-WebSocket-Version: 13\r\n\r\n";
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(HTTP_PORT, EMBED_NULL));
    pass();
    g_connection = host_peer_connect(HTTP_PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, g_connection);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(TWO_REQUESTS) - 1u,
                             host_peer_send(g_connection, TWO_REQUESTS, EMBED_SIZEOF(TWO_REQUESTS) - 1u));
    pass();
    pass();
    TEST_ASSERT_EQUAL_UINT(2u, g_calls);

    static embed_u8 frame[16];
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(UPGRADE) - 1u,
                             host_peer_send(g_connection, UPGRADE, EMBED_SIZEOF(UPGRADE) - 1u));
    pass();
    const embed_word length = client_frame(frame, WS_TEXT, 'a', 2u);
    TEST_ASSERT_EQUAL_size_t(length, host_peer_send(g_connection, frame, length));
    pass();
    TEST_ASSERT_EQUAL_UINT(1u, g_messages[0]);
}

// Each route has its own handlers. A handler that ends the connection gets no later message, and its own close handler
// runs one time. RFC 6455 sec 5.5.1: the Close frame goes out before the connection ends.
void test_a_wss_message_goes_to_the_handler_of_its_route(void)
{
    static embed_u8 frames[32];
    static const embed_u8 CLOSED[4] = {0x88u, 2u, 0x03u, 0xE8u}; // 1000, a normal closure
    wss_connects("GET /second HTTP/1.1\r\n");
    embed_word length = client_frame(frames, WS_TEXT, 'a', 2u);
    length += client_frame(frames + length, WS_TEXT, 'b', 2u);
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, frames, length);
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT(0u, g_messages[0]);
    TEST_ASSERT_EQUAL_UINT(1u, g_messages[1]);
    TEST_ASSERT_EQUAL_UINT(0u, g_closes[0]);
    TEST_ASSERT_EQUAL_UINT(1u, g_closes[1]);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(CLOSED), g_reply_length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CLOSED, g_reply, EMBED_SIZEOF(CLOSED));
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}

// RFC 6455 sec 7.1.1 and RFC 8446 sec 6.1: the server answers a Close frame, and then it sends its close_notify and
// FIN.
void test_a_wss_close_frame_ends_with_a_close_notify_and_a_fin(void)
{
    static embed_u8 frame[16];
    static const embed_u8 CLOSED[4] = {0x88u, 2u, 0x03u, 0xE8u};
    wss_connects("GET /first HTTP/1.1\r\n");
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, frame, client_frame(frame, WS_CLOSE, 0, 0u));
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(CLOSED), g_reply_length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CLOSED, g_reply, EMBED_SIZEOF(CLOSED));
    TEST_ASSERT_EQUAL_UINT8(1u, g_alert[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_alert[1]);
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
    TEST_ASSERT_EQUAL_UINT(1u, g_closes[0]);
    TEST_ASSERT_EQUAL_UINT(0u, g_closes[1]);
}

// RFC 6455 sec 5.1: a server ends the connection on a frame with no mask, with the code 1002. No frame behind it
// counts.
void test_a_wss_frame_with_no_mask_ends_the_connection(void)
{
    static embed_u8 frames[32] = {0x81u, 2u, 'h', 'i'};
    static const embed_u8 REFUSED[4] = {0x88u, 2u, 0x03u, 0xEAu};
    wss_connects("GET /first HTTP/1.1\r\n");
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, frames, 4u + client_frame(frames + 4u, WS_TEXT, 'b', 2u));
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(REFUSED), g_reply_length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REFUSED, g_reply, EMBED_SIZEOF(REFUSED));
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
    TEST_ASSERT_EQUAL_UINT(0u, g_messages[0]);
    TEST_ASSERT_EQUAL_UINT(1u, g_closes[0]);
}

// A forged record ends the TLS connection. The application still gets the close of its WebSocket.
void test_a_forged_record_runs_the_close_handler_of_the_websocket(void)
{
    static const embed_u8 FORGED[26] = {0x17, 0x03, 0x03, 0x00, 0x15};
    wss_connects("GET /first HTTP/1.1\r\n");
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(FORGED), host_peer_send(g_connection, FORGED, EMBED_SIZEOF(FORGED)));
    pass();
    client_reads();
    TEST_ASSERT_EQUAL_UINT8(20u, g_alert[1]);
    TEST_ASSERT_EQUAL_UINT(1u, g_closes[0]);
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}
