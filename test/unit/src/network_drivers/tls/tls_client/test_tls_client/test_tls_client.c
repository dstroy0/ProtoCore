// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// TLS under the connections that this device opens (network_drivers/tls/tls_client/tls_client.h).
//
// The peer of the host link is a TLS 1.3 server, and the engine of this library runs its side. The HTTP client, the
// WebSocket client and the MQTT client each open a connection to it. Each other case takes one thing away: the trust,
// the right key, the right name, the time, the room for a connection, or the close_notify.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/tls/tls_client/tls_client.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "services/iot/mqtt/mqtt/mqtt.h"
#include "services/net/http_client/http_client.h"
#include "services/net/smtp/smtp.h"
#include "services/net/ws_client/ws_client.h"
#include "shared/octets/octets.h"
#include "x509_fixture.h"

#include <unity.h>

// RFC 8032 sec 7.1 TEST 1: the seed and the public key of the server.
static const embed_u8 SERVER_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                         0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                         0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                        0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                        0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

#define SERVER_PORT 8443u
#define SERVER "192.0.2.2"
#define SERVER_IPV4 0xC0000202u
#define ORIGIN "https://192.0.2.2:8443"
#define LEAF_HOST "leaf.example.com" // the name in the certificate of the fixture
#define RECORD_TEXT 1000u            // the plaintext of one record of this server

static TlsConn g_server;
static TlsConnConfig g_server_config;
static embed_u8 g_scalar[32];
static embed_u8 g_random[32];
static int g_conn;
static embed_word g_taken; // the octets of the capture that the server read
static char g_request[2048];
static embed_word g_request_length;
static embed_u8 g_queue[24576]; // what the server still has to put on the wire
static embed_word g_queue_length;
static embed_word g_queue_at;
static embed_bool g_answered;
static void (*g_answer)(void); // what the server does with the data of the client
static const char *g_reply;
static embed_word g_reply_length;
static embed_bool g_notify;
static embed_bool g_fin;
static embed_u64 g_now;
static embed_bool g_clear;     // The server speaks with no TLS yet.
static embed_bool g_greeted;   // The mail server sent its 220.
static embed_bool g_mail_data; // The mail server reads the message.
static embed_word g_mail_at;   // The octets of the request that the mail server read.
static const char *g_starttls; // The answer to STARTTLS.
static unsigned g_messages;
static embed_u8 g_payload[64];
static embed_word g_payload_length;

static embed_u64 unix_time(void)
{
    return g_now;
}

static embed_word length_of(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX);
}

static const char *in_request(const char *text)
{
    return EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = g_request, .cap = EMBED_SIZEOF(g_request), .other = text,
                      .other_cap = 64u);
}

// --- the server -----------------------------------------------------------------------------------------------------

static void server_out(void)
{
    TlsConnectionV.conn = &g_server;
    TlsConnectionV.out_args.out = g_queue + g_queue_length;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_queue) - g_queue_length;
}

static void server_sends(const void *data, embed_word length)
{
    for (embed_word at = 0u; at < length; at += RECORD_TEXT)
    {
        server_out();
        TlsConnectionV.io.data = (const embed_u8 *)data + at;
        TlsConnectionV.io.len = length - at < RECORD_TEXT ? length - at : RECORD_TEXT;
        TlsConnection.seal_app(EMBED_NULL);
        TEST_ASSERT_GREATER_THAN_size_t(0u, TlsConnectionV.n);
        g_queue_length += TlsConnectionV.n;
    }
}

static void server_notifies(void)
{
    server_out();
    TlsConnection.closing(EMBED_NULL);
    g_queue_length += TlsConnectionV.n;
}

static void server_takes(const embed_u8 *record, embed_word length)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_server.rx + g_server.rx_held, .src = record, .bytes = length);
    TlsConnectionV.conn = &g_server;
    if (g_server.state != TLS_CONN_DONE)
    {
        TlsConnectionV.io.rx_len = length;
        server_out();
        TlsConnection.process(EMBED_NULL);
        if (TlsConnectionV.i32 > 0)
        {
            g_queue_length += (embed_word)TlsConnectionV.i32;
        }
        return;
    }
    embed_word opened = 0u;
    TlsConnectionV.io.rec = g_server.rx;
    TlsConnectionV.io.rec_len = length;
    TlsConnectionV.out_args.out = (embed_u8 *)g_request + g_request_length;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_request) - g_request_length;
    TlsConnectionV.out_args.out_len = &opened;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.ok, "a record of the client did not open");
    g_request_length += opened;
}

static void answer_mail(void);

// One turn of the server: read each whole record, answer, and put as much on the wire as the client takes.
static void server_turn(void)
{
    host_peer_pump();
    if (g_conn < 0)
    {
        g_conn = host_peer_conn_to(SERVER_PORT);
    }
    if (g_conn < 0)
    {
        return;
    }
    embed_word length = 0u;
    const embed_u8 *const wire = protocore_net_host_sent(&length);
    if (g_clear)
    {
        const embed_word came = length - g_taken;
        TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(g_request) - g_request_length, came);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_request + g_request_length, .src = wire + g_taken, .bytes = came);
        g_request_length += came;
        g_taken = length;
        g_answer();
        host_peer_pump();
        return;
    }
    while (g_server.state != TLS_CONN_FAILED && length - g_taken >= 5u)
    {
        const embed_u8 *const record = wire + g_taken;
        const embed_word whole = 5u + (((embed_word)record[3] << 8) | record[4]);
        if (length - g_taken < whole)
        {
            break;
        }
        g_taken += whole;
        server_takes(record, whole);
    }
    const embed_bool speaks = (embed_bool)(g_request_length != 0u || g_answer == answer_mail);
    if (g_server.state == TLS_CONN_DONE && !g_answered && speaks && g_answer != EMBED_NULL)
    {
        g_answer();
    }
    g_queue_at += host_peer_send(g_conn, g_queue + g_queue_at, g_queue_length - g_queue_at);
    if (g_fin && g_answered && g_queue_at == g_queue_length)
    {
        host_peer_close(g_conn);
        g_fin = EMBED_FALSE;
    }
    host_peer_pump();
}

static void answer_http(void)
{
    if (in_request("\r\n\r\n") == EMBED_NULL)
    {
        return;
    }
    g_answered = EMBED_TRUE;
    server_sends(g_reply, g_reply_length);
    if (g_notify)
    {
        server_notifies();
    }
}

static void answer_ws(void)
{
    static const char FIELD[] = "Sec-WebSocket-Key: ";
    static char key[25];
    static char accept[PROTOCORE_WS_ACCEPT_CAP];
    if (in_request("\r\n\r\n") == EMBED_NULL)
    {
        return;
    }
    g_answered = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key, .src = in_request(FIELD) + EMBED_SIZEOF(FIELD) - 1u, .bytes = 24u);
    const WsHandshakeArgs kept = WsClientV.handshake;
    WsClientV.handshake.key = key;
    WsClientV.handshake.accept = accept;
    WsClientV.handshake.accept_cap = EMBED_SIZEOF(accept);
    WsClient.accept_for_key(protocore_ws_client_span());
    WsClientV.handshake = kept;
    static const char HEAD[] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                               "Sec-WebSocket-Accept: ";
    server_sends(HEAD, EMBED_SIZEOF(HEAD) - 1u);
    server_sends(accept, length_of(accept));
    server_sends("\r\n\r\n", 4u);
}

static void answer_mqtt(void)
{
    static const embed_u8 CONNACK[] = {0x20u, 0x02u, 0x00u, 0x00u};
    g_answered = EMBED_TRUE;
    server_sends(CONNACK, EMBED_SIZEOF(CONNACK));
}

// One reply of the mail server, in the clear ahead of the handshake and sealed behind it.
static void mail_replies(const char *reply)
{
    if (g_clear)
    {
        TEST_ASSERT_EQUAL_size_t(length_of(reply), host_peer_send(g_conn, reply, length_of(reply)));
        return;
    }
    server_sends(reply, length_of(reply));
}

static embed_bool mail_starts(const char *command)
{
    const embed_word length = length_of(command);
    return (embed_bool)(protocore_octets_eq(g_request + g_mail_at, command, length));
}

// A mail server (RFC 5321): one reply for each whole line, and one for the end of the message.
static void answer_mail(void)
{
    if (!g_greeted)
    {
        g_greeted = EMBED_TRUE;
        mail_replies("220 mail\r\n");
        return;
    }
    const char *const line = g_request + g_mail_at;
    const char *const end =
        EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = line, .cap = EMBED_SIZEOF(g_request) - g_mail_at,
                   .other = g_mail_data ? "\r\n.\r\n" : "\r\n", .other_cap = 6u);
    if (end == EMBED_NULL)
    {
        return;
    }
    const embed_bool upgrade = mail_starts("STARTTLS");
    const embed_bool data = mail_starts("DATA");
    const char *reply = "250 ok\r\n";
    if (mail_starts("EHLO"))
    {
        reply = g_clear ? "250-mail\r\n250 STARTTLS\r\n" : "250 mail\r\n";
    }
    else if (upgrade)
    {
        reply = g_starttls;
    }
    else if (data)
    {
        reply = "354 go on\r\n";
    }
    // The end is inside g_request. Thus the difference fits the word.
    g_mail_at = (embed_word)(end - g_request) + (g_mail_data ? 5u : 2u);
    g_mail_data = data;
    mail_replies(reply);
    if (upgrade)
    {
        g_clear = EMBED_FALSE;
    }
}

static void server_begins(void)
{
    TlsConnectionV.conn = &g_server;
    TlsConnection.release(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_scalar, .val = 0x44u, .bytes = EMBED_SIZEOF(g_scalar));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_random, .val = 0xA5u, .bytes = EMBED_SIZEOF(g_random));
    g_server_config = (TlsConnConfig){
        .ed25519_seed = SERVER_SEED, .ed25519_pub = SERVER_PUB, .ephemeral_priv = g_scalar, .random = g_random};
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_server_config;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    g_conn = -1;
    g_taken = 0u;
    g_request_length = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_request, .val = 0u, .bytes = EMBED_SIZEOF(g_request));
    g_queue_length = 0u;
    g_queue_at = 0u;
    g_answered = EMBED_FALSE;
    g_notify = EMBED_TRUE;
    g_fin = EMBED_TRUE;
    g_answer = answer_http;
    g_clear = EMBED_FALSE;
    g_greeted = EMBED_FALSE;
    g_mail_data = EMBED_FALSE;
    g_mail_at = 0u;
    g_starttls = "220 go\r\n";
    tcp_capture_reset();
}

// --- the client -----------------------------------------------------------------------------------------------------

static void trust_key(const embed_u8 *key)
{
    TlsClientV.trust = (TlsTrustArgs){.peer_pub = key};
    TlsClient.trust(protocore_tls_client_span());
}

static void trust_ca(const embed_u8 *certificate, embed_word length)
{
    TlsClientV.trust = (TlsTrustArgs){.ca_der = certificate, .ca_len = length, .unix_time = unix_time};
    TlsClient.trust(protocore_tls_client_span());
}

static void clients_close(void)
{
    protocore_net_host_on_wait = EMBED_NULL;
    WsClient.close(protocore_ws_client_span());
    Mqtt.disconnect(protocore_mqtt_span());
    for (int cid = 0; cid < PROTOCORE_CLIENT_CONNS; cid++)
    {
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span());
    }
}

void setUp(void)
{
    set_millis(0);
    clients_close();
    host_peer_begin();
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_ACCEPT);
    server_begins();
    HttpClientV.request = (HttpRequestArgs){0};
    g_now = X509_ED25519_NOT_BEFORE + 60u;
    g_messages = 0u;
    trust_key(SERVER_PUB);
    TEST_ASSERT_TRUE(TlsClientV.ok);
}

void tearDown(void)
{
    clients_close();
    TlsConnectionV.conn = &g_server;
    TlsConnection.release(EMBED_NULL);
}

static embed_i32 get(const char *url, const char *reply)
{
    g_reply = reply;
    g_reply_length = length_of(reply);
    protocore_net_host_on_wait = server_turn;
    HttpClientV.target.url = url;
    HttpClient.get(protocore_http_client_span());
    protocore_net_host_on_wait = EMBED_NULL;
    return HttpClientV.status;
}

// Open one connection to the server for @p name, and step it until it is up or closed.
static embed_bool dial(const char *name, int *cid)
{
    TcpClientV.dial = (TcpDialArgs){.ipv4 = SERVER_IPV4, .port = SERVER_PORT, .timeout_ms = 1000u, .secure_name = name};
    TcpClient.open(protocore_tcp_client_span());
    *cid = TcpClientV.i32;
    for (unsigned turn = 0u; turn < 20u && *cid >= 0; turn++)
    {
        server_turn();
        TcpClientV.cid = *cid;
        TcpClient.connected(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            return EMBED_TRUE;
        }
        TcpClient.is_closed(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            break;
        }
    }
    return EMBED_FALSE;
}

static embed_u8 alert_after_close(int cid)
{
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    TlsClient.alert(protocore_tls_client_span());
    return TlsClientV.alert;
}

// The wire has octets of zero. Thus this is a search over octets, and not over a text.
static embed_bool wire_has(const char *text)
{
    const embed_u8 *at = (const embed_u8 *)tcp_captured();
    const embed_u8 *const end = at + tcp_captured_len();
    const embed_word length = length_of(text);
    while (at != EMBED_NULL && (embed_word)(end - at) >= length)
    {
        if (protocore_octets_eq(at, text, length))
        {
            return EMBED_TRUE;
        }
        at = protocore_octet_find(at + 1u, (embed_word)(end - at) - 1u, (embed_u8)text[0]);
    }
    return EMBED_FALSE;
}

// --- https ----------------------------------------------------------------------------------------------------------

// RFC 9110 sec 4.2.2: "A client MUST ensure that its HTTP requests for an "https" resource are secured".
void test_an_https_request_gets_its_answer(void)
{
    TEST_ASSERT_EQUAL_INT32(200, get(ORIGIN "/a?b=1", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"));
    TEST_ASSERT_EQUAL_size_t(5u, HttpClientV.body_len);
    TEST_ASSERT_EQUAL_MEMORY("hello", HttpClientV.body, 5u);
    TEST_ASSERT_NOT_NULL(in_request("GET /a?b=1 HTTP/1.1\r\nHost: 192.0.2.2:8443\r\n"));
    TEST_ASSERT_FALSE_MESSAGE(wire_has("HTTP/1.1"), "the request went out in the clear");
}

// An answer in several records, each one larger than one read of the transport can bring.
void test_an_answer_in_many_records_arrives_whole(void)
{
    static char reply[PROTOCORE_HTTP_CLIENT_BUF_SIZE];
    static const char HEAD[] = "HTTP/1.1 200 OK\r\n\r\n";
    EMBED_CALL(memor.set, MemoriaCfg, .dst = reply, .val = (embed_u8)'d', .bytes = EMBED_SIZEOF(reply));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = reply, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    reply[EMBED_SIZEOF(reply) - 2u] = '\0';
    TEST_ASSERT_EQUAL_INT32(200, get(ORIGIN "/", reply));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(reply) - 2u - (EMBED_SIZEOF(HEAD) - 1u), HttpClientV.body_len);
    TEST_ASSERT_EACH_EQUAL_UINT8('d', HttpClientV.body, HttpClientV.body_len);
}

// RFC 9112 sec 9.8: "A response that has neither chunked transfer coding nor Content-Length is complete only if a valid
// closure alert has been received."
void test_a_close_with_no_close_notify_does_not_end_a_message(void)
{
    g_notify = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, get(ORIGIN "/", "HTTP/1.1 200 OK\r\n\r\nhal"));
    clients_close();
    server_begins();
    g_notify = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE,
                            get(ORIGIN "/", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhal"));
    clients_close();
    server_begins();
    g_notify = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT32(200, get(ORIGIN "/", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhal"));
    TEST_ASSERT_EQUAL_size_t(3u, HttpClientV.body_len);
}

// --- the identity of the server (RFC 9110 sec 4.3.4) ----------------------------------------------------------------

void test_a_device_that_trusts_nothing_opens_no_connection(void)
{
    trust_key(EMBED_NULL);
    TEST_ASSERT_FALSE(TlsClientV.ok);
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_TLS, get(ORIGIN "/", ""));
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());

    TlsClientV.trust = (TlsTrustArgs){.ca_der = X509_CA_ED25519_DER, .ca_len = EMBED_SIZEOF(X509_CA_ED25519_DER)};
    TlsClient.trust(protocore_tls_client_span());
    TEST_ASSERT_FALSE_MESSAGE(TlsClientV.ok, "a CA with no clock cannot check a certificate");
}

// RFC 9110 sec 4.3.4: "To establish a secured connection to dereference a URI, a client MUST verify that the service's
// identity is an acceptable match for the URI's origin server."
void test_a_server_with_another_key_gets_no_request(void)
{
    static embed_u8 other[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = SERVER_PUB, .bytes = EMBED_SIZEOF(other));
    other[0] ^= 1u;
    trust_key(other);
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_TLS, get(ORIGIN "/secret", "HTTP/1.1 200 OK\r\n\r\n"));
    TEST_ASSERT_EQUAL_size_t(0u, g_request_length);
    TlsClient.alert(protocore_tls_client_span());
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_CERTIFICATE_UNKNOWN, TlsClientV.alert);
}

// The alert is that of the last connection. One that the peer refuses has no handshake, and thus no alert.
void test_a_connection_with_no_handshake_has_no_alert(void)
{
    static embed_u8 other[32];
    int cid = -1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = SERVER_PUB, .bytes = EMBED_SIZEOF(other));
    other[0] ^= 1u;
    trust_key(other);
    TEST_ASSERT_FALSE(dial(SERVER, &cid));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_CERTIFICATE_UNKNOWN, alert_after_close(cid));
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_REFUSE);
    TEST_ASSERT_FALSE(dial(SERVER, &cid));
    TEST_ASSERT_EQUAL_UINT8(0u, alert_after_close(cid));
}

static void server_presents_certificate(void)
{
    g_server_config.ed25519_seed = X509_ED25519_LEAF_SEED;
    g_server_config.ed25519_pub = EMBED_NULL;
    g_server_config.cert_der = X509_ED25519_DER;
    g_server_config.cert_len = EMBED_SIZEOF(X509_ED25519_DER);
}

void test_a_certificate_of_the_ca_speaks_for_its_name(void)
{
    int cid = -1;
    trust_ca(X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    TEST_ASSERT_TRUE(TlsClientV.ok);
    server_presents_certificate();
    TEST_ASSERT_TRUE(dial(LEAF_HOST, &cid));
    TEST_ASSERT_TRUE_MESSAGE(wire_has(LEAF_HOST), "the ClientHello has no server_name");
}

void test_a_certificate_for_another_name_ends_the_connection(void)
{
    int cid = -1;
    trust_ca(X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    server_presents_certificate();
    TEST_ASSERT_FALSE(dial("other.example", &cid));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_CERTIFICATE_UNKNOWN, alert_after_close(cid));
}

void test_a_certificate_out_of_its_time_ends_the_connection(void)
{
    int cid = -1;
    trust_ca(X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    server_presents_certificate();
    g_now = X509_ED25519_NOT_AFTER + 60u;
    TEST_ASSERT_FALSE(dial(LEAF_HOST, &cid));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_CERTIFICATE_EXPIRED, alert_after_close(cid));
}

// RFC 9110 sec 4.3.4: "if the host is a literal IP address (Section 4.3.5), the reference identity is an IP-ID". The
// certificate of the fixture has names alone. Thus it speaks for no address.
void test_a_certificate_with_no_address_does_not_speak_for_one(void)
{
    int cid = -1;
    trust_ca(X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    server_presents_certificate();
    TEST_ASSERT_FALSE(dial(SERVER, &cid));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_CERTIFICATE_UNKNOWN, alert_after_close(cid));
}

// RFC 6066 sec 3: "Literal IPv4 and IPv6 addresses are not permitted in "HostName"."
void test_an_address_is_not_a_server_name(void)
{
    int cid = -1;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    TEST_ASSERT_FALSE(wire_has(SERVER));
}

// --- the transport --------------------------------------------------------------------------------------------------

void test_a_connection_with_no_room_for_tls_does_not_open(void)
{
    int first = -1;
    int second = -1;
    TEST_ASSERT_TRUE(dial(SERVER, &first));
    TEST_ASSERT_FALSE(dial(SERVER, &second));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_TCP_CLIENT_NO_TLS, second);
    TcpClientV.cid = first;
    TcpClient.close(protocore_tcp_client_span());
    server_begins();
    TEST_ASSERT_TRUE_MESSAGE(dial(SERVER, &second), "a close gives the room back");
}

// One dial that asks for TLS must not secure the next one, and a dial with no TLS stays in the clear.
void test_the_next_dial_is_plain_again(void)
{
    int cid = -1;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    TEST_ASSERT_NULL(TcpClientV.dial.secure_name);
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    tcp_capture_reset();
    TcpClient.open(protocore_tcp_client_span());
    TcpClientV.cid = TcpClientV.i32;
    host_peer_pump();
    TcpClientV.io.data = "plain";
    TcpClientV.io.len = 5u;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    host_peer_pump();
    TEST_ASSERT_TRUE(wire_has("plain"));
}

// Each byte of a send goes out, or none. The room is a count of plaintext.
void test_a_send_past_the_room_sends_nothing(void)
{
    static const embed_u8 OCTETS[4096] = {0};
    int cid = -1;
    g_answer = EMBED_NULL;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    server_turn();
    host_peer_room(host_peer_stack_pcb(g_conn), 1000u);
    TcpClientV.cid = cid;
    TcpClient.sndbuf(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_size_t(1000u - PROTOCORE_TLS_KEY_UPDATE_REC - PROTOCORE_TLS_RECORD_ADDS, TcpClientV.n);
    const embed_word room = TcpClientV.n;
    TcpClientV.io.data = OCTETS;
    TcpClientV.io.len = room + 1u;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TcpClientV.io.len = room;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    server_turn();
    TEST_ASSERT_EQUAL_size_t(room, g_request_length);
}

// The server asks for a KeyUpdate, and moves its own write keys by the rule of RFC 8446 sec 7.2.
static void server_asks_for_keys(void)
{
    static const embed_u8 ASKS[5] = {24u, 0u, 0u, 1u, 1u};
    static embed_u8 work[IDEMIP_HKDF_WORK_BYTES] __attribute__((aligned(8)));
    embed_u8 next[TLS13_SECRET_MAX];
    TlsRecordV.key.keys = &g_server.ap_tx;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.sealed.pt = ASKS;
    TlsRecordV.sealed.pt_len = EMBED_SIZEOF(ASKS);
    TlsRecordV.out_args.out = g_queue + g_queue_length;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_queue) - g_queue_length;
    TlsRecord.protect(EMBED_NULL);
    g_queue_length += TlsRecordV.n;
    embed_u8 *const secret = g_server.ks.s + TLS13_KS_SERVER_AP;
    const HkdfLabel terms = {.secret = secret, .prefix = "tls13 ", .label = "traffic upd"};
    TEST_ASSERT_TRUE(hkdf.expand_label(work, g_server.ks.len, &terms, next, g_server.ks.len));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = secret, .src = next, .bytes = g_server.ks.len);
    TlsRecordV.key.keys = &g_server.ap_tx;
    TlsRecordV.key.cipher = g_server.cfg->cipher;
    TlsRecordV.key.secret = next;
    TlsRecord.keys_derive(EMBED_NULL);
}

// RFC 8446 sec 4.6.3: a server that asks for a KeyUpdate gets one ahead of the next data of the client.
// Each side then goes on with new keys. The test moves the keys of the server by the rule of sec 7.2.
void test_rfc8446_s4_6_3_a_server_asks_for_new_keys(void)
{
    char got[8] = {0};
    int cid = -1;
    g_answer = EMBED_NULL;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    server_turn();
    server_asks_for_keys();
    server_sends("data", 4u);
    server_turn();
    TcpClientV.cid = cid;
    TcpClientV.io.buf = (embed_u8 *)got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_size_t(4u, TcpClientV.n);
    TEST_ASSERT_EQUAL_STRING("data", got);
    TcpClientV.io.data = "answer";
    TcpClientV.io.len = 6u;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    server_turn();
    TEST_ASSERT_EQUAL_size_t(6u, g_request_length);
    TEST_ASSERT_EQUAL_MEMORY("answer", g_request, 6u);
    TEST_ASSERT_FALSE(g_server.key_update_due);
    TEST_ASSERT_EQUAL_UINT64(1u, g_server.ap_rx.seq); // the one record that came under the new key
}

// The client owes a KeyUpdate, and the server reset the connection. The KeyUpdate cannot go out. Thus the send fails,
// and the client does not go on with keys that the server does not know.
void test_a_key_update_with_no_connection_fails_the_send(void)
{
    int cid = -1;
    g_answer = EMBED_NULL;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    server_turn();
    server_asks_for_keys();
    server_turn();
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    host_peer_reset(g_conn);
    host_peer_pump();
    TcpClientV.cid = cid;
    TcpClientV.io.data = "";
    TcpClientV.io.len = 0u;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
}

// RFC 8446 sec 5.2: a record that does not open ends the connection with bad_record_mac.
void test_a_record_that_does_not_open_ends_the_connection(void)
{
    embed_u8 octets[16];
    int cid = -1;
    g_answer = EMBED_NULL;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    server_turn();
    server_sends("data", 4u);
    g_queue[g_queue_length - 1u] ^= 1u;
    server_turn();
    TcpClientV.cid = cid;
    TcpClientV.io.buf = octets;
    TcpClientV.io.cap = EMBED_SIZEOF(octets);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_size_t(0u, TcpClientV.n);
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClient.ended(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_BAD_RECORD_MAC, alert_after_close(cid));
}

// RFC 8446 sec 5.2: "The length MUST NOT exceed 2^14 + 256 bytes. An endpoint that receives a record that exceeds this
// length MUST terminate the connection with a "record_overflow" alert."
void test_rfc8446_s5_2_a_record_past_the_longest_ends_the_connection(void)
{
    static const embed_u8 HEADER[5] = {PROTOCORE_TLS_CT_APPLICATION_DATA, 3u, 3u, 0x41u, 0x01u}; // 2^14 + 257
    int cid = -1;
    g_answer = EMBED_NULL;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    server_turn();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_queue + g_queue_length, .src = HEADER, .bytes = EMBED_SIZEOF(HEADER));
    g_queue_length += EMBED_SIZEOF(HEADER);
    server_turn();
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_size_t(0u, TcpClientV.n);
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_RECORD_OVERFLOW, alert_after_close(cid));
}

// RFC 9112 sec 9.8: "Clients MUST send a closure alert before closing the connection."
void test_a_close_sends_a_close_notify(void)
{
    int cid = -1;
    g_answer = EMBED_NULL;
    TEST_ASSERT_TRUE(dial(SERVER, &cid));
    server_turn();
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    server_turn();
    TEST_ASSERT_TRUE(g_server.read_closed);
}

// --- wss and mqtts --------------------------------------------------------------------------------------------------

static void on_ws_message(embed_u8 opcode, const embed_u8 *payload, embed_word length)
{
    (void)opcode;
    g_messages++;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_payload, .src = payload, .bytes = length);
    g_payload_length = length;
}

// RFC 6455 sec 4.1: "If /secure/ is true, the client MUST perform a TLS handshake over the connection after opening the
// connection and before sending the handshake data"
//
// RFC 6455 sec 4.1: "all further communication on this channel MUST run through the encrypted tunnel"
//
// RFC 6455 sec 10.6: "WebSocket implementations MUST support TLS"
void test_a_wss_connection_carries_its_messages(void)
{
    static const embed_u8 HELLO[] = {0x81u, 0x02u, 'h', 'i'};
    g_answer = answer_ws;
    g_fin = EMBED_FALSE;
    WsClientV.msg.on_message = on_ws_message;
    WsClient.on_message(protocore_ws_client_span());
    WsClientV.handshake =
        (WsHandshakeArgs){.host = SERVER, .port = SERVER_PORT, .resource_name = "/chat", .secure = EMBED_TRUE};
    protocore_net_host_on_wait = server_turn;
    WsClient.connect(protocore_ws_client_span());
    protocore_net_host_on_wait = EMBED_NULL;
    TEST_ASSERT_TRUE(WsClientV.ok);
    TEST_ASSERT_FALSE(wire_has("GET /chat"));

    server_sends(HELLO, EMBED_SIZEOF(HELLO));
    server_turn();
    WsClient.loop(protocore_ws_client_span());
    TEST_ASSERT_TRUE(WsClientV.ok);
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_MEMORY("hi", g_payload, 2u);

    const embed_word before = g_request_length;
    WsClientV.msg.text = "back";
    WsClient.send_text(protocore_ws_client_span());
    TEST_ASSERT_TRUE(WsClientV.ok);
    server_turn();
    TEST_ASSERT_EQUAL_size_t(before + 10u, g_request_length); // two octets, the mask and the text
}

void test_an_mqtts_session_comes_up(void)
{
    g_answer = answer_mqtt;
    g_fin = EMBED_FALSE;
    MqttV.server = (MqttServerArgs){.host = SERVER, .port = SERVER_PORT, .use_tls = EMBED_TRUE};
    MqttV.session = (MqttSessionArgs){
        .client_id = "c", .user_name = "user", .password = "password", .keep_alive = 10u, .clean_session = EMBED_TRUE};
    MqttV.will = (MqttWillArgs){0};
    Mqtt.connect(protocore_mqtt_span());
    TEST_ASSERT_TRUE(MqttV.ok);
    for (unsigned turn = 0u; turn < 12u; turn++)
    {
        server_turn();
        Mqtt.loop(protocore_mqtt_span());
    }
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x10u, g_request[0]);
    TEST_ASSERT_FALSE_MESSAGE(wire_has("password"), "the password went out in the clear");
}

// With no trust there is no connection, and the password stays in the device.
void test_an_mqtts_session_needs_a_trust(void)
{
    trust_key(EMBED_NULL);
    MqttV.server = (MqttServerArgs){.host = SERVER, .port = SERVER_PORT, .use_tls = EMBED_TRUE};
    MqttV.session = (MqttSessionArgs){.client_id = "c", .clean_session = EMBED_TRUE};
    MqttV.will = (MqttWillArgs){0};
    Mqtt.connect(protocore_mqtt_span());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
}

// --- mail (RFC 8314) ------------------------------------------------------------------------------------------------

static void (*g_turn)(void) = server_turn; ///< what the server does while the client waits
static SmtpResult mail_goes(SmtpSecurity security)
{
    g_answer = answer_mail;
    g_fin = EMBED_FALSE;
    SmtpV.session =
        (SmtpSessionArgs){.host = SERVER, .port = SERVER_PORT, .security = security, .client_name = "device"};
    SmtpV.auth = (SmtpAuthArgs){0};
    SmtpV.envelope = (SmtpEnvelopeArgs){.reverse_path = "a@x.test", .forward_path = "b@x.test"};
    SmtpV.content = (SmtpContentArgs){.subject = "alarm", .body = "the tank is full"};
    protocore_net_host_on_wait = g_turn;
    Smtp.send(protocore_smtp_span());
    protocore_net_host_on_wait = EMBED_NULL;
    return SmtpV.result;
}

// RFC 8314 sec 3.3: with implicit TLS, the handshake comes ahead of the first octet of SMTP.
void test_mail_over_implicit_tls_arrives(void)
{
    TEST_ASSERT_EQUAL_INT(SMTP_OK, mail_goes(SMTP_TLS));
    TEST_ASSERT_NOT_NULL(in_request("the tank is full"));
    TEST_ASSERT_FALSE(wire_has("EHLO"));
}

// RFC 3207 sec 4: "After receiving a 220 response to a STARTTLS command, the client MUST start the TLS negotiation
// before giving any other SMTP commands." Behind the handshake it sends EHLO again (sec 4.2).
void test_mail_after_starttls_arrives(void)
{
    g_clear = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(SMTP_OK, mail_goes(SMTP_STARTTLS));
    TEST_ASSERT_NOT_NULL(in_request("the tank is full"));
    TEST_ASSERT_TRUE(wire_has("STARTTLS"));
    TEST_ASSERT_FALSE_MESSAGE(wire_has("the tank is full"), "the message went out in the clear");
}

void test_mail_to_a_server_with_another_key_does_not_go(void)
{
    static embed_u8 other[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = SERVER_PUB, .bytes = EMBED_SIZEOF(other));
    other[31] ^= 1u;
    trust_key(other);
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_TLS, mail_goes(SMTP_TLS));
    TEST_ASSERT_EQUAL_size_t(0u, g_request_length);
    clients_close();
    server_begins();
    g_clear = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_TLS, mail_goes(SMTP_STARTTLS));
    TEST_ASSERT_NULL(in_request("MAIL"));
}

// The server opens the connection and never answers the ClientHello. The limit of the session ends the wait.
void test_mail_to_a_server_with_no_handshake_ends_in_time(void)
{
    g_turn = host_peer_pump;
    const SmtpResult result = mail_goes(SMTP_TLS);
    g_turn = server_turn;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_TLS, result);
    TEST_ASSERT_UINT32_WITHIN(1000u, PROTOCORE_SMTP_TIMEOUT_MS, millis());
}

// A server that does not open is no failure of TLS, and a device that trusts nothing cannot switch a session to TLS.
void test_a_failure_before_the_handshake_has_its_own_error(void)
{
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_REFUSE);
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_CONNECT, mail_goes(SMTP_TLS));
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_CONNECT, get(ORIGIN "/", ""));
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_ACCEPT);
    clients_close();
    server_begins();
    g_clear = EMBED_TRUE;
    trust_key(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_TLS, mail_goes(SMTP_STARTTLS));
    TEST_ASSERT_NULL(in_request("MAIL"));
}

// Octets that came in the clear must not count behind the switch to TLS. Thus the switch refuses a connection that has
// some of them.
void test_tls_does_not_start_behind_octets_in_the_clear(void)
{
    g_clear = EMBED_TRUE;
    g_answer = answer_mail;
    TcpClientV.dial = (TcpDialArgs){.ipv4 = SERVER_IPV4, .port = SERVER_PORT, .timeout_ms = 1000u};
    TcpClient.open(protocore_tcp_client_span());
    const int cid = TcpClientV.i32;
    server_turn();
    TcpClientV.cid = cid;
    TcpClientV.dial.secure_name = SERVER;
    TcpClient.secure(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TEST_ASSERT_NULL(TcpClientV.dial.secure_name);
    embed_u8 greeting[32];
    TcpClientV.io.buf = greeting;
    TcpClientV.io.cap = EMBED_SIZEOF(greeting);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_size_t(10u, TcpClientV.n);
    TcpClientV.dial.secure_name = SERVER;
    TcpClient.secure(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
}

// RFC 6455 sec 4.1: "If this fails (e.g., the server's certificate could not be verified), then the client MUST _Fail
// the WebSocket Connection_ and abort the connection."
void test_a_wss_connection_to_a_server_with_another_key_fails(void)
{
    static embed_u8 other[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = SERVER_PUB, .bytes = EMBED_SIZEOF(other));
    other[7] ^= 1u;
    trust_key(other);
    g_answer = answer_ws;
    WsClientV.handshake =
        (WsHandshakeArgs){.host = SERVER, .port = SERVER_PORT, .resource_name = "/chat", .secure = EMBED_TRUE};
    protocore_net_host_on_wait = server_turn;
    WsClientV.ok = EMBED_TRUE; // the call must write its own result
    WsClient.connect(protocore_ws_client_span());
    protocore_net_host_on_wait = EMBED_NULL;
    TEST_ASSERT_FALSE(WsClientV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, g_request_length);
}
