// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the connection of the WebSocket client (services/net/ws_client/ws_client.h) over a stack.
//
// The peer of the host link is the server. It reads the key of the client from the wire, and answers with the accept
// value of that key. Each case then gives the client the frames of a server, and reads what the client sends back.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "services/net/ws_client/ws_client.h"

#include <unity.h>

#define SERVER_PORT 8080u
#define SERVER "192.0.2.2"
#define KEY_FIELD "Sec-WebSocket-Key: "
#define KEY_LENGTH 24u
#define FRAME_CAP (PROTOCORE_WS_CLIENT_BUF_SIZE + 16u)

// The fields of the answer behind its accept value, and the message sink.
static const char *g_fields;
static unsigned g_messages;
static uint8_t g_opcode;
static uint8_t g_payload[PROTOCORE_WS_CLIENT_BUF_SIZE];
static size_t g_payload_length;
static int g_conn;
static uint16_t g_port;
static uint8_t g_frame[FRAME_CAP];

static uint8_t *work(void)
{
    return protocore_ws_client_span();
}

static size_t length_of(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX);
}

static void on_message(uint8_t opcode, const uint8_t *payload, size_t length)
{
    g_messages++;
    g_opcode = opcode;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_payload, .src = payload, .bytes = length);
    g_payload_length = length;
}

static const char *in_capture(const char *text)
{
    return EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (const char *)tcp_captured(), .cap = tcp_captured_len(),
                      .other = text, .other_cap = MMGR_CARCER_MAX);
}

// The server: with a whole request on the wire, it answers one time.
static void server_answers(void)
{
    host_peer_pump();
    g_conn = host_peer_conn_to(g_port);
    if (g_conn < 0 || in_capture("\r\n\r\n") == NULL)
    {
        return;
    }
    static char key[KEY_LENGTH + 1u];
    static char accept[PROTOCORE_WS_ACCEPT_CAP];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key, .src = in_capture(KEY_FIELD) + sizeof(KEY_FIELD) - 1u,
               .bytes = KEY_LENGTH);
    const WsHandshakeArgs kept = WsClientV.handshake;
    WsClientV.handshake.key = key;
    WsClientV.handshake.accept = accept;
    WsClientV.handshake.accept_cap = sizeof(accept);
    WsClient.accept_for_key(work());
    WsClientV.handshake = kept;

    static const char HEAD[] = "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ";
    (void)host_peer_send(g_conn, HEAD, sizeof(HEAD) - 1u);
    (void)host_peer_send(g_conn, accept, length_of(accept));
    (void)host_peer_send(g_conn, g_fields, length_of(g_fields));
    protocore_net_host_on_wait = NULL;
}

static void client_drop(void)
{
    protocore_net_host_on_wait = NULL;
    WsClient.close(work());
    for (int cid = 0; cid < PROTOCORE_CLIENT_CONNS; cid++)
    {
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span());
    }
}

void setUp(void)
{
    client_drop();
    host_peer_begin();
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_ACCEPT);
    tcp_capture_reset();
    g_fields = "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    g_messages = 0u;
    g_payload_length = 0u;
    g_conn = -1;
    g_port = SERVER_PORT;
    WsClientV.handshake = (WsHandshakeArgs){.host = SERVER, .port = SERVER_PORT, .resource_name = "/chat"};
    WsClientV.msg.on_message = on_message;
    WsClient.on_message(work());
}

void tearDown(void)
{
    client_drop();
}

static embed_bool connects(void)
{
    protocore_net_host_on_wait = server_answers;
    WsClient.connect(work());
    protocore_net_host_on_wait = NULL;
    return WsClientV.ok;
}

static void session_up(void)
{
    TEST_ASSERT_TRUE(connects());
    tcp_capture_reset();
}

static embed_bool steps(void)
{
    host_peer_pump();
    WsClient.loop(work());
    const embed_bool open = WsClientV.ok;
    host_peer_pump();
    return open;
}

// Gives the client the octets of the server. The return says that the connection is open after it.
static embed_bool server_sends(const uint8_t *octets, size_t length)
{
    TEST_ASSERT_EQUAL_size_t(length, host_peer_send(g_conn, octets, length));
    return steps();
}

#define SERVER_SENDS(...) server_sends((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}))

// The client sent one frame with a mask, and this payload under it.
static void client_sent(uint8_t first, const uint8_t *payload, size_t length)
{
    const uint8_t *const wire = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_size_t(6u + length, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(first, wire[0]);
    TEST_ASSERT_EQUAL_HEX8(0x80u | length, wire[1]);
    for (size_t at = 0; at < length; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(payload[at], wire[6u + at] ^ wire[2u + (at & 3u)]);
    }
    tcp_capture_reset();
}

// The client sent a Close frame with @p code, and it closed the connection.
static void client_failed(uint16_t code)
{
    const uint8_t status[2] = {(uint8_t)(code >> 8), (uint8_t)code};
    client_sent(0x88u, status, sizeof(status));
    WsClient.connected(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// --- the opening handshake (sec 4.1) --------------------------------------------------------------------------------

// RFC 6455 sec 4.1: "The request MUST contain a |Host| header field whose value contains /host/ plus optionally ":"
// followed by /port/ (when not using the default port)". The key and the version are in the request too.
//
// RFC 6455 sec 4.1: "The method of the request MUST be GET, and the HTTP version MUST be at least 1.1."
void test_the_request_and_the_answer_open_the_connection(void)
{
    TEST_ASSERT_TRUE(connects());
    TEST_ASSERT_NOT_NULL(in_capture("GET /chat HTTP/1.1\r\nHost: " SERVER ":8080\r\n"));
    TEST_ASSERT_NOT_NULL(in_capture("\r\nSec-WebSocket-Version: 13\r\n"));
    WsClient.connected(work());
    TEST_ASSERT_TRUE(WsClientV.ok);
    TEST_ASSERT_TRUE(steps());
}

// RFC 6455 sec 4.1: "If the response lacks an |Upgrade| header field or the |Upgrade| header field contains a value
// that is not an ASCII case- insensitive match for the value 'websocket', the client MUST _Fail the WebSocket
// Connection_."
//
// RFC 6455 sec 4.1: "If the response lacks a |Connection| header field or the |Connection| header field doesn't contain
// a token that is an ASCII case-insensitive match for the value 'Upgrade', the client MUST _Fail the WebSocket
// Connection_."
//
// RFC 6455 sec 4.1: "this header field indicates the use of an extension that was not present in the client's handshake
// (the server has indicated an extension not requested by the client), the client MUST _Fail the WebSocket
// Connection_."
//
// RFC 6455 sec 4.1: "this header field indicates the use of a subprotocol that was not present in the client's
// handshake (the server has indicated a subprotocol not requested by the client), the client MUST _Fail the WebSocket
// Connection_."
void test_an_answer_that_breaks_a_rule_opens_nothing(void)
{
    static const char *const FIELDS[] = {
        "\r\nConnection: Upgrade\r\n\r\n",
        "\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
        "\r\nUpgrade: websocket\r\n\r\n",
        "\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n\r\n",
        "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: chat\r\n\r\n",
        "x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    };
    for (size_t index = 0; index < sizeof(FIELDS) / sizeof(FIELDS[0]); index++)
    {
        setUp();
        g_fields = FIELDS[index];
        TEST_ASSERT_FALSE_MESSAGE(connects(), FIELDS[index]);
        WsClient.connected(work());
        TEST_ASSERT_FALSE(WsClientV.ok);
    }
}

void test_a_subprotocol_that_the_client_offered(void)
{
    WsClientV.handshake.subprotocol = "mqtt, chat";
    g_fields = "\r\nUpgrade: WebSocket\r\nConnection: keep-alive, upgrade\r\nSec-WebSocket-Protocol: chat\r\n\r\n";
    TEST_ASSERT_TRUE(connects());
}

void test_a_server_that_does_not_answer(void)
{
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_REFUSE);
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// RFC 6455 sec 6.1: "The endpoint MUST ensure the WebSocket connection is in the OPEN state"
void test_a_connect_with_a_part_that_is_absent(void)
{
    WsClientV.handshake.host = NULL;
    TEST_ASSERT_FALSE(connects());
    WsClientV.handshake.host = SERVER;
    WsClientV.handshake.resource_name = NULL;
    TEST_ASSERT_FALSE(connects());
    WsClient.loop(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    WsClientV.msg.text = "x";
    WsClient.send_text(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// --- data frames (sec 5.4, sec 5.6) ---------------------------------------------------------------------------------

// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
void test_a_text_and_a_binary_message_come_to_the_sink(void)
{
    session_up();
    TEST_ASSERT_TRUE(SERVER_SENDS(0x81, 0x02, 'H', 'i'));
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_HEX8(WSC_OP_TEXT, g_opcode);
    TEST_ASSERT_EQUAL_MEMORY("Hi", g_payload, 2u);
    TEST_ASSERT_TRUE(SERVER_SENDS(0x82, 0x01, 0xFF));
    TEST_ASSERT_EQUAL_UINT(2u, g_messages);
    TEST_ASSERT_EQUAL_HEX8(WSC_OP_BINARY, g_opcode);
}

// RFC 6455 sec 5.4: "An endpoint MUST be capable of handling control frames in the middle of a fragmented message."
//
// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
//
// RFC 6455 sec 5.5.2: "Upon receipt of a Ping frame, an endpoint MUST send a Pong frame in response, unless it already
// received a Close frame."
void test_a_ping_between_two_fragments(void)
{
    session_up();
    TEST_ASSERT_TRUE(SERVER_SENDS(0x01, 0x02, 'H', 'e', 0x89, 0x01, 'p', 0x80, 0x03, 'l', 'l', 'o'));
    client_sent(0x8Au, (const uint8_t *)"p", 1u);
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_HEX8(WSC_OP_TEXT, g_opcode);
    TEST_ASSERT_EQUAL_size_t(5u, g_payload_length);
    TEST_ASSERT_EQUAL_MEMORY("Hello", g_payload, 5u);
}

// RFC 6455 sec 6.1: "If the data is being sent by the client, the frame(s) MUST be masked as defined in Section 5.3."
void test_the_client_sends_each_message_with_a_mask(void)
{
    session_up();
    WsClientV.msg.text = "Hi";
    WsClient.send_text(work());
    TEST_ASSERT_TRUE(WsClientV.ok);
    host_peer_pump();
    client_sent(0x81u, (const uint8_t *)"Hi", 2u);
    WsClientV.msg.data = (const uint8_t *)"\xFF";
    WsClientV.msg.len = 1u;
    WsClient.send_binary(work());
    host_peer_pump();
    client_sent(0x82u, (const uint8_t *)"\xFF", 1u);
}

// --- frames that end the connection ---------------------------------------------------------------------------------

// RFC 6455 sec 5.1: "A client MUST close a connection if it detects a masked frame."
void test_a_masked_frame_ends_the_connection(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x81, 0x82, 0, 0, 0, 0, 'H', 'i'));
    client_failed(1002u);
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
}

// RFC 6455 sec 5.2: "If a nonzero value is received and none of the negotiated extensions defines the meaning of such a
// nonzero value, the receiving endpoint MUST _Fail the WebSocket Connection_."
void test_a_reserved_bit_ends_the_connection(void)
{
    static const uint8_t FIRST[] = {0xC1, 0xA1, 0x91};
    for (size_t index = 0; index < sizeof(FIRST); index++)
    {
        setUp();
        session_up();
        TEST_ASSERT_FALSE(SERVER_SENDS(FIRST[index], 0x00));
        client_failed(1002u);
    }
}

// RFC 6455 sec 5.2: "If an unknown opcode is received, the receiving endpoint MUST _Fail the WebSocket Connection_."
void test_an_unknown_opcode_ends_the_connection(void)
{
    static const uint8_t FIRST[] = {0x83, 0x87, 0x8B, 0x8F};
    for (size_t index = 0; index < sizeof(FIRST); index++)
    {
        setUp();
        session_up();
        TEST_ASSERT_FALSE(SERVER_SENDS(FIRST[index], 0x00));
        client_failed(1002u);
    }
}

// RFC 6455 sec 5.5: "All control frames MUST have a payload length of 125 bytes or less and MUST NOT be fragmented."
void test_a_control_frame_that_is_long_or_in_parts_ends_the_connection(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x09, 0x00));
    client_failed(1002u);
    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x89, 0x7E, 0x00, 0x7E));
    client_failed(1002u);
}

// RFC 6455 sec 5.4: "The fragments of one message MUST NOT be interleaved between the fragments of another message
// unless an extension has been negotiated that can interpret the interleaving."
void test_fragments_out_of_their_order_end_the_connection(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x80, 0x01, 'x'));
    client_failed(1002u);
    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x01, 0x01, 'a', 0x81, 0x01, 'b'));
    client_failed(1002u);
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
}

// RFC 6455 sec 8.1: "When an endpoint is to interpret a byte stream as UTF-8 but finds that the byte stream is not, in
// fact, a valid UTF-8 stream, that endpoint MUST _Fail the WebSocket Connection_."
void test_a_text_that_is_not_utf8_ends_the_connection(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x81, 0x02, 0xC3, 0x28));
    client_failed(1007u);
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);

    // The sequence of one character can be in two fragments.
    setUp();
    session_up();
    TEST_ASSERT_TRUE(SERVER_SENDS(0x01, 0x01, 0xC3, 0x80, 0x01, 0xA9));
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
}

// RFC 6455 sec 10.4: "Implementations that have implementation- and/or platform-specific limitations regarding the
// frame size or total message size after reassembly from multiple frames MUST protect themselves against exceeding
// those limits." The header alone ends the connection, because the frame never comes whole.
void test_a_message_past_the_buffer_ends_the_connection(void)
{
    session_up();
    TEST_ASSERT_FALSE(
        SERVER_SENDS(0x82, 0x7E, (uint8_t)(PROTOCORE_WS_CLIENT_BUF_SIZE >> 8), (uint8_t)PROTOCORE_WS_CLIENT_BUF_SIZE));
    client_failed(1009u);

    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x82, 0x7F, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF));
    client_failed(1009u);

    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0));
    client_failed(1009u);

    // Two fragments that each fit, and a message that does not.
    setUp();
    session_up();
    const size_t half = PROTOCORE_WS_CLIENT_BUF_SIZE / 2u + 8u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_frame, .val = (uint8_t)'z', .bytes = sizeof(g_frame));
    g_frame[0] = 0x02;
    g_frame[1] = 0x7E;
    g_frame[2] = (uint8_t)(half >> 8);
    g_frame[3] = (uint8_t)half;
    TEST_ASSERT_TRUE(server_sends(g_frame, half + 4u));
    g_frame[0] = 0x80;
    TEST_ASSERT_FALSE(server_sends(g_frame, half + 4u));
    client_failed(1009u);
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
}

// --- the closing handshake (sec 5.5.1, sec 7) -----------------------------------------------------------------------

// RFC 6455 sec 5.5.1: "If an endpoint receives a Close frame and did not previously send a Close frame, the endpoint
// MUST send a Close frame in response."
void test_a_close_frame_gets_its_code_back(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x88, 0x05, 0x03, 0xE9, 'b', 'y', 'e'));
    client_failed(1001u);
    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x88, 0x00));
    client_sent(0x88u, NULL, 0u);
}

// RFC 6455 sec 5.5.1: "If there is a body, the first two bytes of the body MUST be a 2-byte unsigned integer (in
// network byte order) representing a status code with value /code/ defined in Section 7.4."
//
// RFC 6455 sec 7.4.1: "1005 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1006 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1015 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
void test_a_close_frame_with_a_body_that_breaks_a_rule(void)
{
    static const uint8_t CASES[][6] = {
        {0x88, 0x01, 0x03},       {0x88, 0x02, 0x03, 0xED}, {0x88, 0x02, 0x03, 0xEE},
        {0x88, 0x02, 0x03, 0xF7}, {0x88, 0x02, 0x03, 0xE7}, {0x88, 0x02, 0x13, 0x88},
    };
    for (size_t index = 0; index < sizeof(CASES) / sizeof(CASES[0]); index++)
    {
        setUp();
        session_up();
        TEST_ASSERT_FALSE(server_sends(CASES[index], 2u + CASES[index][1]));
        client_failed(1002u);
    }
    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x88, 0x03, 0x03, 0xE8, 0xFF));
    client_failed(1007u);
}

// RFC 6455 sec 7.1.7: "An endpoint MUST NOT continue to attempt to process data (including a responding Close frame)
// from the remote endpoint after being instructed to _Fail the WebSocket Connection_."
void test_no_frame_counts_behind_the_end(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x83, 0x00, 0x81, 0x01, 'x'));
    client_failed(1002u);
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
    setUp();
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x88, 0x00, 0x81, 0x01, 'x'));
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
}

// The last message of a server that closes the transport behind it still comes to the sink.
void test_a_message_before_the_end_of_the_transport(void)
{
    session_up();
    static const uint8_t LAST[] = {0x81, 0x01, 'x'};
    TEST_ASSERT_EQUAL_size_t(sizeof(LAST), host_peer_send(g_conn, LAST, sizeof(LAST)));
    host_peer_close(g_conn);
    (void)steps();
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_FALSE(steps());
}

// One connection at a time: the second connect ends the first connection with a Close frame.
void test_a_second_connect_ends_the_first_connection(void)
{
    session_up();
    const int first = g_conn;
    g_port = SERVER_PORT + 1u;
    host_peer_syn_answer(g_port, HOST_PEER_SYN_ACCEPT);
    WsClientV.handshake.port = g_port;
    TEST_ASSERT_TRUE(connects());
    TEST_ASSERT_EQUAL_HEX8(0x88, ((const uint8_t *)tcp_captured())[0]);
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(first) || host_peer_conn_to(SERVER_PORT) < 0);

    // A request that cannot go leaves the open connection alone.
    WsClientV.handshake.resource_name = "/a b";
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    WsClient.connected(work());
    TEST_ASSERT_TRUE(WsClientV.ok);
}

void test_the_client_closes(void)
{
    session_up();
    WsClient.close(work());
    host_peer_pump();
    client_sent(0x88u, NULL, 0u);
    WsClient.connected(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}
