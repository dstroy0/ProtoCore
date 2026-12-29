// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the connection of the WebSocket client (services/net/ws_client/ws_client.h) over a stack.
//
// The peer of the host link is the server. It reads the key of the client from the wire, and answers with the accept
// value of that key. Each case then gives the client the frames of a server, and reads what the client sends back.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/presentation/codec/base64/base64.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "services/net/ws_client/ws_client.h"
#include "shared/octets/octets.h"

#include <unity.h>

#define SERVER_PORT 8080u
#define SERVER "192.0.2.2"
#define KEY_FIELD "Sec-WebSocket-Key: "
#define KEY_LENGTH 24u
#define FRAME_CAP (PROTOCORE_WS_CLIENT_BUF_SIZE + 16u)

// The fields of the answer behind its accept value, and the message sink.
static const char *g_fields;
static unsigned g_messages;
static embed_u8 g_opcode;
static embed_u8 g_payload[PROTOCORE_WS_CLIENT_BUF_SIZE];
static embed_word g_payload_length;
static int g_conn;
static embed_u16 g_port;
static embed_u8 g_frame[FRAME_CAP];

static embed_u8 *work(void)
{
    return protocore_ws_client_span();
}

static embed_word length_of(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX);
}

static void on_message(embed_u8 opcode, const embed_u8 *payload, embed_word length)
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
    if (g_conn < 0 || in_capture("\r\n\r\n") == EMBED_NULL)
    {
        return;
    }
    static char key[KEY_LENGTH + 1u];
    static char accept[PROTOCORE_WS_ACCEPT_CAP];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key, .src = in_capture(KEY_FIELD) + EMBED_SIZEOF(KEY_FIELD) - 1u,
               .bytes = KEY_LENGTH);
    const WsHandshakeArgs kept = WsClientV.handshake;
    WsClientV.handshake.key = key;
    WsClientV.handshake.accept = accept;
    WsClientV.handshake.accept_cap = EMBED_SIZEOF(accept);
    WsClient.accept_for_key(work());
    WsClientV.handshake = kept;

    static const char HEAD[] = "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ";
    (void)host_peer_send(g_conn, HEAD, EMBED_SIZEOF(HEAD) - 1u);
    (void)host_peer_send(g_conn, accept, length_of(accept));
    (void)host_peer_send(g_conn, g_fields, length_of(g_fields));
    protocore_net_host_on_wait = EMBED_NULL;
}

static void client_drop(void)
{
    protocore_net_host_on_wait = EMBED_NULL;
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
    WsClientV.ok = EMBED_TRUE; // the call must write its own result
    WsClient.connect(work());
    protocore_net_host_on_wait = EMBED_NULL;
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
static embed_bool server_sends(const embed_u8 *octets, embed_word length)
{
    TEST_ASSERT_EQUAL_size_t(length, host_peer_send(g_conn, octets, length));
    return steps();
}

#define SERVER_SENDS(...) server_sends((const embed_u8[]){__VA_ARGS__}, EMBED_SIZEOF(((const embed_u8[]){__VA_ARGS__})))

// The client sent one frame with a mask, and this payload under it.
static void client_sent(embed_u8 first, const embed_u8 *payload, embed_word length)
{
    const embed_u8 *const wire = (const embed_u8 *)tcp_captured();
    TEST_ASSERT_EQUAL_size_t(6u + length, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(first, wire[0]);
    TEST_ASSERT_EQUAL_HEX8(0x80u | length, wire[1]);
    for (embed_word at = 0; at < length; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(payload[at], wire[6u + at] ^ wire[2u + (at & 3u)]);
    }
    tcp_capture_reset();
}

// The client sent a Close frame with @p code, and it closed the connection.
static void client_failed(embed_u16 code)
{
    const embed_u8 status[2] = {(embed_u8)(code >> 8), (embed_u8)code};
    client_sent(0x88u, status, EMBED_SIZEOF(status));
    WsClient.connected(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// --- the opening handshake (sec 4.1) --------------------------------------------------------------------------------

// RFC 6455 sec 4.1: "The request MUST contain a |Host| header field whose value contains /host/ plus optionally ":"
// followed by /port/ (when not using the default port)". The key and the version are in the request too.
//
// RFC 6455 sec 4.1: "The method of the request MUST be GET, and the HTTP version MUST be at least 1.1."
//
// RFC 6455 sec 4.1: "Once a connection to the server has been established (including a connection via a proxy or over a
// TLS-encrypted tunnel), the client MUST send an opening handshake to the server."
//
// RFC 6455 sec 4.1: "the client MUST wait for a response from the server before sending any further data."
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
//
// RFC 6455 sec 4.1: "If the server's response does not conform to the requirements for the server's handshake as
// defined in this section and in Section 4.2.2, the client MUST _Fail the WebSocket Connection_."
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
    TEST_ASSERT_TRUE_MESSAGE(connects(), "the correct answer opens the connection");
    for (embed_word index = 0; index < EMBED_SIZEOF(FIELDS) / EMBED_SIZEOF(FIELDS[0]); index++)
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

// RFC 9112 sec 5.2: "A user agent that receives an obs-fold in a response message that is not within a "message/http"
// container MUST replace each received obs-fold with one or more SP octets".
void test_a_folded_field_opens_the_connection(void)
{
    g_fields = "\r\nUpgrade:\r\n websocket\r\nConnection: keep-alive,\r\n\tUpgrade\r\n\r\n";
    TEST_ASSERT_TRUE(connects());
}

// RFC 9112 sec 2.2: "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR
// with SP before processing the element".
void test_a_bare_cr_ends_no_field(void)
{
    g_fields = "\r\nA: b\rUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    TEST_ASSERT_FALSE(connects());
    setUp();
    g_fields = "\r\nA: b\r\n\rB: c\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    TEST_ASSERT_TRUE(connects());
}

// RFC 6455 sec 4.1: "If the connection could not be opened, either because a direct connection failed or because any
// proxy used returned an error, then the client MUST _Fail the WebSocket Connection_ and abort the connection attempt."
void test_a_server_that_does_not_answer(void)
{
    WsClientV.ok = EMBED_TRUE; // the call must write its own result
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_REFUSE);
    WsClientV.ok = EMBED_TRUE;
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// RFC 6455 sec 6.1: "The endpoint MUST ensure the WebSocket connection is in the OPEN state"
//
// RFC 6455 sec 4.1: "If any of the components are invalid, the client MUST _Fail the WebSocket Connection_ and abort
// these steps."
void test_a_connect_with_a_part_that_is_absent(void)
{
    WsClientV.handshake.host = EMBED_NULL;
    TEST_ASSERT_FALSE(connects());
    WsClientV.handshake.host = SERVER;
    WsClientV.handshake.resource_name = EMBED_NULL;
    TEST_ASSERT_FALSE(connects());
    WsClient.loop(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    WsClientV.msg.text = "x";
    WsClient.send_text(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// Copies the key that the client sent into @p key, and gives its octets back in @p raw.
static embed_word key_sent(char *key, embed_u8 *raw, embed_word cap)
{
    const char *const field = in_capture(KEY_FIELD);
    TEST_ASSERT_NOT_NULL(field);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key, .src = field + EMBED_SIZEOF(KEY_FIELD) - 1u, .bytes = KEY_LENGTH);
    TEST_ASSERT_EQUAL_CHAR('\r', field[EMBED_SIZEOF(KEY_FIELD) - 1u + KEY_LENGTH]);
    Base64V.decode_args.src = key;
    Base64V.decode_args.dst = raw;
    Base64V.decode_args.dst_cap = cap;
    Base64.decode(work());
    return (embed_word)Base64V.n; // The key has 24 characters at most.
}

// RFC 6455 sec 4.1: "The value of this header field MUST be a nonce consisting of a randomly selected 16-byte value
// that has been base64-encoded"
//
// RFC 6455 sec 4.1: "The nonce MUST be selected randomly for each connection."
void test_each_connection_has_a_new_key(void)
{
    static char first[KEY_LENGTH + 1u];
    static char second[KEY_LENGTH + 1u];
    static embed_u8 raw[24];
    TEST_ASSERT_TRUE(connects());
    TEST_ASSERT_EQUAL_UINT32(16u, key_sent(first, raw, EMBED_SIZEOF(raw)));
    setUp();
    TEST_ASSERT_TRUE(connects());
    TEST_ASSERT_EQUAL_UINT32(16u, key_sent(second, raw, EMBED_SIZEOF(raw)));
    TEST_ASSERT_TRUE(!protocore_octets_eq(first, second, KEY_LENGTH));
}

// --- data frames (sec 5.4, sec 5.6) ---------------------------------------------------------------------------------

// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
//
// RFC 6455 sec 6.2: "Incoming data MUST be parsed as WebSocket frames as defined in Section 5.2."
//
// RFC 6455 sec 6.2: "Upon receiving a data frame (Section 5.6), the endpoint MUST note the /type/ of the data as
// defined by the opcode (frame-opcode) from Section 5.2."
//
// RFC 6455 sec 6.2: "Subsequent data frames MUST be interpreted as belonging to a new WebSocket message."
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
//
// RFC 6455 sec 5.4: "Message fragments MUST be delivered to the recipient in the order sent by the sender."
//
// RFC 6455 sec 6.2: "If a control frame (Section 5.5) is received, the frame MUST be handled as defined by Section
// 5.5."
void test_a_ping_between_two_fragments(void)
{
    session_up();
    TEST_ASSERT_TRUE(SERVER_SENDS(0x01, 0x02, 'H', 'e', 0x89, 0x01, 'p', 0x80, 0x03, 'l', 'l', 'o'));
    client_sent(0x8Au, (const embed_u8 *)"p", 1u);
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_HEX8(WSC_OP_TEXT, g_opcode);
    TEST_ASSERT_EQUAL_size_t(5u, g_payload_length);
    TEST_ASSERT_EQUAL_MEMORY("Hello", g_payload, 5u);
}

// RFC 6455 sec 6.1: "If the data is being sent by the client, the frame(s) MUST be masked as defined in Section 5.3."
//
// RFC 6455 sec 5.1: "a client MUST mask all frames that it sends to the server"
void test_the_client_sends_each_message_with_a_mask(void)
{
    session_up();
    WsClientV.msg.text = "Hi";
    WsClient.send_text(work());
    TEST_ASSERT_TRUE(WsClientV.ok);
    host_peer_pump();
    client_sent(0x81u, (const embed_u8 *)"Hi", 2u);
    WsClientV.msg.data = (const embed_u8 *)"\xFF";
    WsClientV.msg.len = 1u;
    WsClient.send_binary(work());
    host_peer_pump();
    client_sent(0x82u, (const embed_u8 *)"\xFF", 1u);
}

// Two frames with the same text have two masks.
//
// RFC 6455 sec 5.3: "When preparing a masked frame, the client MUST pick a fresh masking key from the set of allowed
// 32-bit values."
//
// RFC 6455 sec 10.3: "Clients MUST choose a new masking key for each frame, using an algorithm that cannot be predicted
// by end applications that provide data."
//
// RFC 6455 sec 5.3: "the masking key MUST be derived from a strong source of entropy"
void test_each_frame_has_a_new_mask(void)
{
    static embed_u8 first[4];
    session_up();
    WsClientV.msg.text = "Hi";
    WsClient.send_text(work());
    host_peer_pump();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = first, .src = (const embed_u8 *)tcp_captured() + 2,
               .bytes = EMBED_SIZEOF(first));
    client_sent(0x81u, (const embed_u8 *)"Hi", 2u);
    WsClient.send_text(work());
    host_peer_pump();
    TEST_ASSERT_TRUE(!protocore_octets_eq(first, (const embed_u8 *)tcp_captured() + 2, EMBED_SIZEOF(first)));
    client_sent(0x81u, (const embed_u8 *)"Hi", 2u);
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
//
// RFC 6455 sec 5.2: "MUST be 0 unless an extension is negotiated that defines meanings for non-zero values."
//
// RFC 6455 sec 7.1.7: "the endpoint SHOULD send a Close frame with an appropriate status code (Section 7.4) before
// proceeding to _Close the WebSocket Connection_."
//
// RFC 6455 sec 7.1.7: "the client MUST _Close the WebSocket Connection_, and MAY report the problem to the user"
void test_a_reserved_bit_ends_the_connection(void)
{
    static const embed_u8 FIRST[] = {0xC1, 0xA1, 0x91};
    for (embed_word index = 0; index < EMBED_SIZEOF(FIRST); index++)
    {
        setUp();
        session_up();
        TEST_ASSERT_FALSE(SERVER_SENDS(FIRST[index], 0x00));
        client_failed(1002u);
    }
}

// RFC 6455 sec 5.2: "If an unknown opcode is received, the receiving endpoint MUST _Fail the WebSocket Connection_."
//
// RFC 6455 sec 10.7: "Incoming data MUST always be validated by both clients and servers."
//
// RFC 6455 sec 10.7: "If the invalid data was received after a successful WebSocket handshake, the endpoint SHOULD send
// a Close frame with an appropriate status code (Section 7.4) before proceeding to _Close the WebSocket Connection_."
void test_an_unknown_opcode_ends_the_connection(void)
{
    static const embed_u8 FIRST[] = {0x83, 0x87, 0x8B, 0x8F};
    for (embed_word index = 0; index < EMBED_SIZEOF(FIRST); index++)
    {
        setUp();
        session_up();
        TEST_ASSERT_FALSE(SERVER_SENDS(FIRST[index], 0x00));
        client_failed(1002u);
    }
}

// RFC 6455 sec 5.5: "All control frames MUST have a payload length of 125 bytes or less and MUST NOT be fragmented."
//
// RFC 6455 sec 5.4: "Control frames themselves MUST NOT be fragmented."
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
//
// RFC 6455 sec 5.6: "the whole message MUST contain valid UTF-8."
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
    TEST_ASSERT_FALSE(SERVER_SENDS(0x82, 0x7E, (embed_u8)(PROTOCORE_WS_CLIENT_BUF_SIZE >> 8),
                                   (embed_u8)PROTOCORE_WS_CLIENT_BUF_SIZE));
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
    const embed_word half = PROTOCORE_WS_CLIENT_BUF_SIZE / 2u + 8u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_frame, .val = (embed_u8)'z', .bytes = EMBED_SIZEOF(g_frame));
    g_frame[0] = 0x02;
    g_frame[1] = 0x7E;
    g_frame[2] = (embed_u8)(half >> 8);
    g_frame[3] = (embed_u8)half;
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
    client_sent(0x88u, EMBED_NULL, 0u);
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
    static const embed_u8 CASES[][6] = {
        {0x88, 0x01, 0x03},       {0x88, 0x02, 0x03, 0xED}, {0x88, 0x02, 0x03, 0xEE},
        {0x88, 0x02, 0x03, 0xF7}, {0x88, 0x02, 0x03, 0xE7}, {0x88, 0x02, 0x13, 0x88},
    };
    for (embed_word index = 0; index < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); index++)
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
//
// RFC 6455 sec 7.2.1: "If at any point the underlying transport layer connection is unexpectedly lost, the client
// MUST _Fail the WebSocket Connection_."
void test_a_message_before_the_end_of_the_transport(void)
{
    session_up();
    static const embed_u8 LAST[] = {0x81, 0x01, 'x'};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(LAST), host_peer_send(g_conn, LAST, EMBED_SIZEOF(LAST)));
    host_peer_close(g_conn);
    (void)steps();
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_FALSE(steps());
}

// One connection at a time: the second connect ends the first connection with a Close frame.
//
// RFC 6455 sec 4.1: "There MUST be no more than one connection in a CONNECTING state."
//
// RFC 6455 sec 4.1: "the client MUST wait until that connection has been established or for that connection to have
// failed."
//
// RFC 6455 sec 4.1: "the client MUST serialize them so that there is no more than one connection at a time running
// through the following steps."
void test_a_second_connect_ends_the_first_connection(void)
{
    session_up();
    const int first = g_conn;
    g_port = SERVER_PORT + 1u;
    host_peer_syn_answer(g_port, HOST_PEER_SYN_ACCEPT);
    WsClientV.handshake.port = g_port;
    TEST_ASSERT_TRUE(connects());
    TEST_ASSERT_EQUAL_HEX8(0x88, ((const embed_u8 *)tcp_captured())[0]);
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(first) || host_peer_conn_to(SERVER_PORT) < 0);

    // A request that cannot go leaves the open connection alone.
    WsClientV.handshake.resource_name = "/a b";
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    WsClient.connected(work());
    TEST_ASSERT_TRUE(WsClientV.ok);
}

// RFC 6455 sec 7.1.2: "To _Start the WebSocket Closing Handshake_ with a status code (Section 7.4) /code/ and an
// optional close reason (Section 7.1.6) /reason/, an endpoint MUST send a Close control frame".
//
// RFC 6455 sec 7.1.1: "when a client is instructed to do the same, it SHOULD wait for a TCP Close from the server."
//
// RFC 6455 sec 5.5.1: "the client SHOULD wait for the server to close the connection but MAY close the connection
// at any time after sending and receiving a Close message"
void test_the_client_closes_after_the_server(void)
{
    session_up();
    WsClient.close(work());
    host_peer_pump();
    client_sent(0x88u, EMBED_NULL, 0u);
    WsClient.connected(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    WsClientV.msg.text = "late";
    WsClient.send_text(work());
    TEST_ASSERT_FALSE_MESSAGE(WsClientV.ok, "no message goes out behind a Close frame");

    // The Close frame of the server gets no second answer, and this end still waits.
    TEST_ASSERT_FALSE(SERVER_SENDS(0x88, 0x00));
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_FALSE(host_peer_fin_seen(g_conn));
    host_peer_close(g_conn);
    (void)steps();
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_conn) || host_peer_conn_to(SERVER_PORT) < 0);
}

// The server never closes. RFC 6455 sec 7.1.1 then lets the client close "after a reasonable amount of time".
//
// RFC 6455 sec 5.5.1: "After both sending and receiving a Close message, an endpoint considers the WebSocket connection
// closed and MUST close the underlying TCP connection."
void test_a_server_that_does_not_close_is_closed_after_the_wait(void)
{
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x88, 0x00, 'x', 'y'));
    TEST_ASSERT_FALSE(host_peer_fin_seen(g_conn));
    set_millis(millis() + PROTOCORE_WS_CLIENT_CLOSE_MS);
    TEST_ASSERT_FALSE(steps());
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_conn) || host_peer_conn_to(SERVER_PORT) < 0);
    WsClient.close(work()); // there is no connection any more
    WsClient.connected(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// A message that the server sent ahead of its Close frame still comes to the sink after the client asked to close.
void test_a_message_on_its_way_arrives_while_the_client_closes(void)
{
    session_up();
    WsClient.close(work());
    host_peer_pump();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x81, 0x02, 'h', 'i', 0x88, 0x00));
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_MEMORY("hi", g_payload, 2u);
}

// The server sends octets with no end of the head. They fill the buffer of the answer, and the connect ends at once.
static void server_talks(void)
{
    static embed_u8 noise[1200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = noise, .val = (embed_u8)'x', .bytes = EMBED_SIZEOF(noise));
    host_peer_pump();
    const int conn = host_peer_conn_to(g_port);
    if (conn >= 0 && in_capture("\r\n\r\n") != EMBED_NULL)
    {
        (void)host_peer_send(conn, noise, EMBED_SIZEOF(noise));
        protocore_net_host_on_wait = EMBED_NULL;
    }
}

void test_an_answer_with_no_end_does_not_wait_for_the_limit(void)
{
    const embed_u32 began = millis();
    protocore_net_host_on_wait = server_talks;
    WsClient.connect(work());
    protocore_net_host_on_wait = EMBED_NULL;
    TEST_ASSERT_FALSE(WsClientV.ok);
    TEST_ASSERT_TRUE(millis() - began < 1000u);
}

static void no_room(void)
{
    host_peer_pump();
    const int conn = host_peer_conn_to(g_port);
    if (conn >= 0)
    {
        TEST_ASSERT_TRUE(host_peer_room(host_peer_stack_pcb(conn), 8u));
    }
}

// The transport has no room for the request. The name does not resolve. No connection is free.
void test_a_connect_that_cannot_go_on(void)
{
    protocore_net_host_on_wait = no_room;
    WsClient.connect(work());
    protocore_net_host_on_wait = EMBED_NULL;
    TEST_ASSERT_FALSE(WsClientV.ok);
    TEST_ASSERT_NULL(in_capture("GET "));

    WsClientV.handshake.host = "server.test";
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    WsClientV.handshake.host = SERVER;

    client_drop();
    for (int taken = 0; taken < PROTOCORE_CLIENT_CONNS; taken++)
    {
        DialV.dial.host = SERVER;
        DialV.dial.port = SERVER_PORT;
        DialV.dial.timeout_ms = 1000u;
        DialV.dial.secure = EMBED_FALSE;
        Dial.open(protocore_tcp_client_span());
        TEST_ASSERT_TRUE(DialV.i32 >= 0);
    }
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// A message with no sink, and a Pong that nobody asked for (RFC 6455 sec 5.5.3), do nothing. The connection stays.
void test_a_message_with_no_sink_and_a_pong(void)
{
    WsClientV.msg.on_message = EMBED_NULL;
    WsClient.on_message(work());
    session_up();
    TEST_ASSERT_TRUE(SERVER_SENDS(0x81u, 0x02u, 'h', 'i'));
    TEST_ASSERT_TRUE(SERVER_SENDS(0x8Au, 0x00u));
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
}

// The head of a frame is there, and its payload comes later.
void test_a_payload_behind_its_head(void)
{
    session_up();
    TEST_ASSERT_TRUE(SERVER_SENDS(0x81u, 0x05u, 'h', 'e'));
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
    TEST_ASSERT_TRUE(SERVER_SENDS('l', 'l', 'o'));
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_MEMORY("hello", g_payload, 5u);
}

// More frames than the ring of the client holds at one time, as a stream that fills the window in each turn. Each one
// arrives.
void test_more_frames_than_the_ring_holds(void)
{
    static embed_u8 stream[102u * (4u * PROTOCORE_WS_CLIENT_BUF_SIZE / 102u + 1u)];
    const unsigned count = EMBED_SIZEOF(stream) / 102u;
    for (unsigned at = 0u; at < count; at++)
    {
        stream[102u * at] = 0x82u;
        stream[102u * at + 1u] = 100u;
    }
    session_up();
    embed_word sent = 0u;
    for (unsigned turn = 0u; turn < 64u && g_messages < count; turn++)
    {
        if (sent < EMBED_SIZEOF(stream))
        {
            sent += host_peer_send(g_conn, stream + sent, EMBED_SIZEOF(stream) - sent);
        }
        TEST_ASSERT_TRUE(steps());
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(stream), sent);
    TEST_ASSERT_EQUAL_UINT(count, g_messages);
}

// A text with no pointer is an empty message. A text that does not fit the buffer of a frame does not go out. With no
// room in the transport, a short text does not go out either.
void test_a_message_that_does_not_go(void)
{
    static char large[PROTOCORE_WS_CLIENT_BUF_SIZE + 8u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = large, .val = (embed_u8)'t', .bytes = EMBED_SIZEOF(large) - 1u);
    session_up();
    WsClientV.msg.text = EMBED_NULL;
    WsClient.send_text(work());
    TEST_ASSERT_TRUE(WsClientV.ok);
    client_sent(0x81u, EMBED_NULL, 0u);
    tcp_capture_reset();
    WsClientV.msg.text = large;
    WsClient.send_text(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    TEST_ASSERT_TRUE(host_peer_room(host_peer_stack_pcb(g_conn), 4u));
    WsClientV.msg.text = "hello";
    WsClient.send_text(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
}

// RFC 6455 sec 7.4: the codes at the ends of each range that a Close frame can carry, and the ones beside them.
void test_the_ends_of_each_range_of_close_codes(void)
{
    static const embed_u16 GOOD[] = {1000u, 1003u, 1007u, 1014u, 3000u, 4999u};
    static const embed_u16 BAD[] = {999u, 1004u, 1006u, 1015u, 2999u, 5000u};
    for (embed_word at = 0u; at < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); at++)
    {
        for (unsigned bad = 0u; bad < 2u; bad++)
        {
            const embed_u16 code = bad == 0u ? GOOD[at] : BAD[at];
            const embed_u8 body[2] = {(embed_u8)(code >> 8), (embed_u8)code}; // explicit casts: the two octets
            setUp();
            session_up();
            (void)SERVER_SENDS(0x88u, 0x02u, body[0], body[1]);
            if (bad == 0u)
            {
                client_sent(0x88u, body, 2u);
            }
            else
            {
                client_failed(1002u);
            }
        }
    }
}

// The server takes the connection and ends it with no answer.
static void server_ends(void)
{
    host_peer_pump();
    const int conn = host_peer_conn_to(g_port);
    if (conn >= 0 && in_capture("\r\n\r\n") != EMBED_NULL)
    {
        host_peer_close(conn);
        protocore_net_host_on_wait = EMBED_NULL;
    }
}

// A server that is silent, one that ends the connection with no answer, and a request that is longer than the buffer.
void test_a_server_that_gives_nothing(void)
{
    static char path[2u * PROTOCORE_WS_CLIENT_BUF_SIZE];
    const embed_u32 began = millis();
    protocore_net_host_on_wait = server_ends;
    WsClient.connect(work());
    protocore_net_host_on_wait = EMBED_NULL;
    TEST_ASSERT_FALSE(WsClientV.ok);
    TEST_ASSERT_TRUE(millis() - began < 1000u);

    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_DROP);
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_ACCEPT);

    tcp_capture_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = (embed_u8)'/', .bytes = EMBED_SIZEOF(path) - 1u);
    WsClientV.handshake.resource_name = path;
    TEST_ASSERT_FALSE(connects());
    TEST_ASSERT_NULL(in_capture("GET "));
}

static void closes_in_the_sink(embed_u8 opcode, const embed_u8 *payload, embed_word length)
{
    on_message(opcode, payload, length);
    WsClient.close(work());
}

// The sink asks for the close at the first message. The second one was on its way, and it still arrives.
void test_a_sink_that_closes_the_connection(void)
{
    WsClientV.msg.on_message = closes_in_the_sink;
    WsClient.on_message(work());
    session_up();
    (void)SERVER_SENDS(0x81u, 0x01u, 'a', 0x81u, 0x01u, 'b');
    TEST_ASSERT_EQUAL_UINT(2u, g_messages);
    TEST_ASSERT_EQUAL_HEX8('b', g_payload[0]);
    WsClient.connected(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

static void connects_in_the_sink(embed_u8 opcode, const embed_u8 *payload, embed_word length)
{
    on_message(opcode, payload, length);
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_REFUSE);
    WsClient.connect(work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}

// The sink starts another connection, and no server is there. The frame behind the message belongs to the old one, and
// it does not arrive.
void test_a_sink_that_starts_another_connection(void)
{
    WsClientV.msg.on_message = connects_in_the_sink;
    WsClient.on_message(work());
    session_up();
    TEST_ASSERT_FALSE(SERVER_SENDS(0x81u, 0x01u, 'a', 0x81u, 0x01u, 'b'));
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_HEX8('a', g_payload[0]);
}
