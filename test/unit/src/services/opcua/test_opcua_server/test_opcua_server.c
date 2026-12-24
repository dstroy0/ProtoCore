// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The OPC UA server on a TCP connection (OPC UA Part 6 sec 7.1). The server runs whole: the stack, the listener, the
// session layer and the message reader. The other end is a TCP connection of the host peer.
//
// Part 6 sec 7.1.2.3 and 7.1.2.4: each end takes messages of 8192 octets at least. Thus a message of that size arrives
// whole, in each division into segments. A message that the server cannot take ends the connection with an Error
// message.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "protocore_net_host.h"
#include "services/opcua/opcua.h"

#include <unity.h>

#define OPCUA_PORT 4840u
#define HEAD_OCTETS 8u
#define ACK_OCTETS 28u
#define LARGEST_MESSAGE 8192u // the least size that Part 6 sec 7.1.2.3 lets an end advertise

static uint8_t g_message[LARGEST_MESSAGE];
static int g_connection;

static void pass(void)
{
    host_peer_pump();
    service_once(0);
    host_peer_pump();
}

static void client_connects(void)
{
    g_connection = host_peer_connect(OPCUA_PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, g_connection);
    pass();
    tcp_capture_reset();
}

static void server_starts(void)
{
    host_peer_begin();
    protocore_server_reset();
    listen(OPCUA_PORT, PROTO_OPCUA);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(80u, NULL));
    pass();
}

void setUp(void)
{
    server_starts();
    client_connects();
}

void tearDown(void)
{
    stop();
}

static void put_u32(uint8_t *out, uint32_t value)
{
    for (unsigned octet = 0u; octet < 4u; octet++)
    {
        out[octet] = (uint8_t)(value >> (8u * octet)); // Explicit cast keeps one octet of the value
    }
}

static uint32_t get_u32(const uint8_t *in)
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

// Writes the header of a message of @p size octets of the type @p type, and zeros behind it.
static void message(const char *type, uint32_t size)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_message, .val = 0u, .bytes = sizeof(g_message));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_message, .src = type, .bytes = 4u);
    put_u32(g_message + 4u, size);
}

// A Hello of @p size octets. Its five sizes are zero, and thus the server answers with its own sizes. The rest is the
// EndpointUrl.
static void hello(uint32_t size)
{
    message("HELF", size);
    put_u32(g_message + 28u, size - 32u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_message + 32u, .val = 'u', .bytes = size - 32u);
}

// Sends @p length octets, as fast as the window of the server takes them. Each round has one pass of the server.
static size_t client_sends(const uint8_t *octets, size_t length)
{
    size_t sent = 0u;
    for (unsigned round = 0u; round < 64u && sent < length; round++)
    {
        sent += host_peer_send(g_connection, octets + sent, length - sent);
        pass();
    }
    return sent;
}

static void expect_acknowledge(void)
{
    size_t length = 0u;
    const uint8_t *const answer = protocore_net_host_sent(&length);
    TEST_ASSERT_EQUAL_size_t(ACK_OCTETS, length);
    TEST_ASSERT_EQUAL_MEMORY("ACKF", answer, 4u);
    TEST_ASSERT_EQUAL_UINT32(ACK_OCTETS, get_u32(answer + 4u));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(LARGEST_MESSAGE, get_u32(answer + 12u)); // ReceiveBufferSize
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(LARGEST_MESSAGE, get_u32(answer + 16u)); // SendBufferSize
    tcp_capture_reset();
}

// The Error message with @p code, and the end of the connection behind it.
static void expect_error(uint32_t code)
{
    size_t length = 0u;
    const uint8_t *const answer = protocore_net_host_sent(&length);
    TEST_ASSERT_GREATER_OR_EQUAL_size_t(16u, length);
    TEST_ASSERT_EQUAL_MEMORY("ERRF", answer, 4u);
    TEST_ASSERT_EQUAL_UINT32(length, get_u32(answer + 4u));
    TEST_ASSERT_EQUAL_HEX32(code, get_u32(answer + 8u));
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}

void test_a_hello_gets_an_acknowledge(void)
{
    hello(60u);
    TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
    expect_acknowledge();
    TEST_ASSERT_FALSE(host_peer_fin_seen(g_connection));
}

void test_a_message_of_each_size_arrives_whole(void)
{
    static const uint32_t SIZES[] = {1023u, 1024u, 1025u, 4032u, LARGEST_MESSAGE - 1u, LARGEST_MESSAGE};
    for (size_t row = 0u; row < sizeof(SIZES) / sizeof(SIZES[0]); row++)
    {
        hello(SIZES[row]);
        TEST_ASSERT_EQUAL_size_t(SIZES[row], client_sends(g_message, SIZES[row]));
        expect_acknowledge();
    }
}

void test_a_header_in_parts_waits_for_its_rest(void)
{
    hello(60u);
    TEST_ASSERT_EQUAL_size_t(4u, client_sends(g_message, 4u));
    TEST_ASSERT_EQUAL_size_t(4u, client_sends(g_message + 4u, 4u));
    size_t length = 0u;
    (void)protocore_net_host_sent(&length);
    TEST_ASSERT_EQUAL_size_t(0u, length);
    TEST_ASSERT_EQUAL_size_t(52u, client_sends(g_message + 8u, 52u));
    expect_acknowledge();
}

void test_two_messages_of_one_segment_get_two_answers(void)
{
    hello(60u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_message + 60u, .src = g_message, .bytes = 60u);
    TEST_ASSERT_EQUAL_size_t(120u, client_sends(g_message, 120u));
    size_t length = 0u;
    (void)protocore_net_host_sent(&length);
    TEST_ASSERT_EQUAL_size_t(2u * ACK_OCTETS, length);
}

// The header of an old connection must not lead the first message of the next one on the same entry.
void test_a_new_connection_starts_at_a_header(void)
{
    message("MSGF", 4096u);
    TEST_ASSERT_EQUAL_size_t(HEAD_OCTETS, client_sends(g_message, HEAD_OCTETS));
    host_peer_reset(g_connection);
    pass();
    client_connects();
    hello(60u);
    TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
    expect_acknowledge();
}

// Each client has a message buffer. A client past their count gets an Error message, and the first ones go on. When one
// of them leaves, the next client has room.
void test_a_client_past_the_limit_gets_an_error(void)
{
    const int first = g_connection;
    for (unsigned client = 1u; client < PROTOCORE_OPCUA_MAX_CONNS; client++)
    {
        client_connects();
    }
    g_connection = host_peer_connect(OPCUA_PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, g_connection);
    pass();
    expect_error(PROTOCORE_OPCUA_BAD_TCP_NOT_ENOUGH_RESOURCES);
    tcp_capture_reset();

    g_connection = first;
    hello(60u);
    TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
    expect_acknowledge();
    host_peer_close(first);
    pass();

    client_connects();
    TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
    expect_acknowledge();
}

// A stop ends each connection with no event. Thus the clients after a restart find room.
void test_a_restart_leaves_no_client_behind(void)
{
    message("MSGF", 4096u);
    TEST_ASSERT_EQUAL_size_t(100u, client_sends(g_message, 100u));
    stop();
    setUp();
    hello(60u);
    TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
    expect_acknowledge();
}

// After a restart, an HTTP client can have the connection index of an old OPC UA client. The entry of the old client is
// free, and thus each OPC UA client up to the limit finds room.
void test_a_restart_gives_each_entry_back(void)
{
    for (unsigned client = 1u; client < PROTOCORE_OPCUA_MAX_CONNS; client++)
    {
        client_connects();
    }
    stop();
    server_starts();
    for (unsigned client = 0u; client < PROTOCORE_OPCUA_MAX_CONNS; client++)
    {
        TEST_ASSERT_GREATER_OR_EQUAL_INT(0, host_peer_connect(80u));
        pass();
    }
    hello(60u);
    for (unsigned client = 0u; client < PROTOCORE_OPCUA_MAX_CONNS; client++)
    {
        client_connects();
        TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
        expect_acknowledge();
    }
}

// Two clients send their messages in turns, and each message arrives whole.
void test_two_clients_do_not_mix_their_messages(void)
{
    const int first = g_connection;
    client_connects();
    const int second = g_connection;
    hello(60u);
    TEST_ASSERT_EQUAL_size_t(30u, client_sends(g_message, 30u));
    g_connection = first;
    TEST_ASSERT_EQUAL_size_t(60u, client_sends(g_message, 60u));
    expect_acknowledge();
    g_connection = second;
    TEST_ASSERT_EQUAL_size_t(30u, client_sends(g_message + 30u, 30u));
    expect_acknowledge();
}

void test_a_message_past_the_limit_gets_an_error(void)
{
    static const uint32_t SIZES[] = {PROTOCORE_OPCUA_BUF + 1u, 0xFFFFFFFFu};
    for (size_t row = 0u; row < sizeof(SIZES) / sizeof(SIZES[0]); row++)
    {
        message("MSGF", SIZES[row]);
        TEST_ASSERT_EQUAL_size_t(HEAD_OCTETS, client_sends(g_message, HEAD_OCTETS));
        expect_error(PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TOO_LARGE);
        client_connects();
    }
}

void test_a_type_that_the_server_does_not_know_gets_an_error(void)
{
    // An unknown type, a type that only a server sends, and a size with no room for its own header
    static const char *const TYPES[] = {"GETF", "ACKF", "HELF"};
    static const uint32_t SIZES[] = {60u, 28u, 7u};
    for (size_t row = 0u; row < sizeof(SIZES) / sizeof(SIZES[0]); row++)
    {
        message(TYPES[row], SIZES[row]);
        TEST_ASSERT_EQUAL_size_t(HEAD_OCTETS, client_sends(g_message, HEAD_OCTETS));
        expect_error(PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TYPE_INVALID);
        client_connects();
    }
}

void test_a_malformed_message_ends_the_connection(void)
{
    // A Hello with no sizes, an OpenSecureChannel and a Message with no body
    static const char *const TYPES[] = {"HELF", "OPNF", "MSGF"};
    for (size_t row = 0u; row < sizeof(TYPES) / sizeof(TYPES[0]); row++)
    {
        message(TYPES[row], HEAD_OCTETS);
        TEST_ASSERT_EQUAL_size_t(HEAD_OCTETS, client_sends(g_message, HEAD_OCTETS));
        TEST_ASSERT_TRUE_MESSAGE(host_peer_fin_seen(g_connection), TYPES[row]);
        client_connects();
    }
}

void test_a_close_message_ends_the_connection(void)
{
    message("CLOF", 24u);
    TEST_ASSERT_EQUAL_size_t(24u, client_sends(g_message, 24u));
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}
