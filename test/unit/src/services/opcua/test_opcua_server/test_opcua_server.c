// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The OPC UA server on a TCP connection (OPC UA Part 6 sec 7.1). The server runs whole: the stack, the listener, the
// session layer and the message reader. The other end is a TCP connection of the host peer.
//
// Part 6 sec 7.1.2.3 and 7.1.2.4: each end takes messages of 8192 octets at least. Thus a message of that size arrives
// whole, in each division into segments. A message that the server cannot take ends the connection with an Error
// message.
//
// Part 4: the OPC UA client of the library opens a SecureChannel and a Session, and calls each service that the server
// has.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "protocore_net_host.h"
#if PROTOCORE_ENABLE_TIME_SOURCE
#include "server/clock/time_source/time_source.h"
#endif
#include "services/opcua/opcua.h"
#include "services/opcua/opcua_client/opcua_client.h"

#include <unity.h>

#define OPCUA_PORT 4840u
#define HEAD_OCTETS 8u
#define ACK_OCTETS 28u
#define LARGEST_MESSAGE 8192u // the least size that Part 6 sec 7.1.2.3 lets an end advertise

static embed_u8 g_message[LARGEST_MESSAGE];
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
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(80u, EMBED_NULL));
    pass();
}

void setUp(void)
{
    server_starts();
    client_connects();
}

void tearDown(void)
{
    protocore_opcua_set_read_handler(EMBED_NULL);
    protocore_opcua_set_write_handler(EMBED_NULL);
    protocore_opcua_set_browse_handler(EMBED_NULL);
#if PROTOCORE_ENABLE_TIME_SOURCE
    protocore_time_source_reset();
#endif
    stop();
}

static void put_u32(embed_u8 *out, embed_u32 value)
{
    for (unsigned octet = 0u; octet < 4u; octet++)
    {
        out[octet] = (embed_u8)(value >> (8u * octet)); // Explicit cast keeps one octet of the value
    }
}

static embed_u32 get_u32(const embed_u8 *in)
{
    return (embed_u32)in[0] | ((embed_u32)in[1] << 8) | ((embed_u32)in[2] << 16) | ((embed_u32)in[3] << 24);
}

// Writes the header of a message of @p size octets of the type @p type, and zeros behind it.
static void message(const char *type, embed_u32 size)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_message, .val = 0u, .bytes = EMBED_SIZEOF(g_message));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_message, .src = type, .bytes = 4u);
    put_u32(g_message + 4u, size);
}

// A Hello of @p size octets. Its five sizes are zero, and thus the server answers with its own sizes. The rest is the
// EndpointUrl.
static void hello(embed_u32 size)
{
    message("HELF", size);
    put_u32(g_message + 28u, size - 32u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_message + 32u, .val = 'u', .bytes = size - 32u);
}

// Sends @p length octets, as fast as the window of the server takes them. Each round has one pass of the server.
static embed_word client_sends(const embed_u8 *octets, embed_word length)
{
    embed_word sent = 0u;
    for (unsigned round = 0u; round < 64u && sent < length; round++)
    {
        sent += host_peer_send(g_connection, octets + sent, length - sent);
        pass();
    }
    return sent;
}

static void expect_acknowledge(void)
{
    embed_word length = 0u;
    const embed_u8 *const answer = protocore_net_host_sent(&length);
    TEST_ASSERT_EQUAL_size_t(ACK_OCTETS, length);
    TEST_ASSERT_EQUAL_MEMORY("ACKF", answer, 4u);
    TEST_ASSERT_EQUAL_UINT32(ACK_OCTETS, get_u32(answer + 4u));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(LARGEST_MESSAGE, get_u32(answer + 12u)); // ReceiveBufferSize
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(LARGEST_MESSAGE, get_u32(answer + 16u)); // SendBufferSize
    tcp_capture_reset();
}

// The Error message with @p code, and the end of the connection behind it.
static void expect_error(embed_u32 code)
{
    embed_word length = 0u;
    const embed_u8 *const answer = protocore_net_host_sent(&length);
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
    static const embed_u32 SIZES[] = {1023u, 1024u, 1025u, 4032u, LARGEST_MESSAGE - 1u, LARGEST_MESSAGE};
    for (embed_word row = 0u; row < EMBED_SIZEOF(SIZES) / EMBED_SIZEOF(SIZES[0]); row++)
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
    embed_word length = 0u;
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
    embed_word length = 0u;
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
    // Neither the connection of an HTTP client nor a free one has a message for the server.
    for (unsigned conn = 0u; conn < MAX_CONNS; conn++)
    {
        protocore_opcua_rx((embed_u8)conn); // Explicit cast narrows a connection index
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
    static const embed_u32 SIZES[] = {PROTOCORE_OPCUA_BUF + 1u, 0xFFFFFFFFu};
    for (embed_word row = 0u; row < EMBED_SIZEOF(SIZES) / EMBED_SIZEOF(SIZES[0]); row++)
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
    static const embed_u32 SIZES[] = {60u, 28u, 7u};
    for (embed_word row = 0u; row < EMBED_SIZEOF(SIZES) / EMBED_SIZEOF(SIZES[0]); row++)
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
    for (embed_word row = 0u; row < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); row++)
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
    // An event that comes after the close finds no client.
    embed_word length = 0u;
    for (unsigned conn = 0u; conn < MAX_CONNS; conn++)
    {
        protocore_opcua_rx((embed_u8)conn); // Explicit cast narrows a connection index
    }
    (void)protocore_net_host_sent(&length);
    TEST_ASSERT_EQUAL_size_t(0u, length);
}

// ---------------------------------------------------------------------------
// The services (Part 4), with the OPC UA client of the library
// ---------------------------------------------------------------------------

#define NODE_KNOWN 7u
#define NODE_LONG 8u // its value is a string that fills a good part of an answer
#define NODE_MANY 9u // it has more references than one BrowseResult holds
#define MANY_REFERENCES (PROTOCORE_OPCUA_REF_MAX + 3u)

// The places of the fields in a MSG message of this server and of the client (Part 6 sec 6.7.2). A type id of the core
// namespace has the form of four octets.
#define AT_TYPE_ID 26u
#define AT_TIMESTAMP 28u      // of a response: the first field of the ResponseHeader
#define AT_SERVICE_RESULT 40u // of a response: after the timestamp and the RequestHandle
#define AT_BODY 52u           // of a response: after the ResponseHeader

static OpcUaClient g_client;
static embed_u8 g_request[1024];
static char g_long[600];
static OpcUaVariant g_written;

static embed_bool read_value(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    if (ns != 1u || attribute != OPCUA_ATTR_VALUE || (id != NODE_KNOWN && id != NODE_LONG))
    {
        return EMBED_FALSE;
    }
    out->type = id == NODE_LONG ? OPCUA_VAR_STRING : OPCUA_VAR_UINT32;
    out->u32 = 41u;
    out->str = g_long;
    out->str_len = (embed_i32)EMBED_SIZEOF(g_long); // Explicit cast gives the length in the type of the codec
    return EMBED_TRUE;
}

static embed_u32 write_value(embed_u16 ns, embed_u32 id, embed_u32 attribute, const OpcUaVariant *value)
{
    g_written = *value;
    return (ns == 1u && id == NODE_KNOWN && attribute == OPCUA_ATTR_VALUE) ? OPCUA_STATUS_GOOD
                                                                           : OPCUA_STATUS_BAD_NOT_WRITABLE;
}

static embed_i32 browse_node(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    if (ns != 1u || id != NODE_MANY)
    {
        return -1;
    }
    for (embed_u32 index = 0u; index < MANY_REFERENCES; index++)
    {
        OpcUaReference *const entry = protocore_opcua_browse_entry(window, index);
        if (entry != EMBED_NULL)
        {
            *entry = (OpcUaReference){.ref_type_id = OPCUA_REFTYPE_HAS_COMPONENT,
                                      .is_forward = EMBED_TRUE,
                                      .target_ns = 1u,
                                      .target_id = 100u + index,
                                      .browse_name_ns = 1u,
                                      .browse_name = "n",
                                      .display_name = "n",
                                      .node_class = 2u,
                                      .type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE};
        }
    }
    return (embed_i32)MANY_REFERENCES;
}

// Sends the request of @p request_len octets in g_request, and gives the one answer to it.
static const embed_u8 *exchange(embed_word request_len, embed_word *answer_len)
{
    TEST_ASSERT_GREATER_THAN_size_t(0u, request_len);
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(request_len, client_sends(g_request, request_len));
    const embed_u8 *const answer = protocore_net_host_sent(answer_len);
    TEST_ASSERT_GREATER_THAN_size_t(AT_SERVICE_RESULT, *answer_len);
    TEST_ASSERT_EQUAL_UINT32(*answer_len, get_u32(answer + 4u));
    return answer;
}

static void session_opens(void)
{
    embed_word len = 0u;
    protocore_opcua_client_init(&g_client);
    const embed_u8 *answer = exchange(protocore_opcua_client_open(&g_client, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_TRUE(protocore_opcua_client_on_open(&g_client, answer, len));
    answer = exchange(
        protocore_opcua_client_create_session(&g_client, "s", "opc.tcp://h:4840", g_request, EMBED_SIZEOF(g_request)),
        &len);
    TEST_ASSERT_TRUE(protocore_opcua_client_on_create_session(&g_client, answer, len));
    answer = exchange(protocore_opcua_client_activate_session(&g_client, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_TRUE(protocore_opcua_client_on_activate_session(answer, len));
}

static void expect_fault(const embed_u8 *answer, embed_u32 code)
{
    TEST_ASSERT_EQUAL_HEX8(OPCUA_ID_SERVICE_FAULT & 0xFFu, answer[AT_TYPE_ID]);
    TEST_ASSERT_EQUAL_HEX8(OPCUA_ID_SERVICE_FAULT >> 8, answer[AT_TYPE_ID + 1u]);
    TEST_ASSERT_EQUAL_HEX32(code, get_u32(answer + AT_SERVICE_RESULT));
    TEST_ASSERT_FALSE(host_peer_fin_seen(g_connection));
}

// Puts the type id of another service into the request in g_request.
static void request_type(embed_u32 type_id)
{
    g_request[AT_TYPE_ID] = (embed_u8)type_id; // Explicit casts keep one octet of the id each
    g_request[AT_TYPE_ID + 1u] = (embed_u8)(type_id >> 8);
}

void test_a_client_opens_and_closes_a_session(void)
{
    embed_word len = 0u;
    session_opens();
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, g_client.channel_id);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, g_client.session_auth_id);
    const embed_u8 *answer = exchange(
        protocore_opcua_client_get_endpoints(&g_client, "opc.tcp://h:4840", g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(1, protocore_opcua_client_on_get_endpoints(answer, len));
    answer = exchange(protocore_opcua_client_close_session(&g_client, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_HEX8(OPCUA_ID_CLOSE_SESSION_RESP & 0xFFu, answer[AT_TYPE_ID]);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, get_u32(answer + AT_SERVICE_RESULT));
    const embed_word close_len = protocore_opcua_client_close_channel(g_request, EMBED_SIZEOF(g_request));
    TEST_ASSERT_EQUAL_size_t(close_len, client_sends(g_request, close_len));
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
}

#if PROTOCORE_ENABLE_TIME_SOURCE
static embed_u32 clock_of_rfc_9110(void)
{
    return 784111777u; // Sun, 06 Nov 1994 08:49:37 GMT
}
#endif

// Part 6 sec 5.2.2.5: a DateTime counts intervals of 100 ns from 1601-01-01. That day is 11644473600 seconds before the
// Unix epoch. Thus the instant is (784111777 + 11644473600) * 10^7 = 0x01B98D5354912680. Part 4 sec 7.33: the
// ResponseHeader starts with the time of the answer. With no source of the time, that is the value for no time, 0.
void test_an_answer_has_the_time_of_the_time_source(void)
{
    embed_word len = 0u;
    session_opens();
    const embed_u8 *answer = exchange(
        protocore_opcua_client_get_endpoints(&g_client, "opc.tcp://h:4840", g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_HEX32(0u, get_u32(answer + AT_TIMESTAMP));
    TEST_ASSERT_EQUAL_HEX32(0u, get_u32(answer + AT_TIMESTAMP + 4u));
#if PROTOCORE_ENABLE_TIME_SOURCE
    TEST_ASSERT_TRUE(protocore_time_source_add("test", 0u, clock_of_rfc_9110));
    answer = exchange(
        protocore_opcua_client_get_endpoints(&g_client, "opc.tcp://h:4840", g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_HEX32(0x54912680u, get_u32(answer + AT_TIMESTAMP));
    TEST_ASSERT_EQUAL_HEX32(0x01B98D53u, get_u32(answer + AT_TIMESTAMP + 4u));
#endif
}

// Part 4 sec 5.5.2: a renewal keeps the channel and gives a new token. A RequestedLifetime of 0 takes the time of the
// server.
void test_a_renewal_keeps_the_channel(void)
{
    embed_word len = 0u;
    session_opens();
    const embed_u32 channel = g_client.channel_id;
    const embed_u32 token = g_client.token_id;
    const embed_word open_len = protocore_opcua_client_open(&g_client, g_request, EMBED_SIZEOF(g_request));
    put_u32(g_request + 8u, channel);
    put_u32(g_request + open_len - 4u, 0u); // the RequestedLifetime is the last field
    const embed_u8 *const answer = exchange(open_len, &len);
    TEST_ASSERT_TRUE(protocore_opcua_client_on_open(&g_client, answer, len));
    TEST_ASSERT_EQUAL_UINT32(channel, g_client.channel_id);
    TEST_ASSERT_NOT_EQUAL_UINT32(token, g_client.token_id);
}

void test_a_read_asks_the_resolver_for_each_node(void)
{
    static const OpcUaReadItem ITEMS[] = {{1u, NODE_KNOWN, EMBED_TRUE, OPCUA_ATTR_VALUE},
                                          {1u, 99u, EMBED_TRUE, OPCUA_ATTR_VALUE}};
    OpcUaVariant values[2];
    embed_u32 statuses[2];
    embed_word len = 0u;
    session_opens();
    // With no resolver, the server knows no node.
    const embed_u8 *answer =
        exchange(protocore_opcua_client_read(&g_client, ITEMS, 2u, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(2, protocore_opcua_client_on_read(answer, len, values, statuses, 2u));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NODE_ID_UNKNOWN, statuses[0]);

    protocore_opcua_set_read_handler(read_value);
    answer = exchange(protocore_opcua_client_read(&g_client, ITEMS, 2u, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(2, protocore_opcua_client_on_read(answer, len, values, statuses, 2u));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, statuses[0]);
    TEST_ASSERT_EQUAL_UINT32(41u, values[0].u32);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NODE_ID_UNKNOWN, statuses[1]);
}

void test_a_write_asks_the_resolver_for_each_node(void)
{
    static const OpcUaWriteItem ITEMS[] = {
        {.ns = 1u, .id = 99u, .numeric = EMBED_TRUE, .attribute = OPCUA_ATTR_VALUE, .value = {.type = OPCUA_VAR_BOOL}},
        {.ns = 1u,
         .id = NODE_KNOWN,
         .numeric = EMBED_TRUE,
         .attribute = OPCUA_ATTR_VALUE,
         .value = {.type = OPCUA_VAR_UINT32, .u32 = 77u}},
    };
    embed_u32 results[2];
    embed_word len = 0u;
    session_opens();
    const embed_u8 *answer =
        exchange(protocore_opcua_client_write(&g_client, ITEMS, 2u, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(2, protocore_opcua_client_on_write(answer, len, results, 2u));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NODE_ID_UNKNOWN, results[1]);

    protocore_opcua_set_write_handler(write_value);
    answer = exchange(protocore_opcua_client_write(&g_client, ITEMS, 2u, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(2, protocore_opcua_client_on_write(answer, len, results, 2u));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NOT_WRITABLE, results[0]);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, results[1]);
    TEST_ASSERT_EQUAL_UINT32(77u, g_written.u32);
}

// Sends a BrowseNext for the ContinuationPoint @p token, and gives the answer.
static const embed_u8 *browse_next(embed_u32 token, embed_word *len)
{
    // The body of a CloseSession is one Boolean, as is the first field of a BrowseNext. The points come behind it.
    embed_word at = protocore_opcua_client_close_session(&g_client, g_request, EMBED_SIZEOF(g_request));
    request_type(PROTOCORE_UA_ID_BRWS_NEXT_REQ);
    g_request[at - 1u] = 0u; // ReleaseContinuationPoints
    put_u32(g_request + at, 1u);
    put_u32(g_request + at + 4u, 4u);
    put_u32(g_request + at + 8u, token);
    at += 12u;
    put_u32(g_request + 4u, (embed_u32)at); // Explicit cast narrows a length that g_request bounds
    return exchange(at, len);
}

// Part 4 sec 5.8.3: a list past one answer goes on with a BrowseNext. A new Session has none of the points of the old
// one.
void test_a_long_browse_goes_on_with_browse_next(void)
{
    OpcUaClientRef references[PROTOCORE_OPCUA_REF_MAX];
    embed_word len = 0u;
    session_opens();
    protocore_opcua_set_browse_handler(browse_node);
    const embed_u8 *answer =
        exchange(protocore_opcua_client_browse(&g_client, 1u, NODE_MANY, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OPCUA_REF_MAX,
                            protocore_opcua_client_on_browse(answer, len, references, PROTOCORE_OPCUA_REF_MAX));
    TEST_ASSERT_EQUAL_UINT32(1u, get_u32(answer + AT_BODY));      // one BrowseResult
    TEST_ASSERT_EQUAL_UINT32(4u, get_u32(answer + AT_BODY + 8u)); // the length of its ContinuationPoint
    const embed_u32 token = get_u32(answer + AT_BODY + 12u);

    answer = browse_next(token, &len);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_UA_ID_BRWS_NEXT_RESP & 0xFFu, answer[AT_TYPE_ID]);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, get_u32(answer + AT_BODY + 4u));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, get_u32(answer + AT_BODY + 8u)); // no other point
    TEST_ASSERT_EQUAL_UINT32(MANY_REFERENCES - PROTOCORE_OPCUA_REF_MAX, get_u32(answer + AT_BODY + 12u));

    answer =
        exchange(protocore_opcua_client_browse(&g_client, 1u, NODE_MANY, g_request, EMBED_SIZEOF(g_request)), &len);
    const embed_u32 old_token = get_u32(answer + AT_BODY + 12u);
    session_opens();
    answer = browse_next(old_token, &len);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_CNTN_PNT_INVLD, get_u32(answer + AT_BODY + 4u));
}

void test_a_service_that_the_server_does_not_have_gets_a_fault(void)
{
    embed_word len = 0u;
    session_opens();
    const embed_word request_len = protocore_opcua_client_close_session(&g_client, g_request, EMBED_SIZEOF(g_request));
    request_type(787u); // CreateSubscriptionRequest
    expect_fault(exchange(request_len, &len), OPCUA_STATUS_BAD_SERVICE_UNSUPPORTED);
}

// Part 4 sec 5.3: an answer that does not fit gets a ServiceFault. With no answer at all, the client waits.
void test_an_answer_past_the_buffer_gets_a_fault(void)
{
    static const OpcUaReadItem ITEMS[] = {{1u, NODE_LONG, EMBED_TRUE, OPCUA_ATTR_VALUE},
                                          {1u, NODE_LONG, EMBED_TRUE, OPCUA_ATTR_VALUE},
                                          {1u, NODE_LONG, EMBED_TRUE, OPCUA_ATTR_VALUE},
                                          {1u, NODE_LONG, EMBED_TRUE, OPCUA_ATTR_VALUE}};
    OpcUaVariant value;
    embed_u32 status = 1u;
    embed_word len = 0u;
    session_opens();
    protocore_opcua_set_read_handler(read_value);
    expect_fault(exchange(protocore_opcua_client_read(&g_client, ITEMS, 4u, g_request, EMBED_SIZEOF(g_request)), &len),
                 PROTOCORE_UA_BAD_RESP_TOO_LARGE);
    const embed_u8 *const answer =
        exchange(protocore_opcua_client_read(&g_client, ITEMS, 1u, g_request, EMBED_SIZEOF(g_request)), &len);
    TEST_ASSERT_EQUAL_INT32(1, protocore_opcua_client_on_read(answer, len, &value, &status, 1u));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, status);
    TEST_ASSERT_EQUAL_INT32(EMBED_SIZEOF(g_long), value.str_len);
}

// A request whose body ends too early ends the connection.
void test_a_service_request_with_no_body_ends_the_connection(void)
{
    static const embed_u32 SERVICES[] = {OPCUA_ID_READ_REQ, OPCUA_ID_BROWSE_REQ, PROTOCORE_UA_ID_BRWS_NEXT_REQ,
                                         OPCUA_ID_WRITE_REQ};
    for (embed_word row = 0u; row < EMBED_SIZEOF(SERVICES) / EMBED_SIZEOF(SERVICES[0]); row++)
    {
        session_opens();
        const embed_word request_len =
            protocore_opcua_client_close_session(&g_client, g_request, EMBED_SIZEOF(g_request));
        request_type(SERVICES[row]);
        TEST_ASSERT_EQUAL_size_t(request_len, client_sends(g_request, request_len));
        TEST_ASSERT_TRUE(host_peer_fin_seen(g_connection));
        client_connects();
    }
}
