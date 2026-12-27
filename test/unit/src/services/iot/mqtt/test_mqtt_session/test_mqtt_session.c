// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the session of the MQTT Client (services/iot/mqtt/mqtt/mqtt.h) over a stack.
//
// The peer of the host link is the Server. Each case reads the octets that the Client put on the wire, and gives it the
// packets of the Server. The document of each rule is "MQTT Version 3.1.1", an OASIS Standard.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "services/iot/mqtt/mqtt/mqtt.h"

#include <unity.h>

#define BROKER_PORT 1883u
#define BROKER "192.0.2.2"
#define KEEP_ALIVE_S 20u

// What the message sink got, and what it does with the session.
typedef enum
{
    SINK_COUNT = 0,
    SINK_DISCONNECT,
    SINK_CONNECT,
    SINK_PUBLISH,
} SinkAction;

static SinkAction g_action;
static unsigned g_messages;
static char g_topic[PROTOCORE_MQTT_MAX_TOPIC];
static embed_u8 g_payload[PROTOCORE_MQTT_BUF_SIZE];
static embed_word g_payload_len;
static embed_u8 g_big[PROTOCORE_MQTT_BUF_SIZE];
static int g_conn;

static embed_u8 *work(void)
{
    return protocore_mqtt_span();
}

static embed_bool connected(void)
{
    Mqtt.connected(work());
    return MqttV.ok;
}

static void server_set(void)
{
    MqttV.server = (MqttServerArgs){.host = BROKER, .port = BROKER_PORT};
    MqttV.session = (MqttSessionArgs){.client_id = "c", .keep_alive = KEEP_ALIVE_S, .clean_session = EMBED_TRUE};
    MqttV.will = (MqttWillArgs){0};
}

static embed_bool publish(const char *topic, const void *payload, embed_word length, embed_u8 qos)
{
    MqttV.message = (MqttPublishArgs){.topic_name = topic, .payload = payload, .payload_len = length, .qos = qos};
    Mqtt.publish(work());
    return MqttV.ok;
}

static embed_bool subscribe(const char *filter, embed_u8 qos)
{
    MqttV.filter = (MqttFilterArgs){.topic_filter = filter, .qos = qos};
    Mqtt.subscribe(work());
    return MqttV.ok;
}

static void on_message(const char *topic, const embed_u8 *payload, embed_word length)
{
    g_messages++;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_topic, .src = topic, .bytes = EMBED_SIZEOF(g_topic));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_payload, .src = payload, .bytes = length);
    g_payload_len = length;
    if (g_action == SINK_DISCONNECT)
    {
        Mqtt.disconnect(work());
    }
    if (g_action == SINK_CONNECT)
    {
        server_set();
        Mqtt.connect(work());
    }
    if (g_action == SINK_PUBLISH)
    {
        TEST_ASSERT_TRUE(publish("from/sink", "z", 1u, 0));
    }
}

static void clients_close(void)
{
    for (int cid = 0; cid < PROTOCORE_CLIENT_CONNS; cid++)
    {
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span());
    }
}

static void steps(void)
{
    for (int step = 0; step < 4; step++)
    {
        host_peer_pump();
        Mqtt.loop(work());
    }
    host_peer_pump();
}

// End what a case left behind: a close that did not finish goes away with its time.
static void session_drop(void)
{
    host_peer_begin();
    clients_close();
    Mqtt.disconnect(work());
    set_millis(millis() + PROTOCORE_MQTT_CONNECT_MS);
    Mqtt.loop(work());
}

void setUp(void)
{
    session_drop();
    host_peer_syn_answer(BROKER_PORT, HOST_PEER_SYN_ACCEPT);
    tcp_capture_reset();
    g_action = SINK_COUNT;
    g_messages = 0u;
    g_conn = -1;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_big, .val = (embed_u8)'b', .bytes = EMBED_SIZEOF(g_big));
    server_set();
    MqttV.delivery.on_message = on_message;
    Mqtt.on_message(work());
}

void tearDown(void)
{
    session_drop();
}

// Give the Client @p length octets of the Server.
static void server_sends(const void *octets, embed_word length)
{
    TEST_ASSERT_EQUAL_size_t(length, host_peer_send(g_conn, octets, length));
    steps();
}

#define SERVER_SENDS(...)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        static const embed_u8 octets_[] = {__VA_ARGS__};                                                               \
        server_sends(octets_, EMBED_SIZEOF(octets_));                                                                  \
    } while (0)

// The octets of the Client since the last look are exactly these.
#define WIRE_IS(...)                                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        static const embed_u8 octets_[] = {__VA_ARGS__};                                                               \
        TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(octets_), tcp_captured_len());                                           \
        TEST_ASSERT_EQUAL_UINT8_ARRAY(octets_, tcp_captured(), EMBED_SIZEOF(octets_));                                 \
        tcp_capture_reset();                                                                                           \
    } while (0)

#define WIRE_IS_EMPTY() TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len())

// Start the connect of server_set(), and go on until the CONNECT is on the wire.
static void connect_sent(void)
{
    Mqtt.connect(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    steps();
    g_conn = host_peer_conn_to(BROKER_PORT);
    TEST_ASSERT_TRUE(g_conn >= 0);
    TEST_ASSERT_FALSE(connected());
    TEST_ASSERT_TRUE(tcp_captured_len() != 0u);
    TEST_ASSERT_EQUAL_HEX8(0x10, tcp_captured()[0]);
    tcp_capture_reset();
}

static void session_up(void)
{
    connect_sent();
    SERVER_SENDS(0x20, 0x02, 0x00, 0x00);
    TEST_ASSERT_TRUE(connected());
    WIRE_IS_EMPTY();
}

// Read the Packet Identifier @p at octets into the wire, and clear the capture.
static embed_u16 id_at(embed_word at)
{
    TEST_ASSERT_TRUE(tcp_captured_len() >= at + 2u);
    const embed_u8 *const octets = (const embed_u8 *)tcp_captured();
    const embed_u16 packet_id = (embed_u16)((octets[at] << 8) | octets[at + 1u]);
    tcp_capture_reset();
    return packet_id;
}

// Send an acknowledgement of four octets for @p packet_id.
static void server_acks(embed_u8 byte1, embed_u16 packet_id)
{
    const embed_u8 ack[4] = {byte1, 0x02, (embed_u8)(packet_id >> 8), (embed_u8)packet_id};
    server_sends(ack, EMBED_SIZEOF(ack));
}

// The Client sent this acknowledgement, and no other octet.
static void wire_is_ack(embed_u8 byte1, embed_u16 packet_id)
{
    const embed_u8 ack[4] = {byte1, 0x02, (embed_u8)(packet_id >> 8), (embed_u8)packet_id};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(ack), tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ack, tcp_captured(), EMBED_SIZEOF(ack));
    tcp_capture_reset();
}

// Publish @p text to "t" at @p qos. The return is the Packet Identifier on the wire.
static embed_u16 publish_sent(const char *text, embed_u8 qos)
{
    TEST_ASSERT_TRUE(publish("t", text, 1u, qos));
    steps();
    TEST_ASSERT_EQUAL_size_t(8u, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(0x30 | (qos << 1), tcp_captured()[0]);
    TEST_ASSERT_EQUAL_CHAR(text[0], tcp_captured()[7]);
    return id_at(5u);
}

// The connection ended, and the Client closed its side.
static void expect_closed(void)
{
    TEST_ASSERT_FALSE(connected());
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_conn) || host_peer_conn_to(BROKER_PORT) < 0);
}

// --- the connect (sec 3.1, sec 3.2) -----------------------------------------

void test_the_connect_goes_out_and_the_connack_opens_the_session(void)
{
    Mqtt.connect(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_FALSE(publish("t", "x", 1u, 0)); // no session yet
    TEST_ASSERT_FALSE(subscribe("t", 0));
    steps();
    WIRE_IS(0x10, 0x0D, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, KEEP_ALIVE_S, 0x00, 0x01, 'c');
    g_conn = host_peer_conn_to(BROKER_PORT);
    TEST_ASSERT_FALSE(connected());
    SERVER_SENDS(0x20, 0x02, 0x00, 0x00);
    TEST_ASSERT_TRUE(connected());
    Mqtt.loop(work());
    TEST_ASSERT_TRUE(MqttV.ok);
}

// Sec 3.2.2.3: a return code above 0 refuses the session. MQTT-3.2.0-1: the first packet is the CONNACK. The packets of
// the table each end the connection.
void test_an_answer_that_is_not_an_accepted_connack_closes(void)
{
    struct
    {
        embed_u8 octets[4];
        embed_word length;
    } static const CASES[] = {
        {{0x20, 0x02, 0x00, 0x05}, 4u}, // not authorized
        {{0x20, 0x02, 0x02, 0x00}, 4u}, // a flag with no use
        {{0x20, 0x01, 0x00}, 3u},       // too short
        {{0xD0, 0x00}, 2u},             // PINGRESP
        {{0xFF, 0x00}, 2u},             // no type
    };
    for (embed_word index = 0; index < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); index++)
    {
        server_set();
        connect_sent();
        server_sends(CASES[index].octets, CASES[index].length);
        expect_closed();
    }
}

void test_a_second_connack_closes(void)
{
    session_up();
    SERVER_SENDS(0x20, 0x02, 0x00, 0x00);
    expect_closed();
}

void test_a_connect_that_cannot_start_reports_it(void)
{
    MqttV.server.host = EMBED_NULL;
    Mqtt.connect(work());
    TEST_ASSERT_FALSE(MqttV.ok);

    server_set();
    MqttV.server.use_tls = EMBED_TRUE;
    Mqtt.connect(work());
    TEST_ASSERT_FALSE(MqttV.ok);

    server_set();
    MqttV.session.password = "p"; // MQTT-3.1.2-22: no user name
    Mqtt.connect(work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // Each connection of the TCP client is in use.
    server_set();
    for (int conn = 0; conn < PROTOCORE_CLIENT_CONNS; conn++)
    {
        DialV.dial.host = BROKER;
        DialV.dial.port = 9u;
        DialV.dial.timeout_ms = 1000u;
        Dial.open(protocore_tcp_client_span());
        TEST_ASSERT_TRUE(DialV.i32 >= 0);
    }
    Mqtt.connect(work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_FALSE(connected());
}

void test_a_server_that_does_not_open_ends_the_connect(void)
{
    host_peer_syn_answer(BROKER_PORT, HOST_PEER_SYN_REFUSE);
    Mqtt.connect(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    steps();
    TEST_ASSERT_FALSE(connected());
    WIRE_IS_EMPTY();

    // The time of the connect bounds a silent Server.
    host_peer_syn_answer(BROKER_PORT, HOST_PEER_SYN_DROP);
    server_set();
    Mqtt.connect(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    steps();
    set_millis(millis() + PROTOCORE_MQTT_CONNECT_MS);
    Mqtt.loop(work());
    TEST_ASSERT_FALSE(MqttV.ok);
    host_peer_syn_answer(BROKER_PORT, HOST_PEER_SYN_ACCEPT);
    steps();
    WIRE_IS_EMPTY();
}

// No DNS server answers. The query stays out until the time of the connect ends.
void test_a_name_that_does_not_resolve_ends_the_connect(void)
{
    MqttV.server.host = "broker.test";
    Mqtt.connect(work());
    for (int step = 0; step < 40; step++)
    {
        host_peer_advance(500u);
        Mqtt.loop(work());
    }
    TEST_ASSERT_FALSE(MqttV.ok);
    WIRE_IS_EMPTY();
}

// MQTT-3.1.0-2: one connection has one CONNECT. Thus a second connect closes the first connection.
void test_a_second_connect_closes_the_first_connection(void)
{
    // A connection that stayed open would keep its entry, and a later connect would then have none.
    for (int count = 0; count <= PROTOCORE_CLIENT_CONNS; count++)
    {
        server_set();
        session_up();
    }
}

// --- the messages of the Client (sec 3.3, sec 4.3) --------------------------

void test_a_qos_0_message_goes_out_once(void)
{
    session_up();
    TEST_ASSERT_TRUE(publish("a/b", "hi", 2u, 0));
    steps();
    WIRE_IS(0x30, 0x07, 0x00, 0x03, 'a', '/', 'b', 'h', 'i');
    TEST_ASSERT_FALSE(publish("a/+", "hi", 2u, 0));
    TEST_ASSERT_FALSE(publish("a", g_big, EMBED_SIZEOF(g_big), 0));
    TEST_ASSERT_FALSE(publish("a", g_big, EMBED_SIZEOF(g_big), 1));
    TEST_ASSERT_FALSE(publish("a", "x", 1u, 3));
    steps();
    WIRE_IS_EMPTY();
}

void test_a_qos_1_message_goes_again_until_its_puback(void)
{
    session_up();
    const embed_u16 packet_id = publish_sent("1", 1);
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS - 100u);
    steps();
    WIRE_IS_EMPTY();
    // MQTT-3.3.1-1: the second PUBLISH has DUP, the same identifier and the same payload.
    host_peer_advance(100u);
    steps();
    TEST_ASSERT_EQUAL_size_t(8u, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(0x3A, tcp_captured()[0]);
    TEST_ASSERT_EQUAL_CHAR('1', tcp_captured()[7]);
    TEST_ASSERT_EQUAL_UINT16(packet_id, id_at(5u));
    server_acks(0x40, packet_id);
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS + 100u);
    steps();
    WIRE_IS_EMPTY();
    server_acks(0x40, packet_id); // an acknowledgement of no exchange changes nothing
    TEST_ASSERT_TRUE(connected());
}

// The packet that goes again is the PUBLISH, and not the packet that the Client built last.
void test_a_resend_is_the_publish_and_not_the_last_packet(void)
{
    session_up();
    const embed_u16 packet_id = publish_sent("1", 1);
    TEST_ASSERT_TRUE(subscribe("other/#", 2));
    MqttV.filter.topic_filter = "other/#";
    Mqtt.unsubscribe(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    steps();
    tcp_capture_reset();
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS);
    steps();
    TEST_ASSERT_EQUAL_size_t(8u, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(0x3A, tcp_captured()[0]);
    TEST_ASSERT_EQUAL_UINT16(packet_id, id_at(5u));
}

// Sec 4.3.3: PUBLISH, PUBREC, PUBREL, PUBCOMP. MQTT-4.3.3-1: after the PUBREC only the PUBREL goes again.
void test_a_qos_2_message_runs_its_four_packets(void)
{
    session_up();
    const embed_u16 packet_id = publish_sent("2", 2);
    server_acks(0x70, packet_id); // a PUBCOMP before the PUBREC ends nothing
    server_acks(0x40, packet_id); // and neither does a PUBACK
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS);
    steps();
    TEST_ASSERT_EQUAL_HEX8(0x3C, tcp_captured()[0]);
    tcp_capture_reset();
    server_acks(0x50, packet_id);
    wire_is_ack(0x62, packet_id);
    server_acks(0x50, packet_id); // the Server did not see the PUBREL
    wire_is_ack(0x62, packet_id);
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS);
    steps();
    wire_is_ack(0x62, packet_id);
    server_acks(0x70, packet_id);
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS);
    steps();
    WIRE_IS_EMPTY();
    server_acks(0x50, packet_id); // a PUBREC of no exchange gets its PUBREL
    wire_is_ack(0x62, packet_id);
}

// The window has a bound. An acknowledgement in the middle leaves the packets of the others whole and in order.
void test_the_window_is_bounded_and_keeps_its_order(void)
{
    static const char *const TEXT[] = {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"};
    embed_u16 packet_id[PROTOCORE_MQTT_MAX_INFLIGHT];
    session_up();
    for (embed_word index = 0; index < PROTOCORE_MQTT_MAX_INFLIGHT; index++)
    {
        packet_id[index] = publish_sent(TEXT[index], 1);
    }
    TEST_ASSERT_FALSE(publish("t", "x", 1u, 1));
    TEST_ASSERT_TRUE(publish("t", "x", 1u, 0)); // a QoS 0 message takes no entry
    steps();
    tcp_capture_reset();
    server_acks(0x40, packet_id[1]);
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS);
    steps();
    const embed_u8 *const wire = (const embed_u8 *)tcp_captured();
    TEST_ASSERT_EQUAL_size_t(8u * (PROTOCORE_MQTT_MAX_INFLIGHT - 1u), tcp_captured_len());
    TEST_ASSERT_EQUAL_CHAR('0', wire[7]);
    TEST_ASSERT_EQUAL_HEX8(0x3A, wire[8]);
    TEST_ASSERT_EQUAL_CHAR('2', wire[15]);
    TEST_ASSERT_EQUAL_CHAR('3', wire[23]);
}

// The packets of the window share one part of the storage. The Client refuses a packet that does not fit there.
void test_a_full_store_refuses_a_message(void)
{
    session_up();
    TEST_ASSERT_TRUE(publish("t", g_big, 600u, 1));
    TEST_ASSERT_FALSE(publish("t", g_big, 600u, 1));
    TEST_ASSERT_TRUE(publish("t", g_big, PROTOCORE_MQTT_BUF_SIZE - 608u - 8u - 2u, 1));
    TEST_ASSERT_FALSE(publish("t", "x", 1u, 1));
    steps();
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_MQTT_BUF_SIZE - 2u, tcp_captured_len());
}

// MQTT-2.3.1-1 and MQTT-2.3.1-2: no identifier is 0, and none is that of an exchange that runs. A SUBSCRIBE that the
// build refuses takes an identifier too.
void test_the_packet_identifiers_wrap_past_zero(void)
{
    session_up();
    const embed_u16 kept = publish_sent("1", 1);
    const embed_u16 second = publish_sent("2", 2);
    TEST_ASSERT_TRUE(second > kept);
    for (embed_u32 count = second; count < 0xFFFFu; count++)
    {
        TEST_ASSERT_FALSE(subscribe("a/#/b", 0));
    }
    // The count goes back to 1, and goes on to the identifiers of the two exchanges.
    embed_u16 before = 0u;
    for (embed_u16 count = 1u; count <= second; count++)
    {
        TEST_ASSERT_TRUE(subscribe("s", 0));
        steps();
        const embed_u16 packet_id = id_at(2u);
        TEST_ASSERT_TRUE(packet_id > before);
        TEST_ASSERT_TRUE(packet_id != kept && packet_id != second);
        before = packet_id;
        server_acks(0xB0, packet_id);
    }
}

// --- the messages of the Server ---------------------------------------------

void test_a_message_of_each_qos_goes_to_the_sink(void)
{
    session_up();
    SERVER_SENDS(0x30, 0x05, 0x00, 0x03, 'a', '/', 'b');
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_STRING("a/b", g_topic);
    TEST_ASSERT_EQUAL_size_t(0u, g_payload_len);
    WIRE_IS_EMPTY();
    SERVER_SENDS(0x32, 0x06, 0x00, 0x01, 'q', 0x01, 0x02, '1');
    TEST_ASSERT_EQUAL_UINT(2u, g_messages);
    TEST_ASSERT_EQUAL_STRING("q", g_topic);
    TEST_ASSERT_EQUAL_UINT8('1', g_payload[0]);
    WIRE_IS(0x40, 0x02, 0x01, 0x02);
    // MQTT-4.3.3-2: a second copy before the PUBREL goes to nobody.
    SERVER_SENDS(0x34, 0x06, 0x00, 0x01, 'q', 0x01, 0x03, '2');
    SERVER_SENDS(0x3C, 0x06, 0x00, 0x01, 'q', 0x01, 0x03, '2');
    TEST_ASSERT_EQUAL_UINT(3u, g_messages);
    WIRE_IS(0x50, 0x02, 0x01, 0x03, 0x50, 0x02, 0x01, 0x03);
    SERVER_SENDS(0x62, 0x02, 0x01, 0x03);
    WIRE_IS(0x70, 0x02, 0x01, 0x03);
    // The PUBREL released the identifier. Thus it names a new message now.
    SERVER_SENDS(0x34, 0x06, 0x00, 0x01, 'q', 0x01, 0x03, '3');
    TEST_ASSERT_EQUAL_UINT(4u, g_messages);
    SERVER_SENDS(0x62, 0x02, 0x7F, 0x7F); // a PUBREL of no message gets its PUBCOMP
    WIRE_IS(0x50, 0x02, 0x01, 0x03, 0x70, 0x02, 0x7F, 0x7F);
}

void test_no_sink_still_acknowledges(void)
{
    MqttV.delivery.on_message = EMBED_NULL;
    Mqtt.on_message(work());
    session_up();
    SERVER_SENDS(0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x09);
    WIRE_IS(0x40, 0x02, 0x00, 0x09);
    TEST_ASSERT_EQUAL_UINT(0u, g_messages);
}

// One segment has several packets. Each of them gets its own answer.
void test_several_packets_in_one_segment_each_get_an_answer(void)
{
    session_up();
    SERVER_SENDS(0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x01, // QoS 1
                 0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x02, // QoS 1
                 0x34, 0x05, 0x00, 0x01, 'q', 0x00, 0x03, // QoS 2
                 0xD0, 0x00);                             // PINGRESP
    TEST_ASSERT_EQUAL_UINT(3u, g_messages);
    WIRE_IS(0x40, 0x02, 0x00, 0x01, 0x40, 0x02, 0x00, 0x02, 0x50, 0x02, 0x00, 0x03);
}

// A packet comes octet by octet, and the Client publishes between the octets. Both messages stay whole.
void test_a_packet_in_parts_survives_a_publish(void)
{
    static const embed_u8 PACKET[] = {0x32, 0x09, 0x00, 0x03, 'a', '/', 'b', 0x00, 0x07, 'h', 'i'};
    session_up();
    for (embed_word index = 0; index < EMBED_SIZEOF(PACKET); index++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, g_messages);
        TEST_ASSERT_TRUE(publish("out", "x", 1u, 0));
        server_sends(PACKET + index, 1u);
    }
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_STRING("a/b", g_topic);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("hi", g_payload, 2u);
    TEST_ASSERT_EQUAL_size_t(8u * EMBED_SIZEOF(PACKET) + 4u, tcp_captured_len());
}

// Sec 4.8: a protocol error ends the connection. The first rows have a type or flags that Table 2.1 and Table 2.2 do
// not give to a Server. The next rows have the identifier 0, or a length that the type does not have. Then come the
// messages: both QoS bits set, a wildcard, and the identifier 0. The last two rows have a `Remaining Length` past four
// octets, and a packet that is larger than the storage.
void test_a_packet_that_breaks_a_rule_closes(void)
{
    struct
    {
        embed_u8 octets[8];
        embed_word length;
    } static const CASES[] = {
        {{0x00, 0x00}, 2u},
        {{0xF0, 0x00}, 2u},
        {{0xE0, 0x00}, 2u},
        {{0x82, 0x02, 0x00, 0x01}, 4u},
        {{0x41, 0x02, 0x00, 0x01}, 4u},
        {{0x60, 0x02, 0x00, 0x01}, 4u},
        {{0x40, 0x02, 0x00, 0x00}, 4u},
        {{0x50, 0x02, 0x00, 0x00}, 4u},
        {{0x62, 0x03, 0x00, 0x01, 0x00}, 5u},
        {{0x70, 0x01, 0x00}, 3u},
        {{0xB0, 0x00}, 2u},
        {{0x90, 0x02, 0x00, 0x01}, 4u},
        {{0xD0, 0x01, 0x00}, 3u},
        {{0x36, 0x05, 0x00, 0x01, 'a', 0x00, 0x01}, 7u},
        {{0x30, 0x03, 0x00, 0x01, '#'}, 5u},
        {{0x32, 0x05, 0x00, 0x01, 'a', 0x00, 0x00}, 7u},
        {{0x30, 0xFF, 0xFF, 0xFF, 0xFF}, 5u},
        {{0x30, 0x80, 0x80, 0x01}, 4u},
    };
    for (embed_word index = 0; index < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); index++)
    {
        server_set();
        session_up();
        server_sends(CASES[index].octets, CASES[index].length);
        expect_closed();
        TEST_ASSERT_EQUAL_UINT(0u, g_messages);
    }
}

// MQTT-4.8.0-2: more QoS 2 messages than the Client can record end the connection. The sink gets each message once.
void test_too_many_qos_2_messages_close(void)
{
    session_up();
    for (embed_u16 packet_id = 1u; packet_id <= PROTOCORE_MQTT_RX_QOS2_SLOTS; packet_id++)
    {
        const embed_u8 message[7] = {0x34, 0x05, 0x00, 0x01, 'q', 0x00, (embed_u8)packet_id};
        server_sends(message, EMBED_SIZEOF(message));
    }
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_MQTT_RX_QOS2_SLOTS, g_messages);
    TEST_ASSERT_TRUE(connected());
    SERVER_SENDS(0x34, 0x05, 0x00, 0x01, 'q', 0x01, 0x00);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_MQTT_RX_QOS2_SLOTS, g_messages);
    expect_closed();
}

void test_the_subscription_answers_leave_the_session_up(void)
{
    session_up();
    TEST_ASSERT_TRUE(subscribe("a/b", 1));
    steps();
    const embed_u16 packet_id = id_at(2u);
    const embed_u8 suback[5] = {0x90, 0x03, (embed_u8)(packet_id >> 8), (embed_u8)packet_id, 0x01};
    server_sends(suback, EMBED_SIZEOF(suback));
    TEST_ASSERT_TRUE(connected());
    TEST_ASSERT_FALSE(subscribe("a/b", 3));
    MqttV.filter.topic_filter = "a/b";
    Mqtt.unsubscribe(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    steps();
    TEST_ASSERT_EQUAL_HEX8(0xA2, tcp_captured()[0]);
    server_acks(0xB0, id_at(2u));
    TEST_ASSERT_TRUE(connected());
}

// --- the sink changes the session -------------------------------------------

// The second message of the segment goes to nobody, because the sink ended the session.
void test_the_sink_can_disconnect(void)
{
    g_action = SINK_DISCONNECT;
    session_up();
    SERVER_SENDS(0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x01, 0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x02);
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    WIRE_IS(0x40, 0x02, 0x00, 0x01, 0xE0, 0x00);
    expect_closed();
}

void test_the_sink_can_connect_again(void)
{
    session_up();
    g_action = SINK_CONNECT;
    SERVER_SENDS(0x30, 0x03, 0x00, 0x01, 'q', 0x30, 0x03, 0x00, 0x01, 'q');
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    TEST_ASSERT_EQUAL_HEX8(0x10, tcp_captured()[0]);
    tcp_capture_reset();
    g_conn = host_peer_conn_to(BROKER_PORT);
    SERVER_SENDS(0x20, 0x02, 0x00, 0x00);
    TEST_ASSERT_TRUE(connected());
}

void test_the_sink_can_publish(void)
{
    g_action = SINK_PUBLISH;
    session_up();
    SERVER_SENDS(0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x01);
    WIRE_IS(0x40, 0x02, 0x00, 0x01, 0x30, 0x0C, 0x00, 0x09, 'f', 'r', 'o', 'm', '/', 's', 'i', 'n', 'k', 'z');
}

// --- Keep Alive (sec 3.1.2.10) ----------------------------------------------

void test_a_quiet_session_pings(void)
{
    session_up();
    host_peer_advance(KEEP_ALIVE_S * 1000u - 200u);
    steps();
    WIRE_IS_EMPTY();
    host_peer_advance(200u);
    steps();
    WIRE_IS(0xC0, 0x00);
    SERVER_SENDS(0xD0, 0x00);
    TEST_ASSERT_TRUE(connected());
    host_peer_advance(KEEP_ALIVE_S * 1000u);
    steps();
    WIRE_IS(0xC0, 0x00);
    // No PINGRESP comes this time.
    host_peer_advance(KEEP_ALIVE_S * 1000u - 200u);
    steps();
    TEST_ASSERT_TRUE(connected());
    host_peer_advance(200u);
    steps();
    expect_closed();
}

void test_a_keep_alive_of_zero_never_pings(void)
{
    MqttV.session.keep_alive = 0u;
    session_up();
    host_peer_advance(200000u);
    steps();
    WIRE_IS_EMPTY();
    TEST_ASSERT_TRUE(connected());
}

// --- a Server that does not read --------------------------------------------

// Publish until the queue takes no more. The return is the count of the packets.
static unsigned queue_fill(void)
{
    unsigned packets = 0u;
    while (publish("t", g_big, 100u, 0))
    {
        packets++;
        Mqtt.loop(work());
        TEST_ASSERT_TRUE(packets < 1000u);
    }
    return packets;
}

// A full queue refuses a packet whole. After the Server reads again, each packet that the Client took is there.
void test_a_full_queue_refuses_and_damages_nothing(void)
{
    session_up();
    host_peer_stall(g_conn, EMBED_TRUE);
    const unsigned packets = queue_fill();
    TEST_ASSERT_TRUE(packets > 1u);
    TEST_ASSERT_TRUE(publish("t", g_big, 60u, 1)); // the store takes it, and the queue does not
    TEST_ASSERT_FALSE(subscribe("filter/with/a/name/that/the/full/queue/has/no/room/for/at/this/time/and/not/before/"
                                "the/server/reads/again/which/it/does/below",
                                0));
    // The packets of the Server stay where they are until the queue has room for the answers.
    SERVER_SENDS(0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x01);
    host_peer_stall(g_conn, EMBED_FALSE);
    for (int step = 0; step < 20; step++)
    {
        steps();
    }
    TEST_ASSERT_TRUE(connected());
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    const embed_u8 *const wire = (const embed_u8 *)tcp_captured();
    embed_word at = 0u;
    unsigned seen = 0u;
    unsigned kept = 0u;
    unsigned acks = 0u;
    while (at < tcp_captured_len())
    {
        seen += wire[at] == 0x30 ? 1u : 0u;
        kept += wire[at] == 0x32 ? 1u : 0u;
        acks += wire[at] == 0x40 ? 1u : 0u;
        at += 2u + wire[at + 1u]; // each packet of the case has a `Remaining Length` of one octet
    }
    TEST_ASSERT_EQUAL_size_t(tcp_captured_len(), at);
    TEST_ASSERT_EQUAL_UINT(packets, seen);
    TEST_ASSERT_EQUAL_UINT(1u, kept);
    TEST_ASSERT_EQUAL_UINT(1u, acks);
}

// The PUBREL of a QoS 2 exchange waits for room in the queue too.
void test_a_pubrel_waits_for_room_in_the_queue(void)
{
    session_up();
    const embed_u16 packet_id = publish_sent("2", 2);
    server_acks(0x50, packet_id);
    wire_is_ack(0x62, packet_id);
    host_peer_stall(g_conn, EMBED_TRUE);
    (void)queue_fill();
    while (publish("t", EMBED_NULL, 0u, 0))
    {
    }
    set_millis(millis() + PROTOCORE_MQTT_RETRANSMIT_MS);
    Mqtt.loop(work());
    TEST_ASSERT_TRUE(connected());
    host_peer_stall(g_conn, EMBED_FALSE);
    for (int step = 0; step < 20; step++)
    {
        steps();
    }
    const embed_u8 *const wire = (const embed_u8 *)tcp_captured();
    const embed_word length = tcp_captured_len();
    TEST_ASSERT_TRUE(length > 4u);
    TEST_ASSERT_EQUAL_HEX8(0x62, wire[length - 4u]);
}

// A queue that sends nothing for two intervals closes the connection, with or without a PINGREQ in it.
void test_a_server_that_never_reads_ends_the_session(void)
{
    session_up();
    host_peer_stall(g_conn, EMBED_TRUE);
    (void)queue_fill();
    while (publish("t", EMBED_NULL, 0u, 0))
    {
    }
    set_millis(millis() + KEEP_ALIVE_S * 1000u);
    Mqtt.loop(work());
    TEST_ASSERT_TRUE(connected());
    set_millis(millis() + KEEP_ALIVE_S * 1000u);
    Mqtt.loop(work());
    TEST_ASSERT_FALSE(connected());
}

// --- the end of the session (sec 3.14, sec 4.4) -----------------------------

// The DISCONNECT goes out behind the messages, and before the close. Thus the Server does not publish the Will.
void test_the_disconnect_goes_out_before_the_close(void)
{
    session_up();
    TEST_ASSERT_TRUE(publish("t", "x", 1u, 0));
    Mqtt.disconnect(work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_FALSE(connected());
    steps();
    WIRE_IS(0x30, 0x04, 0x00, 0x01, 't', 'x', 0xE0, 0x00);
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_conn));
    Mqtt.disconnect(work()); // there is no session now
    TEST_ASSERT_TRUE(MqttV.ok);
    Mqtt.loop(work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

void test_a_disconnect_goes_on_until_the_server_reads(void)
{
    session_up();
    host_peer_stall(g_conn, EMBED_TRUE);
    (void)queue_fill();
    Mqtt.disconnect(work());
    Mqtt.disconnect(work()); // the second call changes nothing
    steps();
    TEST_ASSERT_FALSE(host_peer_fin_seen(g_conn));
    TEST_ASSERT_FALSE(publish("t", "x", 1u, 0));
    host_peer_stall(g_conn, EMBED_FALSE);
    for (int step = 0; step < 20; step++)
    {
        steps();
    }
    const embed_u8 *const wire = (const embed_u8 *)tcp_captured();
    TEST_ASSERT_EQUAL_HEX8(0xE0, wire[tcp_captured_len() - 2u]);
    TEST_ASSERT_TRUE(host_peer_fin_seen(g_conn));
}

void test_a_disconnect_ends_with_its_time_or_with_the_connection(void)
{
    session_up();
    host_peer_stall(g_conn, EMBED_TRUE);
    (void)queue_fill();
    Mqtt.disconnect(work());
    set_millis(millis() + PROTOCORE_MQTT_CONNECT_MS);
    Mqtt.loop(work());

    server_set();
    tcp_capture_reset();
    host_peer_begin();
    session_up();
    host_peer_stall(g_conn, EMBED_TRUE);
    (void)queue_fill();
    Mqtt.disconnect(work());
    host_peer_reset(g_conn);
    steps();
    // The Client closed the connection. Thus the next connect has a free entry.
    server_set();
    tcp_capture_reset();
    session_up();
}

void test_a_server_that_closes_ends_the_session(void)
{
    session_up();
    host_peer_close(g_conn);
    steps();
    TEST_ASSERT_FALSE(connected());
    TEST_ASSERT_FALSE(publish("t", "x", 1u, 0));
}

// MQTT-4.4.0-1: a kept session sends its PUBLISH and PUBREL packets again on the next connection, in their order.
void test_a_kept_session_sends_its_messages_again(void)
{
    MqttV.session.clean_session = EMBED_FALSE;
    session_up();
    const embed_u16 first = publish_sent("1", 1);
    const embed_u16 second = publish_sent("2", 2);
    server_acks(0x50, second);
    wire_is_ack(0x62, second);
    SERVER_SENDS(0x34, 0x05, 0x00, 0x01, 'q', 0x00, 0x05); // a QoS 2 message of the Server, with no PUBREL yet
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    host_peer_close(g_conn);
    steps();
    TEST_ASSERT_FALSE(connected());

    server_set();
    MqttV.session.clean_session = EMBED_FALSE;
    connect_sent();
    SERVER_SENDS(0x20, 0x02, 0x01, 0x00); // Session Present
    TEST_ASSERT_TRUE(connected());
    const embed_u8 want[12] = {
        0x3A,
        0x06,
        0x00,
        0x01,
        't',
        (embed_u8)(first >> 8),
        (embed_u8)first,
        '1',
        0x62,
        0x02,
        (embed_u8)(second >> 8),
        (embed_u8)second,
    };
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(want), tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, tcp_captured(), EMBED_SIZEOF(want));
    tcp_capture_reset();
    // The Server sends its message again. The sink got it on the first connection.
    SERVER_SENDS(0x3C, 0x05, 0x00, 0x01, 'q', 0x00, 0x05);
    TEST_ASSERT_EQUAL_UINT(1u, g_messages);
    WIRE_IS(0x50, 0x02, 0x00, 0x05);
}

void test_a_clean_session_drops_its_messages(void)
{
    session_up();
    (void)publish_sent("1", 1);
    SERVER_SENDS(0x34, 0x05, 0x00, 0x01, 'q', 0x00, 0x05);
    host_peer_close(g_conn);
    steps();
    server_set();
    tcp_capture_reset();
    session_up();
    host_peer_advance(PROTOCORE_MQTT_RETRANSMIT_MS);
    steps();
    WIRE_IS_EMPTY();
    SERVER_SENDS(0x34, 0x05, 0x00, 0x01, 'q', 0x00, 0x05);
    TEST_ASSERT_EQUAL_UINT(2u, g_messages);
}

// Send copies of @p message from the octet @p from of the stream, up to @p end or the end of the receive window. Gives
// the place in the stream after the last octet that went out.
static embed_word messages_send(const embed_u8 *message, embed_word length, embed_word from, embed_word end)
{
    embed_word at = from;
    embed_word taken = 1u;
    while (at < end && taken > 0u)
    {
        const embed_word inside = at % length;
        taken = host_peer_send(g_conn, message + inside, length - inside);
        at += taken;
    }
    return at;
}

// The queue takes no more packets. The Server then sends more octets than the storage holds, with a QoS 1 message in
// each packet. Each message gets its answer after the Server reads again.
void test_a_full_queue_holds_the_packets_of_the_server_back(void)
{
    static const embed_u8 MESSAGE[7] = {0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x01};
    session_up();
    host_peer_stall(g_conn, EMBED_TRUE);
    (void)queue_fill();
    const embed_word count = 2u * PROTOCORE_MQTT_BUF_SIZE / EMBED_SIZEOF(MESSAGE);
    const embed_word octets = count * EMBED_SIZEOF(MESSAGE);
    embed_word sent = messages_send(MESSAGE, EMBED_SIZEOF(MESSAGE), 0u, octets);
    steps();
    steps();
    TEST_ASSERT_TRUE(connected());
    TEST_ASSERT_TRUE(g_messages < count);
    TEST_ASSERT_FALSE(publish("t", EMBED_NULL, 0u, 0)); // the answers took the last room
    host_peer_stall(g_conn, EMBED_FALSE);
    for (int step = 0; step < 100; step++)
    {
        sent = messages_send(MESSAGE, EMBED_SIZEOF(MESSAGE), sent, octets);
        steps();
    }
    TEST_ASSERT_EQUAL_size_t(octets, sent);
    TEST_ASSERT_TRUE(connected());
    TEST_ASSERT_EQUAL_UINT(count, g_messages);
}

// The answers can take the room that a PINGREQ needs. The connection then ends after two intervals with no send.
void test_a_queue_with_no_room_for_a_ping_ends_the_session(void)
{
    static const embed_u8 MESSAGE[7] = {0x32, 0x05, 0x00, 0x01, 'q', 0x00, 0x01};
    for (embed_word extra = 0u; extra < 4u; extra++)
    {
        server_set();
        session_up();
        host_peer_stall(g_conn, EMBED_TRUE);
        (void)queue_fill();
        TEST_ASSERT_TRUE(publish("t", g_big, extra, 0)); // each case leaves another number of octets
        while (publish("t", EMBED_NULL, 0u, 0))
        {
        }
        for (int count = 0; count < 8; count++)
        {
            TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(MESSAGE), host_peer_send(g_conn, MESSAGE, EMBED_SIZEOF(MESSAGE)));
        }
        Mqtt.loop(work());
        for (int interval = 0; interval < 2; interval++)
        {
            TEST_ASSERT_TRUE(connected());
            set_millis(millis() + KEEP_ALIVE_S * 1000u);
            Mqtt.loop(work());
        }
        TEST_ASSERT_FALSE(connected());
        host_peer_begin();
        clients_close();
        tcp_capture_reset();
    }
}

// The stack can refuse a send for its own reasons. The octets stay in the queue, and a later step sends them.
void test_a_refused_send_stays_in_the_queue(void)
{
    session_up();
    TEST_ASSERT_TRUE(host_peer_room(host_peer_stack_pcb(g_conn), 0u));
    tcp_capture_reset();
    TEST_ASSERT_TRUE(publish("t", "x", 1u, 0));
    Mqtt.loop(work());
    WIRE_IS_EMPTY();
    TEST_ASSERT_TRUE(connected());
    host_peer_hold(g_conn, EMBED_FALSE);
    steps();
    WIRE_IS(0x30, 0x04, 0x00, 0x01, 't', 'x');
}
