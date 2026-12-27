// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the MQTT Control Packet codec (services/iot/mqtt/mqtt.h).
//
// The document that governs these tests is "MQTT Version 3.1.1", an OASIS Standard of 29 October 2014, and not an IETF
// RFC. It publishes the octets of almost all assertions here. Table 2.1 gives the type values, Table 2.2 the reserved
// flag bits, and Table 2.4 the `Remaining Length` boundaries with their encodings. Figures 3.2 and 3.3 give the CONNECT
// Protocol Name and Level. Figure 3.6 gives an example variable header, Figure 3.11 an example PUBLISH variable header,
// and Figure 3.23 an example SUBSCRIBE payload. Table 3.1 gives the Connect Return codes.
//
// The main case is `test_table_2_4_remaining_length_boundaries`. Sec 2.2.3 Table 2.4 prints the first and last value of
// each width, with the exact octets beside it. The `Remaining Length` separates one Control Packet from the next on a
// byte stream. Thus an off-by-one there puts the session out of step.

#include "memoria_operor/memoria_operor.h"
#include "services/iot/mqtt/mqtt/mqtt.h"

#include <unity.h>

// The borrow that the entries take. Without a net stack, this module holds no state and has no span. A short pool also
// gives EMBED_NULL, and every entry already refuses it.
static embed_u8 *mqtt_work(void)
{
#if PROTOCORE_HAS_NET_STACK
    return protocore_mqtt_span();
#else
    return EMBED_NULL;
#endif
}

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_out[512];
static embed_u8 g_body[512];
static char g_topic[64];

static void bind_buffers(void)
{
    MqttV.buf.out = g_out;
    MqttV.buf.cap = EMBED_SIZEOF(g_out);
    MqttV.buf.body = g_body;
    MqttV.buf.body_cap = EMBED_SIZEOF(g_body);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_out)));
}

// MQTT 3.1.1 sec 2.2.3 Table 2.4 "Size of `Remaining Length` field", verbatim: the From and To value of each row, with
// the octets that the table prints for it.
void test_table_2_4_remaining_length_boundaries(void)
{
    struct
    {
        embed_u32 value;
        embed_word len;
        embed_u8 octets[4];
    } static const TABLE[] = {
        {0u, 1, {0x00, 0, 0, 0}},                  // 1 digit, From
        {127u, 1, {0x7F, 0, 0, 0}},                // 1 digit, To
        {128u, 2, {0x80, 0x01, 0, 0}},             // 2 digits, From
        {16383u, 2, {0xFF, 0x7F, 0, 0}},           // 2 digits, To
        {16384u, 3, {0x80, 0x80, 0x01, 0}},        // 3 digits, From
        {2097151u, 3, {0xFF, 0xFF, 0x7F, 0}},      // 3 digits, To
        {2097152u, 4, {0x80, 0x80, 0x80, 0x01}},   // 4 digits, From
        {268435455u, 4, {0xFF, 0xFF, 0xFF, 0x7F}}, // 4 digits, To
    };
    TEST_ASSERT_EQUAL_UINT32(268435455u, PROTOCORE_MQTT_REMAINING_LENGTH_MAX);

    for (embed_word i = 0; i < EMBED_SIZEOF(TABLE) / EMBED_SIZEOF(TABLE[0]); i++)
    {
        bind_buffers();
        MqttV.packet.remaining_length = TABLE[i].value;
        Mqtt.encode_remaining_length(mqtt_work());
        TEST_ASSERT_TRUE(MqttV.ok);
        TEST_ASSERT_EQUAL_UINT(TABLE[i].len, MqttV.n);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(TABLE[i].octets, g_out, TABLE[i].len);

        MqttV.buf.in = TABLE[i].octets;
        MqttV.buf.avail = 4;
        MqttV.packet.remaining_length = 0xFFFFFFFFu;
        Mqtt.decode_remaining_length(mqtt_work());
        TEST_ASSERT_TRUE(MqttV.ok);
        TEST_ASSERT_EQUAL_UINT32(TABLE[i].value, MqttV.packet.remaining_length);
        TEST_ASSERT_EQUAL_UINT(TABLE[i].len, MqttV.n);
    }
}

// Sec 2.2.3 non normative comment: the encoding of the number 64 decimal is a single byte, decimal value 64,
// hexadecimal 0x40. The encoding of the number 321 decimal (= 65 + 2*128) is two bytes, least significant first. The
// first byte is 65+128 = 193, and the second byte is 2.
void test_remaining_length_worked_examples(void)
{
    bind_buffers();
    MqttV.packet.remaining_length = 64u;
    Mqtt.encode_remaining_length(mqtt_work());
    TEST_ASSERT_EQUAL_UINT(1u, MqttV.n);
    TEST_ASSERT_EQUAL_HEX8(0x40, g_out[0]);

    bind_buffers();
    MqttV.packet.remaining_length = 321u;
    Mqtt.encode_remaining_length(mqtt_work());
    TEST_ASSERT_EQUAL_UINT(2u, MqttV.n);
    TEST_ASSERT_EQUAL_UINT8(193, g_out[0]);
    TEST_ASSERT_EQUAL_UINT8(2, g_out[1]);
}

// Sec 2.2.3: the maximum number of bytes in the `Remaining Length` field is four. The published algorithm of the
// decoder throws on a fifth.
void test_remaining_length_bounds(void)
{
    bind_buffers();
    MqttV.packet.remaining_length = 268435456u; // one past the table's largest
    Mqtt.encode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttV.n);

    // Four continuation octets: the field would run to a fifth.
    static const embed_u8 FIVE[5] = {0x80, 0x80, 0x80, 0x80, 0x01};
    MqttV.buf.in = FIVE;
    MqttV.buf.avail = EMBED_SIZEOF(FIVE);
    Mqtt.decode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // A field whose continuation octet is the last octet in the buffer is incomplete, and not malformed.
    static const embed_u8 PARTIAL[1] = {0x80};
    MqttV.buf.in = PARTIAL;
    MqttV.buf.avail = 1;
    Mqtt.decode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // One octet short of what the field needs, and a null source.
    bind_buffers();
    MqttV.buf.cap = 1;
    MqttV.packet.remaining_length = 128u;
    Mqtt.encode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.out = EMBED_NULL;
    Mqtt.encode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = EMBED_NULL;
    Mqtt.decode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// Sec 3.1.2.1 Figure 3.2: the Protocol Name is the UTF-8 encoded string "MQTT". Thus bytes 1..6 of the variable header
// are 0x00 0x04 'M' 'Q' 'T' 'T'. Sec 3.1.2.2 Figure 3.3: the Protocol Level for version 3.1.1 is 4 (0x04). Sec 3.1.2.3
// Figure 3.6 prints a Connect Flags byte of 0xCE, and a Keep Alive of 10. The flags are User Name 1, Password 1, Will
// Retain 0, Will QoS 01, Will Flag 1, Clean Session 1, Reserved 0. Sec 3.1.3 MQTT-3.1.3-1 fixes the payload order:
// Client Identifier, Will Topic, Will Message, User Name, Password.
void test_connect_matches_figure_3_6(void)
{
    static const embed_u8 WILL[2] = {'w', 'm'};
    static const embed_u8 WANT[29] = {
        0x10, 0x1B,                         // CONNECT (type 1), `Remaining Length` 27
        0x00, 0x04, 0x4D, 0x51, 0x54, 0x54, // Protocol Name "MQTT"
        0x04,                               // Protocol Level 4
        0xCE,                               // Connect Flags
        0x00, 0x0A,                         // Keep Alive 10
        0x00, 0x01, 0x63,                   // Client Identifier "c"
        0x00, 0x02, 0x77, 0x74,             // Will Topic "wt"
        0x00, 0x02, 0x77, 0x6D,             // Will Message "wm"
        0x00, 0x01, 0x75,                   // User Name "u"
        0x00, 0x01, 0x70,                   // Password "p"
    };
    bind_buffers();
    MqttV.session.client_id = "c";
    MqttV.session.user_name = "u";
    MqttV.session.password = "p";
    MqttV.session.keep_alive = 10;
    MqttV.session.clean_session = EMBED_TRUE;
    MqttV.will.topic = "wt";
    MqttV.will.message = WILL;
    MqttV.will.message_len = EMBED_SIZEOF(WILL);
    MqttV.will.qos = 1;
    MqttV.will.retain = EMBED_FALSE;
    Mqtt.build_connect(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));
    TEST_ASSERT_EQUAL_HEX8(0x04, PROTOCORE_MQTT_PROTOCOL_LEVEL);
}

// Sec 3.1.2.5: a null Will Topic clears the Will Flag, and with it Will QoS and Will Retain. Sec 3.1.2.8 and sec
// 3.1.2.9: a null User Name or Password clears its flag, and omits the field.
void test_connect_flags_follow_the_fields_present(void)
{
    static const embed_u8 WANT[14] = {
        0x10, 0x0C,                         // `Remaining Length` 12
        0x00, 0x04, 0x4D, 0x51, 0x54, 0x54, // "MQTT"
        0x04,                               // Level 4
        0x02,                               // only Clean Session, which an empty identifier needs (MQTT-3.1.3-7)
        0x00, 0x00,                         // Keep Alive 0 turns the mechanism off (sec 3.1.2.10)
        0x00, 0x00,                         // a zero-length Client Identifier (sec 3.1.3.1)
    };
    bind_buffers();
    MqttV.session.client_id = "";
    MqttV.session.user_name = EMBED_NULL;
    MqttV.session.password = EMBED_NULL;
    MqttV.session.keep_alive = 0;
    MqttV.session.clean_session = EMBED_TRUE;
    MqttV.will.topic = EMBED_NULL;
    MqttV.will.message = EMBED_NULL;
    MqttV.will.message_len = 0;
    MqttV.will.qos = 2;
    MqttV.will.retain = EMBED_TRUE;
    Mqtt.build_connect(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));

    // Will QoS 2 and Will Retain set, with a Will Topic present this time: bits 4-3 are 10 and bit 5
    // is 1. Thus the flags byte is 0b0011_0110 = 0x36.
    bind_buffers();
    MqttV.will.topic = "t";
    Mqtt.build_connect(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x36, g_out[9]);
}

// Sec 3.3.2.3 Figure 3.11 prints the variable header for a PUBLISH with Topic Name "a/b" and Packet Identifier 10. It
// is 0x00 0x03 'a' '/' 'b' 0x00 0x0A. Sec 3.3.1 Figure 3.10 puts the type nibble at 3, with DUP in bit 3, QoS in bits
// 2-1 and RETAIN in bit 0.
void test_publish_matches_figure_3_11(void)
{
    static const embed_u8 WANT[9] = {
        0x32,                         // type 3, DUP 0, QoS 1, RETAIN 0
        0x07,                         // `Remaining Length` 7
        0x00, 0x03, 0x61, 0x2F, 0x62, // Topic Name "a/b"
        0x00, 0x0A,                   // Packet Identifier 10
    };
    bind_buffers();
    MqttV.message.topic_name = "a/b";
    MqttV.message.payload = EMBED_NULL;
    MqttV.message.payload_len = 0;
    MqttV.message.qos = 1;
    MqttV.message.retain = EMBED_FALSE;
    MqttV.message.dup = EMBED_FALSE;
    MqttV.packet.packet_id = 10;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// sec 3.3.1: DUP is bit 3, QoS is bits 2-1 and RETAIN is bit 0 of byte 1. sec 3.3.2.2: the Packet
// Identifier is present only at QoS 1 or 2.
void test_publish_fixed_header_flags(void)
{
    static const embed_u8 PAYLOAD[2] = {'h', 'i'};
    struct
    {
        embed_u8 qos;
        embed_bool retain;
        embed_bool dup;
        embed_u8 byte1;
        embed_word total;
    } static const CASES[] = {
        {0, EMBED_FALSE, EMBED_FALSE, 0x30, 9},  // no Packet Identifier at QoS 0
        {0, EMBED_TRUE, EMBED_FALSE, 0x31, 9},   // RETAIN, bit 0
        {1, EMBED_FALSE, EMBED_FALSE, 0x32, 11}, // QoS 1, bits 2-1
        {2, EMBED_FALSE, EMBED_FALSE, 0x34, 11}, // QoS 2
        {1, EMBED_FALSE, EMBED_TRUE, 0x3A, 11},  // DUP, bit 3
        {2, EMBED_TRUE, EMBED_TRUE, 0x3D, 11},   // all three at once
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        bind_buffers();
        MqttV.message.topic_name = "a/b";
        MqttV.message.payload = PAYLOAD;
        MqttV.message.payload_len = EMBED_SIZEOF(PAYLOAD);
        MqttV.message.qos = CASES[i].qos;
        MqttV.message.retain = CASES[i].retain;
        MqttV.message.dup = CASES[i].dup;
        MqttV.packet.packet_id = 10;
        Mqtt.build_publish(mqtt_work());
        TEST_ASSERT_TRUE(MqttV.ok);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].byte1, g_out[0]);
        TEST_ASSERT_EQUAL_UINT(CASES[i].total, MqttV.n);
    }

    // A QoS above 2 has no encoding.
    bind_buffers();
    MqttV.message.qos = 3;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// MQTT-3.3.2-2: "The Topic Name in the PUBLISH Packet MUST NOT contain wildcard characters." A
// SUBSCRIBE Topic Filter may (sec 4.7.1). Thus the refusal is publish-only.
void test_publish_refuses_wildcards(void)
{
    static const char *const BAD[] = {"+", "#", "a/+", "a/#", "sport/+/player1", "a/b/#"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        bind_buffers();
        MqttV.message.topic_name = BAD[i];
        MqttV.message.payload = EMBED_NULL;
        MqttV.message.payload_len = 0;
        MqttV.message.qos = 0;
        MqttV.message.retain = EMBED_FALSE;
        MqttV.message.dup = EMBED_FALSE;
        Mqtt.build_publish(mqtt_work());
        TEST_ASSERT_FALSE_MESSAGE(MqttV.ok, BAD[i]);
    }
    // A SUBSCRIBE accepts the same filters.
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        bind_buffers();
        MqttV.filter.topic_filter = BAD[i];
        MqttV.filter.qos = 0;
        MqttV.packet.packet_id = 1;
        Mqtt.build_subscribe(mqtt_work());
        TEST_ASSERT_TRUE_MESSAGE(MqttV.ok, BAD[i]);
    }
}

// Sec 3.8.3.1 Figure 3.23 prints the payload for a SUBSCRIBE with Topic Name "a/b" at Requested QoS 0x01. Sec 3.8.1
// Table 2.2 fixes the SUBSCRIBE fixed-header flags at 0,0,1,0.
void test_subscribe_matches_figure_3_23(void)
{
    static const embed_u8 WANT[10] = {
        0x82,                         // type 8 with the reserved flags 0010
        0x08,                         // `Remaining Length` 8
        0x00, 0x0A,                   // Packet Identifier 10
        0x00, 0x03, 0x61, 0x2F, 0x62, // Topic Filter "a/b"
        0x01,                         // Requested QoS 1
    };
    bind_buffers();
    MqttV.filter.topic_filter = "a/b";
    MqttV.filter.qos = 1;
    MqttV.packet.packet_id = 10;
    Mqtt.build_subscribe(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));

    // MQTT-3.8.3-4: the Requested QoS must be 0, 1 or 2.
    bind_buffers();
    MqttV.filter.qos = 3;
    Mqtt.build_subscribe(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// sec 3.10.1 Table 2.2: UNSUBSCRIBE carries the same reserved flags 0,0,1,0, and its payload is the
// Topic Filter with no QoS byte behind it (sec 3.10.3).
void test_unsubscribe_reserved_flags(void)
{
    static const embed_u8 WANT[9] = {
        0xA2, 0x07, 0x00, 0x0A, 0x00, 0x03, 0x61, 0x2F, 0x62,
    };
    bind_buffers();
    MqttV.filter.topic_filter = "a/b";
    MqttV.packet.packet_id = 10;
    Mqtt.build_unsubscribe(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// Sec 3.4 to sec 3.7: PUBACK, PUBREC, PUBREL and PUBCOMP are only a fixed header plus a Packet Identifier. Thus four
// octets in total, with a `Remaining Length` of 2. Table 2.2 gives only PUBREL the reserved flags 0,0,1,0.
void test_ack_packets_are_four_octets(void)
{
    struct
    {
        MqttType type;
        embed_u8 byte1;
    } static const CASES[] = {
        {MQTT_PUBACK, 0x40},
        {MQTT_PUBREC, 0x50},
        {MQTT_PUBREL, 0x62},
        {MQTT_PUBCOMP, 0x70},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        bind_buffers();
        MqttV.packet.type = CASES[i].type;
        MqttV.packet.packet_id = 0x1234;
        Mqtt.build_ack(mqtt_work());
        TEST_ASSERT_TRUE(MqttV.ok);
        TEST_ASSERT_EQUAL_UINT(4u, MqttV.n);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].byte1, g_out[0]);
        TEST_ASSERT_EQUAL_HEX8(0x02, g_out[1]);
        TEST_ASSERT_EQUAL_HEX8(0x12, g_out[2]);
        TEST_ASSERT_EQUAL_HEX8(0x34, g_out[3]);
    }
    // Table 2.1: the type values are what the nibble carries.
    TEST_ASSERT_EQUAL_INT(1, MQTT_CONNECT);
    TEST_ASSERT_EQUAL_INT(2, MQTT_CONNACK);
    TEST_ASSERT_EQUAL_INT(3, MQTT_PUBLISH);
    TEST_ASSERT_EQUAL_INT(4, MQTT_PUBACK);
    TEST_ASSERT_EQUAL_INT(5, MQTT_PUBREC);
    TEST_ASSERT_EQUAL_INT(6, MQTT_PUBREL);
    TEST_ASSERT_EQUAL_INT(7, MQTT_PUBCOMP);
    TEST_ASSERT_EQUAL_INT(8, MQTT_SUBSCRIBE);
    TEST_ASSERT_EQUAL_INT(9, MQTT_SUBACK);
    TEST_ASSERT_EQUAL_INT(10, MQTT_UNSUBSCRIBE);
    TEST_ASSERT_EQUAL_INT(11, MQTT_UNSUBACK);
    TEST_ASSERT_EQUAL_INT(12, MQTT_PINGREQ);
    TEST_ASSERT_EQUAL_INT(13, MQTT_PINGRESP);
    TEST_ASSERT_EQUAL_INT(14, MQTT_DISCONNECT);
}

// Sec 3.12 and sec 3.14: PINGREQ and DISCONNECT have no variable header and no payload. Thus each is a fixed header
// with a `Remaining Length` of 0.
void test_pingreq_and_disconnect_are_two_octets(void)
{
    bind_buffers();
    Mqtt.build_pingreq(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, MqttV.n);
    TEST_ASSERT_EQUAL_HEX8(0xC0, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[1]);

    bind_buffers();
    Mqtt.build_disconnect(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, MqttV.n);
    TEST_ASSERT_EQUAL_HEX8(0xE0, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[1]);
}

// Sec 2.2: the fixed header is the type and flags of byte 1, then the `Remaining Length`. The parse reports the count
// of octets that took. A packet is not readable until the buffer has the whole header.
void test_parse_fixed_header(void)
{
    bind_buffers();
    MqttV.message.topic_name = "a/b";
    MqttV.message.payload = EMBED_NULL;
    MqttV.message.payload_len = 0;
    MqttV.message.qos = 2;
    MqttV.message.retain = EMBED_TRUE;
    MqttV.message.dup = EMBED_FALSE;
    MqttV.packet.packet_id = 10;
    Mqtt.build_publish(mqtt_work());
    const embed_word total = MqttV.n;

    MqttV.buf.in = g_out;
    MqttV.buf.avail = total;
    Mqtt.parse_fixed_header(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, MqttV.n);
    TEST_ASSERT_EQUAL_INT(MQTT_PUBLISH, MqttV.packet.type);
    TEST_ASSERT_EQUAL_HEX8(0x05, MqttV.packet.flags); // QoS 2 in bits 2-1, RETAIN in bit 0
    TEST_ASSERT_EQUAL_UINT32(total - 2u, MqttV.packet.remaining_length);

    // One octet is never a whole fixed header.
    MqttV.buf.avail = 1;
    Mqtt.parse_fixed_header(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = EMBED_NULL;
    MqttV.buf.avail = total;
    Mqtt.parse_fixed_header(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // The parse reads a two-octet `Remaining Length` as two octets.
    static const embed_u8 LONG_HEADER[4] = {0x30, 0x80, 0x01, 0x00};
    MqttV.buf.in = LONG_HEADER;
    MqttV.buf.avail = EMBED_SIZEOF(LONG_HEADER);
    Mqtt.parse_fixed_header(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(3u, MqttV.n);
    TEST_ASSERT_EQUAL_UINT32(128u, MqttV.packet.remaining_length);
}

// Sec 3.3: the PUBLISH body is the Topic Name, the Packet Identifier when QoS is above 0, then the Payload. The length
// of the Payload is what stays of the `Remaining Length`.
void test_parse_publish_round_trip(void)
{
    static const embed_u8 PAYLOAD[3] = {0xde, 0xad, 0x01};
    bind_buffers();
    MqttV.message.topic_name = "sport/tennis";
    MqttV.message.payload = PAYLOAD;
    MqttV.message.payload_len = EMBED_SIZEOF(PAYLOAD);
    MqttV.message.qos = 1;
    MqttV.message.retain = EMBED_TRUE;
    MqttV.message.dup = EMBED_TRUE;
    MqttV.packet.packet_id = 0x0102;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    const embed_word total = MqttV.n;

    MqttV.buf.in = g_out;
    MqttV.buf.avail = total;
    Mqtt.parse_fixed_header(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    const embed_word hdr = MqttV.n;

    MqttV.buf.in = g_out + hdr;
    MqttV.buf.avail = total - hdr;
    MqttV.message.topic_out = g_topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(g_topic);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_STRING("sport/tennis", g_topic);
    TEST_ASSERT_EQUAL_UINT(12u, MqttV.message.topic_len);
    TEST_ASSERT_EQUAL_UINT8(1, MqttV.message.qos);
    TEST_ASSERT_TRUE(MqttV.message.retain);
    TEST_ASSERT_TRUE(MqttV.message.dup);
    TEST_ASSERT_EQUAL_UINT16(0x0102, MqttV.packet.packet_id);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PAYLOAD), MqttV.message.payload_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PAYLOAD, MqttV.message.payload, EMBED_SIZEOF(PAYLOAD));

    // sec 3.3.2.2: at QoS 0 there is no Packet Identifier. Thus the whole body past the Topic Name is
    // Payload.
    bind_buffers();
    MqttV.message.topic_name = "a";
    MqttV.message.payload = PAYLOAD;
    MqttV.message.payload_len = EMBED_SIZEOF(PAYLOAD);
    MqttV.message.qos = 0;
    MqttV.message.retain = EMBED_FALSE;
    MqttV.message.dup = EMBED_FALSE;
    Mqtt.build_publish(mqtt_work());
    MqttV.buf.in = g_out + 2;
    MqttV.buf.avail = MqttV.n - 2;
    MqttV.packet.remaining_length = (embed_u32)(MqttV.n - 2);
    MqttV.packet.flags = 0x00;
    MqttV.message.topic_out = g_topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(g_topic);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT16(0, MqttV.packet.packet_id);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PAYLOAD), MqttV.message.payload_len);
}

// MQTT-3.3.1-4: a PUBLISH Packet MUST NOT have both QoS bits set to 1. MQTT-1.5.3-1 and MQTT-1.5.3-2: a UTF-8 encoded
// string must have a correct form, and must not encode U+0000.
void test_parse_publish_refuses_a_malformed_body(void)
{
    // Both QoS bits set.
    static const embed_u8 BODY[5] = {0x00, 0x01, 'a', 0x00, 0x0A};
    MqttV.buf.in = BODY;
    MqttV.buf.avail = EMBED_SIZEOF(BODY);
    MqttV.packet.remaining_length = EMBED_SIZEOF(BODY);
    MqttV.packet.flags = 0x06; // QoS bits 2-1 both set
    MqttV.message.topic_out = g_topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(g_topic);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // A Topic Name that is not correct UTF-8.
    static const embed_u8 BAD_UTF8[3] = {0x00, 0x01, 0xFF};
    MqttV.buf.in = BAD_UTF8;
    MqttV.buf.avail = EMBED_SIZEOF(BAD_UTF8);
    MqttV.packet.remaining_length = EMBED_SIZEOF(BAD_UTF8);
    MqttV.packet.flags = 0x00;
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // A Topic Name encoding U+0000.
    static const embed_u8 NUL_IN_TOPIC[4] = {0x00, 0x02, 'a', 0x00};
    MqttV.buf.in = NUL_IN_TOPIC;
    MqttV.buf.avail = EMBED_SIZEOF(NUL_IN_TOPIC);
    MqttV.packet.remaining_length = EMBED_SIZEOF(NUL_IN_TOPIC);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // A Topic Name longer than the `Remaining Length` allows.
    static const embed_u8 OVER[4] = {0x00, 0x40, 'a', 'b'};
    MqttV.buf.in = OVER;
    MqttV.buf.avail = EMBED_SIZEOF(OVER);
    MqttV.packet.remaining_length = EMBED_SIZEOF(OVER);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // A Topic Name that does not fit the caller's buffer, NUL included.
    static const embed_u8 THREE[5] = {0x00, 0x03, 'a', 'b', 'c'};
    MqttV.buf.in = THREE;
    MqttV.buf.avail = EMBED_SIZEOF(THREE);
    MqttV.packet.remaining_length = EMBED_SIZEOF(THREE);
    MqttV.message.topic_cap = 3; // three octets plus a NUL needs four
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.message.topic_cap = 4;
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_STRING("abc", g_topic);

    // A body too short to hold even the Topic Name's length prefix.
    static const embed_u8 STUB[1] = {0x00};
    MqttV.buf.in = STUB;
    MqttV.buf.avail = 1;
    MqttV.packet.remaining_length = 1;
    MqttV.message.topic_cap = EMBED_SIZEOF(g_topic);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // No destination for the Topic Name at all.
    MqttV.buf.in = THREE;
    MqttV.buf.avail = EMBED_SIZEOF(THREE);
    MqttV.packet.remaining_length = EMBED_SIZEOF(THREE);
    MqttV.message.topic_out = EMBED_NULL;
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// Sec 3.2.2.3 Table 3.1 "Connect Return code values": 0 accepted, 1 unacceptable protocol version, 2 identifier
// rejected. Then 3 Server unavailable, 4 bad user name or password, 5 not authorized. Sec 3.2.2.2: Session Present is
// bit 0 of the Connect Acknowledge Flags.
void test_parse_connack_table_3_1(void)
{
    for (embed_u8 code = 0; code <= 5; code++)
    {
        const embed_u8 body[2] = {0x00, code};
        MqttV.buf.in = body;
        MqttV.buf.avail = EMBED_SIZEOF(body);
        MqttV.packet.remaining_length = 2;
        Mqtt.parse_connack(mqtt_work());
        TEST_ASSERT_TRUE(MqttV.ok);
        TEST_ASSERT_EQUAL_INT32(code, MqttV.i32);
        TEST_ASSERT_FALSE(MqttV.session_present);
    }

    static const embed_u8 PRESENT[2] = {0x01, 0x00};
    MqttV.buf.in = PRESENT;
    MqttV.buf.avail = EMBED_SIZEOF(PRESENT);
    MqttV.packet.remaining_length = 2;
    Mqtt.parse_connack(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_TRUE(MqttV.session_present);
    TEST_ASSERT_EQUAL_INT32(0, MqttV.i32);

    // A body shorter than the two octets sec 3.2.2 defines reports -1 and not a code.
    MqttV.packet.remaining_length = 1;
    Mqtt.parse_connack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, MqttV.i32);
    TEST_ASSERT_FALSE(MqttV.session_present);
}

// Sec 3.9.3: a SUBACK payload return code is 0x00 (max QoS 0), 0x01 (max QoS 1), 0x02 (max QoS 2) or 0x80 (Failure).
// Sec 3.9.2: the variable header is the Packet Identifier of the SUBSCRIBE.
void test_parse_suback_return_codes(void)
{
    static const embed_u8 CODE[] = {0x00, 0x01, 0x02, 0x80};
    TEST_ASSERT_EQUAL_HEX8(0x80, PROTOCORE_MQTT_SUBACK_FAILURE);
    for (embed_word i = 0; i < EMBED_SIZEOF(CODE) / EMBED_SIZEOF(CODE[0]); i++)
    {
        const embed_u8 body[3] = {0x00, 0x0A, CODE[i]};
        MqttV.buf.in = body;
        MqttV.buf.avail = EMBED_SIZEOF(body);
        MqttV.packet.remaining_length = 3;
        Mqtt.parse_suback(mqtt_work());
        TEST_ASSERT_TRUE(MqttV.ok);
        TEST_ASSERT_EQUAL_UINT16(10, MqttV.packet.packet_id);
        TEST_ASSERT_EQUAL_HEX8(CODE[i], MqttV.u8);
    }

    // A SUBACK with no return code at all reports Failure and not a subscription that took.
    static const embed_u8 SHORT[2] = {0x00, 0x0A};
    MqttV.buf.in = SHORT;
    MqttV.buf.avail = EMBED_SIZEOF(SHORT);
    MqttV.packet.remaining_length = 2;
    Mqtt.parse_suback(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_MQTT_SUBACK_FAILURE, MqttV.u8);
}

// sec 2.3.1: a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK body is the two-octet Packet Identifier,
// and no real identifier is 0.
void test_parse_ack_packet_identifier(void)
{
    bind_buffers();
    MqttV.packet.type = MQTT_PUBREL;
    MqttV.packet.packet_id = 0xBEEF;
    Mqtt.build_ack(mqtt_work());
    TEST_ASSERT_EQUAL_UINT(4u, MqttV.n);

    MqttV.packet.packet_id = 0;
    MqttV.buf.in = g_out + 2;
    MqttV.buf.avail = 2;
    MqttV.packet.remaining_length = 2;
    Mqtt.parse_ack(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT16(0xBEEF, MqttV.packet.packet_id);

    MqttV.packet.remaining_length = 1;
    Mqtt.parse_ack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT16(0, MqttV.packet.packet_id);
}

// A build that cannot fit the whole Control Packet writes nothing and reports 0. Thus a truncated
// packet never reaches the Network Connection.
void test_builds_refuse_short_buffers(void)
{
    bind_buffers();
    MqttV.buf.cap = 8;
    MqttV.message.topic_name = "a/b";
    MqttV.message.payload = EMBED_NULL;
    MqttV.message.payload_len = 0;
    MqttV.message.qos = 1;
    MqttV.message.retain = EMBED_FALSE;
    MqttV.message.dup = EMBED_FALSE;
    MqttV.packet.packet_id = 10;
    Mqtt.build_publish(mqtt_work()); // needs 9
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttV.n);

    // The codec checks the body scratch before it uses one octet of it.
    bind_buffers();
    MqttV.buf.body_cap = 4;
    Mqtt.build_publish(mqtt_work()); // the body alone needs 7
    TEST_ASSERT_FALSE(MqttV.ok);

    bind_buffers();
    MqttV.buf.out = EMBED_NULL;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    bind_buffers();
    MqttV.buf.body = EMBED_NULL;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    bind_buffers();
    MqttV.message.topic_name = EMBED_NULL;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // A CONNECT with no Client Identifier has no payload it can write (MQTT-3.1.3-3).
    bind_buffers();
    MqttV.session.client_id = EMBED_NULL;
    Mqtt.build_connect(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    // The four-octet and two-octet packets check their own room.
    bind_buffers();
    MqttV.buf.cap = 3;
    MqttV.packet.type = MQTT_PUBACK;
    Mqtt.build_ack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    bind_buffers();
    MqttV.buf.cap = 1;
    Mqtt.build_pingreq(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    bind_buffers();
    MqttV.buf.cap = 1;
    Mqtt.build_disconnect(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// Set a CONNECT that the build takes: a client identifier, a clean session, and a Will.
static void bind_connect(void)
{
    static const embed_u8 WILL[2] = {'w', 'm'};
    bind_buffers();
    MqttV.session = (MqttSessionArgs){.client_id = "c", .clean_session = EMBED_TRUE};
    MqttV.will = (MqttWillArgs){.topic = "wt", .message = WILL, .message_len = EMBED_SIZEOF(WILL)};
}

static embed_bool build_connect(void)
{
    Mqtt.build_connect(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok == (MqttV.n != 0u));
    return MqttV.ok;
}

// The rules of sec 3.1 that a CONNECT can break. The build writes no packet for each of them.
void test_connect_refuses_what_the_document_does_not_allow(void)
{
    static char long_text[0x10001];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_text, .val = (embed_u8)'x', .bytes = EMBED_SIZEOF(long_text) - 1u);
    bind_connect();
    TEST_ASSERT_TRUE(build_connect());

    bind_connect();
    MqttV.session.client_id = ""; // MQTT-3.1.3-7: it needs a clean session
    MqttV.session.clean_session = EMBED_FALSE;
    TEST_ASSERT_FALSE(build_connect());

    bind_connect();
    MqttV.session.password = "p"; // MQTT-3.1.2-22: it needs a user name
    TEST_ASSERT_FALSE(build_connect());

    bind_connect();
    MqttV.will.qos = 3; // MQTT-3.1.2-14
    TEST_ASSERT_FALSE(build_connect());

    bind_connect();
    MqttV.will.topic = "w/#"; // a Will goes out as a PUBLISH, whose Topic Name has no wildcard
    TEST_ASSERT_FALSE(build_connect());
    bind_connect();
    MqttV.will.topic = "";
    TEST_ASSERT_FALSE(build_connect());
    bind_connect();
    MqttV.will.message = EMBED_NULL; // a length with no octets
    TEST_ASSERT_FALSE(build_connect());

    bind_connect();
    MqttV.session.client_id = "\xFF"; // MQTT-1.5.3-1: not UTF-8
    TEST_ASSERT_FALSE(build_connect());
    bind_connect();
    MqttV.session.client_id = long_text; // sec 1.5.3: 65535 octets at most
    TEST_ASSERT_FALSE(build_connect());

    // A room that ends inside the variable header takes no octet past its end.
    bind_connect();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_body, .val = 0xA5u, .bytes = EMBED_SIZEOF(g_body));
    MqttV.buf.body_cap = 7u;
    TEST_ASSERT_FALSE(build_connect());
    TEST_ASSERT_EQUAL_HEX8(0xA5, g_body[7]);
    bind_connect();
    MqttV.buf.out = EMBED_NULL;
    TEST_ASSERT_FALSE(build_connect());

    // Sec 3.1.3.5: the password is binary data. Thus it can be octets that are not UTF-8.
    bind_connect();
    MqttV.session.user_name = "u";
    MqttV.session.password = "\xFF";
    TEST_ASSERT_TRUE(build_connect());
}

// Sec 4.7.1: a "+" has a whole level, and a "#" has the whole last level.
void test_a_topic_filter_has_its_wildcards_alone_in_a_level(void)
{
    static const char *const GOOD[] = {"a", "/", "+", "#", "+/+", "/+", "a/+/b", "a/#", "+/a/#", "a b"};
    static const char *const BAD[] = {"", "a+", "a#", "+a", "#/a", "a/#/b", "a/+b", "a/b+/c", "##", "++"};
    for (embed_word index = 0; index < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); index++)
    {
        bind_buffers();
        MqttV.packet.packet_id = 1;
        MqttV.filter = (MqttFilterArgs){.topic_filter = GOOD[index]};
        Mqtt.build_subscribe(mqtt_work());
        TEST_ASSERT_TRUE_MESSAGE(MqttV.ok, GOOD[index]);
        Mqtt.build_unsubscribe(mqtt_work());
        TEST_ASSERT_TRUE_MESSAGE(MqttV.ok, GOOD[index]);
    }
    for (embed_word index = 0; index < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); index++)
    {
        bind_buffers();
        MqttV.packet.packet_id = 1;
        MqttV.filter = (MqttFilterArgs){.topic_filter = BAD[index]};
        Mqtt.build_subscribe(mqtt_work());
        TEST_ASSERT_FALSE_MESSAGE(MqttV.ok, BAD[index]);
        Mqtt.build_unsubscribe(mqtt_work());
        TEST_ASSERT_FALSE_MESSAGE(MqttV.ok, BAD[index]);
    }
    bind_buffers();
    MqttV.filter.topic_filter = EMBED_NULL;
    Mqtt.build_subscribe(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.out = EMBED_NULL;
    Mqtt.build_unsubscribe(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// MQTT-2.3.1-1: the Packet Identifier is never 0. MQTT-3.3.1-2: a QoS 0 message has no DUP. MQTT-4.7.3-1: a topic has
// one character or more.
void test_a_message_has_an_identifier_and_a_topic(void)
{
    bind_buffers();
    MqttV.message = (MqttPublishArgs){.topic_name = "a", .qos = 1};
    MqttV.packet.packet_id = 0;
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.filter = (MqttFilterArgs){.topic_filter = "a"};
    Mqtt.build_subscribe(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);

    MqttV.message = (MqttPublishArgs){.topic_name = "a", .dup = EMBED_TRUE};
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_TRUE(MqttV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x30, g_out[0]);
    MqttV.message.topic_name = "";
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// The body can be in the output area, five octets behind its start. The packet is then the same.
void test_a_build_can_use_one_area(void)
{
    static const embed_u8 WANT[7] = {0x30, 0x05, 0x00, 0x01, 'a', 'h', 'i'};
    bind_buffers();
    MqttV.buf.body = g_out + 5;
    MqttV.buf.body_cap = EMBED_SIZEOF(g_out) - 5u;
    MqttV.message = (MqttPublishArgs){.topic_name = "a", .payload = (const embed_u8 *)"hi", .payload_len = 2};
    Mqtt.build_publish(mqtt_work());
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));
}

static embed_bool parse_header(const embed_u8 *octets, embed_word length)
{
    MqttV.buf.in = octets;
    MqttV.buf.avail = length;
    Mqtt.parse_fixed_header(mqtt_work());
    return MqttV.ok;
}

// Table 2.1 and Table 2.2 give the types and the flags of each. A header that breaks them is malformed. A header that
// only ends too early is not.
void test_a_malformed_header_is_not_a_short_one(void)
{
    static const embed_u8 GOOD[] = {0x10, 0x20, 0x30, 0x3D, 0x40, 0x50, 0x62, 0x70,
                                    0x82, 0x90, 0xA2, 0xB0, 0xC0, 0xD0, 0xE0};
    static const embed_u8 BAD[] = {0x00, 0xF0, 0x11, 0x36, 0x3F, 0x42, 0x60, 0x63, 0x80, 0xA0, 0xC1, 0xE8};
    static const embed_u8 LONG[5] = {0x30, 0xFF, 0xFF, 0xFF, 0xFF};
    for (embed_word index = 0; index < EMBED_SIZEOF(GOOD); index++)
    {
        const embed_u8 header[2] = {GOOD[index], 0x00};
        TEST_ASSERT_TRUE(parse_header(header, EMBED_SIZEOF(header)));
        TEST_ASSERT_FALSE(MqttV.malformed);
    }
    for (embed_word index = 0; index < EMBED_SIZEOF(BAD); index++)
    {
        const embed_u8 header[2] = {BAD[index], 0x00};
        TEST_ASSERT_FALSE(parse_header(header, EMBED_SIZEOF(header)));
        TEST_ASSERT_TRUE(MqttV.malformed);
    }
    TEST_ASSERT_FALSE(parse_header(LONG, 4u));
    TEST_ASSERT_FALSE(MqttV.malformed);
    TEST_ASSERT_FALSE(parse_header(LONG, 5u));
    TEST_ASSERT_TRUE(MqttV.malformed);
}

// A parse reads the octets that are there, and no octet past them.
void test_a_body_that_is_not_all_there_is_refused(void)
{
    static const embed_u8 BODY[8] = {0x00, 0x01, 'a', 0x00, 0x05, 'x', 'y', 'z'};
    MqttV.buf.in = BODY;
    MqttV.buf.avail = 4u;
    MqttV.packet.remaining_length = EMBED_SIZEOF(BODY);
    MqttV.packet.flags = 0x02;
    MqttV.message.topic_out = g_topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(g_topic);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.packet.remaining_length = 4u; // the identifier does not fit in the body
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = EMBED_NULL;
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.packet.remaining_length = 2u;
    Mqtt.parse_connack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = BODY;
    MqttV.buf.avail = 1u;
    Mqtt.parse_ack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// MQTT-2.3.1-1 and MQTT-3.3.2-2 hold for the packets of the Server too.
void test_a_received_message_obeys_the_rules_of_a_topic(void)
{
    static const embed_u8 ZERO_ID[5] = {0x00, 0x01, 'a', 0x00, 0x00};
    static const embed_u8 WILDCARD[3] = {0x00, 0x01, '+'};
    static const embed_u8 EMPTY[2] = {0x00, 0x00};
    MqttV.message.topic_out = g_topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(g_topic);
    MqttV.buf.in = ZERO_ID;
    MqttV.buf.avail = EMBED_SIZEOF(ZERO_ID);
    MqttV.packet.remaining_length = EMBED_SIZEOF(ZERO_ID);
    MqttV.packet.flags = 0x02;
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.packet.flags = 0x00;
    MqttV.buf.in = WILDCARD;
    MqttV.packet.remaining_length = EMBED_SIZEOF(WILDCARD);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = EMPTY;
    MqttV.packet.remaining_length = EMBED_SIZEOF(EMPTY);
    Mqtt.parse_publish(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// Sec 3.2.2.1: seven bits of the flags are 0. MQTT-3.9.3-2: a SUBACK has four return codes. Each ack has two octets.
void test_an_answer_with_a_reserved_value_is_malformed(void)
{
    static const embed_u8 CONNACK[2] = {0x02, 0x00};
    static const embed_u8 LONG_CONNACK[3] = {0x00, 0x00, 0x00};
    static const embed_u8 SUBACK[3] = {0x00, 0x01, 0x03};
    static const embed_u8 SUBACK_ZERO[3] = {0x00, 0x00, 0x00};
    static const embed_u8 ACK[3] = {0x00, 0x01, 0x00};
    MqttV.buf.in = CONNACK;
    MqttV.buf.avail = EMBED_SIZEOF(CONNACK);
    MqttV.packet.remaining_length = EMBED_SIZEOF(CONNACK);
    Mqtt.parse_connack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, MqttV.i32);
    MqttV.buf.in = LONG_CONNACK;
    MqttV.buf.avail = EMBED_SIZEOF(LONG_CONNACK);
    MqttV.packet.remaining_length = EMBED_SIZEOF(LONG_CONNACK);
    Mqtt.parse_connack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = SUBACK;
    MqttV.buf.avail = EMBED_SIZEOF(SUBACK);
    MqttV.packet.remaining_length = EMBED_SIZEOF(SUBACK);
    Mqtt.parse_suback(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_MQTT_SUBACK_FAILURE, MqttV.u8);
    MqttV.buf.in = SUBACK_ZERO;
    Mqtt.parse_suback(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = ACK;
    Mqtt.parse_ack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

// The last arm of each argument check of the two codec calls for the `Remaining Length`, and of the short builds.
void test_the_codec_refuses_a_call_with_no_buffer(void)
{
    bind_buffers();
    MqttV.buf.out = EMBED_NULL;
    MqttV.packet.remaining_length = 1u;
    Mqtt.encode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    Mqtt.build_ack(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    Mqtt.build_pingreq(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
    MqttV.buf.in = EMBED_NULL;
    Mqtt.decode_remaining_length(mqtt_work());
    TEST_ASSERT_FALSE(MqttV.ok);
}

#if !PROTOCORE_HAS_NET_STACK
// With no net stack there is no session. Each of its calls refuses.
void test_a_session_needs_a_net_stack(void)
{
    static void (*const CALLS[])(embed_u8 *work) = {
        protocore_mqtt_on_message,  protocore_mqtt_connect, protocore_mqtt_publish,    protocore_mqtt_subscribe,
        protocore_mqtt_unsubscribe, protocore_mqtt_loop,    protocore_mqtt_disconnect,
    };
    for (embed_word index = 0; index < EMBED_SIZEOF(CALLS) / EMBED_SIZEOF(CALLS[0]); index++)
    {
        MqttV.ok = EMBED_TRUE;
        CALLS[index](EMBED_NULL);
        TEST_ASSERT_FALSE(MqttV.ok);
    }
    MqttV.ok = EMBED_TRUE;
    Mqtt.connected(EMBED_NULL);
    TEST_ASSERT_FALSE(MqttV.ok);
}
#endif
