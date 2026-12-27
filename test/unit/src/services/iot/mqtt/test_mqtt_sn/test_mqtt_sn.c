// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the MQTT-SN wire codec (services/iot/mqtt/mqtt_sn.h).
//
// The document that governs these tests is "MQTT For Sensor Networks (MQTT-SN) Protocol Specification Version 1.2"
// (Stanford-Clark and Truong, IBM, 14 November 2013). It is neither an OASIS Standard nor an RFC. Thus the anchors here
// are the field layouts that document publishes. They are the sec 5.2 message form `[Length][MsgType][Message Variable
// Part]`, and the sec 5.2.2 Table 3 MsgType octets. They are also the sec 5.3.4 Table 4 Flags bit positions, the sec
// 5.3.10 Table 5 ReturnCodes, and the Variable Part of each message in sec 5.4.
//
// The main case is test_length_field_switches_at_255. Sec 5.2.1 says that the Length is one octet while the whole
// message is at most 255 octets. If not, it is the octet 0x01, then a big-endian uint16 of that same total. The Length
// separates the messages of one datagram. It is the only field whose width changes with the message. Thus a codec goes
// out of step at its boundary, with no report.

#include "memoria_operor/memoria_operor.h"
#include "services/iot/mqtt/mqtt_sn/mqtt_sn.h"

#include <unity.h>

static embed_u8 mqtt_sn_work[16]; // the borrow an entry takes; Mqttsn never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_out[1024];

static void bind_out(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_out)));
    MqttsnV.buf.out = g_out;
    MqttsnV.buf.cap = EMBED_SIZEOF(g_out);
}

static embed_u8 make_flags(embed_bool dup, embed_u8 qos, embed_bool retain, embed_bool will, embed_bool clean,
                           embed_u8 topic_id_type)
{
    MqttsnV.flags.dup = dup;
    MqttsnV.flags.qos = qos;
    MqttsnV.flags.retain = retain;
    MqttsnV.flags.will = will;
    MqttsnV.flags.clean_session = clean;
    MqttsnV.flags.topic_id_type = topic_id_type;
    Mqttsn.make_flags(mqtt_sn_work);
    return MqttsnV.flags.octet;
}

static embed_bool parse_header(const embed_u8 *msg, embed_word len)
{
    MqttsnV.buf.in = msg;
    MqttsnV.buf.avail = len;
    Mqttsn.parse_header(mqtt_sn_work);
    return MqttsnV.ok;
}

// Point the typed parsers at the Message Variable Part the header parse found.
static void seat_variable(void)
{
    MqttsnV.buf.in = MqttsnV.header.variable;
    MqttsnV.buf.avail = MqttsnV.header.variable_len;
}

// Sec 5.2.1: the Length is 1 octet long, and gives the total number of octets in the message, with the Length field
// itself. If the first octet is 0x01, then the Length field is 3 octets long. The next two octets are that same total,
// most significant first.
void test_length_field_switches_at_255(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, MQTTSN_LEN3_PREFIX);

    // A PUBLISH is Length + MsgType + Flags + TopicId 2 + MsgId 2 + Data. Thus the 1-octet form covers
    // a Data of 249 octets (1+1+1+2+2+249 = 256 would not, 248 gives 255 exactly).
    static embed_u8 data[1000];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)i;
    }
    (void)make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_NORMAL);

    // 248 octets of Data: total 1 + 1 + 1 + 2 + 2 + 248 = 255, the widest 1-octet form.
    bind_out();
    MqttsnV.topic.topic_id = 0x0102;
    MqttsnV.field.msg_id = 0x0304;
    MqttsnV.data.data = data;
    MqttsnV.data.data_len = 248;
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(255u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(255, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_PUBLISH, g_out[1]);

    // One octet more of Data pushes the whole message past 255. Thus the Length becomes 0x01 and a
    // big-endian uint16 of the new total: 3 + 1 + 1 + 2 + 2 + 249 = 258 = 0x0102.
    bind_out();
    MqttsnV.data.data_len = 249;
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(258u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_LEN3_PREFIX, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01, g_out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x02, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_PUBLISH, g_out[3]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(data, g_out + 3 + 1 + 1 + 2 + 2, 249);

    // Both forms read back with the same total, and the header parse points at the Variable Part.
    TEST_ASSERT_TRUE(parse_header(g_out, 258));
    TEST_ASSERT_EQUAL_UINT(258u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_PUBLISH, MqttsnV.header.msg_type);
    TEST_ASSERT_EQUAL_UINT(258u - 4u, MqttsnV.header.variable_len);
    TEST_ASSERT_EQUAL_PTR(g_out + 4, MqttsnV.header.variable);

    // The 3-octet form goes up to 65535 octets, the maximum of a 16-bit Length field.
    bind_out();
    MqttsnV.buf.cap = 300;
    MqttsnV.data.data_len = 1000; // more than the buffer can hold
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttsnV.n);
}

// Sec 5.3.4 Table 4: DUP is bit 7, QoS bits 6-5, Retain bit 4, Will bit 3, CleanSession bit 2, and TopicIdType bits
// 1-0. Sec 6.8 says that QoS 3 means "QoS level -1".
void test_flags_octet_bit_positions(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x80, MQTTSN_FLAG_DUP);
    TEST_ASSERT_EQUAL_HEX8(0x60, MQTTSN_FLAG_QOS_MASK);
    TEST_ASSERT_EQUAL_HEX8(0x10, MQTTSN_FLAG_RETAIN);
    TEST_ASSERT_EQUAL_HEX8(0x08, MQTTSN_FLAG_WILL);
    TEST_ASSERT_EQUAL_HEX8(0x04, MQTTSN_FLAG_CLEAN);
    TEST_ASSERT_EQUAL_HEX8(0x03, MQTTSN_FLAG_TOPICIDTYPE_MASK);

    TEST_ASSERT_EQUAL_HEX8(0x00, make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x80, make_flags(EMBED_TRUE, 0, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x20, make_flags(EMBED_FALSE, 1, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x40, make_flags(EMBED_FALSE, 2, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x60, make_flags(EMBED_FALSE, 3, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x10, make_flags(EMBED_FALSE, 0, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x08, make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE, 0));
    TEST_ASSERT_EQUAL_HEX8(0x04, make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE, 0));

    // TopicIdType: 0b00 normal, 0b01 pre-defined, 0b10 short topic name (sec 5.3.4).
    TEST_ASSERT_EQUAL_HEX8(0x00, MQTTSN_TOPIC_NORMAL);
    TEST_ASSERT_EQUAL_HEX8(0x01, MQTTSN_TOPIC_PREDEFINED);
    TEST_ASSERT_EQUAL_HEX8(0x02, MQTTSN_TOPIC_SHORT);
    TEST_ASSERT_EQUAL_HEX8(0x01,
                           make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_PREDEFINED));
    TEST_ASSERT_EQUAL_HEX8(0x02, make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_SHORT));

    // Every field at once: DUP + QoS 2 + Retain + Will + CleanSession + short topic name.
    TEST_ASSERT_EQUAL_HEX8(0xDE, make_flags(EMBED_TRUE, 2, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, MQTTSN_TOPIC_SHORT));
}

// Sec 5.4.4: CONNECT is Length, MsgType, Flags, ProtocolId, Duration, ClientId. Sec 5.3.8 fixes ProtocolId at 0x01, and
// reserves all other values.
void test_connect_variable_part(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, MQTTSN_PROTOCOL_ID);
    bind_out();
    (void)make_flags(EMBED_FALSE, 0, EMBED_FALSE, EMBED_TRUE, EMBED_TRUE, MQTTSN_TOPIC_NORMAL);
    MqttsnV.field.client_id = "node-1";
    MqttsnV.field.duration = 60;
    Mqttsn.build_connect(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    // 1 Length + 1 MsgType + 1 Flags + 1 ProtocolId + 2 Duration + 6 ClientId = 12.
    static const embed_u8 WANT[12] = {
        12, MQTTSN_CONNECT, 0x0C, 0x01, 0x00, 0x3C, 'n', 'o', 'd', 'e', '-', '1',
    };
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));

    // The gateway's CONNACK is Length, MsgType, ReturnCode: three octets (sec 5.4.5).
    static const embed_u8 CONNACK[3] = {3, MQTTSN_CONNACK, MQTTSN_RC_ACCEPTED};
    TEST_ASSERT_TRUE(parse_header(CONNACK, EMBED_SIZEOF(CONNACK)));
    TEST_ASSERT_EQUAL_UINT(3u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_CONNACK, MqttsnV.header.msg_type);
    TEST_ASSERT_EQUAL_UINT(1u, MqttsnV.header.variable_len);
    seat_variable();
    Mqttsn.parse_connack(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_RC_ACCEPTED, MqttsnV.field.return_code);
}

// Sec 5.4.10: REGISTER is TopicId, MsgId, TopicName. In a REGISTER that the client sends, sec 5.4.10 sets TopicId to
// 0x0000. Sec 5.3: TopicId and MsgId are two octets, most significant first.
void test_register_and_regack(void)
{
    bind_out();
    MqttsnV.topic.topic_id = 0x0000;
    MqttsnV.topic.topic_name = "sensors/1/temp";
    MqttsnV.field.msg_id = 0x1234;
    Mqttsn.build_register(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    // 1 + 1 + 2 + 2 + 14 = 20.
    TEST_ASSERT_EQUAL_UINT(20u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(20, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_REGISTER, g_out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(0x12, g_out[4]);
    TEST_ASSERT_EQUAL_HEX8(0x34, g_out[5]);
    TEST_ASSERT_EQUAL_MEMORY("sensors/1/temp", g_out + 6, 14);

    // It reads back with the TopicName pointed at where it lies.
    TEST_ASSERT_TRUE(parse_header(g_out, 20));
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_REGISTER, MqttsnV.header.msg_type);
    seat_variable();
    Mqttsn.parse_register(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT16(0x0000, MqttsnV.topic.topic_id);
    TEST_ASSERT_EQUAL_UINT16(0x1234, MqttsnV.field.msg_id);
    TEST_ASSERT_EQUAL_UINT(14u, MqttsnV.topic.topic_name_len);
    TEST_ASSERT_EQUAL_MEMORY("sensors/1/temp", MqttsnV.topic.topic_name, 14);
    TEST_ASSERT_EQUAL_PTR(g_out + 6, MqttsnV.topic.topic_name);

    // sec 5.4.11: REGACK is TopicId, MsgId, ReturnCode. Thus seven octets whole.
    bind_out();
    MqttsnV.topic.topic_id = 0x00AB;
    MqttsnV.field.msg_id = 0x1234;
    MqttsnV.field.return_code = MQTTSN_RC_ACCEPTED;
    Mqttsn.build_regack(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    static const embed_u8 REGACK[7] = {7, MQTTSN_REGACK, 0x00, 0xAB, 0x12, 0x34, MQTTSN_RC_ACCEPTED};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(REGACK), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(REGACK, g_out, EMBED_SIZEOF(REGACK));

    TEST_ASSERT_TRUE(parse_header(REGACK, EMBED_SIZEOF(REGACK)));
    seat_variable();
    Mqttsn.parse_regack(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT16(0x00AB, MqttsnV.topic.topic_id);
    TEST_ASSERT_EQUAL_UINT16(0x1234, MqttsnV.field.msg_id);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_RC_ACCEPTED, MqttsnV.field.return_code);
}

// sec 5.4.12: PUBLISH is Flags, TopicId, MsgId, Data, and sec 5.4.13 PUBACK is TopicId, MsgId,
// ReturnCode, which is REGACK's layout.
void test_publish_and_puback(void)
{
    static const embed_u8 DATA[4] = {0xde, 0xad, 0xbe, 0xef};
    bind_out();
    const embed_u8 flags = make_flags(EMBED_TRUE, 1, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_PREDEFINED);
    MqttsnV.topic.topic_id = 0x00AB;
    MqttsnV.field.msg_id = 0x0007;
    MqttsnV.data.data = DATA;
    MqttsnV.data.data_len = EMBED_SIZEOF(DATA);
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    // 1 + 1 + 1 + 2 + 2 + 4 = 11.
    const embed_u8 WANT[11] = {11, MQTTSN_PUBLISH, flags, 0x00, 0xAB, 0x00, 0x07, 0xde, 0xad, 0xbe, 0xef};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_out, EMBED_SIZEOF(WANT));

    TEST_ASSERT_TRUE(parse_header(g_out, 11));
    seat_variable();
    Mqttsn.parse_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_HEX8(flags, MqttsnV.flags.octet);
    TEST_ASSERT_EQUAL_UINT16(0x00AB, MqttsnV.topic.topic_id);
    TEST_ASSERT_EQUAL_UINT16(0x0007, MqttsnV.field.msg_id);
    TEST_ASSERT_EQUAL_UINT(4u, MqttsnV.data.data_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(DATA, MqttsnV.data.data, 4);

    // A PUBLISH with no Data: the Variable Part is exactly its five header octets.
    bind_out();
    MqttsnV.data.data = EMBED_NULL;
    MqttsnV.data.data_len = 0;
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(7u, MqttsnV.n);
    TEST_ASSERT_TRUE(parse_header(g_out, 7));
    seat_variable();
    Mqttsn.parse_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttsnV.data.data_len);

    // PUBACK, seven octets: Length, MsgType, TopicId, MsgId, ReturnCode.
    bind_out();
    MqttsnV.topic.topic_id = 0x00AB;
    MqttsnV.field.msg_id = 0x0007;
    MqttsnV.field.return_code = MQTTSN_RC_INVALID_TOPIC_ID;
    Mqttsn.build_puback(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    static const embed_u8 PUBACK[7] = {7, MQTTSN_PUBACK, 0x00, 0xAB, 0x00, 0x07, MQTTSN_RC_INVALID_TOPIC_ID};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PUBACK), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PUBACK, g_out, EMBED_SIZEOF(PUBACK));

    TEST_ASSERT_TRUE(parse_header(PUBACK, EMBED_SIZEOF(PUBACK)));
    seat_variable();
    Mqttsn.parse_puback(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT16(0x00AB, MqttsnV.topic.topic_id);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_RC_INVALID_TOPIC_ID, MqttsnV.field.return_code);
}

// Sec 5.4.15: SUBSCRIBE is Flags, MsgId, then a TopicName or a two-octet TopicId. The TopicIdType of the Flags names
// which. Sec 5.4.16: SUBACK is Flags, TopicId, MsgId, ReturnCode.
void test_subscribe_by_name_and_by_id(void)
{
    bind_out();
    const embed_u8 by_name = make_flags(EMBED_FALSE, 1, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_NORMAL);
    MqttsnV.field.msg_id = 0x0002;
    MqttsnV.topic.topic_name = "a/b";
    Mqttsn.build_subscribe_name(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    // 1 + 1 + 1 + 2 + 3 = 8.
    const embed_u8 WANT_NAME[8] = {8, MQTTSN_SUBSCRIBE, by_name, 0x00, 0x02, 'a', '/', 'b'};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT_NAME), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT_NAME, g_out, EMBED_SIZEOF(WANT_NAME));

    bind_out();
    const embed_u8 by_id = make_flags(EMBED_FALSE, 1, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_PREDEFINED);
    MqttsnV.topic.topic_id = 0x0101;
    Mqttsn.build_subscribe_id(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    // 1 + 1 + 1 + 2 + 2 = 7.
    const embed_u8 WANT_ID[7] = {7, MQTTSN_SUBSCRIBE, by_id, 0x00, 0x02, 0x01, 0x01};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT_ID), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT_ID, g_out, EMBED_SIZEOF(WANT_ID));

    // SUBACK: eight octets, with the granted QoS in the Flags octet (sec 5.4.16).
    const embed_u8 granted = make_flags(EMBED_FALSE, 1, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_NORMAL);
    const embed_u8 SUBACK[8] = {8, MQTTSN_SUBACK, granted, 0x00, 0xAB, 0x00, 0x02, MQTTSN_RC_ACCEPTED};
    TEST_ASSERT_TRUE(parse_header(SUBACK, EMBED_SIZEOF(SUBACK)));
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_SUBACK, MqttsnV.header.msg_type);
    seat_variable();
    Mqttsn.parse_suback(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_HEX8(granted, MqttsnV.flags.octet);
    TEST_ASSERT_EQUAL_UINT16(0x00AB, MqttsnV.topic.topic_id);
    TEST_ASSERT_EQUAL_UINT16(0x0002, MqttsnV.field.msg_id);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_RC_ACCEPTED, MqttsnV.field.return_code);
}

// Sec 5.4.19 and sec 6.14: a PINGREQ carries the ClientId when a client wakes from sleep. As a keep-alive, it carries
// nothing. Sec 5.4.21: a DISCONNECT carries the sleep Duration or nothing.
void test_pingreq_and_disconnect_optional_fields(void)
{
    bind_out();
    MqttsnV.field.client_id = EMBED_NULL;
    Mqttsn.build_pingreq(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(2, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_PINGREQ, g_out[1]);

    bind_out();
    MqttsnV.field.client_id = "node-1";
    Mqttsn.build_pingreq(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(8u, MqttsnV.n);
    TEST_ASSERT_EQUAL_MEMORY("node-1", g_out + 2, 6);

    bind_out();
    MqttsnV.field.with_duration = EMBED_FALSE;
    Mqttsn.build_disconnect(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_DISCONNECT, g_out[1]);

    bind_out();
    MqttsnV.field.with_duration = EMBED_TRUE;
    MqttsnV.field.duration = 3600;
    Mqttsn.build_disconnect(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    static const embed_u8 SLEEP[4] = {4, MQTTSN_DISCONNECT, 0x0E, 0x10}; // 3600 = 0x0E10
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SLEEP), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SLEEP, g_out, EMBED_SIZEOF(SLEEP));

    // sec 5.4.2: SEARCHGW is Length, MsgType, Radius, and Radius 0x00 broadcasts to all nodes.
    bind_out();
    MqttsnV.field.radius = 0x00;
    Mqttsn.build_searchgw(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    static const embed_u8 SEARCHGW[3] = {3, MQTTSN_SEARCHGW, 0x00};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SEARCHGW), MqttsnV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SEARCHGW, g_out, EMBED_SIZEOF(SEARCHGW));
}

// Sec 5.2.2 Table 3: the MsgType octets. A receiver dispatches on them.
void test_table_3_msgtype_values(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, MQTTSN_ADVERTISE);
    TEST_ASSERT_EQUAL_HEX8(0x01, MQTTSN_SEARCHGW);
    TEST_ASSERT_EQUAL_HEX8(0x02, MQTTSN_GWINFO);
    TEST_ASSERT_EQUAL_HEX8(0x04, MQTTSN_CONNECT);
    TEST_ASSERT_EQUAL_HEX8(0x05, MQTTSN_CONNACK);
    TEST_ASSERT_EQUAL_HEX8(0x06, MQTTSN_WILLTOPICREQ);
    TEST_ASSERT_EQUAL_HEX8(0x07, MQTTSN_WILLTOPIC);
    TEST_ASSERT_EQUAL_HEX8(0x08, MQTTSN_WILLMSGREQ);
    TEST_ASSERT_EQUAL_HEX8(0x09, MQTTSN_WILLMSG);
    TEST_ASSERT_EQUAL_HEX8(0x0A, MQTTSN_REGISTER);
    TEST_ASSERT_EQUAL_HEX8(0x0B, MQTTSN_REGACK);
    TEST_ASSERT_EQUAL_HEX8(0x0C, MQTTSN_PUBLISH);
    TEST_ASSERT_EQUAL_HEX8(0x0D, MQTTSN_PUBACK);
    TEST_ASSERT_EQUAL_HEX8(0x0E, MQTTSN_PUBCOMP);
    TEST_ASSERT_EQUAL_HEX8(0x0F, MQTTSN_PUBREC);
    TEST_ASSERT_EQUAL_HEX8(0x10, MQTTSN_PUBREL);
    TEST_ASSERT_EQUAL_HEX8(0x12, MQTTSN_SUBSCRIBE);
    TEST_ASSERT_EQUAL_HEX8(0x13, MQTTSN_SUBACK);
    TEST_ASSERT_EQUAL_HEX8(0x14, MQTTSN_UNSUBSCRIBE);
    TEST_ASSERT_EQUAL_HEX8(0x15, MQTTSN_UNSUBACK);
    TEST_ASSERT_EQUAL_HEX8(0x16, MQTTSN_PINGREQ);
    TEST_ASSERT_EQUAL_HEX8(0x17, MQTTSN_PINGRESP);
    TEST_ASSERT_EQUAL_HEX8(0x18, MQTTSN_DISCONNECT);

    // sec 5.3.10 Table 5: the ReturnCode values.
    TEST_ASSERT_EQUAL_HEX8(0x00, MQTTSN_RC_ACCEPTED);
    TEST_ASSERT_EQUAL_HEX8(0x01, MQTTSN_RC_CONGESTION);
    TEST_ASSERT_EQUAL_HEX8(0x02, MQTTSN_RC_INVALID_TOPIC_ID);
    TEST_ASSERT_EQUAL_HEX8(0x03, MQTTSN_RC_NOT_SUPPORTED);
}

// The parser refuses a header whose Length does not agree with the buffer. It also refuses one that does not cover its
// own field plus a MsgType. It does not point a Variable Part past the end.
void test_header_parse_refuses_an_inconsistent_length(void)
{
    static const embed_u8 SHORT_TOTAL[4] = {1, 0x00, 0x02, MQTTSN_PINGREQ};
    // The 3-octet form with a total of 2 cannot cover its own three octets plus a MsgType.
    TEST_ASSERT_FALSE(parse_header(SHORT_TOTAL, EMBED_SIZEOF(SHORT_TOTAL)));

    // A 3-octet Length with a total of 3 covers only its own field. Thus there is no MsgType octet in it.
    static const embed_u8 NO_TYPE[4] = {1, 0x00, 0x03, MQTTSN_PINGREQ};
    TEST_ASSERT_FALSE(parse_header(NO_TYPE, EMBED_SIZEOF(NO_TYPE)));

    // A Length that claims more octets than the buffer holds waits, and does not decode.
    static const embed_u8 NOT_ALL_THERE[3] = {7, MQTTSN_REGACK, 0x00};
    TEST_ASSERT_FALSE(parse_header(NOT_ALL_THERE, EMBED_SIZEOF(NOT_ALL_THERE)));

    // Fewer than two octets is not a header, and neither is no buffer at all.
    static const embed_u8 ONE[1] = {2};
    TEST_ASSERT_FALSE(parse_header(ONE, 1));
    TEST_ASSERT_FALSE(parse_header(EMBED_NULL, 8));

    // The 3-octet form with only two octets buffered is incomplete.
    static const embed_u8 PARTIAL3[2] = {MQTTSN_LEN3_PREFIX, 0x01};
    TEST_ASSERT_FALSE(parse_header(PARTIAL3, EMBED_SIZEOF(PARTIAL3)));

    // A datagram with two messages walks by the total that each header reports.
    embed_u8 two[16];
    bind_out();
    MqttsnV.field.client_id = EMBED_NULL;
    Mqttsn.build_pingreq(mqtt_sn_work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (two), .src = (g_out), .bytes = (2));
    bind_out();
    MqttsnV.field.radius = 3;
    Mqttsn.build_searchgw(mqtt_sn_work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (two + 2), .src = (g_out), .bytes = (3));

    TEST_ASSERT_TRUE(parse_header(two, 5));
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_PINGREQ, MqttsnV.header.msg_type);
    TEST_ASSERT_EQUAL_UINT(2u, MqttsnV.n);
    TEST_ASSERT_TRUE(parse_header(two + 2, 3));
    TEST_ASSERT_EQUAL_HEX8(MQTTSN_SEARCHGW, MqttsnV.header.msg_type);
    TEST_ASSERT_EQUAL_UINT(3u, MqttsnV.n);
}

// Every typed parser refuses a Message Variable Part shorter than the own layout of the message.
void test_typed_parsers_refuse_a_short_variable_part(void)
{
    static const embed_u8 FOUR[4] = {0x00, 0x01, 0x00, 0x02};

    MqttsnV.buf.in = FOUR;
    MqttsnV.buf.avail = 4; // REGACK needs 5
    Mqttsn.parse_regack(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.parse_puback(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    MqttsnV.buf.avail = 4; // PUBLISH needs 5, SUBACK 6
    Mqttsn.parse_publish(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    MqttsnV.buf.avail = 5;
    Mqttsn.parse_suback(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    MqttsnV.buf.avail = 3; // REGISTER needs 4
    Mqttsn.parse_register(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    MqttsnV.buf.avail = 0; // CONNACK needs its one ReturnCode octet
    Mqttsn.parse_connack(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    MqttsnV.buf.in = EMBED_NULL;
    MqttsnV.buf.avail = 16;
    Mqttsn.parse_publish(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.parse_register(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.parse_suback(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.parse_connack(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
}

// A build that cannot fit the whole message writes nothing, and reports it. The codec refuses a builder without a
// necessary argument, and does not read through a null.
void test_builders_fail_closed(void)
{
    embed_u8 small[4];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(small)));
    MqttsnV.buf.out = small;
    MqttsnV.buf.cap = EMBED_SIZEOF(small);
    MqttsnV.field.client_id = "node-1";
    MqttsnV.field.duration = 60;
    Mqttsn.build_connect(mqtt_sn_work); // needs 12
    TEST_ASSERT_FALSE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttsnV.n);
    TEST_ASSERT_EQUAL_HEX8(0xAA, small[0]);

    bind_out();
    MqttsnV.field.client_id = EMBED_NULL;
    Mqttsn.build_connect(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    bind_out();
    MqttsnV.topic.topic_name = EMBED_NULL;
    Mqttsn.build_register(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_subscribe_name(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    bind_out();
    MqttsnV.data.data = EMBED_NULL;
    MqttsnV.data.data_len = 4; // octets promised but not lent
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);

    MqttsnV.buf.out = EMBED_NULL;
    MqttsnV.buf.cap = EMBED_SIZEOF(g_out);
    Mqttsn.build_pingreq(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_disconnect(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_searchgw(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_regack(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_puback(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_subscribe_id(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
}

// Sec 5.3.4: QoS has two bits, and the document reserves TopicIdType 3. Another value gives no Flags octet.
void test_flags_out_of_range_are_refused(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, make_flags(EMBED_TRUE, 4, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_NORMAL));
    TEST_ASSERT_FALSE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00, make_flags(EMBED_TRUE, 1, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 3));
    TEST_ASSERT_FALSE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x60,
                           make_flags(EMBED_FALSE, 3, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, MQTTSN_TOPIC_NORMAL));
    TEST_ASSERT_TRUE(MqttsnV.ok);
}

// Sec 5.3.1: a ClientId has 1 to 23 characters. A topic name has one at least.
void test_the_length_of_an_id_and_a_name(void)
{
    static const char LONGEST[] = "abcdefghijklmnopqrstuvw";
    static const char LONGER[] = "abcdefghijklmnopqrstuvwx";
    TEST_ASSERT_EQUAL_UINT(24u, EMBED_SIZEOF(LONGEST));
    bind_out();
    MqttsnV.field.client_id = LONGEST;
    Mqttsn.build_connect(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(6u + 23u, MqttsnV.n);
    Mqttsn.build_pingreq(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(2u + 23u, MqttsnV.n);
    MqttsnV.field.client_id = LONGER;
    Mqttsn.build_connect(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttsnV.n);
    Mqttsn.build_pingreq(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    MqttsnV.field.client_id = "";
    Mqttsn.build_connect(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    MqttsnV.topic.topic_name = "";
    Mqttsn.build_register(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    Mqttsn.build_subscribe_name(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
}

// Each builder refuses each capacity below its whole message, and it writes nothing.
void test_each_short_capacity_gives_no_message(void)
{
    void (*const builders[])(const embed_u8 *) = {
        Mqttsn.build_connect,        Mqttsn.build_register,     Mqttsn.build_regack,  Mqttsn.build_publish,
        Mqttsn.build_puback,         Mqttsn.build_subscribe_id, Mqttsn.build_pingreq, Mqttsn.build_disconnect,
        Mqttsn.build_subscribe_name, Mqttsn.build_searchgw};
    static const embed_u8 DATA[3] = {1, 2, 3};
    MqttsnV.field.client_id = "node";
    MqttsnV.field.with_duration = EMBED_TRUE;
    MqttsnV.topic.topic_name = "a/b";
    MqttsnV.data.data = DATA;
    MqttsnV.data.data_len = EMBED_SIZEOF(DATA);
    for (embed_word i = 0u; i < EMBED_SIZEOF(builders) / EMBED_SIZEOF(builders[0]); i++)
    {
        bind_out();
        builders[i](mqtt_sn_work);
        TEST_ASSERT_TRUE(MqttsnV.ok);
        const embed_word whole = MqttsnV.n;
        bind_out();
        for (embed_word cap = 0u; cap < whole; cap++)
        {
            MqttsnV.buf.cap = cap;
            builders[i](mqtt_sn_work);
            TEST_ASSERT_FALSE(MqttsnV.ok);
            TEST_ASSERT_EQUAL_UINT(0u, MqttsnV.n);
            TEST_ASSERT_EQUAL_HEX8(0u, g_out[0]);
        }
    }
}

// Sec 5.2.1: the Length has 16 bits. A data length near the largest embed_word does not wrap the test, and it copies
// nothing.
void test_a_message_past_the_length_field_is_refused(void)
{
    static embed_u8 data[0x10000u];
    static embed_u8 out[0x10000u + 16u];
    MqttsnV.buf.out = out;
    MqttsnV.buf.cap = EMBED_SIZEOF(out);
    MqttsnV.data.data = data;
    MqttsnV.data.data_len = 0xFFFFu - 9u; // the head of a long PUBLISH has nine octets
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_TRUE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(0xFFFFu, MqttsnV.n);
    TEST_ASSERT_TRUE(parse_header(out, 0xFFFFu));
    MqttsnV.data.data_len++;
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    MqttsnV.buf.cap = PROTOCORE_WORD_MAX;
    MqttsnV.data.data_len = PROTOCORE_WORD_MAX - 4u;
    Mqttsn.build_publish(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, MqttsnV.n);
}

// A REGACK needs a buffer to read.
void test_regack_with_no_buffer_is_refused(void)
{
    MqttsnV.buf.in = EMBED_NULL;
    MqttsnV.buf.avail = 5u;
    Mqttsn.parse_regack(mqtt_sn_work);
    TEST_ASSERT_FALSE(MqttsnV.ok);
}
