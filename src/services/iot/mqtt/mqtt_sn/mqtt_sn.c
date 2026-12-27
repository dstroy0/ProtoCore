// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mqtt_sn.c
 * @brief The MQTT-SN v1.2 wire codec: the Length and MsgType header (sec 5.2) and the Message
 *        Variable Part of each message (sec 5.3, sec 5.4).
 *
 * Every call works in the buffer the caller lends and holds nothing between calls. Thus the whole file
 * is host-testable.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MQTT_SN

#include "services/iot/mqtt/mqtt_sn/mqtt_sn.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: their bounded lengths
#include "memoria_operor/memoria_operor.h"       // memor.cpy: the ClientId, TopicName and Data spans

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

#define MQTTSN_LEN1_MAX 255   // the 1-octet Length form reaches this total (sec 5.2.1)
#define MQTTSN_LEN3_OCTETS 3  // the 3-octet Length form: the prefix and a big-endian uint16
#define MQTTSN_LEN_MAX 0xFFFF // what the 3-octet form can encode (sec 5.2.1)

#define MQTTSN_ID_OCTETS 2 // TopicId, MsgId and Duration are two octets each (sec 5.3)

#define MQTTSN_CLIENT_ID_MAX 23u // the longest ClientId (sec 5.3.1)
#define MQTTSN_QOS_MAX 3u        // the two bits of QoS (sec 5.3.4)

// ---------------------------------------------------------------------------
// The octet moves of each message (pure)
// ---------------------------------------------------------------------------

// Write v as the two-octet big-endian integer the wire uses (sec 5.3).
static void wr16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)(v & 0xFF);
}

// Read that same two-octet big-endian integer.
static embed_u16 rd16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

// Start a message: write the Length and the MsgType (sec 5.2). The Message Variable Part has fixed octets and then tail
// octets. The result is the place of that part. It is EMBED_NULL, with ok false, when the message does not fit in the
// buffer or in the 16-bit Length. The Length counts its own field, and it has three octets for a total above 255
// (sec 5.2.1).
static embed_u8 *message_begin(embed_u8 msg_type, embed_word fixed, embed_word tail)
{
    MqttsnV.n = 0u;
    MqttsnV.ok = EMBED_FALSE;
    embed_u8 *const buf = MqttsnV.buf.out;
    // The caller gives the length of the tail. Thus this test comes before the sum, which can wrap without it.
    if (!buf || tail > MQTTSN_LEN_MAX)
    {
        return EMBED_NULL;
    }
    const embed_word core = 1u + fixed + tail; // the MsgType and the Message Variable Part
    const embed_word lenfield = 1u + core <= MQTTSN_LEN1_MAX ? 1u : MQTTSN_LEN3_OCTETS;
    const embed_word total = lenfield + core;
    if (total > MQTTSN_LEN_MAX || total > MqttsnV.buf.cap)
    {
        return EMBED_NULL;
    }
    if (lenfield == 1u)
    {
        buf[0] = (embed_u8)total; // cast: 255 at most here
    }
    else
    {
        buf[0] = MQTTSN_LEN3_PREFIX;
        wr16(buf + 1, (embed_u16)total); // cast: the test above bounds the total
    }
    buf[lenfield] = msg_type;
    MqttsnV.n = total;
    MqttsnV.ok = EMBED_TRUE;
    return buf + lenfield + 1u;
}

// Measure a text of 1 to most characters. An absent, an empty or a longer text gives false, and the call has no
// message.
static embed_bool text_fits(const char *text, embed_word most, embed_word *len)
{
    MqttsnV.n = 0u;
    MqttsnV.ok = EMBED_FALSE;
    if (!text)
    {
        return EMBED_FALSE;
    }
    *len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = most + 1u);
    return *len > 0u && *len <= most;
}

// Build the message that REGACK and PUBACK share: TopicId, MsgId, ReturnCode (sec 5.4.11, sec 5.4.13).
static void build_ack(embed_u8 msg_type)
{
    embed_u8 *const body = message_begin(msg_type, MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS + 1u, 0u);
    if (!body)
    {
        return;
    }
    wr16(body, MqttsnV.topic.topic_id);
    wr16(body + MQTTSN_ID_OCTETS, MqttsnV.field.msg_id);
    body[MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS] = MqttsnV.field.return_code;
}

// ---------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------

void protocore_mqttsn_make_flags(const embed_u8 *work)
{
    (void)work;
    MqttsnV.flags.octet = 0u;
    // A larger QoS loses its upper bits in the octet, and the document reserves TopicIdType 3 (sec 5.3.4).
    MqttsnV.ok = MqttsnV.flags.qos <= MQTTSN_QOS_MAX && MqttsnV.flags.topic_id_type <= MQTTSN_TOPIC_SHORT;
    if (!MqttsnV.ok)
    {
        return;
    }
    embed_u8 f = 0;
    if (MqttsnV.flags.dup)
    {
        f |= MQTTSN_FLAG_DUP;
    }
    f |= (embed_u8)(MqttsnV.flags.qos << MQTTSN_FLAG_QOS_SHIFT); // cast: the test above bounds the value
    if (MqttsnV.flags.retain)
    {
        f |= MQTTSN_FLAG_RETAIN;
    }
    if (MqttsnV.flags.will)
    {
        f |= MQTTSN_FLAG_WILL;
    }
    if (MqttsnV.flags.clean_session)
    {
        f |= MQTTSN_FLAG_CLEAN;
    }
    f |= MqttsnV.flags.topic_id_type;
    MqttsnV.flags.octet = f;
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

// CONNECT: Flags, ProtocolId, Duration, ClientId (sec 5.4.4).
void protocore_mqttsn_build_connect(const embed_u8 *work)
{
    (void)work;
    embed_word len = 0u;
    if (!text_fits(MqttsnV.field.client_id, MQTTSN_CLIENT_ID_MAX, &len))
    {
        return;
    }
    embed_u8 *const body = message_begin(MQTTSN_CONNECT, 1u + 1u + MQTTSN_ID_OCTETS, len);
    if (!body)
    {
        return;
    }
    body[0] = MqttsnV.flags.octet;
    body[1] = MQTTSN_PROTOCOL_ID;
    wr16(body + 2, MqttsnV.field.duration);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body + 2 + MQTTSN_ID_OCTETS, .src = MqttsnV.field.client_id, .bytes = len);
}

// REGISTER: TopicId, MsgId, TopicName (sec 5.4.10).
void protocore_mqttsn_build_register(const embed_u8 *work)
{
    (void)work;
    embed_word len = 0u;
    if (!text_fits(MqttsnV.topic.topic_name, MQTTSN_LEN_MAX, &len))
    {
        return;
    }
    embed_u8 *const body = message_begin(MQTTSN_REGISTER, MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS, len);
    if (!body)
    {
        return;
    }
    wr16(body, MqttsnV.topic.topic_id);
    wr16(body + MQTTSN_ID_OCTETS, MqttsnV.field.msg_id);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS,
               .src = MqttsnV.topic.topic_name, .bytes = len);
}

// REGACK: TopicId, MsgId, ReturnCode (sec 5.4.11).
void protocore_mqttsn_build_regack(const embed_u8 *work)
{
    (void)work;
    build_ack(MQTTSN_REGACK);
}

// PUBLISH: Flags, TopicId, MsgId, Data (sec 5.4.12).
void protocore_mqttsn_build_publish(const embed_u8 *work)
{
    (void)work;
    MqttsnV.n = 0u;
    MqttsnV.ok = EMBED_FALSE;
    const embed_word data_len = MqttsnV.data.data_len;
    if (data_len && !MqttsnV.data.data)
    {
        return;
    }
    embed_u8 *const body = message_begin(MQTTSN_PUBLISH, 1u + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS, data_len);
    if (!body)
    {
        return;
    }
    body[0] = MqttsnV.flags.octet;
    wr16(body + 1, MqttsnV.topic.topic_id);
    wr16(body + 1 + MQTTSN_ID_OCTETS, MqttsnV.field.msg_id);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body + 1 + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS, .src = MqttsnV.data.data,
               .bytes = data_len);
}

// PUBACK: TopicId, MsgId, ReturnCode (sec 5.4.13).
void protocore_mqttsn_build_puback(const embed_u8 *work)
{
    (void)work;
    build_ack(MQTTSN_PUBACK);
}

// SUBSCRIBE naming a TopicName: Flags, MsgId, TopicName (sec 5.4.15).
void protocore_mqttsn_build_subscribe_name(const embed_u8 *work)
{
    (void)work;
    embed_word len = 0u;
    if (!text_fits(MqttsnV.topic.topic_name, MQTTSN_LEN_MAX, &len))
    {
        return;
    }
    embed_u8 *const body = message_begin(MQTTSN_SUBSCRIBE, 1u + MQTTSN_ID_OCTETS, len);
    if (!body)
    {
        return;
    }
    body[0] = MqttsnV.flags.octet;
    wr16(body + 1, MqttsnV.field.msg_id);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body + 1 + MQTTSN_ID_OCTETS, .src = MqttsnV.topic.topic_name,
               .bytes = len);
}

// SUBSCRIBE naming a pre-defined TopicId: Flags, MsgId, TopicId (sec 5.4.15).
void protocore_mqttsn_build_subscribe_id(const embed_u8 *work)
{
    (void)work;
    embed_u8 *const body = message_begin(MQTTSN_SUBSCRIBE, 1u + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS, 0u);
    if (!body)
    {
        return;
    }
    body[0] = MqttsnV.flags.octet;
    wr16(body + 1, MqttsnV.field.msg_id);
    wr16(body + 1 + MQTTSN_ID_OCTETS, MqttsnV.topic.topic_id);
}

// PINGREQ. A client that wakes from its sleep puts its ClientId into it (sec 5.4.19, sec 6.14).
void protocore_mqttsn_build_pingreq(const embed_u8 *work)
{
    (void)work;
    embed_word len = 0u;
    if (MqttsnV.field.client_id && !text_fits(MqttsnV.field.client_id, MQTTSN_CLIENT_ID_MAX, &len))
    {
        return;
    }
    embed_u8 *const body = message_begin(MQTTSN_PINGREQ, 0u, len);
    if (body)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body, .src = MqttsnV.field.client_id, .bytes = len);
    }
}

// DISCONNECT. A client that goes to sleep puts the Duration into it (sec 5.4.21, sec 6.14).
void protocore_mqttsn_build_disconnect(const embed_u8 *work)
{
    (void)work;
    embed_u8 *const body = message_begin(MQTTSN_DISCONNECT, MqttsnV.field.with_duration ? MQTTSN_ID_OCTETS : 0u, 0u);
    if (body && MqttsnV.field.with_duration)
    {
        wr16(body, MqttsnV.field.duration);
    }
}

// SEARCHGW: Radius (sec 5.4.2).
void protocore_mqttsn_build_searchgw(const embed_u8 *work)
{
    (void)work;
    embed_u8 *const body = message_begin(MQTTSN_SEARCHGW, 1u, 0u);
    if (body)
    {
        body[0] = MqttsnV.field.radius;
    }
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

// Read the Length and the MsgType at the head of the buffer, and find the Message Variable Part behind them (sec 5.2).
// n has the length of the whole message. Thus the caller can go to the next one.
void protocore_mqttsn_parse_header(const embed_u8 *work)
{
    (void)work;
    MqttsnV.n = 0;
    MqttsnV.ok = EMBED_FALSE;
    const embed_u8 *buf = MqttsnV.buf.in;
    const embed_word len = MqttsnV.buf.avail;
    if (!buf || len < 2)
    {
        return;
    }
    embed_word lenfield;
    embed_word total;
    if (buf[0] == MQTTSN_LEN3_PREFIX)
    {
        if (len < MQTTSN_LEN3_OCTETS)
        {
            return;
        }
        total = ((embed_word)buf[1] << 8) | buf[2];
        lenfield = MQTTSN_LEN3_OCTETS;
    }
    else
    {
        total = buf[0];
        lenfield = 1;
    }
    if (total < lenfield + 1)
    {
        return; // the Length must cover itself and a MsgType octet
    }
    if (total > len)
    {
        return; // the message is not fully buffered yet
    }
    MqttsnV.header.msg_type = buf[lenfield];
    MqttsnV.header.variable = buf + lenfield + 1;
    MqttsnV.header.variable_len = total - lenfield - 1;
    MqttsnV.n = total;
    MqttsnV.ok = EMBED_TRUE;
}

// CONNACK: ReturnCode (sec 5.4.5).
void protocore_mqttsn_parse_connack(const embed_u8 *work)
{
    (void)work;
    MqttsnV.ok = EMBED_FALSE;
    if (!MqttsnV.buf.in || MqttsnV.buf.avail < 1)
    {
        return;
    }
    MqttsnV.field.return_code = MqttsnV.buf.in[0];
    MqttsnV.ok = EMBED_TRUE;
}

// REGACK: TopicId, MsgId, ReturnCode (sec 5.4.11).
void protocore_mqttsn_parse_regack(const embed_u8 *work)
{
    (void)work;
    MqttsnV.ok = EMBED_FALSE;
    const embed_u8 *p = MqttsnV.buf.in;
    if (!p || MqttsnV.buf.avail < MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS + 1)
    {
        return;
    }
    MqttsnV.topic.topic_id = rd16(p);
    MqttsnV.field.msg_id = rd16(p + MQTTSN_ID_OCTETS);
    MqttsnV.field.return_code = p[MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS];
    MqttsnV.ok = EMBED_TRUE;
}

// PUBACK, whose Message Variable Part has REGACK's layout (sec 5.4.13).
void protocore_mqttsn_parse_puback(const embed_u8 *work)
{
    protocore_mqttsn_parse_regack(work);
}

// SUBACK: Flags, TopicId, MsgId, ReturnCode (sec 5.4.16).
void protocore_mqttsn_parse_suback(const embed_u8 *work)
{
    (void)work;
    MqttsnV.ok = EMBED_FALSE;
    const embed_u8 *p = MqttsnV.buf.in;
    if (!p || MqttsnV.buf.avail < 1 + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS + 1)
    {
        return;
    }
    MqttsnV.flags.octet = p[0];
    MqttsnV.topic.topic_id = rd16(p + 1);
    MqttsnV.field.msg_id = rd16(p + 1 + MQTTSN_ID_OCTETS);
    MqttsnV.field.return_code = p[1 + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS];
    MqttsnV.ok = EMBED_TRUE;
}

// PUBLISH: Flags, TopicId, MsgId, then the Data that fills the rest (sec 5.4.12).
void protocore_mqttsn_parse_publish(const embed_u8 *work)
{
    (void)work;
    MqttsnV.ok = EMBED_FALSE;
    const embed_u8 *p = MqttsnV.buf.in;
    const embed_word len = MqttsnV.buf.avail;
    const embed_word head = 1 + MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS;
    if (!p || len < head)
    {
        return;
    }
    MqttsnV.flags.octet = p[0];
    MqttsnV.topic.topic_id = rd16(p + 1);
    MqttsnV.field.msg_id = rd16(p + 1 + MQTTSN_ID_OCTETS);
    MqttsnV.data.data = p + head;
    MqttsnV.data.data_len = len - head;
    MqttsnV.ok = EMBED_TRUE;
}

// REGISTER: TopicId, MsgId, then the TopicName that fills the rest (sec 5.4.10).
void protocore_mqttsn_parse_register(const embed_u8 *work)
{
    (void)work;
    MqttsnV.ok = EMBED_FALSE;
    const embed_u8 *p = MqttsnV.buf.in;
    const embed_word len = MqttsnV.buf.avail;
    const embed_word head = MQTTSN_ID_OCTETS + MQTTSN_ID_OCTETS;
    if (!p || len < head)
    {
        return;
    }
    MqttsnV.topic.topic_id = rd16(p);
    MqttsnV.field.msg_id = rd16(p + MQTTSN_ID_OCTETS);
    MqttsnV.topic.topic_name = (const char *)(p + head);
    MqttsnV.topic.topic_name_len = len - head;
    MqttsnV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
MqttsnVars MqttsnV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MQTT_SN
