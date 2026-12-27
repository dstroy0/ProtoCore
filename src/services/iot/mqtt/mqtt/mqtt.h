// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mqtt.h
 * @brief The MQTT Client (PROTOCORE_ENABLE_MQTT).
 *
 * The document that governs this module is "MQTT Version 3.1.1", an **OASIS Standard** of 29 October 2014. The errata
 * document "MQTT Version 3.1.1 Plus Errata 01" amends it (the OASIS Standard with Approved Errata 01, 10 December
 * 2015). MQTT is not an IETF protocol, and has no RFC number. Every section cited below is a section of that OASIS
 * document. ISO/IEC 20922:2016 publishes the same text.
 *
 * The Client and the Server exchange MQTT Control Packets over a Network Connection (sec 4.2). Each packet starts with
 * a fixed header (sec 2.2), then an optional variable header and payload. The fixed header has the Control Packet type
 * (sec 2.2.1), four type-specific flag bits (sec 2.2.2) and a `Remaining Length` (sec 2.2.3).
 *
 * Two halves behind one handle:
 *
 *  - The codec builds and reads packet octets in the buffers of the caller, and keeps nothing. Thus
 *    the unit tests run it on the host.
 *  - The transport drives one Network Connection over the outbound TCP client. No heap; one Server
 *    at a time. It has no TLS, and it refuses a connect that asks for TLS.
 *
 * QoS 2 runs the four-packet PUBLISH / PUBREC / PUBREL / PUBCOMP exchange (sec 4.3.3). The Client keeps each outbound
 * QoS 1 and QoS 2 packet until the Server acknowledges it. It sends the packet again with DUP set (sec 3.3.1.1) after
 * ::PROTOCORE_MQTT_RETRANSMIT_MS. It also does so on the next connection of a kept session (sec 4.4). The Client keeps
 * an inbound QoS 2 Packet Identifier from PUBREC until PUBCOMP. Thus a repeat delivers the Application Message once
 * (sec 4.3.3).
 *
 * A packet of the Server that breaks a rule of the document closes the Network Connection (sec 4.8). A packet that is
 * larger than ::PROTOCORE_MQTT_BUF_SIZE closes it too, because the Client cannot read past it.
 *
 * The module exports one symbol, @ref Mqtt. Everything in mqtt.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_MQTT_H
#define PROTOCORE_MQTT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MQTT

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

/** @brief The largest `Remaining Length` a four-octet field encodes (MQTT 3.1.1 sec 2.2.3). */
#define PROTOCORE_MQTT_REMAINING_LENGTH_MAX 268435455u

/** @brief The Protocol Level a 3.1.1 CONNECT carries (MQTT 3.1.1 sec 3.1.2.2). */
#define PROTOCORE_MQTT_PROTOCOL_LEVEL 0x04

/** @brief The SUBACK return code that reports a failed subscription (MQTT 3.1.1 sec 3.9.3). */
#define PROTOCORE_MQTT_SUBACK_FAILURE 0x80

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

/** @brief MQTT Control Packet type, byte 1 bits 7-4 (MQTT 3.1.1 sec 2.2.1, Table 2.1). */
EMBED_ENUM_BYTE(MqttType,
                MQTT_CONNECT = 1,      ///< Client request to connect to a Server
                MQTT_CONNACK = 2,      ///< Connect acknowledgment
                MQTT_PUBLISH = 3,      ///< Publish message
                MQTT_PUBACK = 4,       ///< Publish acknowledgment
                MQTT_PUBREC = 5,       ///< Publish received (QoS 2 publish received, part 1)
                MQTT_PUBREL = 6,       ///< Publish release (QoS 2 publish received, part 2)
                MQTT_PUBCOMP = 7,      ///< Publish complete (QoS 2 publish received, part 3)
                MQTT_SUBSCRIBE = 8,    ///< Client subscribe request
                MQTT_SUBACK = 9,       ///< Subscribe acknowledgment
                MQTT_UNSUBSCRIBE = 10, ///< Unsubscribe request
                MQTT_UNSUBACK = 11,    ///< Unsubscribe acknowledgment
                MQTT_PINGREQ = 12,     ///< PING request
                MQTT_PINGRESP = 13,    ///< PING response
                MQTT_DISCONNECT = 14,  ///< The Client disconnects.
);

/** @brief The destination of the Topic Name and Payload of an inbound PUBLISH (MQTT 3.1.1 sec 3.3). */
typedef void (*MqttMessageCb)(const char *topic_name, const embed_u8 *payload, embed_word payload_len);

/** @brief MQTT 3.1.1 sec 4.2: the Network Connection this Client opens to a Server. */
typedef struct
{
    const char *host;   ///< the Server's name; read on every connect step. Thus it outlives the call
    embed_u16 port;     ///< its TCP port
    embed_bool use_tls; ///< asks for TLS (`mqtts://`). A build with no TLS client, and one with no trust, refuse it
} MqttServerArgs;

/**
 * @brief MQTT 3.1.1 sec 3.1: the CONNECT variable header and payload, less the Will.
 *
 * A null @c user_name clears the User Name flag (sec 3.1.2.8), and a null @c password clears the Password flag (sec
 * 3.1.2.9). Thus the build writes neither field into the payload. A password with no user name is an error
 * (MQTT-3.1.2-22). A @c client_id of "" needs a clean session (MQTT-3.1.3-7).
 */
typedef struct
{
    const char *client_id;    ///< Client Identifier (sec 3.1.3.1); "" asks the Server to assign one
    const char *user_name;    ///< User Name (sec 3.1.3.4), or null for none
    const char *password;     ///< Password (sec 3.1.3.5), or null for none
    embed_u16 keep_alive;     ///< Keep Alive seconds (sec 3.1.2.10); 0 turns the mechanism off
    embed_bool clean_session; ///< Clean Session (sec 3.1.2.4)
} MqttSessionArgs;

/**
 * @brief MQTT 3.1.1 sec 3.1.2.5 - sec 3.1.2.7, sec 3.1.3.2, sec 3.1.3.3: the Will a CONNECT carries.
 *
 * A null @c topic clears the Will Flag, and with it Will QoS and Will Retain (sec 3.1.2.5).
 */
typedef struct
{
    const char *topic;       ///< Will Topic (sec 3.1.3.2), or null for no Will
    const embed_u8 *message; ///< Will Message (sec 3.1.3.3); may be null when @c message_len is 0
    embed_word message_len;  ///< its octet count
    embed_u8 qos;            ///< Will QoS, 0 to 2 (sec 3.1.2.6)
    embed_bool retain;       ///< Will Retain (sec 3.1.2.7)
} MqttWillArgs;

/**
 * @brief MQTT 3.1.1 sec 3.3: a PUBLISH's Topic Name, Payload and fixed-header flags.
 *
 * @c topic_name is what a build writes; @c topic_out is where a parse copies the Topic Name it read,
 * NUL terminated, with @c topic_len reporting its octet count.
 */
typedef struct
{
    const char *topic_name;  ///< Topic Name a build writes (sec 3.3.2.1); no wildcards (MQTT-3.3.2-2)
    char *topic_out;         ///< where a parse copies the Topic Name it read
    embed_word topic_cap;    ///< its room, the NUL included
    embed_word topic_len;    ///< the Topic Name octets a parse copied
    const embed_u8 *payload; ///< Payload a build writes, or where a parse found it inside @c in (sec 3.3.3)
    embed_word payload_len;  ///< its octet count
    embed_u8 qos;            ///< QoS level, 0 to 2 (sec 3.3.1.2)
    embed_bool retain;       ///< RETAIN (sec 3.3.1.3)
    embed_bool dup;          ///< DUP, set on a re-delivery (sec 3.3.1.1)
} MqttPublishArgs;

/** @brief MQTT 3.1.1 sec 3.8.3, sec 3.10.3: the Topic Filter a SUBSCRIBE or UNSUBSCRIBE names. */
typedef struct
{
    const char *topic_filter; ///< Topic Filter (sec 4.7); a wildcard can occur here
    embed_u8 qos;             ///< Requested QoS, 0 to 2 (sec 3.8.3.1)
} MqttFilterArgs;

/** @brief MQTT 3.1.1 sec 2.2, sec 2.3.1: the fixed header a build stamps or a parse reads. */
typedef struct
{
    MqttType type;              ///< MQTT Control Packet type (sec 2.2.1)
    embed_u8 flags;             ///< the type-specific flags, byte 1 bits 3-0 (sec 2.2.2)
    embed_u32 remaining_length; ///< `Remaining Length` (sec 2.2.3)
    embed_u16 packet_id;        ///< Packet Identifier (sec 2.3.1); never 0 on the wire
} MqttPacketArgs;

/**
 * @brief The octets a codec call writes or reads.
 *
 * A build assembles the variable header and payload in @c body first. The build knows the
 * `Remaining Length` of the fixed header only when that part is complete. It then composes the
 * whole Control Packet into @c out. The codec declares no storage. Thus the caller lends both.
 * The two can share one area. @c body then starts five octets or more behind @c out.
 */
typedef struct
{
    embed_u8 *out;       ///< where a build writes the whole Control Packet
    embed_word cap;      ///< its room
    embed_u8 *body;      ///< scratch the variable header and payload assemble in
    embed_word body_cap; ///< its room
    const embed_u8 *in;  ///< the octets a parse reads
    embed_word avail;    ///< how many are readable there
} MqttBufArgs;

/** @brief Where the Client hands an inbound Application Message on (MQTT 3.1.1 sec 3.3). */
typedef struct
{
    MqttMessageCb on_message; ///< the Topic Name and Payload sink; null delivers nowhere
} MqttDeliveryArgs;

/**
 * @brief The MQTT Client (OASIS MQTT Version 3.1.1).
 *
 * A caller sets the members a call takes, invokes it through ::Mqtt, and reads the outcome off the
 * same handle. The session, its in-flight window and its buffers are internal.
 *
 * No connection index member: this Client holds one Network Connection at a time (sec 4.2). Thus no call names a row.
 *
 * @var MqttVars::server
 *                          the Network Connection this Client opens (sec 4.2)
 * @var MqttVars::session
 *                          the CONNECT variable header and payload (sec 3.1)
 * @var MqttVars::will
 *                          the Will a CONNECT carries (sec 3.1.2.5, sec 3.1.3.2, sec 3.1.3.3)
 * @var MqttVars::message
 *                          a PUBLISH's Topic Name, Payload and flags (sec 3.3)
 * @var MqttVars::filter
 *                          the Topic Filter a SUBSCRIBE or UNSUBSCRIBE names (sec 4.7)
 * @var MqttVars::packet
 *                          the fixed header a build stamps or a parse reads (sec 2.2, sec 2.3.1)
 * @var MqttVars::buf
 *                          the octets a codec call writes or reads
 * @var MqttVars::delivery
 *                          the destination of an inbound Application Message (sec 3.3)
 * @var MqttVars::ok
 *                          a call's true/false outcome
 * @var MqttVars::n
 * An octet count. It is the Control Packet that a build wrote, or the fixed header that a parse
 * read. It is also the `Remaining Length` field of an encode or decode. 0 when a build did not fit
 * @c cap or @c body_cap.
 * @var MqttVars::i32
 *                          the Connect Return code a CONNACK carried (sec 3.2.2.3), or -1 if malformed
 * @var MqttVars::u8
 *                          the first return code a SUBACK carried (sec 3.9.3)
 * @var MqttVars::session_present
 *                                 the Session Present flag a CONNACK carried (sec 3.2.2.2)
 * @var MqttVars::malformed
 * true when the octets of a parse_fixed_header or a decode_remaining_length can never be a valid header. False when
 * they only end too early.
 * @var MqttNs::encode_remaining_length
 * Write @c packet.remaining_length into @c out as a `Remaining Length` field of 1 to 4 octets (sec 2.2.3). @c n reports
 * the octets written. It is 0 above ::PROTOCORE_MQTT_REMAINING_LENGTH_MAX, or when the field does not fit @c cap.
 * @var MqttNs::decode_remaining_length
 * Read a `Remaining Length` field from @c in into @c packet.remaining_length. @c n reports the octets that it consumed.
 * False when the field is incomplete. False with @c malformed when it goes past four octets (sec 2.2.3).
 * @var MqttNs::build_connect
 * Build a CONNECT from @c session and @c will (sec 3.1). It is Protocol Name "MQTT", Protocol Level 4, Connect Flags
 * and Keep Alive. Then the payload: Client Identifier, Will Topic, Will Message, User Name and Password. The build
 * refuses each text that is not UTF-8 (MQTT-1.5.3-1). It also refuses a Will QoS of 3, and a Will Topic with a
 * wildcard.
 * @var MqttNs::build_publish
 * Build a PUBLISH from @c message, with its Packet Identifier from @c packet.packet_id when @c message.qos is above 0
 * (sec 3.3). The build refuses an empty Topic Name (MQTT-4.7.3-1), and one with `+` or `#` (MQTT-3.3.2-2). It refuses
 * a Packet Identifier of 0 (MQTT-2.3.1-1). It sets DUP only for a QoS above 0 (MQTT-3.3.1-2).
 * @var MqttNs::build_subscribe
 * Build a SUBSCRIBE with @c packet.packet_id and one Topic Filter at @c filter.qos. Its fixed-header flags are the
 * reserved 0,0,1,0 (sec 3.8.1, sec 3.8.3). The build refuses a Topic Filter that sec 4.7.1 does not allow.
 * @var MqttNs::build_unsubscribe
 * Build an UNSUBSCRIBE with @c packet.packet_id and one Topic Filter. Its fixed-header flags are the reserved 0,0,1,0
 * (sec 3.10.1, sec 3.10.3).
 * @var MqttNs::build_ack
 * Build the four-octet PUBACK, PUBREC, PUBREL or PUBCOMP that @c packet.type names, with @c packet.packet_id (sec 3.4 -
 * sec 3.7). PUBREL takes the reserved flags 0,0,1,0 (sec 3.6.1).
 * @var MqttNs::build_pingreq
 *                                build the two-octet PINGREQ (sec 3.12)
 * @var MqttNs::build_disconnect
 *                                build the two-octet DISCONNECT (sec 3.14)
 * @var MqttNs::parse_fixed_header
 * Read the fixed header at @c in into @c packet.type, @c packet.flags and @c packet.remaining_length,
 * @c n reporting its size (sec 2.2). False until @c avail holds the whole header. False with @c malformed for a type
 * with no use, for flags that Table 2.2 does not give to the type, and for a `Remaining Length` past four octets.
 * @var MqttNs::parse_publish
 * Read the @c packet.remaining_length octets after a PUBLISH fixed header (sec 3.3). Copy the Topic Name into @c
 * message.topic_out, and point @c message.payload at the Payload. When @c packet.flags carries a QoS above 0, take the
 * Packet Identifier into @c packet.packet_id. False on a malformed Topic Name (sec 1.5.3), on a wildcard in it
 * (MQTT-3.3.2-2), or on both QoS bits set (MQTT-3.3.1-4). False on a Packet Identifier of 0 (MQTT-2.3.1-1).
 * @var MqttNs::parse_ack
 * Read the Packet Identifier from a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK body into
 * @c packet.packet_id (sec 2.3.1). 0 reports a malformed body, since no real identifier is 0.
 * @var MqttNs::parse_connack
 * Read a CONNACK body into @c session_present (sec 3.2.2.2) and @c i32, the Connect Return code
 * (sec 3.2.2.3). @c i32 is -1 when the body is malformed.
 * @var MqttNs::parse_suback
 * Read a SUBACK body into @c packet.packet_id and @c u8, the first return code of the payload list
 * (sec 3.9.2, sec 3.9.3). ::PROTOCORE_MQTT_SUBACK_FAILURE there is a refused subscription.
 * @var MqttNs::on_message
 *                          record @c delivery.on_message; call it before @ref MqttNs::connect
 * @var MqttNs::connect
 * Open the Network Connection to @c server, and frame the CONNECT built from @c session and @c will. Returns
 * immediately. @ref MqttNs::loop steps the transport, then the CONNACK. It stops the attempt past
 * ::PROTOCORE_MQTT_CONNECT_MS. The call reads @c session and @c will only while it runs.
 *
 * A connection that is open
 * closes first, with no DISCONNECT. A clean session drops the messages with no acknowledgement (sec 3.1.2.4). A kept
 * session sends them again in their order (sec 4.4).
 * @var MqttNs::publish
 * Queue @c message as a PUBLISH (sec 3.3). QoS 0 goes out, and the Client keeps no record. QoS 1 and QoS 2 take an
 * in-flight entry. The Client sends them again with DUP until the Server acknowledges them (sec 4.3.2, sec 4.3.3).
 * False with no session, with no free entry, or with no room for the packet. The next loop() sends what the
 * queue holds.
 * @var MqttNs::subscribe
 *                           send a SUBSCRIBE for @c filter (sec 3.8)
 * @var MqttNs::unsubscribe
 *                           send an UNSUBSCRIBE for @c filter.topic_filter (sec 3.10)
 * @var MqttNs::loop
 * Pump the Network Connection. Read inbound Control Packets, deliver PUBLISH to @c delivery.on_message, and run the QoS
 * 1 and QoS 2 acknowledgement flows. Send unacknowledged in-flight messages again. Send PINGREQ when Keep Alive is due
 * (sec 3.1.2.10). Call once per loop(). True while the session is up.
 *
 * The message sink can publish, subscribe,
 * disconnect and connect. It must not call loop().
 * @var MqttNs::connected
 *                         true while the Server accepted the CONNECT
 * @var MqttNs::disconnect
 * End the session. The queue goes out with a DISCONNECT at its end, then the Network Connection closes (sec 3.14).
 * @ref MqttNs::loop does the part that the transport does not take now. Past ::PROTOCORE_MQTT_CONNECT_MS the connection
 * closes all the same.
 */
typedef struct
{
    MqttServerArgs server;     ///< the Network Connection this Client opens
    MqttSessionArgs session;   ///< what a CONNECT states about the session
    MqttWillArgs will;         ///< the Will a CONNECT carries
    MqttPublishArgs message;   ///< a PUBLISH's Topic Name, Payload and flags
    MqttFilterArgs filter;     ///< the Topic Filter a SUBSCRIBE or UNSUBSCRIBE names
    MqttPacketArgs packet;     ///< the fixed header a build stamps or a parse reads
    MqttBufArgs buf;           ///< the octets a codec call moves
    MqttDeliveryArgs delivery; ///< the destination of an inbound Application Message
    embed_bool ok;
    embed_word n;
    embed_i32 i32;
    embed_u8 u8;
    embed_bool session_present;
    embed_bool malformed;
} MqttVars;

/** @brief The operands and the outcome. */
extern MqttVars MqttV;

/** @brief The entries. */
typedef struct
{
    void (*const encode_remaining_length)(const embed_u8 *work);
    void (*const decode_remaining_length)(const embed_u8 *work);
    void (*const build_connect)(const embed_u8 *work);
    void (*const build_publish)(const embed_u8 *work);
    void (*const build_subscribe)(const embed_u8 *work);
    void (*const build_unsubscribe)(const embed_u8 *work);
    void (*const build_ack)(const embed_u8 *work);
    void (*const build_pingreq)(const embed_u8 *work);
    void (*const build_disconnect)(const embed_u8 *work);
    void (*const parse_fixed_header)(const embed_u8 *work);
    void (*const parse_publish)(const embed_u8 *work);
    void (*const parse_ack)(const embed_u8 *work);
    void (*const parse_connack)(const embed_u8 *work);
    void (*const parse_suback)(const embed_u8 *work);
    void (*const on_message)(embed_u8 *work);
    void (*const connect)(embed_u8 *work);
    void (*const publish)(embed_u8 *work);
    void (*const subscribe)(embed_u8 *work);
    void (*const unsubscribe)(embed_u8 *work);
    void (*const loop)(embed_u8 *work);
    void (*const connected)(const embed_u8 *work);
    void (*const disconnect)(embed_u8 *work);
} MqttNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs is an
// operand in MqttV, or a region of the borrow at a fixed offset.
void protocore_mqtt_encode_remaining_length(const embed_u8 *work);
void protocore_mqtt_decode_remaining_length(const embed_u8 *work);
void protocore_mqtt_build_connect(const embed_u8 *work);
void protocore_mqtt_build_publish(const embed_u8 *work);
void protocore_mqtt_build_subscribe(const embed_u8 *work);
void protocore_mqtt_build_unsubscribe(const embed_u8 *work);
void protocore_mqtt_build_ack(const embed_u8 *work);
void protocore_mqtt_build_pingreq(const embed_u8 *work);
void protocore_mqtt_build_disconnect(const embed_u8 *work);
void protocore_mqtt_parse_fixed_header(const embed_u8 *work);
void protocore_mqtt_parse_publish(const embed_u8 *work);
void protocore_mqtt_parse_ack(const embed_u8 *work);
void protocore_mqtt_parse_connack(const embed_u8 *work);
void protocore_mqtt_parse_suback(const embed_u8 *work);
void protocore_mqtt_on_message(embed_u8 *work);
void protocore_mqtt_connect(embed_u8 *work);
void protocore_mqtt_publish(embed_u8 *work);
void protocore_mqtt_subscribe(embed_u8 *work);
void protocore_mqtt_unsubscribe(embed_u8 *work);
void protocore_mqtt_loop(embed_u8 *work);
void protocore_mqtt_connected(const embed_u8 *work);
void protocore_mqtt_disconnect(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Mqtt.encode_remaining_length(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const MqttNs Mqtt __attribute__((unused)) = {
    .encode_remaining_length = protocore_mqtt_encode_remaining_length,
    .decode_remaining_length = protocore_mqtt_decode_remaining_length,
    .build_connect = protocore_mqtt_build_connect,
    .build_publish = protocore_mqtt_build_publish,
    .build_subscribe = protocore_mqtt_build_subscribe,
    .build_unsubscribe = protocore_mqtt_build_unsubscribe,
    .build_ack = protocore_mqtt_build_ack,
    .build_pingreq = protocore_mqtt_build_pingreq,
    .build_disconnect = protocore_mqtt_build_disconnect,
    .parse_fixed_header = protocore_mqtt_parse_fixed_header,
    .parse_publish = protocore_mqtt_parse_publish,
    .parse_ack = protocore_mqtt_parse_ack,
    .parse_connack = protocore_mqtt_parse_connack,
    .parse_suback = protocore_mqtt_parse_suback,
    .on_message = protocore_mqtt_on_message,
    .connect = protocore_mqtt_connect,
    .publish = protocore_mqtt_publish,
    .subscribe = protocore_mqtt_subscribe,
    .unsubscribe = protocore_mqtt_unsubscribe,
    .loop = protocore_mqtt_loop,
    .connected = protocore_mqtt_connected,
    .disconnect = protocore_mqtt_disconnect,
};

/**
 * @brief The PROTOCORE_MQTT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
#if PROTOCORE_HAS_NET_STACK
embed_u8 *protocore_mqtt_span(void);
#endif // PROTOCORE_HAS_NET_STACK

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MQTT

#endif // PROTOCORE_MQTT_H
