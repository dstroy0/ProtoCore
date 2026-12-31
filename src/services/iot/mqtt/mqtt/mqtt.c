// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mqtt.c
 * @brief The MQTT Client: the Control Packet codec (OASIS MQTT Version 3.1.1 sec 2, sec 3) and the
 *        one Network Connection it runs over (sec 4.2).
 *
 * The codec half holds nothing, and works in the buffers of the caller. The transport half owns one Network Connection
 * over the outbound TCP client. It has three areas of octets, and each area has one use:
 *
 *  - the receive area has the octets of the Server, up to the end of one packet;
 *  - the send queue has the packets that go out, in their order;
 *  - the store has each QoS 1 and QoS 2 PUBLISH until the Server acknowledges it.
 *
 * All of it is static, with no heap. The connect refuses `mqtts://`, because the module has no TLS session of its own.
 */

#include "services/iot/mqtt/mqtt/mqtt.h"
#include "shared/log/log.h" // PROTOCORE_LOGD: the debug lines

#if PROTOCORE_ENABLE_MQTT

#include "cellularum_laboro/cellularum_laboro.h" // The bounded field lengths (cellul.len).
#include "memoria_operor/memoria_operor.h"       // The spans of each packet build: memor.cpy / chr / move_down / set.
#include "shared/octets/octets.h"
#include "shared/utf8/utf8.h" // Utf8.valid: each text of a packet is UTF-8 (sec 1.5.3)

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // TcpClient: the outbound transport (L4)
#include "server/clock/clock.h"                          // protocore_millis: the link timer and Keep Alive
#include "server/core/worker/worker.h"                   // secure.persist_span: this module's storage
#endif

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

#define MQ_REMLEN_BITS 7       // Data bits per `Remaining Length` octet (sec 2.2.3).
#define MQ_REMLEN_DATA 0x7F    // Those bits as a mask.
#define MQ_REMLEN_MORE 0x80    // The continuation bit of one `Remaining Length` octet.
#define MQ_REMLEN_OCTETS_MAX 4 // the field is at most four octets (sec 2.2.3)

#define MQ_TYPE_SHIFT 4    // the Control Packet type sits in byte 1 bits 7-4 (sec 2.2.1)
#define MQ_TYPE_LAST 14    // DISCONNECT; the types 0 and 15 have no use (Table 2.1)
#define MQ_FLAGS_MASK 0x0F // the type-specific flags are byte 1 bits 3-0 (sec 2.2.2)

// The PUBLISH fixed-header flags (sec 3.3.1).
#define MQ_PUB_RETAIN 0x01   // RETAIN, bit 0 (sec 3.3.1.3)
#define MQ_PUB_QOS_SHIFT 1   // QoS level, bits 2-1 (sec 3.3.1.2)
#define MQ_PUB_QOS_MASK 0x03 // both QoS bits set is malformed (MQTT-3.3.1-4)
#define MQ_PUB_DUP 0x08      // DUP, bit 3 (sec 3.3.1.1)
#define MQ_QOS_MAX 2         // the levels are 0, 1 and 2 (sec 4.3)

// The reserved fixed-header flags PUBREL, SUBSCRIBE and UNSUBSCRIBE must carry: 0,0,1,0
// (sec 3.6.1, sec 3.8.1, sec 3.10.1).
#define MQ_FLAGS_RESERVED_0010 0x02

// The Connect Flags byte (sec 3.1.2.3).
#define MQ_CONNECT_CLEAN_SESSION 0x02 // Clean Session, bit 1 (sec 3.1.2.4)
#define MQ_CONNECT_WILL_FLAG 0x04     // Will Flag, bit 2 (sec 3.1.2.5)
#define MQ_CONNECT_WILL_QOS_SHIFT 3   // Will QoS, bits 4-3 (sec 3.1.2.6)
#define MQ_CONNECT_WILL_RETAIN 0x20   // Will Retain, bit 5 (sec 3.1.2.7)
#define MQ_CONNECT_PASSWORD 0x40      // Password Flag, bit 6 (sec 3.1.2.9)
#define MQ_CONNECT_USER_NAME 0x80     // User Name Flag, bit 7 (sec 3.1.2.8)

#define MQ_CONNACK_SESSION_PRESENT 0x01 // Session Present, byte 1 bit 0 (sec 3.2.2.2)

#define MQ_ACK_REMAINING_LENGTH 2 // PUBACK / PUBREC / PUBREL / PUBCOMP carry only a Packet Identifier.
#define MQ_ACK_PACKET_LEN 4       // Thus they are four octets in all (sec 3.4 - sec 3.7).
#define MQ_EMPTY_PACKET_LEN 2     // PINGREQ and DISCONNECT have no variable header (sec 3.12, sec 3.14)

#define MQ_FIELD_PREFIX 2                        // the length in front of each field (sec 1.5.3)
#define MQ_FIELD_MAX 0xFFFFu                     // the largest length that those two octets hold
#define MQ_HEADER_MAX (1 + MQ_REMLEN_OCTETS_MAX) // byte 1, and the longest `Remaining Length`

static const mmgr_field MQ_LOG_CONNACK[] = {
    {MMGR_FK_LIT, 0, EMBED_SIZEOF("[mqtt] CONNACK return code=") - 1, "[mqtt] CONNACK return code="},
    MMGR_I64,
    MMGR_END};

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

// The variable header and the payload of a packet, as a build writes them.
typedef struct
{
    embed_u8 *octets;  ///< where they go
    embed_word cap;    ///< the room there
    embed_word length; ///< the octets in it now
    embed_bool fits;   ///< false after a field that the room or the protocol does not take
} MqBody;

#if PROTOCORE_HAS_NET_STACK

// The send queue always has room for the acknowledgement of the next packet, and for a DISCONNECT behind it.
#define MQ_QUEUE_DISCONNECT MQ_EMPTY_PACKET_LEN
#define MQ_QUEUE_ACK (MQ_ACK_PACKET_LEN + MQ_QUEUE_DISCONNECT)
EMBED_STATIC_ASSERT(PROTOCORE_MQTT_BUF_SIZE > MQ_QUEUE_ACK + MQ_HEADER_MAX, "PROTOCORE_MQTT_BUF_SIZE holds no packet");
EMBED_STATIC_ASSERT(PROTOCORE_MQTT_BUF_SIZE <= 0xFFFFu, "one send of the TCP client takes 65535 octets at most");

/** @brief Where an outbound QoS 1 or QoS 2 exchange has got to (MQTT 3.1.1 sec 4.3.2, sec 4.3.3). */
EMBED_ENUM_BYTE(MqttInflightState,
                MQTT_INFLIGHT_ACK = 0, ///< the PUBACK (QoS 1) or the PUBREC (QoS 2) has not come
                MQTT_INFLIGHT_COMP,    ///< PUBREC seen; the PUBCOMP has not come (QoS 2)
);

// One outbound QoS 1 or QoS 2 exchange. The entries have the order of the publishes. Their packets are in the store in
// the same order, one behind the other.
typedef struct
{
    embed_u16 packet_id; ///< the Packet Identifier the exchange runs under (sec 2.3.1)
    MqttInflightState state;
    embed_u8 qos;      ///< 1 or 2
    embed_bool due;    ///< the next step sends it, whatever its time
    embed_bool sent;   ///< it went out before. Thus the next PUBLISH has DUP (MQTT-3.3.1-1)
    embed_u32 sent_ms; ///< when it went to the send queue
    embed_word len;    ///< the octets of its PUBLISH in the store. Zero after the PUBREC
} MqttInflight;

/** @brief The state of the Network Connection. */
EMBED_ENUM_BYTE(MqttLinkState,
                MQTT_LINK_IDLE = 0, ///< there is no connection
                MQTT_LINK_DIAL,     ///< the name of the Server resolves; each step asks the dial again
                MQTT_LINK_TCP,      ///< the transport connection starts
                MQTT_LINK_CONNACK,  ///< CONNECT is on the wire, its CONNACK has not arrived (sec 3.2)
                MQTT_LINK_UP,       ///< the Server accepted the CONNECT (sec 3.2.2.3)
                MQTT_LINK_CLOSING,  ///< the queue goes out, with a DISCONNECT at its end (sec 3.14)
);

/**
 * @brief The Client's compile-time storage: the one Network Connection and everything it holds.
 *
 * All of it is static. Thus a session costs no heap. The three areas of octets are one borrow from the persistent end
 * of the secure pool, split at stated offsets. They live as long as the program, because a message of a kept session
 * goes out again on the next connection (sec 4.4).
 */
struct MqttStorage
{
    int cid;            ///< the outbound transport connection, or < 0 when there is none
    embed_bool closed;  ///< the peer closed or errored, as the pump saw it
    MqttLinkState link; ///< the state of the Network Connection
    embed_u32 serial;   ///< counts the connections. Thus a call sees that a callback changed the connection
    embed_u32 timer;    ///< when the connect or the close started
    const char *host;   ///< the name of the Server that the dial resolves
    embed_u16 port;     ///< the port of the Server
    embed_bool secure;  ///< the connection runs over TLS

    embed_u8 *rx;         ///< the receive area
    embed_word rx_len;    ///< octets currently in rx
    embed_u8 *tx;         ///< the send queue
    embed_word tx_len;    ///< octets in the queue
    embed_word tx_off;    ///< octets of them that are on the wire
    embed_u8 *store;      ///< the PUBLISH of each in-flight entry
    embed_word store_len; ///< octets in the store

    embed_u16 keep_alive;     ///< the Keep Alive the CONNECT stated (sec 3.1.2.10)
    embed_u32 last_tx_ms;     ///< when the last octets went out
    embed_bool ping_pending;  ///< a PINGREQ has no PINGRESP yet (sec 3.12, sec 3.13)
    embed_u32 ping_sent_ms;   ///< when that PINGREQ went to the queue
    embed_u16 next_packet_id; ///< the next Packet Identifier to hand out (sec 2.3.1)

    MqttMessageCb on_message;                             ///< where an inbound Application Message goes
    char topic[PROTOCORE_MQTT_MAX_TOPIC];                 ///< the Topic Name a parse copies out of an inbound PUBLISH
    embed_word inflight_count;                            ///< the entries of inflight in use
    MqttInflight inflight[PROTOCORE_MQTT_MAX_INFLIGHT];   ///< the outbound QoS 1 and QoS 2 window
    embed_u16 rx_packet_id[PROTOCORE_MQTT_RX_QOS2_SLOTS]; ///< inbound QoS 2 ids, kept from PUBREC to PUBCOMP
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MQTT_OFF_CTX 0u
EMBED_STATIC_ASSERT(MQTT_OFF_CTX + EMBED_SIZEOF(struct MqttStorage) <= PROTOCORE_MQTT_BORROW,
                    "PROTOCORE_MQTT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define MQTT_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct MqttStorage *)(const void *)((w) + MQTT_OFF_CTX),                              \
        default: (struct MqttStorage *)(void *)((w) + MQTT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_MQTT_BORROW persistent bytes
} MqttOwnCtx;
static MqttOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mqtt_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MQTT_BORROW));
LocusCarcerum(mqtt_span_site, MMGR_MAXIMUM_SECURITY(mqtt_span_cells));

// The cellblock of the three areas of octets, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mqtt_text_cells, PROTOCORE_CELLBLOCK_BYTES(3u * PROTOCORE_MQTT_BUF_SIZE));
LocusCarcerum(mqtt_text_site, MMGR_MAXIMUM_SECURITY(mqtt_text_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_mqtt_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_secure_persist_from(&mqtt_span_site.mqtt_span_cells, PROTOCORE_MQTT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        MQTT_CTX(s_own.borrow)->cid = -1;
        MQTT_CTX(s_own.borrow)->next_packet_id = 1;
        // The three areas are one borrow, because each borrow has a block header. Its cellblock has their size.
        embed_u8 *const areas =
            (embed_u8 *)protocore_secure_persist_from(&mqtt_text_site.mqtt_text_cells, 3u * PROTOCORE_MQTT_BUF_SIZE);
        MQTT_CTX(s_own.borrow)->rx = areas;
        MQTT_CTX(s_own.borrow)->tx = areas + PROTOCORE_MQTT_BUF_SIZE;
        MQTT_CTX(s_own.borrow)->store = areas + 2u * PROTOCORE_MQTT_BUF_SIZE;
    }
    return s_own.borrow;
}
#endif // PROTOCORE_HAS_NET_STACK

// ---------------------------------------------------------------------------
// Codec: the octet moves of every build and parse (pure, host-testable)
// ---------------------------------------------------------------------------

// Read a two-octet big-endian integer (sec 1.5.2).
static inline embed_u16 get_u16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

// Start a body in the scratch of the caller. The `Remaining Length` bounds it too (sec 2.2.3).
static MqBody body_begin(void)
{
    const embed_word cap = MqttV.buf.body_cap < PROTOCORE_MQTT_REMAINING_LENGTH_MAX
                               ? MqttV.buf.body_cap
                               : PROTOCORE_MQTT_REMAINING_LENGTH_MAX;
    return (MqBody){.octets = MqttV.buf.body, .cap = cap, .length = 0u, .fits = EMBED_TRUE};
}

// Append @p length octets. An append that does not fit writes none, and the body then takes no other one.
static void body_put(MqBody *body, const void *octets, embed_word length)
{
    if (!body->fits || length > body->cap - body->length || (octets == EMBED_NULL && length != 0u))
    {
        body->fits = EMBED_FALSE;
        return;
    }
    if (length != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body->octets + body->length, .src = octets, .bytes = length);
    }
    body->length += length;
}

static void body_u8(MqBody *body, embed_u8 value)
{
    body_put(body, &value, 1u);
}

// Append a two-octet integer, the high octet first (sec 1.5.2).
static void body_u16(MqBody *body, embed_u16 value)
{
    body_u8(body, (embed_u8)(value >> 8)); // Explicit casts keep one octet of the value each
    body_u8(body, (embed_u8)value);
}

// Append a field: its two-octet length, then its octets (sec 1.5.3).
static void body_field(MqBody *body, const void *octets, embed_word length)
{
    if (length > MQ_FIELD_MAX)
    {
        body->fits = EMBED_FALSE;
        return;
    }
    body_u16(body, (embed_u16)length); // Explicit cast narrows a length that the test above bounds
    body_put(body, octets, length);
}

// The length of @p text. A text that is longer than a field gives one more than a field holds.
static embed_word text_length(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MQ_FIELD_MAX + 1u);
}

// Append a UTF-8 encoded string. MQTT-1.5.3-1: a text that is not UTF-8 has no place in a packet.
static void body_text(MqBody *body, const char *text)
{
    const embed_word length = text_length(text);
    // Explicit cast reads the characters as octets with no sign
    Utf8V.args.s = (const embed_u8 *)text;
    Utf8V.args.n = length;
    Utf8.valid(EMBED_NULL); // the call reads no borrow
    if (!Utf8V.ok)
    {
        body->fits = EMBED_FALSE;
        return;
    }
    body_field(body, text, length);
}

// Append the Packet Identifier. MQTT-2.3.1-1: it is never 0.
static void body_packet_id(MqBody *body)
{
    if (MqttV.packet.packet_id == 0u)
    {
        body->fits = EMBED_FALSE;
        return;
    }
    body_u16(body, MqttV.packet.packet_id);
}

// True for a Topic Name: one character or more (MQTT-4.7.3-1), and no wildcard (MQTT-3.3.2-2).
static embed_bool is_topic_name(const char *text, embed_word length)
{
    return (embed_bool)(length != 0u && EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = text, .cap = length,
                                                   .other = "+#") == length);
}

// True for a Topic Filter. Sec 4.7.1: a "+" has a whole level, and a "#" has the whole last one. A filter has one
// character or more (MQTT-4.7.3-1).
static embed_bool is_topic_filter(const char *text)
{
    const embed_word length = text_length(text);
    embed_word at = 0u;
    while (at < length)
    {
        at += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = text + at, .cap = length - at, .other = "+#");
        if (at == length)
        {
            break;
        }
        // The terminator ends the text. Thus the octet behind the wildcard is there to read.
        const embed_bool ends = (embed_bool)(text[at + 1u] == '\0' || (text[at] == '+' && text[at + 1u] == '/'));
        if (!ends || (at != 0u && text[at - 1u] != '/'))
        {
            return EMBED_FALSE;
        }
        at++;
    }
    return (embed_bool)(length != 0u);
}

// The octets of the `Remaining Length` field that states @p length: seven bits in each of them (sec 2.2.3).
static embed_word remlen_octets(embed_u32 length)
{
    embed_word octets = 1u;
    embed_u32 left = length >> MQ_REMLEN_BITS;
    while (left != 0u)
    {
        octets++;
        left >>= MQ_REMLEN_BITS;
    }
    return octets;
}

// Write the `Remaining Length` field of @p length to @p out, in @p octets octets. Each octet has seven data bits and a
// continuation bit, the least significant octet first (sec 2.2.3).
static void put_remlen(embed_u8 *out, embed_u32 length, embed_word octets)
{
    for (embed_word index = 0u; index < octets; index++)
    {
        // Explicit cast keeps the seven bits that the mask leaves
        const embed_u8 bits = (embed_u8)((length >> (MQ_REMLEN_BITS * index)) & MQ_REMLEN_DATA);
        out[index] = index + 1u < octets ? (embed_u8)(bits | MQ_REMLEN_MORE) : bits;
    }
}

// Decode a `Remaining Length` field. Report the value, and the octets that it took. False when the field is not all
// present. Also false, with MqttV.malformed, when its fourth octet has the continuation bit (sec 2.2.3).
static embed_bool decode_remlen(const embed_u8 *buf, embed_word avail, embed_u32 *value, embed_word *used)
{
    embed_u32 v = 0;
    for (embed_word i = 0; i < MQ_REMLEN_OCTETS_MAX && i < avail; i++)
    {
        const embed_u8 b = buf[i];
        // Explicit cast widens the seven data bits to the value
        v |= (embed_u32)(b & MQ_REMLEN_DATA) << (MQ_REMLEN_BITS * i);
        if ((b & MQ_REMLEN_MORE) == 0)
        {
            *value = v;
            *used = i + 1;
            return EMBED_TRUE;
        }
    }
    MqttV.malformed = (embed_bool)(avail >= MQ_REMLEN_OCTETS_MAX);
    return EMBED_FALSE;
}

// Give the whole Control Packet in MqttV.buf.out: byte 1, the `Remaining Length` and @p body (sec 2.2). MqttV.n is 0
// when a part does not fit.
static void compose(embed_u8 byte1, const MqBody *body)
{
    const embed_u32 length = (embed_u32)body->length; // Explicit cast narrows a length that body_begin() bounds
    const embed_word field_len = remlen_octets(length);
    const embed_word total = 1u + field_len + body->length;
    if (!body->fits || total > MqttV.buf.cap)
    {
        return;
    }
    // The body can be in the output area, behind the room of the longest fixed header. Thus it moves down first.
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = MqttV.buf.out + 1u + field_len, .src = body->octets,
               .bytes = body->length);
    MqttV.buf.out[0] = byte1;
    put_remlen(MqttV.buf.out + 1u, length, field_len);
    MqttV.n = total;
    MqttV.ok = EMBED_TRUE;
}

// Clear the result of a build. False when the caller gave no output area or no scratch.
static embed_bool build_begin(void)
{
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    return (embed_bool)(MqttV.buf.out != EMBED_NULL && MqttV.buf.body != EMBED_NULL);
}

// ---------------------------------------------------------------------------
// Codec: the calls (MQTT 3.1.1 sec 3)
// ---------------------------------------------------------------------------

void protocore_mqtt_encode_remaining_length(const embed_u8 *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    const embed_u32 length = MqttV.packet.remaining_length;
    const embed_word octets = remlen_octets(length);
    if (!MqttV.buf.out || length > PROTOCORE_MQTT_REMAINING_LENGTH_MAX || octets > MqttV.buf.cap)
    {
        return;
    }
    put_remlen(MqttV.buf.out, length, octets);
    MqttV.n = octets;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_decode_remaining_length(const embed_u8 *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    MqttV.malformed = EMBED_FALSE;
    embed_u32 value = 0;
    embed_word used = 0;
    if (!MqttV.buf.in || !decode_remlen(MqttV.buf.in, MqttV.buf.avail, &value, &used))
    {
        return;
    }
    MqttV.packet.remaining_length = value;
    MqttV.n = used;
    MqttV.ok = EMBED_TRUE;
}

// The Connect Flags of the session and of the Will (sec 3.1.2.3).
static embed_u8 connect_flags(void)
{
    embed_u8 flags = 0;
    flags |= MqttV.session.clean_session ? MQ_CONNECT_CLEAN_SESSION : 0u;
    flags |= MqttV.session.user_name != EMBED_NULL ? MQ_CONNECT_USER_NAME : 0u;
    flags |= MqttV.session.password != EMBED_NULL ? MQ_CONNECT_PASSWORD : 0u;
    if (MqttV.will.topic != EMBED_NULL)
    {
        // Explicit cast keeps two bits, which the caller of this function bounds
        flags |= MQ_CONNECT_WILL_FLAG | (embed_u8)(MqttV.will.qos << MQ_CONNECT_WILL_QOS_SHIFT);
        flags |= MqttV.will.retain ? MQ_CONNECT_WILL_RETAIN : 0u;
    }
    return flags;
}

// CONNECT: Protocol Name, Protocol Level, Connect Flags, and Keep Alive. Then the payload has Client Identifier, Will
// Topic, Will Message, User Name and Password, in that order (sec 3.1).
void protocore_mqtt_build_connect(const embed_u8 *work)
{
    (void)work;
    if (!build_begin() || !MqttV.session.client_id)
    {
        return;
    }
    // MQTT-3.1.3-7: a Client with no Client Identifier asks for a clean session. MQTT-3.1.2-22: a password needs a user
    // name.
    if ((MqttV.session.client_id[0] == '\0' && !MqttV.session.clean_session) ||
        (MqttV.session.password != EMBED_NULL && MqttV.session.user_name == EMBED_NULL))
    {
        return;
    }
    if (MqttV.will.topic != EMBED_NULL && // MQTT-3.1.2-14: the Will QoS is never 3
        (MqttV.will.qos > MQ_QOS_MAX || !is_topic_name(MqttV.will.topic, text_length(MqttV.will.topic))))
    {
        return;
    }

    MqBody body = body_begin();
    body_text(&body, "MQTT");
    body_u8(&body, PROTOCORE_MQTT_PROTOCOL_LEVEL);
    body_u8(&body, connect_flags());
    body_u16(&body, MqttV.session.keep_alive);
    body_text(&body, MqttV.session.client_id);
    if (MqttV.will.topic != EMBED_NULL)
    {
        body_text(&body, MqttV.will.topic);
        body_field(&body, MqttV.will.message, MqttV.will.message_len);
    }
    if (MqttV.session.user_name != EMBED_NULL)
    {
        body_text(&body, MqttV.session.user_name);
    }
    if (MqttV.session.password != EMBED_NULL)
    {
        // Sec 3.1.3.5: the password is binary data, and not a text
        body_field(&body, MqttV.session.password, text_length(MqttV.session.password));
    }
    compose((embed_u8)((embed_u8)MQTT_CONNECT << MQ_TYPE_SHIFT),
            &body); // Explicit casts keep the four bits of the type
}

// PUBLISH: Topic Name, the Packet Identifier when QoS is above 0, then the Payload (sec 3.3).
void protocore_mqtt_build_publish(const embed_u8 *work)
{
    (void)work;
    const char *const topic = MqttV.message.topic_name;
    const embed_u8 qos = MqttV.message.qos;
    if (!build_begin() || !topic || qos > MQ_QOS_MAX || !is_topic_name(topic, text_length(topic)))
    {
        return;
    }
    // MQTT-3.3.1-2: a QoS 0 message never has DUP
    embed_u8 flags = (embed_u8)(qos << MQ_PUB_QOS_SHIFT); // Explicit cast keeps the level, which the test above bounds
    flags |= MqttV.message.retain ? MQ_PUB_RETAIN : 0u;
    flags |= (MqttV.message.dup && qos != 0u) ? MQ_PUB_DUP : 0u;

    MqBody body = body_begin();
    body_text(&body, topic);
    if (qos != 0u)
    {
        body_packet_id(&body);
    }
    body_put(&body, MqttV.message.payload, MqttV.message.payload_len);
    compose((embed_u8)(((embed_u8)MQTT_PUBLISH << MQ_TYPE_SHIFT) | flags), &body);
}

// Build the packet @p type with the Packet Identifier and the Topic Filter. A SUBSCRIBE also has the Requested QoS (sec
// 3.8, sec 3.10).
static void build_filter(MqttType type)
{
    const char *const filter = MqttV.filter.topic_filter;
    if (!build_begin() || !filter || !is_topic_filter(filter))
    {
        return;
    }
    MqBody body = body_begin();
    body_packet_id(&body);
    body_text(&body, filter);
    if (type == MQTT_SUBSCRIBE)
    {
        body_u8(&body, MqttV.filter.qos);
    }
    // Explicit casts keep the four bits of the type
    compose((embed_u8)(((embed_u8)type << MQ_TYPE_SHIFT) | MQ_FLAGS_RESERVED_0010), &body);
}

void protocore_mqtt_build_subscribe(const embed_u8 *work)
{
    (void)work;
    if (MqttV.filter.qos > MQ_QOS_MAX) // MQTT-3.8.3-4
    {
        MqttV.n = 0;
        MqttV.ok = EMBED_FALSE;
        return;
    }
    build_filter(MQTT_SUBSCRIBE);
}

void protocore_mqtt_build_unsubscribe(const embed_u8 *work)
{
    (void)work;
    build_filter(MQTT_UNSUBSCRIBE);
}

// PUBACK, PUBREC, PUBREL or PUBCOMP: only a Packet Identifier (sec 3.4 - sec 3.7).
void protocore_mqtt_build_ack(const embed_u8 *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.out || MqttV.buf.cap < MQ_ACK_PACKET_LEN)
    {
        return;
    }
    const embed_u8 flags = (MqttV.packet.type == MQTT_PUBREL) ? MQ_FLAGS_RESERVED_0010 : 0;
    MqttV.buf.out[0] = (embed_u8)(((embed_u8)MqttV.packet.type << MQ_TYPE_SHIFT) | flags);
    MqttV.buf.out[1] = MQ_ACK_REMAINING_LENGTH;
    MqttV.buf.out[2] = (embed_u8)(MqttV.packet.packet_id >> 8); // Explicit casts keep one octet of the identifier each
    MqttV.buf.out[3] = (embed_u8)MqttV.packet.packet_id;
    MqttV.n = MQ_ACK_PACKET_LEN;
    MqttV.ok = EMBED_TRUE;
}

// A packet with byte 1 and a `Remaining Length` of 0.
static void build_empty(MqttType type)
{
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.out || MqttV.buf.cap < MQ_EMPTY_PACKET_LEN)
    {
        return;
    }
    MqttV.buf.out[0] = (embed_u8)((embed_u8)type << MQ_TYPE_SHIFT); // Explicit casts keep the four bits of the type
    MqttV.buf.out[1] = 0x00;
    MqttV.n = MQ_EMPTY_PACKET_LEN;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_build_pingreq(const embed_u8 *work)
{
    (void)work;
    build_empty(MQTT_PINGREQ); // sec 3.12
}

void protocore_mqtt_build_disconnect(const embed_u8 *work)
{
    (void)work;
    build_empty(MQTT_DISCONNECT); // sec 3.14
}

// True when byte 1 has a type of Table 2.1 and the flags that Table 2.2 gives to it. MQTT-2.2.2-2: other flags end the
// connection.
static embed_bool byte1_ok(embed_u8 type, embed_u8 flags)
{
    if (type == (embed_u8)MQTT_PUBLISH)
    {
        return (embed_bool)(((flags >> MQ_PUB_QOS_SHIFT) & MQ_PUB_QOS_MASK) <= MQ_QOS_MAX); // MQTT-3.3.1-4
    }
    const embed_bool reserved = (embed_bool)(type == (embed_u8)MQTT_PUBREL || type == (embed_u8)MQTT_SUBSCRIBE ||
                                             type == (embed_u8)MQTT_UNSUBSCRIBE);
    return (embed_bool)(type != 0u && type <= MQ_TYPE_LAST && flags == (reserved ? MQ_FLAGS_RESERVED_0010 : 0u));
}

// The fixed header: the type and flags of byte 1, then the `Remaining Length` field after it (sec 2.2).
void protocore_mqtt_parse_fixed_header(const embed_u8 *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    MqttV.malformed = EMBED_FALSE;
    if (!MqttV.buf.in || MqttV.buf.avail < MQ_EMPTY_PACKET_LEN)
    {
        return;
    }
    const embed_u8 type = MqttV.buf.in[0] >> MQ_TYPE_SHIFT;
    const embed_u8 flags = MqttV.buf.in[0] & MQ_FLAGS_MASK;
    if (!byte1_ok(type, flags))
    {
        MqttV.malformed = EMBED_TRUE;
        return;
    }
    embed_u32 rl = 0;
    embed_word used = 0;
    if (!decode_remlen(MqttV.buf.in + 1, MqttV.buf.avail - 1, &rl, &used))
    {
        return;
    }
    MqttV.packet.type = (MqttType)type; // Explicit cast gives the value its name, and byte1_ok() bounds it
    MqttV.packet.flags = flags;
    MqttV.packet.remaining_length = rl;
    MqttV.n = 1 + used;
    MqttV.ok = EMBED_TRUE;
}

// Copy the Topic Name of @p length octets at @p text to the caller. False when it does not fit with its NUL, or when it
// is no Topic Name. MQTT-1.5.3-1 and MQTT-1.5.3-2: it is UTF-8, and it has no U+0000.
static embed_bool take_topic(const embed_u8 *text, embed_word length)
{
    char *const out = MqttV.message.topic_out;
    Utf8V.args.s = text;
    Utf8V.args.n = length;
    Utf8.valid(EMBED_NULL); // the call reads no borrow
    if (length + 1u > MqttV.message.topic_cap || !Utf8V.ok || protocore_octet_find(text, length, 0x00) != EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = text, .bytes = length);
    out[length] = '\0';
    MqttV.message.topic_len = length;
    return is_topic_name(out, length);
}

// A PUBLISH variable header and payload. That is the Topic Name, and the Packet Identifier when QoS is above 0. Then
// the Payload fills the rest of the `Remaining Length` field (sec 3.3).
void protocore_mqtt_parse_publish(const embed_u8 *work)
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
    MqttV.packet.packet_id = 0;
    const embed_u8 *const buf = MqttV.buf.in;
    const embed_word rl = MqttV.packet.remaining_length;
    const embed_u8 qos = (embed_u8)((MqttV.packet.flags >> MQ_PUB_QOS_SHIFT) & MQ_PUB_QOS_MASK);
    if (!buf || rl < MQ_FIELD_PREFIX || rl > MqttV.buf.avail || !MqttV.message.topic_out || qos > MQ_QOS_MAX)
    {
        return;
    }
    const embed_word topic_len = get_u16(buf);
    const embed_word id_len = qos != 0u ? MQ_FIELD_PREFIX : 0u;
    const embed_word payload_at = MQ_FIELD_PREFIX + topic_len + id_len;
    if (payload_at > rl || !take_topic(buf + MQ_FIELD_PREFIX, topic_len))
    {
        return;
    }
    if (qos != 0u)
    {
        MqttV.packet.packet_id = get_u16(buf + MQ_FIELD_PREFIX + topic_len);
        if (MqttV.packet.packet_id == 0u) // MQTT-2.3.1-1
        {
            return;
        }
    }
    MqttV.message.qos = qos;
    MqttV.message.retain = (MqttV.packet.flags & MQ_PUB_RETAIN) != 0;
    MqttV.message.dup = (MqttV.packet.flags & MQ_PUB_DUP) != 0;
    MqttV.message.payload = buf + payload_at;
    MqttV.message.payload_len = rl - payload_at;
    MqttV.ok = EMBED_TRUE;
}

// True when the whole body is there, with @p least octets or more.
static embed_bool body_here(embed_word least)
{
    return (embed_bool)(MqttV.buf.in != EMBED_NULL && MqttV.packet.remaining_length >= least &&
                        MqttV.packet.remaining_length <= MqttV.buf.avail);
}

// The Packet Identifier a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK body carries (sec 2.3.1).
void protocore_mqtt_parse_ack(const embed_u8 *work)
{
    (void)work;
    const embed_bool whole =
        (embed_bool)(body_here(MQ_ACK_REMAINING_LENGTH) && MqttV.packet.remaining_length == MQ_ACK_REMAINING_LENGTH);
    MqttV.packet.packet_id = whole ? get_u16(MqttV.buf.in) : 0u;
    MqttV.ok = (embed_bool)(MqttV.packet.packet_id != 0u);
}

// A CONNACK body: the Connect Acknowledge Flags then the Connect Return code (sec 3.2.2).
void protocore_mqtt_parse_connack(const embed_u8 *work)
{
    (void)work;
    MqttV.i32 = -1;
    MqttV.session_present = EMBED_FALSE;
    MqttV.ok = EMBED_FALSE;
    // Sec 3.2.2.1: the other seven bits of the flags are 0
    if (!body_here(MQ_ACK_REMAINING_LENGTH) || MqttV.packet.remaining_length != MQ_ACK_REMAINING_LENGTH ||
        MqttV.buf.in[0] > MQ_CONNACK_SESSION_PRESENT)
    {
        return;
    }
    MqttV.session_present = (embed_bool)(MqttV.buf.in[0] == MQ_CONNACK_SESSION_PRESENT);
    MqttV.i32 = MqttV.buf.in[1];
    MqttV.ok = EMBED_TRUE;
}

// A SUBACK body: the Packet Identifier then the payload's return-code list (sec 3.9.2, sec 3.9.3).
void protocore_mqtt_parse_suback(const embed_u8 *work)
{
    (void)work;
    MqttV.u8 = PROTOCORE_MQTT_SUBACK_FAILURE;
    MqttV.packet.packet_id = body_here(MQ_ACK_REMAINING_LENGTH + 1u) ? get_u16(MqttV.buf.in) : 0u;
    MqttV.ok = EMBED_FALSE;
    if (MqttV.packet.packet_id == 0u)
    {
        return;
    }
    const embed_u8 code = MqttV.buf.in[MQ_ACK_REMAINING_LENGTH];
    if (code <= MQ_QOS_MAX || code == PROTOCORE_MQTT_SUBACK_FAILURE) // MQTT-3.9.3-2
    {
        MqttV.u8 = code;
        MqttV.ok = EMBED_TRUE;
    }
}

// ---------------------------------------------------------------------------
// Transport: one Network Connection to one Server (MQTT 3.1.1 sec 4.2)
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK

// --- the send queue ---------------------------------------------------------

// Take the octets that are on the wire out of the queue. Gives the room behind the others.
static embed_word queue_room(struct MqttStorage *ctx)
{
    if (ctx->tx_off != 0u)
    {
        ctx->tx_len -= ctx->tx_off;
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = ctx->tx, .src = ctx->tx + ctx->tx_off, .bytes = ctx->tx_len);
        ctx->tx_off = 0u;
    }
    return PROTOCORE_MQTT_BUF_SIZE - ctx->tx_len;
}

// Point the codec at @p area, which has @p room octets. The body goes behind the longest fixed header.
static void codec_bind(embed_u8 *area, embed_word room)
{
    MqttV.buf.out = area;
    MqttV.buf.cap = room;
    const embed_word header = room < MQ_HEADER_MAX ? room : MQ_HEADER_MAX;
    MqttV.buf.body = area + header;
    MqttV.buf.body_cap = room - header;
}

// Point the codec at the end of the queue. The build leaves @p keep octets free.
static void queue_bind(struct MqttStorage *ctx, embed_word keep)
{
    const embed_word room = queue_room(ctx);
    codec_bind(ctx->tx + ctx->tx_len, room > keep ? room - keep : 0u);
}

// Take the packet that the codec built at the end of the queue. False when it built none.
static embed_bool queue_take(struct MqttStorage *ctx)
{
    ctx->tx_len += MqttV.n;
    return (embed_bool)(MqttV.n != 0u);
}

// Queue an acknowledgement (sec 3.4 to sec 3.7). The build leaves @p keep octets free.
static embed_bool queue_ack(struct MqttStorage *ctx, MqttType type, embed_u16 packet_id, embed_word keep)
{
    queue_bind(ctx, keep);
    MqttV.packet.type = type;
    MqttV.packet.packet_id = packet_id;
    protocore_mqtt_build_ack(EMBED_NULL); // the codec reads no borrow
    return queue_take(ctx);
}

// Put as much of the queue on the wire as the TCP client takes now.
static void queue_drain(struct MqttStorage *ctx)
{
    const embed_word left = ctx->tx_len - ctx->tx_off;
    TcpClientV.cid = ctx->cid;
    TcpClient.sndbuf(protocore_tcp_client_span());
    const embed_word part = TcpClientV.n < left ? TcpClientV.n : left;
    if (part == 0u)
    {
        return;
    }
    TcpClientV.cid = ctx->cid;
    TcpClientV.io.data = ctx->tx + ctx->tx_off;
    TcpClientV.io.len = part;
    TcpClient.send(protocore_tcp_client_span());
    if (TcpClientV.ok)
    {
        ctx->tx_off += part;
        ctx->last_tx_ms = Clock.ms;
    }
}

// Close the Network Connection (sec 4.2). The in-flight messages stay for the next one (sec 4.4). The queue goes back
// to zero, because its CONNECT had the password.
static void link_close(struct MqttStorage *ctx)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->tx, .val = 0, .bytes = PROTOCORE_MQTT_BUF_SIZE);
    TcpClientV.cid = ctx->cid; // the TCP client takes an index below 0 as no connection
    TcpClient.close(protocore_tcp_client_span());
    ctx->cid = -1;
    ctx->closed = EMBED_FALSE;
    ctx->link = MQTT_LINK_IDLE;
    ctx->rx_len = 0u;
    ctx->tx_len = 0u;
    ctx->tx_off = 0u;
    ctx->serial++;
}

// --- the QoS 1 and QoS 2 messages of this end (sec 4.3.2, sec 4.3.3) --------

// The entry of the exchange @p packet_id with the level @p qos, or inflight_count.
static embed_word inflight_find(const struct MqttStorage *ctx, embed_u16 packet_id, embed_u8 qos)
{
    embed_word index = 0u;
    while (index < ctx->inflight_count &&
           (ctx->inflight[index].packet_id != packet_id || ctx->inflight[index].qos != qos))
    {
        index++;
    }
    return index;
}

// The place of the packet of entry @p index in the store.
static embed_word store_offset(const struct MqttStorage *ctx, embed_word index)
{
    embed_word offset = 0u;
    for (embed_word before = 0u; before < index; before++)
    {
        offset += ctx->inflight[before].len;
    }
    return offset;
}

// Take the packet of entry @p index out of the store.
static void store_cut(struct MqttStorage *ctx, embed_word index)
{
    const embed_word offset = store_offset(ctx, index);
    const embed_word length = ctx->inflight[index].len;
    ctx->store_len -= length;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = ctx->store + offset, .src = ctx->store + offset + length,
               .bytes = ctx->store_len - offset);
    ctx->inflight[index].len = 0u;
}

// End the exchange of entry @p index. The entries behind it keep their order (MQTT-4.6.0-1).
static void inflight_end(struct MqttStorage *ctx, embed_word index)
{
    store_cut(ctx, index);
    ctx->inflight_count--;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = &ctx->inflight[index], .src = &ctx->inflight[index + 1u],
               .bytes = (ctx->inflight_count - index) * EMBED_SIZEOF(ctx->inflight[0]));
}

// Queue the packet that entry @p index has to send. False when the queue has no room for it.
static embed_bool inflight_send(struct MqttStorage *ctx, embed_word index)
{
    const MqttInflight *const entry = &ctx->inflight[index];
    if (entry->state == MQTT_INFLIGHT_COMP)
    {
        // MQTT-4.3.3-1: after the PUBREC, the PUBREL goes out again, and never the PUBLISH
        return queue_ack(ctx, MQTT_PUBREL, entry->packet_id, MQ_QUEUE_ACK);
    }
    if (entry->len + MQ_QUEUE_ACK > queue_room(ctx))
    {
        return EMBED_FALSE;
    }
    embed_u8 *const packet = ctx->tx + ctx->tx_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet, .src = ctx->store + store_offset(ctx, index), .bytes = entry->len);
    if (entry->sent)
    {
        packet[0] |= MQ_PUB_DUP; // MQTT-3.3.1-1
    }
    ctx->tx_len += entry->len;
    return EMBED_TRUE;
}

// Queue each in-flight packet that is due, the oldest first (MQTT-4.6.0-1). One that the queue does not take stops the
// others, and the next step goes on with it.
static void inflight_step(struct MqttStorage *ctx)
{
    for (embed_word index = 0u; index < ctx->inflight_count; index++)
    {
        MqttInflight *const entry = &ctx->inflight[index];
        if (!entry->due && Clock.ms - entry->sent_ms < PROTOCORE_MQTT_RETRANSMIT_MS)
        {
            continue;
        }
        if (!inflight_send(ctx, index))
        {
            return;
        }
        entry->due = EMBED_FALSE;
        entry->sent = EMBED_TRUE;
        entry->sent_ms = Clock.ms;
    }
}

// The next Packet Identifier. It is never 0, and no exchange of this end uses it (MQTT-2.3.1-1, MQTT-2.3.1-2).
static embed_u16 take_next_id(struct MqttStorage *ctx)
{
    embed_u16 packet_id = 0u;
    do
    {
        packet_id = ctx->next_packet_id;
        ctx->next_packet_id = packet_id == 0xFFFFu ? 1u : (embed_u16)(packet_id + 1u); // Explicit cast keeps 16 bits
    } while (inflight_find(ctx, packet_id, 1u) != ctx->inflight_count ||
             inflight_find(ctx, packet_id, 2u) != ctx->inflight_count);
    return packet_id;
}

// --- the QoS 2 messages of the Server (sec 4.3.3) ---------------------------

// The entry with @p packet_id, or PROTOCORE_MQTT_RX_QOS2_SLOTS. A free entry has the identifier 0.
static embed_word rx_id_find(const struct MqttStorage *ctx, embed_u16 packet_id)
{
    embed_word index = 0u;
    while (index < PROTOCORE_MQTT_RX_QOS2_SLOTS && ctx->rx_packet_id[index] != packet_id)
    {
        index++;
    }
    return index;
}

// Acknowledge a PUBLISH, and give its message to the application once. The identifier of a QoS 2 message stays from the
// PUBREC to the PUBREL. Thus a second copy goes to nobody. False when the packet ends the connection.
static embed_bool publish_taken(struct MqttStorage *ctx)
{
    MqttV.message.topic_out = ctx->topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(ctx->topic);
    protocore_mqtt_parse_publish(EMBED_NULL); // the codec reads no borrow
    if (!MqttV.ok)
    {
        return EMBED_FALSE;
    }
    const embed_u16 packet_id = MqttV.packet.packet_id;
    const embed_u8 qos = MqttV.message.qos;
    embed_bool first = EMBED_TRUE;
    if (qos == 2u)
    {
        first = (embed_bool)(rx_id_find(ctx, packet_id) == PROTOCORE_MQTT_RX_QOS2_SLOTS);
        const embed_word vacant = rx_id_find(ctx, 0u);
        if (first && vacant == PROTOCORE_MQTT_RX_QOS2_SLOTS)
        {
            return EMBED_FALSE; // MQTT-4.8.0-2: a full buffer is an error that ends the connection
        }
        if (first)
        {
            ctx->rx_packet_id[vacant] = packet_id;
        }
    }
    if (qos != 0u)
    {
        (void)queue_ack(ctx, qos == 1u ? MQTT_PUBACK : MQTT_PUBREC, packet_id, MQ_QUEUE_DISCONNECT);
    }
    if (first && ctx->on_message != EMBED_NULL)
    {
        ctx->on_message(ctx->topic, MqttV.message.payload, MqttV.message.payload_len);
    }
    return EMBED_TRUE;
}

// --- the packets of the Server ----------------------------------------------

// The Server accepted the CONNECT. A Server with no session knows no QoS 2 exchange of its own (sec 3.2.2.2).
static void session_begin(struct MqttStorage *ctx)
{
    if (!MqttV.session_present)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->rx_packet_id, .val = 0, .bytes = EMBED_SIZEOF(ctx->rx_packet_id));
    }
    // The CONNECT had the password. Thus the free part of the queue goes back to zero.
    const embed_word room = queue_room(ctx);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->tx + ctx->tx_len, .val = 0, .bytes = room);
    ctx->link = MQTT_LINK_UP;
}

// Act on the whole packet of @p type, whose body is in MqttV.buf.in. False when it ends the connection (MQTT-4.8.0-1).
// The queue has room for one acknowledgement.
static embed_bool packet_taken(struct MqttStorage *ctx, MqttType type)
{
    // MQTT-3.2.0-1: the first packet of the Server is the CONNACK. Sec 3.2: there is one of them.
    if ((type == MQTT_CONNACK) != (ctx->link == MQTT_LINK_CONNACK))
    {
        return EMBED_FALSE;
    }
    embed_word index = 0u;
    switch (type)
    {
    case MQTT_CONNACK:
        protocore_mqtt_parse_connack(EMBED_NULL);
        PROTOCORE_LOGD(MQ_LOG_CONNACK, ((const mmgr_fval[]){MMGR_VI64(MqttV.i32)}), 1);
        if (MqttV.i32 != 0) // sec 3.2.2.3: the Server refused, or the packet is malformed
        {
            return EMBED_FALSE;
        }
        session_begin(ctx);
        return EMBED_TRUE;

    case MQTT_PUBLISH:
        return publish_taken(ctx);

    case MQTT_PUBACK: // our QoS 1 PUBLISH acknowledged (sec 4.3.2)
        protocore_mqtt_parse_ack(EMBED_NULL);
        index = inflight_find(ctx, MqttV.packet.packet_id, 1u);
        if (index != ctx->inflight_count)
        {
            inflight_end(ctx, index);
        }
        return MqttV.ok;

    case MQTT_PUBREC: // our QoS 2 PUBLISH received: the PUBREL follows, and the packet has no more use (sec 4.3.3)
        protocore_mqtt_parse_ack(EMBED_NULL);
        index = inflight_find(ctx, MqttV.packet.packet_id, 2u);
        if (index != ctx->inflight_count)
        {
            store_cut(ctx, index);
            ctx->inflight[index].state = MQTT_INFLIGHT_COMP;
            ctx->inflight[index].sent_ms = Clock.ms;
        }
        if (!MqttV.ok)
        {
            return EMBED_FALSE;
        }
        return queue_ack(ctx, MQTT_PUBREL, MqttV.packet.packet_id, MQ_QUEUE_DISCONNECT);

    case MQTT_PUBCOMP: // our QoS 2 PUBLISH complete (sec 4.3.3)
        protocore_mqtt_parse_ack(EMBED_NULL);
        index = inflight_find(ctx, MqttV.packet.packet_id, 2u);
        if (index != ctx->inflight_count && ctx->inflight[index].state == MQTT_INFLIGHT_COMP)
        {
            inflight_end(ctx, index);
        }
        return MqttV.ok;

    case MQTT_PUBREL: // the Server releases its QoS 2 message: answer PUBCOMP (sec 4.3.3)
        protocore_mqtt_parse_ack(EMBED_NULL);
        if (!MqttV.ok)
        {
            return EMBED_FALSE;
        }
        index = rx_id_find(ctx, MqttV.packet.packet_id);
        if (index != PROTOCORE_MQTT_RX_QOS2_SLOTS)
        {
            ctx->rx_packet_id[index] = 0u;
        }
        return queue_ack(ctx, MQTT_PUBCOMP, MqttV.packet.packet_id, MQ_QUEUE_DISCONNECT);

    case MQTT_PINGRESP: // sec 3.13
        ctx->ping_pending = EMBED_FALSE;
        return (embed_bool)(MqttV.packet.remaining_length == 0u);

    case MQTT_SUBACK:
        protocore_mqtt_parse_suback(EMBED_NULL);
        return MqttV.ok;

    case MQTT_UNSUBACK:
        protocore_mqtt_parse_ack(EMBED_NULL);
        return MqttV.ok;

    case MQTT_CONNECT:
    case MQTT_SUBSCRIBE:
    case MQTT_UNSUBSCRIBE:
    case MQTT_PINGREQ:
    case MQTT_DISCONNECT:
    default:
        return EMBED_FALSE; // Table 2.1: only a Client sends these
    }
}

// True when the peer closed the connection, or an error ended it.
static embed_bool link_gone(const struct MqttStorage *ctx)
{
    TcpClientV.cid = ctx->cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    return TcpClientV.ok;
}

// Append the octets of the transport to the receive area. A full area leaves them in the transport, and its window then
// stops the peer.
static void rx_fill(struct MqttStorage *ctx)
{
    TcpClientV.cid = ctx->cid;
    TcpClientV.io.buf = ctx->rx + ctx->rx_len;
    TcpClientV.io.cap = PROTOCORE_MQTT_BUF_SIZE - ctx->rx_len;
    TcpClient.read(protocore_tcp_client_span());
    const embed_word length = TcpClientV.n;
    ctx->rx_len += length;
    if (length == 0u && ctx->rx_len != PROTOCORE_MQTT_BUF_SIZE)
    {
        ctx->closed = link_gone(ctx);
    }
}

// Read from the transport, then act on each whole packet. A packet goes on only while the queue has room for its
// answer. The packet that is not all here stays at the start of the area.
static void rx_step(struct MqttStorage *ctx)
{
    rx_fill(ctx);
    const embed_u32 serial = ctx->serial;
    embed_word at = 0u;
    embed_bool goes_on = EMBED_TRUE;
    while (goes_on && queue_room(ctx) >= MQ_QUEUE_ACK)
    {
        const embed_word here = ctx->rx_len - at;
        MqttV.buf.in = ctx->rx + at;
        MqttV.buf.avail = here;
        protocore_mqtt_parse_fixed_header(EMBED_NULL);
        const embed_word total = MqttV.ok ? MqttV.n + MqttV.packet.remaining_length : 0u;
        if (MqttV.malformed || total > PROTOCORE_MQTT_BUF_SIZE)
        {
            link_close(ctx); // MQTT-4.8.0-1 and MQTT-4.8.0-2: a bad header, or a packet that the area does not hold
            return;
        }
        goes_on = (embed_bool)(MqttV.ok && total <= here);
        if (goes_on)
        {
            MqttV.buf.in += MqttV.n;
            const embed_bool taken = packet_taken(ctx, MqttV.packet.type);
            if (ctx->serial != serial)
            {
                return; // the application ended the connection. Thus the area has no octets of it.
            }
            if (!taken)
            {
                link_close(ctx);
                return;
            }
            at += total;
        }
    }
    ctx->rx_len -= at;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = ctx->rx, .src = ctx->rx + at, .bytes = ctx->rx_len);
}

// --- the steps of the connection --------------------------------------------

// The name of the Server resolves, then the transport connection opens. While the query is out, the dial reports busy,
// and the next step asks again.
static void dial_step(struct MqttStorage *ctx)
{
    DialV.dial.host = ctx->host;
    DialV.dial.port = ctx->port;
    DialV.dial.timeout_ms = PROTOCORE_MQTT_CONNECT_MS;
    DialV.dial.secure = ctx->secure;
    Dial.open(protocore_tcp_client_span());
    if (DialV.state == PROTOCORE_DNS_BUSY)
    {
        return;
    }
    ctx->cid = DialV.i32;
    if (ctx->cid < 0)
    {
        link_close(ctx); // the name did not resolve, or no connection entry is free
        return;
    }
    ctx->link = MQTT_LINK_TCP;
}

// The transport connection comes up, or it fails.
static void tcp_step(struct MqttStorage *ctx)
{
    TcpClientV.cid = ctx->cid;
    TcpClient.connected(protocore_tcp_client_span());
    if (TcpClientV.ok)
    {
        ctx->link = MQTT_LINK_CONNACK;
        queue_drain(ctx); // the CONNECT is in the queue
        return;
    }
    if (link_gone(ctx))
    {
        link_close(ctx);
    }
}

// Move the packets of both directions. The connection ends when the peer closed it.
static void traffic_step(struct MqttStorage *ctx)
{
    queue_drain(ctx);
    rx_step(ctx);
    if (ctx->closed)
    {
        link_close(ctx);
    }
}

// Keep Alive (sec 3.1.2.10): queue a PINGREQ after an interval with no send (sec 3.12). Close the Network Connection
// when no PINGRESP comes in the next interval (sec 3.13). A full queue that sends nothing for two intervals closes it
// too: the Server ends the session after one and a half.
static void keep_alive_step(struct MqttStorage *ctx)
{
    const embed_u32 interval_ms = (embed_u32)ctx->keep_alive * 1000u;
    if (interval_ms == 0u)
    {
        return;
    }
    const embed_u32 quiet_ms = Clock.ms - ctx->last_tx_ms;
    const embed_bool no_answer = (embed_bool)(ctx->ping_pending && Clock.ms - ctx->ping_sent_ms >= interval_ms);
    if (no_answer || quiet_ms >= 2u * interval_ms)
    {
        link_close(ctx);
        return;
    }
    if (!ctx->ping_pending && quiet_ms >= interval_ms)
    {
        queue_bind(ctx, MQ_QUEUE_DISCONNECT);
        protocore_mqtt_build_pingreq(EMBED_NULL); // the codec reads no borrow
        ctx->ping_pending = queue_take(ctx);
        ctx->ping_sent_ms = Clock.ms;
    }
}

// One step of a session that is up.
static void session_step(struct MqttStorage *ctx)
{
    traffic_step(ctx);
    if (ctx->link == MQTT_LINK_UP)
    {
        keep_alive_step(ctx);
    }
    if (ctx->link == MQTT_LINK_UP)
    {
        inflight_step(ctx);
        queue_drain(ctx);
    }
}

// The rest of the queue goes out, with the DISCONNECT at its end. Then the connection closes (MQTT-3.14.4-1).
static void closing_step(struct MqttStorage *ctx)
{
    queue_drain(ctx);
    if (ctx->tx_off == ctx->tx_len || link_gone(ctx))
    {
        link_close(ctx);
    }
}

// ---------------------------------------------------------------------------
// Transport: the calls
// ---------------------------------------------------------------------------

void protocore_mqtt_on_message(embed_u8 *work)
{
    MQTT_CTX(work)->on_message = MqttV.delivery.on_message;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_connect(embed_u8 *work)
{
    struct MqttStorage *const ctx = MQTT_CTX(work);
    MqttV.ok = EMBED_FALSE;
    // A build with no TLS client opens no `mqtts://` connection. It then makes no query for the name.
    if (!MqttV.server.host || (MqttV.server.use_tls && !PROTOCORE_ENABLE_TLS_CLIENT))
    {
        return;
    }
    link_close(ctx); // MQTT-3.1.0-2: one CONNECT for each connection
    Clock.millis(Clock.internal);

    // Sec 3.1.2.4: a clean session starts with no message. A kept one sends its messages again, in their order
    // (sec 4.4).
    if (MqttV.session.clean_session)
    {
        ctx->inflight_count = 0u;
        ctx->store_len = 0u;
    }
    for (embed_word index = 0u; index < ctx->inflight_count; index++)
    {
        ctx->inflight[index].due = EMBED_TRUE;
    }

    // Build the CONNECT now, while the session and will members of the caller are valid. It is in the queue until the
    // transport connection is up.
    queue_bind(ctx, MQ_QUEUE_ACK);
    protocore_mqtt_build_connect(work);
    if (!queue_take(ctx))
    {
        link_close(ctx); // a part of the packet can be in the queue
        return;
    }
    ctx->ping_pending = EMBED_FALSE;
    ctx->keep_alive = MqttV.session.keep_alive;
    ctx->host = MqttV.server.host;
    ctx->port = MqttV.server.port;
    ctx->secure = MqttV.server.use_tls;
    ctx->link = MQTT_LINK_DIAL;
    ctx->timer = Clock.ms;
    dial_step(ctx); // an address opens here, in the call
    MqttV.ok = (embed_bool)(ctx->link != MQTT_LINK_IDLE);
}

void protocore_mqtt_publish(embed_u8 *work)
{
    struct MqttStorage *const ctx = MQTT_CTX(work);
    MqttV.message.dup = EMBED_FALSE;
    if (ctx->link != MQTT_LINK_UP || (MqttV.message.qos != 0u && ctx->inflight_count == PROTOCORE_MQTT_MAX_INFLIGHT))
    {
        MqttV.ok = EMBED_FALSE;
        return;
    }
    if (MqttV.message.qos == 0u)
    {
        queue_bind(ctx, MQ_QUEUE_ACK);
        protocore_mqtt_build_publish(work);
        (void)queue_take(ctx);
        return;
    }
    // The packet goes to the store. The step below, or a later one, puts a copy into the queue.
    const embed_word room = PROTOCORE_MQTT_BUF_SIZE - ctx->store_len;
    const embed_word most = PROTOCORE_MQTT_BUF_SIZE - MQ_QUEUE_ACK; // an empty queue takes a packet of this size
    codec_bind(ctx->store + ctx->store_len, room < most ? room : most);
    MqttV.packet.packet_id = take_next_id(ctx);
    protocore_mqtt_build_publish(work);
    if (!MqttV.ok)
    {
        return;
    }
    ctx->inflight[ctx->inflight_count] = (MqttInflight){.packet_id = MqttV.packet.packet_id,
                                                        .state = MQTT_INFLIGHT_ACK,
                                                        .qos = MqttV.message.qos,
                                                        .due = EMBED_TRUE,
                                                        .len = MqttV.n};
    ctx->inflight_count++;
    ctx->store_len += MqttV.n;
    inflight_step(ctx);
    MqttV.ok = EMBED_TRUE;
}

// Queue the SUBSCRIBE or the UNSUBSCRIBE that @p build makes.
static void filter_queue(embed_u8 *work, void (*build)(const embed_u8 *work))
{
    struct MqttStorage *const ctx = MQTT_CTX(work);
    MqttV.ok = EMBED_FALSE;
    if (ctx->link != MQTT_LINK_UP)
    {
        return;
    }
    queue_bind(ctx, MQ_QUEUE_ACK);
    MqttV.packet.packet_id = take_next_id(ctx);
    build(work);
    (void)queue_take(ctx);
}

void protocore_mqtt_subscribe(embed_u8 *work)
{
    filter_queue(work, protocore_mqtt_build_subscribe);
}

void protocore_mqtt_unsubscribe(embed_u8 *work)
{
    filter_queue(work, protocore_mqtt_build_unsubscribe);
}

void protocore_mqtt_loop(embed_u8 *work)
{
    struct MqttStorage *const ctx = MQTT_CTX(work);
    Clock.millis(Clock.internal);
    const embed_bool timed = (embed_bool)(ctx->link != MQTT_LINK_IDLE && ctx->link != MQTT_LINK_UP);
    if (timed && Clock.ms - ctx->timer >= PROTOCORE_MQTT_CONNECT_MS)
    {
        link_close(ctx); // the connect or the close took too long
    }
    switch (ctx->link)
    {
    case MQTT_LINK_DIAL:
        dial_step(ctx);
        break;
    case MQTT_LINK_TCP:
        tcp_step(ctx);
        break;
    case MQTT_LINK_CONNACK:
        traffic_step(ctx);
        break;
    case MQTT_LINK_UP:
        session_step(ctx);
        break;
    case MQTT_LINK_CLOSING:
        closing_step(ctx);
        break;
    case MQTT_LINK_IDLE:
    default:
        break;
    }
    MqttV.ok = (embed_bool)(ctx->link == MQTT_LINK_UP);
}

void protocore_mqtt_connected(const embed_u8 *work)
{
    MqttV.ok = (embed_bool)(MQTT_CTX(work)->link == MQTT_LINK_UP);
}

void protocore_mqtt_disconnect(embed_u8 *work)
{
    struct MqttStorage *const ctx = MQTT_CTX(work);
    MqttV.ok = EMBED_TRUE;
    if (ctx->link == MQTT_LINK_CLOSING)
    {
        return;
    }
    if (ctx->link != MQTT_LINK_UP)
    {
        link_close(ctx); // no Server has a session to end
        return;
    }
    queue_bind(ctx, 0u); // each other build left room for this packet
    protocore_mqtt_build_disconnect(work);
    (void)queue_take(ctx);
    ctx->link = MQTT_LINK_CLOSING;
    ctx->timer = Clock.ms;
    ctx->serial++;
    closing_step(ctx);
    MqttV.ok = EMBED_TRUE;
}

#else // no network stack: the codec still builds, the transport refuses

void protocore_mqtt_on_message(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_connect(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_publish(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_subscribe(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_unsubscribe(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_loop(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_connected(const embed_u8 *work)
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_disconnect(embed_u8 *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}

#endif // PROTOCORE_HAS_NET_STACK

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
MqttVars MqttV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MQTT
