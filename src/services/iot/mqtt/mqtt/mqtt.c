// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mqtt.c
 * @brief The MQTT Client: the Control Packet codec (OASIS MQTT Version 3.1.1 sec 2, sec 3) and the
 *        one Network Connection it runs over (sec 4.2).
 *
 * The codec half holds nothing, and works in the buffers of the caller. The transport half owns one Network Connection.
 * That is the outbound TCP client under it, the receive reassembly, and the wire buffer. It is also the QoS 1 and QoS 2
 * window of messages that wait for an acknowledgment. All of it is static, with no heap. The connect refuses
 * `mqtts://`, because the library has no TLS engine for the client side.
 */

#include "services/iot/mqtt/mqtt/mqtt.h"
#include "shared/log/log.h" // PROTOCORE_LOGD: the debug lines

#if PROTOCORE_ENABLE_MQTT

#include "cellularum_laboro/cellularum_laboro.h" // The bounded field lengths (cellul.len).
#include "memoria_operor/memoria_operor.h"       // The spans of each packet build: memor.cpy / chr / move_down / set.
#include "shared/utf8/utf8.h"                    // Utf8.valid: a Topic Name is a UTF-8 encoded string (sec 1.5.3)

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // TcpClient: the outbound transport (L4)
#include "server/clock/clock.h"                          // protocore_millis: the link timer and Keep Alive
#include "server/core/worker/worker.h"                   // secure.persist_span: this module's storage
#include "spatium/spatium.h"                             // spat.ok: the borrow landed
#endif

#ifdef PROTOCORE_MQTT_DEBUG
#endif

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

#define MQ_REMLEN_BITS 7       // Data bits per `Remaining Length` octet (sec 2.2.3).
#define MQ_REMLEN_DATA 0x7F    // Those bits as a mask.
#define MQ_REMLEN_MORE 0x80    // The continuation bit of one `Remaining Length` octet.
#define MQ_REMLEN_OCTETS_MAX 4 // the field is at most four octets (sec 2.2.3)

#define MQ_TYPE_SHIFT 4    // the Control Packet type sits in byte 1 bits 7-4 (sec 2.2.1)
#define MQ_FLAGS_MASK 0x0F // the type-specific flags are byte 1 bits 3-0 (sec 2.2.2)

// The PUBLISH fixed-header flags (sec 3.3.1).
#define MQ_PUB_RETAIN 0x01   // RETAIN, bit 0 (sec 3.3.1.3)
#define MQ_PUB_QOS_SHIFT 1   // QoS level, bits 2-1 (sec 3.3.1.2)
#define MQ_PUB_QOS_MASK 0x03 // both QoS bits set is malformed (MQTT-3.3.1-4)
#define MQ_PUB_DUP 0x08      // DUP, bit 3 (sec 3.3.1.1)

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

#define MQ_FIELD_PREFIX 2 // every UTF-8 encoded string and binary field is length prefixed (sec 1.5.3)

static const mmgr_field MQ_LOG_CONNACK[] = {
    {MMGR_FK_LIT, 0, sizeof("[mqtt] CONNACK return code=") - 1, "[mqtt] CONNACK return code="}, MMGR_I64, MMGR_END};

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK

/** @brief Where an outbound QoS 1 or QoS 2 exchange has got to (MQTT 3.1.1 sec 4.3.2, sec 4.3.3). */
EMBED_ENUM_BYTE(MqttInflightState,
                MQTT_INFLIGHT_FREE = 0, ///< the entry has no exchange
                MQTT_INFLIGHT_ACK,      ///< sent; waits for PUBACK (QoS 1) or PUBREC (QoS 2)
                MQTT_INFLIGHT_COMP,     ///< PUBREC seen; waits for PUBCOMP (QoS 2)
);

// One outbound QoS 1 or QoS 2 exchange. The PUBLISH stays in tx, and a new delivery moves the worker back to its start.
// Thus this records the identity and the times of the exchange, and not the octets.
typedef struct
{
    uint16_t packet_id; ///< the Packet Identifier the exchange runs under (sec 2.3.1)
    MqttInflightState state;
    uint32_t sent_ms;
    size_t len; ///< the framed PUBLISH length, bounded by PROTOCORE_MQTT_BUF_SIZE
} MqttInflight;

/** @brief The stage of the Network Connection. A value other than IDLE means that a connect is in flight. */
EMBED_ENUM_BYTE(MqttLinkState,
                MQTT_LINK_IDLE = 0, ///< no connect in flight
                MQTT_LINK_DIAL,     ///< the name of the Server resolves; each step asks the dial again
                MQTT_LINK_TCP,      ///< the transport connection starts
                MQTT_LINK_TLS,      ///< the TLS handshake advances one flight per step
                MQTT_LINK_CONNACK,  ///< CONNECT is on the wire, its CONNACK has not arrived (sec 3.2)
);

/**
 * @brief The Client's compile-time storage: the one Network Connection and everything it holds.
 *
 * All of it is static. Thus a session costs no heap. The receive and wire buffers are one borrow from the persistent
 * end of the secure pool, split at a stated offset. A reclaim for each packet wipes them each time. Mark/release is a
 * bump discipline, and a release here reclaims the borrow of another module.
 */
struct MqttStorage
{
    int cid;           ///< the outbound transport connection, or < 0 when there is none
    embed_bool closed; ///< the peer closed or errored, as the pump saw it

    MqttLinkState link;      ///< the stage of the Network Connection
    uint32_t timer;          ///< when the connect started
    uint32_t link_budget_ms; ///< the arguments of the whole connect
    const char *host;        ///< the name of the Server that the dial resolves
    uint16_t port;           ///< the port of the Server

    uint8_t *rx;         ///< receive reassembly, and the scratch a build assembles a body in
    size_t rx_len;       ///< octets currently in rx
    uint8_t *tx;         ///< the wire buffer holding one framed Control Packet
    size_t tx_len;       ///< octets of the framed packet
    size_t tx_off;       ///< octets already put on the wire
    embed_bool tx_ready; ///< a framed packet waits for a worker

    embed_bool use_tls;    ///< the Network Connection runs over TLS
    embed_bool session_up; ///< the Server accepted the CONNECT (sec 3.2.2.3)
    int connack_code;      ///< the Connect Return code the CONNACK carried, -1 until it arrives

    uint16_t keep_alive;     ///< the Keep Alive the CONNECT stated (sec 3.1.2.10)
    uint32_t last_tx_ms;     ///< when the last Control Packet finished its send
    embed_bool ping_pending; ///< a PINGREQ waits for its PINGRESP (sec 3.12, sec 3.13)
    uint32_t ping_sent_ms;   ///< when that PINGREQ went out
    uint16_t next_packet_id; ///< the next Packet Identifier to hand out (sec 2.3.1)

    MqttMessageCb on_message;                            ///< where an inbound Application Message goes
    char topic[PROTOCORE_MQTT_MAX_TOPIC];                ///< the Topic Name a parse copies out of an inbound PUBLISH
    MqttInflight inflight[PROTOCORE_MQTT_MAX_INFLIGHT];  ///< the outbound QoS 1 and QoS 2 window
    uint16_t rx_packet_id[PROTOCORE_MQTT_RX_QOS2_SLOTS]; ///< inbound QoS 2 ids, kept from PUBREC to PUBCOMP
};

#endif // PROTOCORE_HAS_NET_STACK

#if PROTOCORE_HAS_NET_STACK
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MQTT_OFF_CTX 0u
static_assert(MQTT_OFF_CTX + sizeof(struct MqttStorage) <= PROTOCORE_MQTT_BORROW,
              "PROTOCORE_MQTT_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define MQTT_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct MqttStorage *)(const void *)((w) + MQTT_OFF_CTX),                               \
        default: (struct MqttStorage *)(void *)((w) + MQTT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_MQTT_BORROW persistent bytes
} MqttOwnCtx;
static MqttOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mqtt_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MQTT_BORROW));
LocusCarcerum(mqtt_span_site, MMGR_MAXIMUM_SECURITY(mqtt_span_cells));

// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mqtt_text_cells, PROTOCORE_CELLBLOCK_BYTES(2u * PROTOCORE_MQTT_BUF_SIZE));
LocusCarcerum(mqtt_text_site, MMGR_MAXIMUM_SECURITY(mqtt_text_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_mqtt_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_secure_persist_from(&mqtt_span_site.mqtt_span_cells, PROTOCORE_MQTT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        MQTT_CTX(s_own.span)->cid = -1;
        MQTT_CTX(s_own.span)->next_packet_id = 1;
    }
    return s_own.span;
}
#endif // PROTOCORE_HAS_NET_STACK

// ---------------------------------------------------------------------------
// Codec: the octet moves of every build and parse (pure, host-testable)
// ---------------------------------------------------------------------------

// Write v as the two-octet big-endian integer the wire uses (sec 1.5.2).
static inline void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

// Read that same two-octet big-endian integer.
static inline uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

// Write a two-octet length followed by len octets; returns 2 + len (sec 1.5.3).
static size_t put_field(uint8_t *p, const uint8_t *data, size_t len)
{
    put_u16(p, (uint16_t)len);
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p + MQ_FIELD_PREFIX, .src = data, .bytes = len);
    }
    return MQ_FIELD_PREFIX + len;
}

// put_field for a NUL-terminated UTF-8 encoded string, bounded by the body scratch.
static inline size_t put_str(uint8_t *p, const char *s)
{
    return put_field(p, (const uint8_t *)s,
                     s ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = PROTOCORE_MQTT_BUF_SIZE) : 0);
}

// Encode len as a `Remaining Length` field of 1 to 4 octets. Each octet has seven data bits and a continuation bit,
// least significant first. Returns the octets written, and 0 above the four-octet maximum (sec 2.2.3).
static size_t encode_remlen(uint8_t *out, uint32_t len)
{
    if (len > PROTOCORE_MQTT_REMAINING_LENGTH_MAX)
    {
        return 0;
    }
    size_t n = 0;
    do
    {
        uint8_t octet = (uint8_t)(len & MQ_REMLEN_DATA);
        len >>= MQ_REMLEN_BITS;
        if (len > 0)
        {
            octet |= MQ_REMLEN_MORE;
        }
        out[n++] = octet;
    } while (len > 0);
    return n;
}

// Decode a `Remaining Length` field. Report the value, and the octets that it took. False when the field is not all
// present, or a fifth continuation octet follows (sec 2.2.3).
static embed_bool decode_remlen(const uint8_t *buf, size_t avail, uint32_t *value, size_t *used)
{
    uint32_t v = 0;
    uint32_t mult = 1;
    for (size_t i = 0; i < MQ_REMLEN_OCTETS_MAX; i++)
    {
        if (i >= avail)
        {
            return EMBED_FALSE;
        }
        uint8_t b = buf[i];
        v += (uint32_t)(b & MQ_REMLEN_DATA) * mult;
        if ((b & MQ_REMLEN_MORE) == 0)
        {
            *value = v;
            *used = i + 1;
            return EMBED_TRUE;
        }
        mult <<= MQ_REMLEN_BITS;
    }
    return EMBED_FALSE;
}

// Compose byte 1, the `Remaining Length` field over blen, and the body that another step already assembled. Returns the
// whole Control Packet length, and 0 when it does not fit cap (sec 2.2).
static size_t compose(uint8_t *out, size_t cap, uint8_t byte1, const uint8_t *body, size_t blen)
{
    uint8_t rl[MQ_REMLEN_OCTETS_MAX];
    size_t rln = encode_remlen(rl, (uint32_t)blen);
    if (rln == 0)
    {
        return 0;
    }
    size_t total = 1 + rln + blen;
    if (total > cap)
    {
        return 0;
    }
    out[0] = byte1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = rl, .bytes = rln);
    if (blen)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1 + rln, .src = body, .bytes = blen);
    }
    return total;
}

// ---------------------------------------------------------------------------
// Codec: the calls
// ---------------------------------------------------------------------------

void protocore_mqtt_encode_remaining_length(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.out)
    {
        return;
    }
    uint8_t rl[MQ_REMLEN_OCTETS_MAX];
    size_t used = encode_remlen(rl, MqttV.packet.remaining_length);
    if (used == 0 || used > MqttV.buf.cap)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = MqttV.buf.out, .src = rl, .bytes = used);
    MqttV.n = used;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_decode_remaining_length(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.in)
    {
        return;
    }
    uint32_t value = 0;
    size_t used = 0;
    if (!decode_remlen(MqttV.buf.in, MqttV.buf.avail, &value, &used))
    {
        return;
    }
    MqttV.packet.remaining_length = value;
    MqttV.n = used;
    MqttV.ok = EMBED_TRUE;
}

// CONNECT: Protocol Name, Protocol Level, Connect Flags, and Keep Alive. Then the payload has Client Identifier, Will
// Topic, Will Message, User Name and Password, in that order (sec 3.1).
void protocore_mqtt_build_connect(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    uint8_t *body = MqttV.buf.body;
    if (!MqttV.buf.out || !body || !MqttV.session.client_id)
    {
        return;
    }

    size_t n = 0;
    n += put_str(body + n, "MQTT");
    body[n++] = PROTOCORE_MQTT_PROTOCOL_LEVEL;

    uint8_t flags = 0;
    if (MqttV.session.clean_session)
    {
        flags |= MQ_CONNECT_CLEAN_SESSION;
    }
    if (MqttV.will.topic)
    {
        flags |= MQ_CONNECT_WILL_FLAG;
        flags |= (uint8_t)((MqttV.will.qos & MQ_PUB_QOS_MASK) << MQ_CONNECT_WILL_QOS_SHIFT);
        if (MqttV.will.retain)
        {
            flags |= MQ_CONNECT_WILL_RETAIN;
        }
    }
    if (MqttV.session.user_name)
    {
        flags |= MQ_CONNECT_USER_NAME;
    }
    if (MqttV.session.password)
    {
        flags |= MQ_CONNECT_PASSWORD;
    }
    body[n++] = flags;
    put_u16(body + n, MqttV.session.keep_alive);
    n += MQ_FIELD_PREFIX;

    // Every payload field that the flags call for, measured against the body scratch before the first write.
    size_t need = MQ_FIELD_PREFIX + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = MqttV.session.client_id,
                                               .cap = PROTOCORE_MQTT_BUF_SIZE);
    if (MqttV.will.topic)
    {
        need += MQ_FIELD_PREFIX +
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = MqttV.will.topic, .cap = PROTOCORE_MQTT_BUF_SIZE) +
                MQ_FIELD_PREFIX + MqttV.will.message_len;
    }
    if (MqttV.session.user_name)
    {
        need += MQ_FIELD_PREFIX +
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = MqttV.session.user_name, .cap = PROTOCORE_MQTT_BUF_SIZE);
    }
    if (MqttV.session.password)
    {
        need += MQ_FIELD_PREFIX +
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = MqttV.session.password, .cap = PROTOCORE_MQTT_BUF_SIZE);
    }
    if (n + need > MqttV.buf.body_cap)
    {
        return;
    }

    n += put_str(body + n, MqttV.session.client_id);
    if (MqttV.will.topic)
    {
        n += put_str(body + n, MqttV.will.topic);
        n += put_field(body + n, MqttV.will.message, MqttV.will.message_len);
    }
    if (MqttV.session.user_name)
    {
        n += put_str(body + n, MqttV.session.user_name);
    }
    if (MqttV.session.password)
    {
        n += put_str(body + n, MqttV.session.password);
    }

    MqttV.n = compose(MqttV.buf.out, MqttV.buf.cap, (uint8_t)((uint8_t)MQTT_CONNECT << MQ_TYPE_SHIFT), body, n);
    MqttV.ok = MqttV.n != 0;
}

// PUBLISH: Topic Name, the Packet Identifier when QoS is above 0, then the Payload (sec 3.3).
void protocore_mqtt_build_publish(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    uint8_t *body = MqttV.buf.body;
    const char *topic = MqttV.message.topic_name;
    if (!MqttV.buf.out || !body || !topic || MqttV.message.qos > 2)
    {
        return;
    }
    // MQTT-3.3.2-2: the Topic Name in a PUBLISH MUST NOT contain wildcard characters. A subscribe
    // Topic Filter may. Thus this is publish-only.
    for (const char *t = topic; *t; t++)
    {
        if (*t == '+' || *t == '#')
        {
            return;
        }
    }
    size_t tlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = topic, .cap = PROTOCORE_MQTT_BUF_SIZE);
    size_t blen = MQ_FIELD_PREFIX + tlen + (MqttV.message.qos > 0 ? MQ_FIELD_PREFIX : 0) + MqttV.message.payload_len;
    if (blen > MqttV.buf.body_cap)
    {
        return;
    }
    size_t n = 0;
    n += put_field(body + n, (const uint8_t *)topic, tlen);
    if (MqttV.message.qos > 0)
    {
        put_u16(body + n, MqttV.packet.packet_id);
        n += MQ_FIELD_PREFIX;
    }
    if (MqttV.message.payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body + n, .src = MqttV.message.payload,
                   .bytes = MqttV.message.payload_len);
    }
    n += MqttV.message.payload_len;

    uint8_t f = (uint8_t)((MqttV.message.qos & MQ_PUB_QOS_MASK) << MQ_PUB_QOS_SHIFT);
    if (MqttV.message.retain)
    {
        f |= MQ_PUB_RETAIN;
    }
    if (MqttV.message.dup)
    {
        f |= MQ_PUB_DUP;
    }
    MqttV.n = compose(MqttV.buf.out, MqttV.buf.cap, (uint8_t)(((uint8_t)MQTT_PUBLISH << MQ_TYPE_SHIFT) | f), body, n);
    MqttV.ok = MqttV.n != 0;
}

// SUBSCRIBE: the Packet Identifier, then one Topic Filter and its Requested QoS (sec 3.8).
void protocore_mqtt_build_subscribe(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    uint8_t *body = MqttV.buf.body;
    const char *topic = MqttV.filter.topic_filter;
    if (!MqttV.buf.out || !body || !topic || MqttV.filter.qos > 2)
    {
        return;
    }
    size_t tlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = topic, .cap = PROTOCORE_MQTT_BUF_SIZE);
    if (MQ_FIELD_PREFIX + MQ_FIELD_PREFIX + tlen + 1 > MqttV.buf.body_cap)
    {
        return;
    }
    size_t n = 0;
    put_u16(body + n, MqttV.packet.packet_id);
    n += MQ_FIELD_PREFIX;
    n += put_field(body + n, (const uint8_t *)topic, tlen);
    body[n++] = (uint8_t)(MqttV.filter.qos & MQ_PUB_QOS_MASK);
    MqttV.n = compose(MqttV.buf.out, MqttV.buf.cap,
                      (uint8_t)(((uint8_t)MQTT_SUBSCRIBE << MQ_TYPE_SHIFT) | MQ_FLAGS_RESERVED_0010), body, n);
    MqttV.ok = MqttV.n != 0;
}

// UNSUBSCRIBE: the Packet Identifier, then one Topic Filter (sec 3.10).
void protocore_mqtt_build_unsubscribe(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    uint8_t *body = MqttV.buf.body;
    const char *topic = MqttV.filter.topic_filter;
    if (!MqttV.buf.out || !body || !topic)
    {
        return;
    }
    size_t tlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = topic, .cap = PROTOCORE_MQTT_BUF_SIZE);
    if (MQ_FIELD_PREFIX + MQ_FIELD_PREFIX + tlen > MqttV.buf.body_cap)
    {
        return;
    }
    size_t n = 0;
    put_u16(body + n, MqttV.packet.packet_id);
    n += MQ_FIELD_PREFIX;
    n += put_field(body + n, (const uint8_t *)topic, tlen);
    MqttV.n = compose(MqttV.buf.out, MqttV.buf.cap,
                      (uint8_t)(((uint8_t)MQTT_UNSUBSCRIBE << MQ_TYPE_SHIFT) | MQ_FLAGS_RESERVED_0010), body, n);
    MqttV.ok = MqttV.n != 0;
}

// PUBACK, PUBREC, PUBREL or PUBCOMP: only a Packet Identifier (sec 3.4 - sec 3.7).
void protocore_mqtt_build_ack(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.out || MqttV.buf.cap < MQ_ACK_PACKET_LEN)
    {
        return;
    }
    uint8_t f = (MqttV.packet.type == MQTT_PUBREL) ? MQ_FLAGS_RESERVED_0010 : 0;
    MqttV.buf.out[0] = (uint8_t)(((uint8_t)MqttV.packet.type << MQ_TYPE_SHIFT) | f);
    MqttV.buf.out[1] = MQ_ACK_REMAINING_LENGTH;
    put_u16(MqttV.buf.out + MQ_FIELD_PREFIX, MqttV.packet.packet_id);
    MqttV.n = MQ_ACK_PACKET_LEN;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_build_pingreq(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.out || MqttV.buf.cap < MQ_EMPTY_PACKET_LEN)
    {
        return;
    }
    MqttV.buf.out[0] = (uint8_t)((uint8_t)MQTT_PINGREQ << MQ_TYPE_SHIFT);
    MqttV.buf.out[1] = 0x00;
    MqttV.n = MQ_EMPTY_PACKET_LEN;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_build_disconnect(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.out || MqttV.buf.cap < MQ_EMPTY_PACKET_LEN)
    {
        return;
    }
    MqttV.buf.out[0] = (uint8_t)((uint8_t)MQTT_DISCONNECT << MQ_TYPE_SHIFT);
    MqttV.buf.out[1] = 0x00;
    MqttV.n = MQ_EMPTY_PACKET_LEN;
    MqttV.ok = EMBED_TRUE;
}

// The fixed header: the type and flags of byte 1, then the `Remaining Length` field after it (sec 2.2).
void protocore_mqtt_parse_fixed_header(const uint8_t *work)
{
    (void)work;
    MqttV.n = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.in || MqttV.buf.avail < MQ_EMPTY_PACKET_LEN)
    {
        return;
    }
    uint32_t rl = 0;
    size_t used = 0;
    if (!decode_remlen(MqttV.buf.in + 1, MqttV.buf.avail - 1, &rl, &used))
    {
        return;
    }
    MqttV.packet.type = (MqttType)(MqttV.buf.in[0] >> MQ_TYPE_SHIFT);
    MqttV.packet.flags = (uint8_t)(MqttV.buf.in[0] & MQ_FLAGS_MASK);
    MqttV.packet.remaining_length = rl;
    MqttV.n = 1 + used;
    MqttV.ok = EMBED_TRUE;
}

// A PUBLISH variable header and payload. That is the Topic Name, and the Packet Identifier when QoS is above 0. Then
// the Payload fills the rest of the `Remaining Length` field (sec 3.3).
void protocore_mqtt_parse_publish(const uint8_t *work)
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
    const uint8_t *buf = MqttV.buf.in;
    const uint32_t rl = MqttV.packet.remaining_length;
    if (!buf || rl < MQ_FIELD_PREFIX || !MqttV.message.topic_out)
    {
        return;
    }
    uint16_t tlen = get_u16(buf);
    size_t off = MQ_FIELD_PREFIX;
    if ((uint32_t)off + tlen > rl)
    {
        return;
    }
    if ((size_t)tlen + 1 > MqttV.message.topic_cap)
    {
        return; // the Topic Name and its NUL must fit
    }
    // sec 1.5.3: a UTF-8 encoded string must have a correct form (MQTT-1.5.3-1), and must not encode U+0000
    // (MQTT-1.5.3-2).
    Utf8V.args.s = buf + off;
    Utf8V.args.n = tlen;
    Utf8.valid(work);
    if (!Utf8V.ok || EMBED_CALL(memor.chr, MemoriaCfg, .src = buf + off, .bytes = tlen, .val = 0x00))
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = MqttV.message.topic_out, .src = buf + off, .bytes = tlen);
    MqttV.message.topic_out[tlen] = '\0';
    MqttV.message.topic_len = tlen;
    off += tlen;

    uint8_t qos = (uint8_t)((MqttV.packet.flags >> MQ_PUB_QOS_SHIFT) & MQ_PUB_QOS_MASK);
    if (qos == 3)
    {
        return; // MQTT-3.3.1-4: a PUBLISH MUST NOT have both QoS bits set
    }
    MqttV.message.qos = qos;
    MqttV.message.retain = (MqttV.packet.flags & MQ_PUB_RETAIN) != 0;
    MqttV.message.dup = (MqttV.packet.flags & MQ_PUB_DUP) != 0;
    MqttV.packet.packet_id = 0;
    if (qos > 0)
    {
        if ((uint32_t)off + MQ_FIELD_PREFIX > rl)
        {
            return;
        }
        MqttV.packet.packet_id = get_u16(buf + off);
        off += MQ_FIELD_PREFIX;
    }
    MqttV.message.payload = buf + off;
    MqttV.message.payload_len = rl - off;
    MqttV.ok = EMBED_TRUE;
}

// The Packet Identifier a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK body carries (sec 2.3.1).
void protocore_mqtt_parse_ack(const uint8_t *work)
{
    (void)work;
    MqttV.packet.packet_id = 0;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.in || MqttV.packet.remaining_length < MQ_ACK_REMAINING_LENGTH)
    {
        return;
    }
    MqttV.packet.packet_id = get_u16(MqttV.buf.in);
    MqttV.ok = EMBED_TRUE;
}

// A CONNACK body: the Connect Acknowledge Flags then the Connect Return code (sec 3.2.2).
void protocore_mqtt_parse_connack(const uint8_t *work)
{
    (void)work;
    MqttV.i32 = -1;
    MqttV.session_present = EMBED_FALSE;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.in || MqttV.packet.remaining_length < MQ_ACK_REMAINING_LENGTH)
    {
        return;
    }
    MqttV.session_present = (MqttV.buf.in[0] & MQ_CONNACK_SESSION_PRESENT) != 0;
    MqttV.i32 = MqttV.buf.in[1];
    MqttV.ok = EMBED_TRUE;
}

// A SUBACK body: the Packet Identifier then the payload's return-code list (sec 3.9.2, sec 3.9.3).
void protocore_mqtt_parse_suback(const uint8_t *work)
{
    (void)work;
    MqttV.u8 = PROTOCORE_MQTT_SUBACK_FAILURE;
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.buf.in || MqttV.packet.remaining_length < MQ_ACK_REMAINING_LENGTH + 1)
    {
        return;
    }
    MqttV.packet.packet_id = get_u16(MqttV.buf.in);
    MqttV.u8 = MqttV.buf.in[MQ_ACK_REMAINING_LENGTH];
    MqttV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Transport: one Network Connection to one Server (MQTT 3.1.1 sec 4.2)
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK

// The next Packet Identifier. Skip 0, because a real one is never 0 (sec 2.3.1).
static uint16_t next_packet_id(uint8_t *work)
{
    uint16_t p = MQTT_CTX(work)->next_packet_id++;
    if (MQTT_CTX(work)->next_packet_id == 0)
    {
        MQTT_CTX(work)->next_packet_id = 1;
    }
    return p;
}

// Point the codec's buffers at this Client's own storage: the body assembles in rx, the whole
// Control Packet lands in tx.
static void bind_codec_buffers(uint8_t *work)
{
    MqttV.buf.out = MQTT_CTX(work)->tx;
    MqttV.buf.cap = PROTOCORE_MQTT_BUF_SIZE;
    MqttV.buf.body = MQTT_CTX(work)->rx;
    MqttV.buf.body_cap = PROTOCORE_MQTT_BUF_SIZE;
}

// Take the storage of this module on first use, and keep it. It is one borrow from the persistent end of the secure
// pool, where no mark walks, and every packet uses it. One borrow, and not two, because each borrow carries a block
// header rounded up to the arena alignment. The code splits the region at a stated offset, rx first and tx after it.
static embed_bool mem_bind(uint8_t *work)
{
    if (MQTT_CTX(work)->rx != NULL)
    {
        return EMBED_TRUE;
    }
    mmgr_span region = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_secure_persist_from(&mqtt_text_site.mqtt_text_cells, 2u * PROTOCORE_MQTT_BUF_SIZE),
        .cap = 2u * PROTOCORE_MQTT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = region))
    {
        return EMBED_FALSE;
    }
    MQTT_CTX(work)->rx = region.buf;
    MQTT_CTX(work)->tx = region.buf + PROTOCORE_MQTT_BUF_SIZE;
    return EMBED_TRUE;
}

// Send plaintext octets to the Server.
static embed_bool tx_plain(uint8_t *work, const uint8_t *data, size_t len)
{
    TcpClientV.cid = MQTT_CTX(work)->cid;
    TcpClientV.io.data = data;
    TcpClientV.io.len = len;
    TcpClient.send(protocore_tcp_client_span());
    return TcpClientV.ok;
}

// Append the bytes of the transport to the reassembly buffer. One read, because the transport already knows its count,
// and the worker calls across passes. Thus a loop here only asks a socket that has nothing. A full buffer stops the
// drain, and the peer sees that as backpressure.
static void fill_plain(uint8_t *work)
{
    size_t room = PROTOCORE_MQTT_BUF_SIZE - MQTT_CTX(work)->rx_len;
    if (room == 0)
    {
        return;
    }
    TcpClientV.cid = MQTT_CTX(work)->cid;
    TcpClientV.io.buf = MQTT_CTX(work)->rx + MQTT_CTX(work)->rx_len;
    TcpClientV.io.cap = room;
    TcpClient.read(protocore_tcp_client_span());
    size_t n = TcpClientV.n;
    if (n == 0)
    {
        TcpClientV.cid = MQTT_CTX(work)->cid;
        TcpClient.is_closed(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            MQTT_CTX(work)->closed = EMBED_TRUE;
        }
        return;
    }
    MQTT_CTX(work)->rx_len += n;
}

// Raise the flag over the Control Packet that the codec just framed into tx. While a packet still goes out, the call
// refuses a new one, and does not overwrite it. This layer never gets to the wire.
static embed_bool tx_arm(uint8_t *work, size_t len)
{
    if (MQTT_CTX(work)->tx_ready || len == 0)
    {
        return EMBED_FALSE;
    }
    MQTT_CTX(work)->tx_len = len;
    MQTT_CTX(work)->tx_off = 0;
    MQTT_CTX(work)->tx_ready = EMBED_TRUE;
    return EMBED_TRUE;
}

// Put the flagged packet on the wire. The worker owns this connection, and the pool of the packet. Thus it moves the
// octets itself. The transport takes some now, and the rest on a later pass. The flag drops after the last octet goes
// out.
static void tx_drain(uint8_t *work)
{
    if (!MQTT_CTX(work)->tx_ready)
    {
        return;
    }
    size_t n = MQTT_CTX(work)->tx_len - MQTT_CTX(work)->tx_off;
    if (tx_plain(work, MQTT_CTX(work)->tx + MQTT_CTX(work)->tx_off, n))
    {
        MQTT_CTX(work)->tx_off += n;
    }
    if (MQTT_CTX(work)->tx_off >= MQTT_CTX(work)->tx_len)
    {
        MQTT_CTX(work)->last_tx_ms = Clock.ms;
        MQTT_CTX(work)->tx_ready = EMBED_FALSE;
    }
}

// Close the Network Connection (sec 4.2). A link that is not up yet stops, and the close releases its connection entry.
static void link_close(uint8_t *work)
{
    if (MQTT_CTX(work)->cid >= 0)
    {
        TcpClientV.cid = MQTT_CTX(work)->cid;
        TcpClient.close(protocore_tcp_client_span());
    }
    MQTT_CTX(work)->cid = -1;
    MQTT_CTX(work)->session_up = EMBED_FALSE;
    MQTT_CTX(work)->link = MQTT_LINK_IDLE;
}

// The in-flight entry that runs the exchange for this Packet Identifier, or -1.
static int inflight_find(uint8_t *work, uint16_t packet_id)
{
    for (int i = 0; i < PROTOCORE_MQTT_MAX_INFLIGHT; i++)
    {
        if (MQTT_CTX(work)->inflight[i].state != MQTT_INFLIGHT_FREE &&
            MQTT_CTX(work)->inflight[i].packet_id == packet_id)
        {
            return i;
        }
    }
    return -1;
}

// Hold an inbound QoS 2 Packet Identifier from PUBREC until PUBCOMP. Thus a repeat of the same
// PUBLISH delivers the Application Message once (sec 4.3.3).
static void rx_id_add(uint8_t *work, uint16_t packet_id)
{
    for (int i = 0; i < PROTOCORE_MQTT_RX_QOS2_SLOTS; i++)
    {
        if (MQTT_CTX(work)->rx_packet_id[i] == 0)
        {
            MQTT_CTX(work)->rx_packet_id[i] = packet_id;
            return;
        }
    }
}

static embed_bool rx_id_has(uint8_t *work, uint16_t packet_id)
{
    for (int i = 0; i < PROTOCORE_MQTT_RX_QOS2_SLOTS; i++)
    {
        if (MQTT_CTX(work)->rx_packet_id[i] == packet_id)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static void rx_id_del(uint8_t *work, uint16_t packet_id)
{
    for (int i = 0; i < PROTOCORE_MQTT_RX_QOS2_SLOTS; i++)
    {
        if (MQTT_CTX(work)->rx_packet_id[i] == packet_id)
        {
            MQTT_CTX(work)->rx_packet_id[i] = 0;
        }
    }
}

// Frame one acknowledgement into tx, and flag it for the worker (sec 3.4 - sec 3.7). False when a packet already goes
// out. Then the call refuses this one, and does not overwrite the first.
static embed_bool send_ack(uint8_t *work, MqttType type, uint16_t packet_id)
{
    bind_codec_buffers(work);
    MqttV.packet.type = type;
    MqttV.packet.packet_id = packet_id;
    protocore_mqtt_build_ack(work);
    return tx_arm(work, MqttV.n);
}

// Act on one whole Control Packet, in the place where the worker put it.
static void handle_packet(uint8_t *work, const uint8_t *body, MqttType type, uint8_t flags, uint32_t rl)
{
    MqttV.buf.in = body;
    MqttV.packet.flags = flags;
    MqttV.packet.remaining_length = rl;

    switch (type)
    {
    case MQTT_CONNACK:
        protocore_mqtt_parse_connack(work);
        MQTT_CTX(work)->connack_code = MqttV.i32;
        if (MQTT_CTX(work)->connack_code == 0)
        {
            MQTT_CTX(work)->session_up = EMBED_TRUE;
        }
        PROTOCORE_LOGD(MQ_LOG_CONNACK, ((const mmgr_fval[]){MMGR_VI64(MQTT_CTX(work)->connack_code)}), 1);
        break;

    case MQTT_PUBLISH: {
        MqttV.message.topic_out = MQTT_CTX(work)->topic;
        MqttV.message.topic_cap = sizeof(MQTT_CTX(work)->topic);
        protocore_mqtt_parse_publish(work);
        if (!MqttV.ok)
        {
            // MQTT-4.8.0-1: a protocol violation MUST close the Network Connection of the bad Control Packet. Both QoS
            // bits set is one (MQTT-3.3.1-4).
            link_close(work);
            break;
        }
        uint16_t packet_id = MqttV.packet.packet_id;
        const uint8_t *payload = MqttV.message.payload;
        size_t payload_len = MqttV.message.payload_len;
        uint8_t qos = MqttV.message.qos;
        // QoS 0 and 1 deliver each copy. QoS 2 delivers once, and holds the identifier until PUBREL completes (sec
        // 4.3.3).
        const embed_bool deliver = qos < 2 || !rx_id_has(work, packet_id);
        if (deliver && MQTT_CTX(work)->on_message)
        {
            MQTT_CTX(work)->on_message(MQTT_CTX(work)->topic, payload, payload_len);
        }
        if (qos >= 2 && deliver)
        {
            rx_id_add(work, packet_id);
        }
        if (qos == 1)
        {
            (void)send_ack(work, MQTT_PUBACK, packet_id); // sec 4.3.2
        }
        if (qos >= 2)
        {
            (void)send_ack(work, MQTT_PUBREC, packet_id);
        }
        break;
    }

    case MQTT_PUBACK:  // our QoS 1 PUBLISH acknowledged (sec 4.3.2)
    case MQTT_PUBCOMP: // our QoS 2 PUBLISH complete (sec 4.3.3)
    {
        protocore_mqtt_parse_ack(work);
        int slot = inflight_find(work, MqttV.packet.packet_id);
        if (slot >= 0)
        {
            MQTT_CTX(work)->inflight[slot].state = MQTT_INFLIGHT_FREE;
        }
        break;
    }

    case MQTT_PUBREC: // our QoS 2 PUBLISH received: answer PUBREL, await PUBCOMP (sec 4.3.3)
    {
        protocore_mqtt_parse_ack(work);
        uint16_t packet_id = MqttV.packet.packet_id;
        int slot = inflight_find(work, packet_id);
        if (slot >= 0)
        {
            MQTT_CTX(work)->inflight[slot].state = MQTT_INFLIGHT_COMP;
            MQTT_CTX(work)->inflight[slot].sent_ms = Clock.ms;
        }
        (void)send_ack(work, MQTT_PUBREL, packet_id);
        break;
    }

    case MQTT_PUBREL: // the Server releases an inbound QoS 2 message: answer PUBCOMP (sec 4.3.3)
    {
        protocore_mqtt_parse_ack(work);
        uint16_t packet_id = MqttV.packet.packet_id;
        rx_id_del(work, packet_id);
        (void)send_ack(work, MQTT_PUBCOMP, packet_id);
        break;
    }

    case MQTT_PINGRESP: // sec 3.13
        MQTT_CTX(work)->ping_pending = EMBED_FALSE;
        break;

    case MQTT_SUBACK:
        protocore_mqtt_parse_suback(work);
        break;

    case MQTT_CONNECT:
    case MQTT_SUBSCRIBE:
    case MQTT_UNSUBSCRIBE:
    case MQTT_UNSUBACK:
    case MQTT_PINGREQ:
    case MQTT_DISCONNECT:
    default:
        break; // nothing this end acts on
    }
}

// Fill from the transport, then act on every whole Control Packet that the buffer now holds. The octets already
// received bound the loop, and it never waits. It ends on the first packet that is not all here. The rest of that
// packet shifts down, and waits for the next fill. The code acts on each packet where it landed. Thus the parse needs
// no copy.
static void process_rx(uint8_t *work)
{
    fill_plain(work);

    size_t off = 0;
    for (;;)
    {
        MqttV.buf.in = MQTT_CTX(work)->rx + off;
        MqttV.buf.avail = MQTT_CTX(work)->rx_len - off;
        protocore_mqtt_parse_fixed_header(work);
        if (!MqttV.ok)
        {
            break; // the fixed header is not all here yet
        }
        size_t header_len = MqttV.n;
        MqttType type = MqttV.packet.type;
        uint8_t flags = MqttV.packet.flags;
        uint32_t rl = MqttV.packet.remaining_length;
        size_t total = header_len + rl;
        if (MQTT_CTX(work)->rx_len - off < total)
        {
            break; // the body is not all here yet
        }
        handle_packet(work, MQTT_CTX(work)->rx + off + header_len, type, flags, rl);
        off += total;
    }
    if (off != 0)
    {
        MQTT_CTX(work)->rx_len -= off;
        if (MQTT_CTX(work)->rx_len != 0)
        {
            // The tail overlaps the bytes that it moves onto. Thus this is the move for an overlap.
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = MQTT_CTX(work)->rx, .src = MQTT_CTX(work)->rx + off,
                       .bytes = MQTT_CTX(work)->rx_len);
        }
    }
}

// The name of the Server resolves, then the transport connection opens. While the query is out, the dial reports busy,
// and the next step asks again.
static void dial_step(uint8_t *work)
{
    DialV.dial.host = MQTT_CTX(work)->host;
    DialV.dial.port = MQTT_CTX(work)->port;
    DialV.dial.timeout_ms = MQTT_CTX(work)->link_budget_ms;
    Dial.open(protocore_tcp_client_span());
    if (DialV.state == PROTOCORE_DNS_BUSY)
    {
        return;
    }
    MQTT_CTX(work)->cid = DialV.i32;
    if (MQTT_CTX(work)->cid < 0)
    {
        link_close(work); // the name did not resolve, or no connection entry is free
        return;
    }
    MQTT_CTX(work)->link = MQTT_LINK_TCP;
}

// Step the Network Connection one stage per call. Nothing here waits. The dial, the transport connection, the
// handshake and the CONNACK each report their stage, and the caller comes back on its own tick.
static void link_step(uint8_t *work)
{
    if (MQTT_CTX(work)->closed || (Clock.ms - MQTT_CTX(work)->timer) >= MQTT_CTX(work)->link_budget_ms)
    {
        link_close(work);
        return;
    }
    switch (MQTT_CTX(work)->link)
    {
    case MQTT_LINK_DIAL:
        dial_step(work);
        return;

    case MQTT_LINK_TCP:
        TcpClientV.cid = MQTT_CTX(work)->cid;
        TcpClient.connected(protocore_tcp_client_span());
        if (!TcpClientV.ok)
        {
            return;
        }
        MQTT_CTX(work)->link = MQTT_LINK_CONNACK;
        if (!tx_arm(work, MQTT_CTX(work)->tx_len)) // CONNECT is already framed in tx; this flags it
        {
            link_close(work);
        }
        return;

    case MQTT_LINK_TLS:
        return;

    case MQTT_LINK_CONNACK:
        process_rx(work);
        if (MQTT_CTX(work)->session_up)
        {
            MQTT_CTX(work)->link = MQTT_LINK_IDLE;
            MQTT_CTX(work)->last_tx_ms = Clock.ms;
        }
        else if (MQTT_CTX(work)->connack_code >= 0)
        {
            link_close(work); // the Server answered and refused (sec 3.2.2.3)
        }
        return;

    case MQTT_LINK_IDLE:
        return;
    }
}

// ---------------------------------------------------------------------------
// Transport: the calls
// ---------------------------------------------------------------------------

void protocore_mqtt_on_message(uint8_t *work)
{
    MQTT_CTX(work)->on_message = MqttV.delivery.on_message;
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_connect(uint8_t *work)
{
    MqttV.ok = EMBED_FALSE;
    if (!MqttV.server.host || !MqttV.session.client_id)
    {
        return;
    }
    if (MqttV.server.use_tls)
    {
        return; // built without mqtts:// support
    }
    if (!mem_bind(work))
    {
        return; // no storage: fail closed and not build into nothing
    }

    // Every session-scoped field starts over.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = MQTT_CTX(work)->inflight, .val = 0,
               .bytes = sizeof(MQTT_CTX(work)->inflight));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = MQTT_CTX(work)->rx_packet_id, .val = 0,
               .bytes = sizeof(MQTT_CTX(work)->rx_packet_id));
    MQTT_CTX(work)->rx_len = 0;
    MQTT_CTX(work)->tx_len = 0;
    MQTT_CTX(work)->tx_off = 0;
    MQTT_CTX(work)->tx_ready = EMBED_FALSE;
    MQTT_CTX(work)->closed = EMBED_FALSE;
    MQTT_CTX(work)->session_up = EMBED_FALSE;
    MQTT_CTX(work)->ping_pending = EMBED_FALSE;
    MQTT_CTX(work)->connack_code = -1;
    MQTT_CTX(work)->keep_alive = MqttV.session.keep_alive;
    MQTT_CTX(work)->use_tls = MqttV.server.use_tls;

    // Frame CONNECT now, while the session and will members of the caller are still valid. The payload assembles in rx.
    // The whole packet goes into tx, and waits there for the link.
    bind_codec_buffers(work);
    protocore_mqtt_build_connect(work);
    if (MqttV.n == 0)
    {
        return;
    }
    MQTT_CTX(work)->tx_len = MqttV.n;

    MQTT_CTX(work)->link_budget_ms = PROTOCORE_MQTT_CONNECT_MS;
    MQTT_CTX(work)->host = MqttV.server.host;
    MQTT_CTX(work)->port = MqttV.server.port;
    MQTT_CTX(work)->cid = -1;
    MQTT_CTX(work)->link = MQTT_LINK_DIAL;
    MQTT_CTX(work)->timer = Clock.ms;
    dial_step(work); // a dotted quad opens here, in the call
    if (MQTT_CTX(work)->link == MQTT_LINK_IDLE)
    {
        return;
    }
    MqttV.ok = EMBED_TRUE; // started, and not connected yet: step the loop and read connected()
}

void protocore_mqtt_publish(uint8_t *work)
{
    MqttV.ok = EMBED_FALSE;
    if (!MQTT_CTX(work)->session_up || MqttV.message.qos > 2)
    {
        return;
    }
    bind_codec_buffers(work);
    MqttV.message.dup = EMBED_FALSE;

    if (MqttV.message.qos == 0)
    {
        MqttV.packet.packet_id = 0;
        protocore_mqtt_build_publish(work);
        MqttV.ok = MqttV.n != 0 && tx_arm(work, MqttV.n);
        return;
    }

    // QoS 1 and QoS 2 take an in-flight entry. The PUBLISH stays in tx, and a new delivery moves the worker back to its
    // start. Thus the entry records only the identity and the times of the exchange (sec 4.3.2, sec 4.3.3).
    int slot = -1;
    for (int i = 0; i < PROTOCORE_MQTT_MAX_INFLIGHT; i++)
    {
        if (MQTT_CTX(work)->inflight[i].state == MQTT_INFLIGHT_FREE)
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
    {
        return; // the in-flight window is full
    }
    uint16_t packet_id = next_packet_id(work);
    MqttV.packet.packet_id = packet_id;
    protocore_mqtt_build_publish(work);
    if (MqttV.n == 0)
    {
        return;
    }
    MQTT_CTX(work)->inflight[slot].packet_id = packet_id;
    MQTT_CTX(work)->inflight[slot].state = MQTT_INFLIGHT_ACK;
    MQTT_CTX(work)->inflight[slot].len = MqttV.n;
    MQTT_CTX(work)->inflight[slot].sent_ms = Clock.ms;
    MqttV.ok = tx_arm(work, MqttV.n);
}

void protocore_mqtt_subscribe(uint8_t *work)
{
    MqttV.ok = EMBED_FALSE;
    if (!MQTT_CTX(work)->session_up)
    {
        return;
    }
    bind_codec_buffers(work);
    MqttV.packet.packet_id = next_packet_id(work);
    protocore_mqtt_build_subscribe(work);
    MqttV.ok = MqttV.n != 0 && tx_arm(work, MqttV.n);
}

void protocore_mqtt_unsubscribe(uint8_t *work)
{
    MqttV.ok = EMBED_FALSE;
    if (!MQTT_CTX(work)->session_up)
    {
        return;
    }
    bind_codec_buffers(work);
    MqttV.packet.packet_id = next_packet_id(work);
    protocore_mqtt_build_unsubscribe(work);
    MqttV.ok = MqttV.n != 0 && tx_arm(work, MqttV.n);
}

void protocore_mqtt_loop(uint8_t *work)
{
    // A connect that is not up yet takes one step per call. Nothing below it runs until the Server answers. The connect
    // gives the link to this tick.
    if (MQTT_CTX(work)->link != MQTT_LINK_IDLE)
    {
        tx_drain(work); // the first step frames and flags CONNECT; carry it out
        link_step(work);
        MqttV.ok = MQTT_CTX(work)->session_up;
        return;
    }
    MqttV.ok = EMBED_FALSE;
    if (!MQTT_CTX(work)->session_up)
    {
        return;
    }
    tx_drain(work); // whatever the codec flagged last pass goes out before more arrives
    process_rx(work);
    if (MQTT_CTX(work)->closed)
    {
        link_close(work);
        return;
    }
    if (!MQTT_CTX(work)->session_up)
    {
        return; // a protocol violation in the batch above already closed it (MQTT-4.8.0-1)
    }

    uint32_t now = Clock.ms;

    // Keep Alive (sec 3.1.2.10): send PINGREQ after an interval with no send (sec 3.12). Close the Network Connection
    // when no PINGRESP comes back in another interval (sec 3.13). sec 3.1.2.10 says that a Client SHOULD do that after
    // a reasonable time.
    if (MQTT_CTX(work)->keep_alive)
    {
        uint32_t ka = (uint32_t)MQTT_CTX(work)->keep_alive * 1000u;
        if (MQTT_CTX(work)->ping_pending && (now - MQTT_CTX(work)->ping_sent_ms) > ka)
        {
            link_close(work);
            return;
        }
        if (!MQTT_CTX(work)->ping_pending && (now - MQTT_CTX(work)->last_tx_ms) >= ka)
        {
            bind_codec_buffers(work);
            protocore_mqtt_build_pingreq(work);
            if (tx_arm(work, MqttV.n))
            {
                MQTT_CTX(work)->ping_pending = EMBED_TRUE;
                MQTT_CTX(work)->ping_sent_ms = now;
            }
        }
    }

    // Deliver again the unacknowledged in-flight QoS 1 and QoS 2 messages (sec 4.3.2, sec 4.3.3). The PUBLISH is still
    // in tx. Thus a resend sets DUP in place (MQTT-3.3.1-1), and moves the worker back to its start. A QoS 2 exchange
    // past PUBREC sends PUBREL again. MQTT-4.3.3-1 forbids a new send of the PUBLISH after PUBREL went.
    for (int i = 0; i < PROTOCORE_MQTT_MAX_INFLIGHT; i++)
    {
        if (MQTT_CTX(work)->inflight[i].state == MQTT_INFLIGHT_FREE)
        {
            continue;
        }
        if ((now - MQTT_CTX(work)->inflight[i].sent_ms) < PROTOCORE_MQTT_RETRANSMIT_MS)
        {
            continue;
        }
        if (MQTT_CTX(work)->inflight[i].state == MQTT_INFLIGHT_ACK)
        {
            // One packet is in flight at a time. Thus tx holds that PUBLISH.
            MQTT_CTX(work)->tx[0] |= MQ_PUB_DUP;
            if (!tx_arm(work, MQTT_CTX(work)->inflight[i].len))
            {
                continue; // the send continues; the next pass tries again
            }
        }
        else if (!send_ack(work, MQTT_PUBREL, MQTT_CTX(work)->inflight[i].packet_id))
        {
            continue; // the send continues; the next pass tries again
        }
        MQTT_CTX(work)->inflight[i].sent_ms = now;
    }
    MqttV.ok = EMBED_TRUE;
}

void protocore_mqtt_connected(const uint8_t *work)
{
    MqttV.ok = MQTT_CTX(work)->session_up;
}

void protocore_mqtt_disconnect(uint8_t *work)
{
    if (MQTT_CTX(work)->cid >= 0 && MQTT_CTX(work)->session_up)
    {
        bind_codec_buffers(work);
        protocore_mqtt_build_disconnect(work);
        (void)tx_arm(work, MqttV.n);
    }
    link_close(work);
    MqttV.ok = EMBED_TRUE;
}

#else // no network stack: the codec still builds, the transport refuses

void protocore_mqtt_on_message(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_connect(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_publish(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_subscribe(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_unsubscribe(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_loop(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_connected(const uint8_t *work)
{
    (void)work;
    MqttV.ok = EMBED_FALSE;
}
void protocore_mqtt_disconnect(uint8_t *work) // NOSONAR(c:S995): the MqttNs table fixes it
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
