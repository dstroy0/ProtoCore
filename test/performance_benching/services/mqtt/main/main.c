// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the MQTT 3.1.1 packet codec (services/iot/mqtt): the pure
// mqtt_build_* / mqtt_parse_* / *_remlen functions that serialize and deserialize the wire packets
// (CONNECT, PUBLISH, SUBSCRIBE, the fixed header, the Remaining Length varint). These are the
// host-testable half of the service - no sockets, no heap, no TLS - so every call here exercises the
// exact production code path, just like the modbus worked example. Deliberately out of scope: the
// ESP32-only transport half (pc_mqtt_connect / publish / subscribe / loop), which drives a real
// TCP/TLS broker session. This rig has no network peer. Thus the QoS state machine and socket I/O
// are never invoked - only the deterministic CPU-side codec is benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/mqtt -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/iot/mqtt/mqtt/mqtt.h"

// A realistic ~55-byte JSON telemetry payload (the kind of message a sensor node PUBLISHes).
static const embed_u8 kPubPayload[] = "{\"t\":23.5,\"h\":48.2,\"p\":1013.2,\"batt\":97,\"ts\":1721764800}";
#define PUB_PAYLOAD_LEN (EMBED_SIZEOF(kPubPayload) - 1) // drop the string NUL

void dbench_run(void)
{
    static embed_u8 mqtt_work[16]; // the borrow an entry takes; the codec never reads it
    static const char *const topic_name = "devices/esp32-sensor-01/telemetry";
    static const char *const topic_filter = "devices/+/telemetry";
    static embed_u8 body[256];
    static embed_u8 out[512];
    static embed_u8 pkt[512];
    static char topic[64];

    // A CONNECT with a name, a password and a will.
    MqttV.session.client_id = "esp32-sensor-01";
    MqttV.session.user_name = "device";
    MqttV.session.password = "s3cr3t";
    MqttV.session.keep_alive = 30;
    MqttV.session.clean_session = EMBED_TRUE;
    MqttV.will.topic = "devices/esp32-sensor-01/status";
    MqttV.will.message = (const embed_u8 *)"offline";
    MqttV.will.message_len = 7;
    MqttV.will.qos = 1;
    MqttV.will.retain = EMBED_TRUE;
    MqttV.message.topic_out = topic;
    MqttV.message.topic_cap = EMBED_SIZEOF(topic);
    MqttV.buf.body = body;
    MqttV.buf.body_cap = EMBED_SIZEOF(body);

    // The parse entries read this PUBLISH.
    MqttV.message.topic_name = topic_name;
    MqttV.message.payload = kPubPayload;
    MqttV.message.payload_len = PUB_PAYLOAD_LEN;
    MqttV.message.qos = 1;
    MqttV.message.retain = EMBED_FALSE;
    MqttV.message.dup = EMBED_FALSE;
    MqttV.packet.packet_id = 0x1234;
    MqttV.buf.out = pkt;
    MqttV.buf.cap = EMBED_SIZEOF(pkt);
    Mqtt.build_publish(mqtt_work);
    const embed_word pkt_len = MqttV.n;

    for (;;)
    {
        DBENCH_BANNER("mqtt");
        volatile embed_word sink = 0;
        MqttV.buf.out = out;
        MqttV.buf.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Mqtt.build_connect", 50000, (Mqtt.build_connect(mqtt_work), sink += MqttV.n));
        MqttV.message.topic_name = topic_name;
        MqttV.message.payload = kPubPayload;
        MqttV.message.payload_len = PUB_PAYLOAD_LEN;
        MqttV.message.qos = 1;
        MqttV.packet.packet_id = 0x1234;
        DBENCH_BULK("Mqtt.build_publish q1", 50000, PUB_PAYLOAD_LEN, (Mqtt.build_publish(mqtt_work), sink += MqttV.n));
        MqttV.filter.topic_filter = topic_filter;
        MqttV.filter.qos = 1;
        DBENCH_OP("Mqtt.build_subscribe", 100000, (Mqtt.build_subscribe(mqtt_work), sink += MqttV.n));
        MqttV.packet.remaining_length = PROTOCORE_MQTT_REMAINING_LENGTH_MAX;
        DBENCH_OP("Mqtt.encode_remaining_length", 200000, (Mqtt.encode_remaining_length(mqtt_work), sink += MqttV.n));
        MqttV.buf.in = pkt;
        MqttV.buf.avail = pkt_len;
        DBENCH_OP("Mqtt.parse_fixed_header", 200000, (Mqtt.parse_fixed_header(mqtt_work), sink += MqttV.n));
        // The variable header starts after the fixed header.
        MqttV.buf.in = pkt + MqttV.n;
        MqttV.buf.avail = MqttV.packet.remaining_length;
        DBENCH_OP("Mqtt.parse_publish", 100000, (Mqtt.parse_publish(mqtt_work), sink += MqttV.message.topic_len));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("mqtt")
