// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the MQTT 3.1.1 client codec: the pure packet build/parse hot ops that the device runs as
// an MQTT client. They are pc_mqtt_build_connect / pc_mqtt_build_publish, and pc_mqtt_parse_publish (the
// inbound-message decode). All pure (no sockets, no heap); the transport (mqtt_connect etc.) is device-only. Thus the
// codec links standalone. The device number comes from the rig /bench endpoint; this host ns/op + MB/s is a relative
// baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_MQTT=1 test/performance_benching/services/mqtt/host.c
//   src/services/iot/mqtt/mqtt.c src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c -o
//   /tmp/bm && /tmp/bm (utf8.h is header-only)
// ```

#define PROTOCORE_ENABLE_MQTT 1
#include "services/iot/mqtt/mqtt/mqtt.h"

#include "host_bench.h"

int main(void)
{
    MqttConnectOpts opts = {0};
    opts.client_id = "pc-s3-rig";
    opts.keepalive_s = 60;
    opts.clean_session = EMBED_TRUE;

    const char *topic = "factory/line1/sensor/temp";
    const embed_u8 payload[] = "{\"v\":21.4,\"u\":\"C\",\"ts\":1720700000}";
    const embed_word plen = EMBED_SIZEOF(payload) - 1;

    embed_u8 conn[256], pub[256];
    // The builders declare no storage. The caller lends the scratch where the call assembles the variable header and
    // payload, before the call knows the length of the fixed header.
    static embed_u8 scratch[256];
    embed_word clen = pc_mqtt_build_connect(conn, EMBED_SIZEOF(conn), &opts, scratch, EMBED_SIZEOF(scratch));
    embed_word publen = pc_mqtt_build_publish(pub, EMBED_SIZEOF(pub), topic, payload, plen, 1, 0x1234, EMBED_FALSE,
                                              EMBED_FALSE, scratch, EMBED_SIZEOF(scratch));

    hbench_header();

    // build CONNECT: the packet the client sends on connect.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(1000000,
                  sink += pc_mqtt_build_connect(conn, EMBED_SIZEOF(conn), &opts, scratch, EMBED_SIZEOF(scratch)), ns);
        hbench_row("mqtt", "build CONNECT", ns, (double)clen);
        (void)sink;
    }
    // build PUBLISH (QoS 1): the publish hot op.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(1000000,
                  sink += pc_mqtt_build_publish(pub, EMBED_SIZEOF(pub), topic, payload, plen, 1, 0x1234, EMBED_FALSE,
                                                EMBED_FALSE, scratch, EMBED_SIZEOF(scratch)),
                  ns);
        hbench_row("mqtt", "build PUBLISH (qos1)", ns, (double)publen);
        (void)sink;
    }
    // parse PUBLISH: the inbound-message decode (fixed header + variable header + payload).
    {
        char tbuf[128];
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            1000000,
            {
                embed_u8 type = 0;
                embed_u8 flags = 0;
                embed_u32 rl = 0;
                embed_word hlen = 0;
                if (pc_mqtt_parse_fixed_header(pub, publen, &type, &flags, &rl, &hlen))
                {
                    const embed_u8 *pl = EMBED_NULL;
                    embed_word tl = 0;
                    embed_word pll = 0;
                    embed_u16 pid = 0;
                    sink += pc_mqtt_parse_publish(pub + hlen, rl, flags, tbuf, EMBED_SIZEOF(tbuf), &tl, &pl, &pll, &pid)
                                ? 1
                                : 0;
                }
            },
            ns);
        hbench_row("mqtt", "parse PUBLISH", ns, (double)publen);
        (void)sink;
    }

    return 0;
}
