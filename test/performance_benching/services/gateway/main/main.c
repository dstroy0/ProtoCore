// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the radio / wireless gateway bridge (server/net/gateway):
// protocore_gateway_uplink() envelopes a received southbound frame (src address / port / rssi / seq) and
// publishes it northbound (fail-closed on no sink / unknown port / rate cap), protocore_gateway_downlink()
// routes a command to a port's transmit callback, and protocore_gateway_topic() formats the routing key -
// all pure dispatch/bookkeeping (no heap). Worked example for performance_benching/device/<service>/: a pure
// protocol/dispatch codec, no hardware involved - the northbound publish and the southbound radio
// transmit are both callbacks (the seam a real MQTT/HTTP binding or a real LoRa/nRF24/CC1101 driver
// plugs into). Thus this rig benches the bridge itself with trivial stub callbacks standing in for
// both, exactly as test/test_gateway/test_gateway.cpp does on the host. No radio/SPI/I2C/UART/socket
// I/O occurs here - out of scope, same as the DMA + FORWARD-lane ingest that feeds a real port.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/gateway -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/net/gateway/gateway.h"

// Trivial northbound sink: accepts everything, does no work - stands in for the MQTT / HTTP /
// WebSocket / UDP publish a real binding would perform (see test_gateway.cpp's cap_uplink()).
embed_bool stub_uplink(const protocore_gateway_msg *, void *)
{
    return EMBED_TRUE;
}

// Trivial southbound transmit: accepts everything - stands in for the radio's SPI/UART write a
// real LoRa/nRF24/CC1101 driver would perform (see test_gateway.cpp's cap_tx()).
embed_bool stub_tx(embed_u8, embed_u16, const embed_u8 *, embed_u16, void *)
{
    return EMBED_TRUE;
}

void dbench_run(void)
{
    Gateway.reset(protocore_gateway_span());
    Gateway.set_uplink_cb(protocore_gateway_span(), stub_uplink, EMBED_NULL);

    // Receive-only port (no tx) for the uplink bench, unlimited rate cap so the publish path is
    // always taken (see test_gateway.cpp's test_uplink_envelopes_and_publishes()).
    protocore_gateway_port_config up_cfg = {};
    up_cfg.port_id = 0;
    up_cfg.kind = PROTOCORE_GW_LORA;
    up_cfg.tx = EMBED_NULL;
    up_cfg.rate_cap = 0;
    Gateway.add_port(protocore_gateway_span(), &up_cfg);

    // A second port with a tx callback for the downlink bench (see test_downlink_transmits()).
    protocore_gateway_port_config down_cfg = {};
    down_cfg.port_id = 1;
    down_cfg.kind = PROTOCORE_GW_NRF24;
    down_cfg.tx = stub_tx;
    down_cfg.rate_cap = 0;
    Gateway.add_port(protocore_gateway_span(), &down_cfg);

    // 2-byte payload, matches test_gateway.cpp's test_uplink_envelopes_and_publishes().
    static const embed_u8 up_payload[2] = {'h', 'i'};
    // 3-byte payload, matches test_gateway.cpp's test_downlink_transmits().
    static const embed_u8 down_payload[3] = {'c', 'm', 'd'};

    // Matches test_gateway.cpp's test_topic_format(): port 2, addr 0x42 -> "gw/2/66".
    protocore_gateway_msg topic_msg = {};
    topic_msg.port_id = 2;
    topic_msg.src_addr = 0x42;
    static char topic_buf[32];

    for (;;)
    {
        DBENCH_BANNER("gateway");
        volatile embed_bool sinkb = EMBED_FALSE;
        volatile embed_u16 sink16 = 0;
        DBENCH_OP("protocore_gateway_uplink (publish)", 50000,
                  sinkb = protocore_gateway_uplink(protocore_gateway_span(), 0, 0x42, up_payload,
                                                   EMBED_SIZEOF(up_payload), -50));
        // Fail-closed reject: port 9 was never registered. Thus find_port() walks the whole table and
        // the frame is dropped + counted, never published (see test_uplink_unknown_port_drops()).
        DBENCH_OP("protocore_gateway_uplink (drop:port)", 50000,
                  sinkb = protocore_gateway_uplink(protocore_gateway_span(), 9, 0x42, up_payload,
                                                   EMBED_SIZEOF(up_payload), -50));
        DBENCH_OP("protocore_gateway_downlink (tx)", 50000,
                  sinkb = protocore_gateway_downlink(protocore_gateway_span(), 1, 0x10, down_payload,
                                                     EMBED_SIZEOF(down_payload)));
        DBENCH_OP(
            "protocore_gateway_topic (format)", 100000,
            sink16 = protocore_gateway_topic(protocore_gateway_span(), &topic_msg, topic_buf, EMBED_SIZEOF(topic_buf)));
        (void)sinkb;
        (void)sink16;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("gateway")
