// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SAE J1939 codec (services/fieldbus/j1939): the pure CPU-side
// packing/parsing that a J1939-over-CAN bridge runs on every frame. Benched here:
//   - J1939.encode_id / J1939.decode_id : the 29-bit extended-id <-> {priority,PGN,SA,DA}
//     bit pack + unpack (PDU2 broadcast form) that every transmit/receive touches;
//   - J1939.build_message : compose a single-frame (<=8 octet) message (id encode + 0xFF pad +
//     payload copy);
//   - J1939.build_request : build a Request-PGN frame (the common "give me PGN X" query);
//   - J1939.build_bam_cm : build the BAM Transport-Protocol announce for a multi-packet message;
//   - a full BAM reassembly (J1939.tp_feed over the announce + every TP.DT packet), reported as
//     throughput over the reassembled message - the reassembler is the hottest receive path.
// All of the above are pure and deterministic. The physical CAN layer (the ESP32 TWAI peripheral or
// an MCP2515 over SPI) is deliberately out of scope: this codec never touches the wire - the app
// hands it a received CanFrame or transmits one a builder filled in - so there is nothing hardware
// to stub, exactly like the host test test/test_j1939/.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/j1939 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/j1939/j1939.h"
#include "shared/can/can.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Pre-built frames for the Transport-Protocol reassembly bench: built once (below), then fed to the
// reassembler many times so the timed loop measures only decode + validate + memcpy, not frame build.
static CanFrame g_tp_cm;
static CanFrame g_tp_dt[3];
static uint8_t g_tp_packets;
static J1939TpRx g_tp_rx;

// Full BAM reassembly of a 16-octet message: reset the context, feed the announce, then feed every
// TP.DT data packet in order. Returns the final reassembler verdict (J1939_TP_COMPLETE on success).
static J1939TpResult j1939_tp_reassemble(void)
{
    J1939V.tp_reset_args.rx = &g_tp_rx;
    J1939.tp_reset(protocore_j1939_span());
    J1939V.tp_feed_args.rx = &g_tp_rx;
    J1939V.tp_feed_args.f = &g_tp_cm;
    J1939.tp_feed(protocore_j1939_span());
    J1939TpResult r = J1939_TP_IGNORED;
    for (uint8_t s = 0; s < g_tp_packets; s++)
    {
        J1939V.tp_feed_args.rx = &g_tp_rx;
        J1939V.tp_feed_args.f = &g_tp_dt[s];
        J1939.tp_feed(protocore_j1939_span());
        r = J1939V.tp;
    }
    return r;
}

void dbench_run(void)
{
    // Realistic sample data lifted from test/test_j1939/: a PDU2 (broadcast, PF>=240) engine-ish PGN,
    // a source address, and an 8-octet payload.
    const uint8_t priority = 6;
    const uint32_t pgn = 0x00FEEE; // PDU2 broadcast PGN (PF = 0xFE)
    const uint8_t sa = 0x21;
    const uint8_t da = J1939_ADDR_GLOBAL;
    static const uint8_t payload8[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

    // A pre-encoded id to feed the decode bench (the encode step is timed separately below).
    uint32_t enc_id = 0;
    J1939V.encode_id_args.id = &enc_id;
    J1939V.encode_id_args.priority = priority;
    J1939V.encode_id_args.pgn = pgn;
    J1939V.encode_id_args.sa = sa;
    J1939V.encode_id_args.da = da;
    J1939.encode_id(protocore_j1939_span());

    // Build the TP reassembly fixtures once: a 16-octet BAM message split into 3 TP.DT packets.
    static uint8_t tp_msg[16];
    for (int i = 0; i < 16; i++)
    {
        tp_msg[i] = (uint8_t)(0xA0 + i);
    }
    const uint32_t tp_pgn = 0x00FECA; // DM1-style broadcast PGN
    J1939V.build_bam_cm_args.out = &g_tp_cm;
    J1939V.build_bam_cm_args.sa = sa;
    J1939V.build_bam_cm_args.pgn = tp_pgn;
    J1939V.build_bam_cm_args.total_size = 16;
    J1939.build_bam_cm(protocore_j1939_span());
    J1939V.tp_num_packets_args.total_size = 16;
    J1939.tp_num_packets(protocore_j1939_span());
    g_tp_packets = J1939V.u8; // 3
    for (uint8_t seq = 1; seq <= g_tp_packets; seq++)
    {
        uint16_t off = (uint16_t)((seq - 1) * J1939_TP_DT_LEN);
        uint8_t len = (uint8_t)((16 - off) < J1939_TP_DT_LEN ? (16 - off) : J1939_TP_DT_LEN);
        J1939V.build_tp_dt_args.out = &g_tp_dt[seq - 1];
        J1939V.build_tp_dt_args.sa = sa;
        J1939V.build_tp_dt_args.da = J1939_ADDR_GLOBAL;
        J1939V.build_tp_dt_args.seq = seq;
        J1939V.build_tp_dt_args.chunk = tp_msg + off;
        J1939V.build_tp_dt_args.chunk_len = len;
        J1939.build_tp_dt(protocore_j1939_span());
    }

    static CanFrame frame;
    J1939Id decoded;

    for (;;)
    {
        DBENCH_BANNER("j1939");
        volatile uint32_t sink = 0;

        DBENCH_OP("J1939.encode_id (PDU2)", 200000, {
            uint32_t _id = 0;
            J1939V.encode_id_args.id = &_id;
            J1939V.encode_id_args.priority = priority;
            J1939V.encode_id_args.pgn = pgn;
            J1939V.encode_id_args.sa = sa;
            J1939V.encode_id_args.da = da;
            J1939.encode_id(protocore_j1939_span());
            sink += J1939V.ok ? _id : 0;
        });
        J1939V.decode_id_args.id = enc_id;
        J1939V.decode_id_args.out = &decoded;
        DBENCH_OP("J1939.decode_id", 200000,
                  sink += (J1939.decode_id(protocore_j1939_span()), J1939V.ok) ? decoded.pgn : 0);
        J1939V.build_message_args.out = &frame;
        J1939V.build_message_args.priority = priority;
        J1939V.build_message_args.pgn = pgn;
        J1939V.build_message_args.sa = sa;
        J1939V.build_message_args.da = da;
        J1939V.build_message_args.data = payload8;
        J1939V.build_message_args.len = 8;
        DBENCH_OP("J1939.build_message x8", 100000,
                  sink += (J1939.build_message(protocore_j1939_span()), J1939V.ok) ? frame.id : 0);
        J1939V.build_request_args.out = &frame;
        J1939V.build_request_args.sa = sa;
        J1939V.build_request_args.da = 0x00;
        J1939V.build_request_args.requested_pgn = 0x00FEEC;
        DBENCH_OP("J1939.build_request", 100000,
                  sink += (J1939.build_request(protocore_j1939_span()), J1939V.ok) ? frame.id : 0);
        J1939V.build_bam_cm_args.out = &frame;
        J1939V.build_bam_cm_args.sa = sa;
        J1939V.build_bam_cm_args.pgn = tp_pgn;
        J1939V.build_bam_cm_args.total_size = 16;
        DBENCH_OP("J1939.build_bam_cm", 100000,
                  sink += (J1939.build_bam_cm(protocore_j1939_span()), J1939V.ok) ? frame.id : 0);
        DBENCH_BULK("j1939 TP reassemble 16B", 50000, 16, sink += (uint32_t)j1939_tp_reassemble());

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("j1939")
