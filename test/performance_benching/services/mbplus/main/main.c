// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Modbus Plus HDLC token-bus codec (services/fieldbus/mbplus):
// the CRC-16/X-25 FCS, the HDLC frame builder (7E addr ctrl payload CRClo CRChi 7E), the frame
// validator/parser, and the token-rotation ring helper - all pure (no heap, no stdlib, no bus). Like
// performance_benching/device/modbus, this is a pure protocol codec with no hardware involved: the physical 1 Mbit/s
// Modbus Plus token bus is hardware-gated and out of scope on this rig. Thus every call here exercises
// the real deterministic frame + token-MAC production code path directly.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/mbplus -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/mbplus/mbplus.h"

static embed_u8 mbplus_work[16]; // the borrow an entry takes; Mbplus never reads it

void dbench_run(void)
{
    // CRC-16/X-25 check vector: CRC of "123456789" == 0x906E (from test/test_mbplus/test_mbplus.cpp).
    static const embed_u8 crc_vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    // A realistic data-frame payload: Modbus Plus routing byte + a Modbus read PDU (from the test).
    static const embed_u8 payload[3] = {0x10, 0x03, 0x00};
    // A pre-built, known-good frame for the parse bench: station 5, data control, 3-byte payload.
    static embed_u8 frame[16];
    static embed_word frame_len = 0;
    MbplusV.build_args.address = 5;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = payload;
    MbplusV.build_args.payload_len = EMBED_SIZEOF(payload);
    MbplusV.build_args.out = frame;
    MbplusV.build_args.cap = EMBED_SIZEOF(frame);
    Mbplus.build(mbplus_work);
    frame_len = MbplusV.n;

    static embed_u8 out[32];

    for (;;)
    {
        DBENCH_BANNER("mbplus");
        volatile embed_word sink = 0;
        volatile embed_u16 sink16 = 0;
        volatile embed_u8 sink8 = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        // CRC-16/X-25 FCS over the 9-byte check vector - bulk op. Thus we also get ns/byte + MB/s.
        MbplusV.crc_args.bytes = crc_vec;
        MbplusV.crc_args.len = EMBED_SIZEOF(crc_vec);
        DBENCH_BULK("Mbplus.crc (X-25)", 100000, EMBED_SIZEOF(crc_vec),
                    sink16 += (Mbplus.crc(mbplus_work), MbplusV.value));
        // Build a full HDLC data frame (flags + addr + ctrl + payload + CRC).
        MbplusV.build_args.address = 5;
        MbplusV.build_args.control = MBPLUS_CTRL_DATA;
        MbplusV.build_args.payload = payload;
        MbplusV.build_args.payload_len = EMBED_SIZEOF(payload);
        MbplusV.build_args.out = out;
        MbplusV.build_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Mbplus.build (data+3B)", 50000, sink += (Mbplus.build(mbplus_work), MbplusV.n));
        // Validate flags + CRC and parse the pre-built frame.
        MbPlusFrame f;
        MbplusV.parse_args.frame = frame;
        MbplusV.parse_args.len = frame_len;
        MbplusV.parse_args.out = &f;
        DBENCH_OP("Mbplus.parse", 50000, sinkb = (Mbplus.parse(mbplus_work), MbplusV.ok));
        // Token-ring rotation helper (the token-bus MAC's next-holder computation).
        MbplusV.next_token_args.current = sink8;
        MbplusV.next_token_args.max_station = 64;
        DBENCH_OP("Mbplus.next_token", 200000, sink8 += (Mbplus.next_token(mbplus_work), MbplusV.value));

        (void)sink;
        (void)sink16;
        (void)sink8;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("mbplus")
