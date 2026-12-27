// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Allen-Bradley DF1 full-duplex frame codec
// (services/fieldbus/df1): the BCC and CRC-16/ARC checksums, the frame builder (DLE STX + DLE
// byte-stuffing + DLE ETX + check), and the validating, un-stuffing parser - all pure (no
// heap, no UART). Worked example for performance_benching/device/<service>/: a pure protocol codec with no
// hardware involved. Thus every call here exercises the real production code path (contrast
// with performance_benching/device/ads1115, a peripheral driver where the bus transaction itself is
// stubbed). Vectors below are copied straight out of test/test_df1/test_df1.cpp
// (test_bcc_vector, test_crc_vector, test_round_trip_bcc, test_round_trip_crc) - already
// known-good against AB pub. 1770-6.5.16; out of scope: the serial UART transport itself,
// which DF1 rides on but this codec never touches.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/df1 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/df1/df1.h"

static embed_u8 df1_work[16]; // the borrow an entry takes; Df1 never reads it

void dbench_run(void)
{
    // test_bcc_vector: 0x07 + 0x19 = 0x20 -> BCC 0xE0.
    static const embed_u8 bcc_data[] = {0x07, 0x19};
    // test_crc_vector: CRC-16/ARC of "123456789" is the standard check-value string.
    static const embed_u8 crc_data[] = "123456789";

    // test_round_trip_bcc: two embedded DLE (0x10) bytes, exercises byte-stuffing.
    static const embed_u8 bcc_frame_data[] = {0x10, 0x05, 0x10, 0xAB};
    // test_round_trip_crc: includes one embedded DLE (0x10) byte.
    static const embed_u8 crc_frame_data[] = {0x00, 0x05, 0x0F, 0x00, 0x10, 0x42};

    static embed_u8 bcc_frame[32];
    static embed_u8 crc_frame[32];
    Df1V.build_frame_args.buf = bcc_frame;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(bcc_frame);
    Df1V.build_frame_args.data = bcc_frame_data;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(bcc_frame_data);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word bcc_frame_len = Df1V.n;
    Df1V.build_frame_args.buf = crc_frame;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(crc_frame);
    Df1V.build_frame_args.data = crc_frame_data;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(crc_frame_data);
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    embed_word crc_frame_len = Df1V.n;

    static embed_u8 out[32];

    for (;;)
    {
        DBENCH_BANNER("df1");
        volatile embed_word sink = 0;
        volatile embed_u16 sink16 = 0;
        embed_word out_len;

        Df1V.bcc_args.data = bcc_data;
        Df1V.bcc_args.len = EMBED_SIZEOF(bcc_data);
        DBENCH_BULK("Df1.bcc", 200000, EMBED_SIZEOF(bcc_data), sink += (Df1.bcc(df1_work), Df1V.value));

        Df1V.crc_args.data = crc_data;
        Df1V.crc_args.len = EMBED_SIZEOF(crc_data) - 1;
        DBENCH_BULK("Df1.crc", 100000, EMBED_SIZEOF(crc_data) - 1, sink16 += (Df1.crc(df1_work), Df1V.u16));

        Df1V.build_frame_args.buf = bcc_frame;
        Df1V.build_frame_args.cap = EMBED_SIZEOF(bcc_frame);
        Df1V.build_frame_args.data = bcc_frame_data;
        Df1V.build_frame_args.data_len = EMBED_SIZEOF(bcc_frame_data);
        Df1V.build_frame_args.check = DF1_CHECK_BCC;
        DBENCH_OP("Df1.build_frame BCC", 50000, sink += (Df1.build_frame(df1_work), Df1V.n));

        Df1V.build_frame_args.buf = crc_frame;
        Df1V.build_frame_args.cap = EMBED_SIZEOF(crc_frame);
        Df1V.build_frame_args.data = crc_frame_data;
        Df1V.build_frame_args.data_len = EMBED_SIZEOF(crc_frame_data);
        Df1V.build_frame_args.check = DF1_CHECK_CRC;
        DBENCH_OP("Df1.build_frame CRC", 50000, sink += (Df1.build_frame(df1_work), Df1V.n));

        Df1V.parse_frame_args.buf = bcc_frame;
        Df1V.parse_frame_args.len = bcc_frame_len;
        Df1V.parse_frame_args.check = DF1_CHECK_BCC;
        Df1V.parse_frame_args.out = out;
        Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
        Df1V.parse_frame_args.out_len = &out_len;
        DBENCH_OP("Df1.parse_frame BCC", 50000, sink += (Df1.parse_frame(df1_work), Df1V.ok));

        Df1V.parse_frame_args.buf = crc_frame;
        Df1V.parse_frame_args.len = crc_frame_len;
        Df1V.parse_frame_args.check = DF1_CHECK_CRC;
        Df1V.parse_frame_args.out = out;
        Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
        Df1V.parse_frame_args.out_len = &out_len;
        DBENCH_OP("Df1.parse_frame CRC", 50000, sink += (Df1.parse_frame(df1_work), Df1V.ok));

        (void)sink;
        (void)sink16;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("df1")
