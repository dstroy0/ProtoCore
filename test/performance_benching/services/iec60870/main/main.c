// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the IEC 60870-5-101/-104 telecontrol codec
// (services/energy/iec60870). Like performance_benching/device/modbus, this is a pure protocol codec with no hardware
// involved. Thus every call here exercises the real production code path - there is no I2C/SPI/UART/
// socket to stub. What is benched, all deterministic and heap-free:
//   - protocore_iec104_build_i / protocore_iec104_parse - the -104 APCI (start + length + 4 control octets)
//     in its I-format, encode and decode.
//   - protocore_iec_asdu_build_header - the shared 6-octet ASDU header (type id, VSQ, COT, common addr).
//   - protocore_iec101_build_variable / protocore_iec101_parse - the -101 FT1.2 variable-length link frame
//     (68 L L 68 C A <asdu> CS 16). These two walk the frame body to compute/verify the 8-bit sum
//     checksum. Thus they are timed as DBENCH_BULK to report ns/byte + MB/s over the whole frame.
//   - protocore_iec_get_ioa - reading the 3-octet little-endian Information Object Address.
// Out of scope: the per-type-id information elements (single/double point, measured values,
// commands) are the application's, not this framing layer. And no real -104 TCP socket or -101
// UART transport is touched - this rig has no peripherals attached.
//
// Sample frames are the known-good, spec-conformant byte vectors from test/test_iec60870.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/iec60870 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/energy/iec60870/iec60870.h"

void dbench_run(void)
{
    // A tiny spec-conformant ASDU (header only), straight out of test_iec60870.cpp.
    static const embed_u8 asdu[6] = {0x09, 0x01, 0x03, 0x00, 0x0A, 0x00};

    // Pre-build the two frames we will parse in the loop. Thus parse timing is not polluted by build.
    static embed_u8 i_frame[32];
    embed_word i_len = protocore_iec104_build_i(i_frame, EMBED_SIZEOF(i_frame), 100, 50, asdu, EMBED_SIZEOF(asdu));

    static embed_u8 var_frame[32];
    embed_word var_len = protocore_iec101_build_variable(var_frame, EMBED_SIZEOF(var_frame), IEC_FC_USER_DATA_CONFIRM,
                                                         0x01, asdu, EMBED_SIZEOF(asdu));

    // A 3-octet IOA (little-endian 0x123456) for the read benchmark.
    static const embed_u8 ioa_bytes[3] = {0x56, 0x34, 0x12};

    // Scratch output buffers for the encoders.
    static embed_u8 out[64];

    // A populated ASDU header to encode.
    IecAsduHeader hdr;
    hdr.type_id = IEC_TYPE_M_ME_NC_1;
    hdr.sq = EMBED_FALSE;
    hdr.count = 3;
    hdr.test = EMBED_FALSE;
    hdr.negative = EMBED_FALSE;
    hdr.cot = IEC_COT_SPONTANEOUS;
    hdr.orig_addr = 0;
    hdr.common_addr = 0x000A;

    for (;;)
    {
        DBENCH_BANNER("iec60870");
        volatile embed_word sink = 0;
        volatile embed_u32 sink32 = 0;

        // -104 APCI encode/decode (I-format).
        DBENCH_OP("protocore_iec104_build_i", 100000,
                  sink += protocore_iec104_build_i(out, EMBED_SIZEOF(out), 100, 50, asdu, EMBED_SIZEOF(asdu)));
        {
            Iec104Apci a;
            embed_word c;
            DBENCH_OP("protocore_iec104_parse", 100000, sink += protocore_iec104_parse(i_frame, i_len, &a, &c));
        }

        // Shared ASDU header encode.
        DBENCH_OP("protocore_iec_asdu_build_header", 200000,
                  sink += protocore_iec_asdu_build_header(out, EMBED_SIZEOF(out), &hdr));

        // -101 FT1.2 variable frame build + parse (both walk the body for the sum checksum).
        DBENCH_BULK("protocore_iec101_build_variable", 50000, var_len,
                    sink += protocore_iec101_build_variable(out, EMBED_SIZEOF(out), IEC_FC_USER_DATA_CONFIRM, 0x01,
                                                            asdu, (embed_u8)EMBED_SIZEOF(asdu)));
        {
            Iec101Frame f;
            embed_word c;
            DBENCH_BULK("protocore_iec101_parse (var)", 50000, var_len,
                        sink += protocore_iec101_parse(var_frame, var_len, &f, &c));
        }

        // 3-octet IOA read.
        DBENCH_OP("protocore_iec_get_ioa", 200000, sink32 += protocore_iec_get_ioa(ioa_bytes));

        (void)sink;
        (void)sink32;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("iec60870")
