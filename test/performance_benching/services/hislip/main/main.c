// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the HiSLIP (IVI-6.1) message codec (services/instrumentation/hislip): the
// fixed 16-byte header build/parse (HS prologue + type + control + 32-bit MessageParameter + 64-bit
// PayloadLength, big-endian), the Initialize handshake build/parse, and the Data / DataEND framing
// that carries a SCPI payload. Every function here is a pure, zero-heap codec (the same class of
// service as performance_benching/device/modbus): the two TCP connections a real HiSLIP session runs over are the
// application's. Thus no sockets / transport are involved and every call exercises real production
// code. Sample vectors are the byte-exact IVI-6.1 worked examples lifted from test/test_hislip.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/hislip -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/instrumentation/hislip/hislip.h"

void dbench_run(void)
{
    // A known-good DataEND message (header + "*IDN?\n") for the parse path - the IVI-6.1 worked
    // example from test/test_hislip.cpp (test_build_dataend_vector).
    static const embed_u8 dataend_msg[] = {'H',  'S',  0x07, 0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
                                           0x00, 0x00, 0x00, 0x00, 0x06, '*',  'I',  'D',  'N',  '?',  '\n'};
    // A known-good Initialize message (client offers v1.0, vendor "XY"=0x5859, sub-address "hislip0").
    static embed_u8 init_msg[64];
    embed_word init_len = protocore_hislip_build_initialize(init_msg, EMBED_SIZEOF(init_msg),
                                                            PROTOCORE_HISLIP_VERSION_1_0, 0x5859, "hislip0");

    // A 512-byte SCPI-ish payload for the throughput (MB/s) build path.
    static embed_u8 big_payload[512];
    for (embed_word i = 0; i < EMBED_SIZEOF(big_payload); i++)
    {
        big_payload[i] = (embed_u8)('0' + (i % 10));
    }

    static embed_u8 out[16 + EMBED_SIZEOF(big_payload)];

    for (;;)
    {
        DBENCH_BANNER("hislip");
        volatile embed_word sink = 0;
        volatile embed_bool bsink = EMBED_FALSE;

        // 16-byte header build (prologue + type + control + BE param + BE length).
        DBENCH_OP("protocore_hislip_build_header", 100000,
                  sink += protocore_hislip_build_header(out, EMBED_SIZEOF(out), HISLIP_MSG_DATA_END, 0x01, 0xDEADBEEF,
                                                        0x0102030405060708ULL));
        // 16-byte header parse (prologue check + BE field decode).
        HislipHeader h;
        DBENCH_OP("protocore_hislip_parse_header", 100000,
                  bsink ^= protocore_hislip_parse_header(dataend_msg, EMBED_SIZEOF(dataend_msg), &h));

        // Initialize handshake: build (header + sub-address payload) and parse.
        DBENCH_OP("protocore_hislip_build_initialize", 50000,
                  sink += protocore_hislip_build_initialize(out, EMBED_SIZEOF(out), PROTOCORE_HISLIP_VERSION_1_0,
                                                            0x5859, "hislip0"));
        HislipInitialize init;
        DBENCH_OP("protocore_hislip_parse_initialize", 50000,
                  bsink ^= protocore_hislip_parse_initialize(init_msg, init_len, &init));

        // DataEND framing carrying a short SCPI query ("*IDN?\n").
        DBENCH_OP("protocore_hislip_build_dataend", 50000,
                  sink +=
                  protocore_hislip_build_data(out, EMBED_SIZEOF(out), EMBED_TRUE, 0, PROTOCORE_HISLIP_MESSAGE_ID_INIT,
                                              (const embed_u8 *)"*IDN?\n", 6));
        // Data framing over a 512-byte payload - reports MB/s of the header-build + memcpy path.
        DBENCH_BULK("protocore_hislip_build_data 512B", 20000, EMBED_SIZEOF(big_payload),
                    sink += protocore_hislip_build_data(out, EMBED_SIZEOF(out), EMBED_FALSE, 0, 0x00001000, big_payload,
                                                        EMBED_SIZEOF(big_payload)));

        (void)sink;
        (void)bsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("hislip")
