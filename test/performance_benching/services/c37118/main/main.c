// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the IEEE C37.118.2 synchrophasor frame codec
// (services/energy/c37118): the CRC-CCITT, the frame builder (Command frame + an arbitrary-payload
// Data frame), and the CRC-validating parser (frame header fields + the Command-frame data
// word) - all pure (no heap, no sockets). Worked example for performance_benching/device/<service>/: a pure
// protocol codec with no hardware involved (contrast with performance_benching/device/ads1115, a peripheral
// driver where the bus transaction itself is stubbed). Thus every call here exercises the real
// production code path. Out of scope: PMU/PDC transport (this rig has no serial/UDP link to a
// real PMU) and the message-type-specific contents of Data/Config frames beyond the fixed
// header this codec frames.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/c37118 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/energy/c37118/c37118.h"

void dbench_run(void)
{
    // Command frame fields, straight out of test/test_c37118/test_c37118.cpp
    // (test_command_round_trip): idcode 0x1234, soc 0x5F5E1100, fracsec 0x00ABCDEF,
    // cmd C37118_CMD_SEND_CFG2 -> an 18-octet frame.
    static embed_u8 cmd_buf[32];
    embed_word cmd_len = protocore_c37118_build_command(cmd_buf, EMBED_SIZEOF(cmd_buf), 0x1234, 0x5F5E1100, 0x00ABCDEF,
                                                        C37118_CMD_SEND_CFG2);

    // Data frame payload (STAT + a 4-byte value), straight out of test_data_frame_payload().
    static const embed_u8 data_payload[] = {0x00, 0x00, 0x12, 0x34, 0x56, 0x78};
    static embed_u8 data_buf[64];

    // A parsed Command frame, used to bench protocore_c37118_parse_command() in isolation.
    C37118Frame parsed_cmd;
    protocore_c37118_parse_frame(cmd_buf, cmd_len, &parsed_cmd);

    for (;;)
    {
        DBENCH_BANNER("c37118");

        volatile embed_u16 sink16 = 0;
        volatile embed_word sinksz = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        DBENCH_BULK("protocore_c37118_crc", 100000, (embed_word)(cmd_len - 2),
                    sink16 += protocore_c37118_crc(cmd_buf, cmd_len - 2));

        DBENCH_OP("protocore_c37118_build_command", 50000,
                  sinksz += protocore_c37118_build_command(cmd_buf, EMBED_SIZEOF(cmd_buf), 0x1234, 0x5F5E1100,
                                                           0x00ABCDEF, C37118_CMD_SEND_CFG2));

        DBENCH_OP("protocore_c37118_build_frame (data)", 50000,
                  sinksz +=
                  protocore_c37118_build_frame(data_buf, EMBED_SIZEOF(data_buf), C37118_TYPE_DATA, C37118_VERSION_2011,
                                               60, 100, 200, data_payload, EMBED_SIZEOF(data_payload)));

        DBENCH_OP("protocore_c37118_parse_frame (cmd)", 50000,
                  sinkb = protocore_c37118_parse_frame(cmd_buf, cmd_len, &parsed_cmd));

        embed_u16 cmd_out = 0;
        DBENCH_OP("protocore_c37118_parse_command", 200000,
                  sinkb = protocore_c37118_parse_command(&parsed_cmd, &cmd_out));

        (void)sink16;
        (void)sinksz;
        (void)sinkb;
        (void)cmd_out;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("c37118")
