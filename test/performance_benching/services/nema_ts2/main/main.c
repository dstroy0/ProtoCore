// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the NEMA TS 2 traffic-cabinet SDLC frame codec
// (services/transportation/nema_ts2): the CRC-16/X-25 frame check sequence, the frame build
// ([address][control][frame-type][data...][FCS lo][FCS hi]) and the parse+FCS-validate path - all
// pure (no heap, no I/O). Like performance_benching/device/modbus, this is a pure protocol codec with no hardware
// involved. Thus every call here exercises the real production code path. The synchronous SDLC serial
// PHY and the BIU/MMU/detector bus timing are the hardware-gated half of TS 2 and are deliberately
// out of scope - this rig has no cabinet bus attached. Thus only the deterministic CPU-side codec is
// ever benched. Sample bytes are the known-good, spec-conformant vectors from
// test/test_nema_ts2/test_nema_ts2.cpp (the CRC-16/X-25 check value 0x906E and a command frame).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/nema_ts2 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/transportation/nema_ts2/nema_ts2.h"

void dbench_run(void)
{
    // CRC-16/X-25 canonical check vector "123456789" (must yield 0x906E) - the checksum throughput case.
    static const embed_u8 chk[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

    // A controller -> BIU load-switch command frame (address 0x05, control 0x10, 3 data bytes), the
    // same shape the host test builds and parses.
    static const embed_u8 cmd_data[3] = {0x01, 0x02, 0x03};
    static embed_u8 frame[16];
    embed_word frame_len = protocore_nema_ts2_build(0x05, 0x10, NEMA_TS2_FT_CMD_LOADSWITCH, cmd_data,
                                                    EMBED_SIZEOF(cmd_data), frame, EMBED_SIZEOF(frame));

    static embed_u8 out[16];

    for (;;)
    {
        DBENCH_BANNER("nema_ts2");
        volatile embed_u16 sink16 = 0;
        volatile embed_word sinksz = 0;
        volatile embed_bool sinkb = EMBED_FALSE;
        NemaTs2Frame parsed;

        // FCS-16 (CRC-16/X-25) over the 9-byte check vector - reports MB/s.
        DBENCH_BULK("protocore_nema_ts2_crc x25 (9B)", 50000, EMBED_SIZEOF(chk),
                    sink16 += protocore_nema_ts2_crc(chk, EMBED_SIZEOF(chk)));
        // Build a full command frame (header + memcpy(data) + FCS-16).
        DBENCH_OP("protocore_nema_ts2_build cmd+3B", 50000,
                  sinksz += protocore_nema_ts2_build(0x05, 0x10, NEMA_TS2_FT_CMD_LOADSWITCH, cmd_data,
                                                     EMBED_SIZEOF(cmd_data), out, EMBED_SIZEOF(out)));
        // Validate the FCS and parse a well-formed command frame.
        DBENCH_OP("protocore_nema_ts2_parse cmd+3B", 50000,
                  sinkb ^= protocore_nema_ts2_parse(frame, frame_len, &parsed));
        (void)sink16;
        (void)sinksz;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("nema_ts2")
