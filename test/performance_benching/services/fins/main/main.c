// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Omron FINS frame codec (services/fieldbus/fins): the command
// builder, the Memory Area Read convenience, and the command / response parsers - all pure (no
// heap, no sockets). FINS/UDP carries this frame directly (UDP provides integrity. Thus there is no
// checksum to bench). The send itself is the app's concern and is out of scope here. Worked example
// for performance_benching/device/<service>/: a pure protocol codec with no hardware involved. Thus every call here
// exercises the real production code path (contrast with performance_benching/device/ads1115, a peripheral driver
// where the bus transaction itself is stubbed).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/fins -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/fins/fins.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t fins_work[16]; // the borrow an entry takes; Fins never reads it

static FinsHeader make_header()
{
    FinsHeader h = {};
    h.icf = FINS_ICF_COMMAND; // 0x80
    h.rsv = 0x00;
    h.gct = 0x02;
    h.dna = 0x00;
    h.da1 = 0x01; // destination node 1
    h.da2 = 0x00;
    h.sna = 0x00;
    h.sa1 = 0x02; // source node 2
    h.sa2 = 0x00;
    h.sid = 0x2A;
    return h;
}

void dbench_run(void)
{
    const FinsHeader h = make_header();
    const uint8_t params[] = {0xAB, 0xCD};
    uint8_t cmd_buf[32];
    uint8_t mar_buf[32];

    // Pre-build a command frame once so the parse benches have real, known-good bytes to chew on
    // (same bytes as test_build_command_bytes / test_parse_command in test/test_fins).
    uint8_t parse_src[32];
    FinsV.build_command_args.buf = parse_src;
    FinsV.build_command_args.cap = sizeof(parse_src);
    FinsV.build_command_args.h = &h;
    FinsV.build_command_args.mrc = 0x01;
    FinsV.build_command_args.src = 0x01;
    FinsV.build_command_args.params = params;
    FinsV.build_command_args.params_len = sizeof(params);
    Fins.build_command(fins_work);
    size_t parse_src_len = FinsV.n;

    // A normal-completion response frame (same bytes as test_parse_response_ok).
    const uint8_t resp_ok[] = {
        0xC0, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00, 0x2A, // response header
        0x01, 0x01,                                                 // echoed MRC/SRC
        0x00, 0x00,                                                 // MRES/SRES = normal
        0x12, 0x34, 0x56, 0x78                                      // 2 data words
    };

    for (;;)
    {
        DBENCH_BANNER("fins");
        volatile size_t sink = 0;
        FinsCommand cmd_out;
        FinsResponse resp_out;

        FinsV.build_command_args.buf = cmd_buf;
        FinsV.build_command_args.cap = sizeof(cmd_buf);
        FinsV.build_command_args.h = &h;
        FinsV.build_command_args.mrc = 0x05;
        FinsV.build_command_args.src = 0x01;
        FinsV.build_command_args.params = params;
        FinsV.build_command_args.params_len = sizeof(params);
        DBENCH_OP("Fins.build_command", 50000, sink += (Fins.build_command(fins_work), FinsV.n));
        FinsV.build_memory_area_read_args.buf = mar_buf;
        FinsV.build_memory_area_read_args.cap = sizeof(mar_buf);
        FinsV.build_memory_area_read_args.h = &h;
        FinsV.build_memory_area_read_args.area = 0xB0;
        FinsV.build_memory_area_read_args.address = 100;
        FinsV.build_memory_area_read_args.bit = 0;
        FinsV.build_memory_area_read_args.count = 10;
        DBENCH_OP("Fins.build_memory_area_read", 50000, sink += (Fins.build_memory_area_read(fins_work), FinsV.n));
        FinsV.parse_command_args.buf = parse_src;
        FinsV.parse_command_args.len = parse_src_len;
        FinsV.parse_command_args.out = &cmd_out;
        DBENCH_OP("Fins.parse_command", 50000, sink += (Fins.parse_command(fins_work), FinsV.ok) ? 1 : 0);
        FinsV.parse_response_args.buf = resp_ok;
        FinsV.parse_response_args.len = sizeof(resp_ok);
        FinsV.parse_response_args.out = &resp_out;
        DBENCH_OP("Fins.parse_response", 50000, sink += (Fins.parse_response(fins_work), FinsV.ok) ? 1 : 0);
        (void)sink;

        DBENCH_DONE();
    }
}

DBENCH_MAIN("fins")
