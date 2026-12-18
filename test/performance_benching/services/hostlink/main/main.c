// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Omron Host Link (C-mode) frame codec (services/fieldbus/hostlink):
// the FCS (an 8-bit XOR over the ASCII body), the command builder (Hostlink.build: @UU + header +
// text + FCS + *CR), the FCS-validating parser (Hostlink.parse), and the response end-code reader
// (Hostlink.end_code). Every operation here is pure - no heap, no sockets, no UART - so this is
// like performance_benching/device/modbus, a pure protocol codec where each call exercises the real production code
// path. The RS-232/485 serial transport is the application's responsibility and is deliberately out
// of scope (nothing is wired to this rig). Only the deterministic CPU-side framing is benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/hostlink -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/hostlink/hostlink.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t hostlink_work[16]; // the borrow an entry takes; Hostlink never reads it

void dbench_run(void)
{
    // Known-good, spec-conformant vectors straight out of test/test_hostlink/test_hostlink.cpp.
    // Body "@00RD00000010" has FCS 0x57; the DM-read frame is "@00RD0000001057*\r" (17 chars).
    static const char body[] = "@00RD00000010";
    const size_t body_len = sizeof(body) - 1; // exclude the NUL

    static char frame[32];
    HostlinkV.build_args.buf = frame;
    HostlinkV.build_args.cap = sizeof(frame);
    HostlinkV.build_args.node = 0;
    HostlinkV.build_args.header_code = "RD";
    HostlinkV.build_args.text = "00000010";
    HostlinkV.build_args.text_len = 8;
    Hostlink.build(hostlink_work);
    const size_t frame_len = HostlinkV.n;

    static char outbuf[32];

    for (;;)
    {
        DBENCH_BANNER("hostlink");
        volatile uint32_t sink = 0;

        // FCS: 8-bit XOR over the ASCII body (throughput over the frame body bytes).
        HostlinkV.fcs_args.data = body;
        HostlinkV.fcs_args.len = body_len;
        DBENCH_BULK("Hostlink.fcs", 100000, body_len, sink += (Hostlink.fcs(hostlink_work), HostlinkV.value));

        // Build a full DM-read command frame (@UU + header + text + FCS + *CR).
        HostlinkV.build_args.buf = outbuf;
        HostlinkV.build_args.cap = sizeof(outbuf);
        HostlinkV.build_args.node = 0;
        HostlinkV.build_args.header_code = "RD";
        HostlinkV.build_args.text = "00000010";
        HostlinkV.build_args.text_len = 8;
        DBENCH_OP("Hostlink.build RD", 100000, sink += (Hostlink.build(hostlink_work), HostlinkV.n));

        // Parse + FCS-validate a complete frame.
        HostlinkFrame f;
        HostlinkV.parse_args.buf = frame;
        HostlinkV.parse_args.len = frame_len;
        HostlinkV.parse_args.out = &f;
        DBENCH_OP("Hostlink.parse", 100000, sink += (Hostlink.parse(hostlink_work), HostlinkV.ok));

        // Read the response end code (first 2 text chars) off an already-parsed frame.
        HostlinkV.parse_args.buf = frame;
        HostlinkV.parse_args.len = frame_len;
        HostlinkV.parse_args.out = &f;
        Hostlink.parse(hostlink_work);
        (void)HostlinkV.ok;
        uint8_t code = 0;
        HostlinkV.end_code_args.f = &f;
        HostlinkV.end_code_args.code = &code;
        DBENCH_OP("Hostlink.end_code", 200000, sink += (Hostlink.end_code(hostlink_work), HostlinkV.ok));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("hostlink")
