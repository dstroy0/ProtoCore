// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the HART / HART-IP codec (services/fieldbus/hart): building and parsing
// the HART command frame - [delimiter][address...][command][byte-count][data...][checksum] with the
// longitudinal XOR check byte, short (1-byte) and long (5-byte unique-ID) addressing - plus the
// longitudinal XOR checksum itself and the 8-octet HART-IP message header. All pure, zero heap, no
// stdlib. A pure protocol codec with no hardware involved (like performance_benching/device/modbus). Thus every call
// here exercises the real production code path. The FSK physical layer (a HART modem IC over UART)
// and the HART-IP UDP/TCP transport are deliberately out of scope - this rig has no modem attached
// and does no network I/O; only the deterministic CPU-side wire codec is ever benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/hart -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/hart/hart.h"

static embed_u8 hart_work[16]; // the borrow an entry takes; Hart never reads it

void dbench_run(void)
{
    // Command 0 (read unique id), STX, primary-master short address 0x80, no data -> [02 80 00 00 82].
    static const embed_u8 addr_short = 0x80;

    // Long-address (5-byte unique-ID) STX request, command 0x03, no data (from test_build_long_address).
    static const embed_u8 addr_long[5] = {0x86, 0x01, 0x02, 0x03, 0x04};

    // A known-good short-address frame carrying a 3-byte payload, built once so the parse/checksum
    // benches run over real, spec-conformant bytes (cmd 0x2A, data 11 22 33 - the roundtrip vector).
    static const embed_u8 parse_data[3] = {0x11, 0x22, 0x33};
    static embed_u8 parse_frame[16];
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = &addr_short;
    HartV.build_args.addr_len = 1;
    HartV.build_args.command = 0x2A;
    HartV.build_args.data = parse_data;
    HartV.build_args.data_len = EMBED_SIZEOF(parse_data);
    HartV.build_args.out = parse_frame;
    HartV.build_args.cap = EMBED_SIZEOF(parse_frame);
    Hart.build(hart_work);
    embed_word parse_len = HartV.n;

    static embed_u8 out[64];

    for (;;)
    {
        DBENCH_BANNER("hart");
        volatile embed_word sink = 0;
        volatile embed_u8 sink8 = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        // Build a short-address command 0 frame (no data).
        HartV.build_args.delimiter = HART_DELIM_STX;
        HartV.build_args.addr = &addr_short;
        HartV.build_args.addr_len = 1;
        HartV.build_args.command = 0x00;
        HartV.build_args.data = EMBED_NULL;
        HartV.build_args.data_len = 0;
        HartV.build_args.out = out;
        HartV.build_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Hart.build short cmd0", 100000, sink += (Hart.build(hart_work), HartV.n));

        // Build a long-address (5-byte) command 3 frame.
        HartV.build_args.delimiter = (embed_u8)(HART_DELIM_STX | HART_DELIM_LONG_ADDR);
        HartV.build_args.addr = addr_long;
        HartV.build_args.addr_len = 5;
        HartV.build_args.command = 0x03;
        HartV.build_args.data = EMBED_NULL;
        HartV.build_args.data_len = 0;
        HartV.build_args.out = out;
        HartV.build_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Hart.build long addr", 100000, sink += (Hart.build(hart_work), HartV.n));

        // Parse + checksum-verify a known-good short-address frame with data.
        HartFrame f;
        HartV.parse_args.frame = parse_frame;
        HartV.parse_args.len = parse_len;
        HartV.parse_args.out = &f;
        DBENCH_OP("Hart.parse w/data", 100000, sinkb ^= (Hart.parse(hart_work), HartV.ok));

        // Longitudinal XOR checksum over the full frame's byte span (bulk throughput).
        HartV.checksum_args.bytes = parse_frame;
        HartV.checksum_args.len = parse_len;
        DBENCH_BULK("Hart.checksum", 100000, parse_len, sink8 ^= (Hart.checksum(hart_work), HartV.value));

        // Build the 8-octet HART-IP message header.
        HartV.ip_build_header_args.msg_type = HARTIP_MSG_REQUEST;
        HartV.ip_build_header_args.msg_id = HARTIP_ID_TOKEN_PDU;
        HartV.ip_build_header_args.status = 0;
        HartV.ip_build_header_args.seq = 0x1234;
        HartV.ip_build_header_args.total_len = 13;
        HartV.ip_build_header_args.out = out;
        HartV.ip_build_header_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Hart.ip_build_header", 200000, sink += (Hart.ip_build_header(hart_work), HartV.n));

        (void)sink;
        (void)sink8;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("hart")
