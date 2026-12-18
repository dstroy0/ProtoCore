// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the wired M-Bus / EN 13757 codec (services/fieldbus/mbus): the
// short/long link-layer frame builders (start/stop octets, doubled length, 8-bit sum checksum),
// the frame parser (which re-verifies that checksum), and the EN 13757-3 variable-data record
// walker (DIF/VIF, DIFE/VIFE extension chains, LVAR strings). Every function here is pure and
// zero-heap - the physical two-wire M-Bus is reached over a UART through a level converter that
// is the *application's* responsibility, not this codec's. Thus there is no bus I/O to stub and no
// peripheral is touched (contrast performance_benching/device/ads1115, where the I2C half is out of scope). This
// is a pure-protocol-codec worked example just like performance_benching/device/modbus.
//
// The record body benched below is copied verbatim from test/test_mbus/test_mbus.cpp
// (test_record_walk) - a known-good, spec-conformant 4-record stream (INT32, INT16, INT32+DIFE,
// LVAR ASCII) - wrapped in a realistic RSP_UD (REQ_UD2 response) long frame.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/mbus -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/mbus/mbus.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t mbus_work[16]; // the borrow an entry takes; Mbus never reads it

void dbench_run(void)
{
    // 4-record EN 13757-3 variable-data body (INT32 value 42, INT16 0x2710, INT32 behind a DIFE,
    // LVAR ASCII "ABC") - lifted straight from test/test_mbus/test_mbus.cpp.
    static const uint8_t record_body[] = {
        0x04, 0x13, 0x2A, 0x00, 0x00, 0x00,       // DIF INT32, VIF 0x13, value 42
        0x02, 0x5A, 0x10, 0x27,                   // DIF INT16, VIF 0x5A, value 0x2710
        0x84, 0x01, 0x13, 0x01, 0x00, 0x00, 0x00, // DIF INT32 + DIFE 0x01, VIF 0x13, value 1
        0x0D, 0x7C, 0x03, 'A',  'B',  'C',        // DIF variable, VIF 0x7C, LVAR 3, "ABC"
    };

    // Wrap the record body in a real RSP_UD long frame once; parse benches this exact buffer.
    static uint8_t frame[64];
    MbusV.build_long_args.buf = frame;
    MbusV.build_long_args.cap = sizeof(frame);
    MbusV.build_long_args.c = MBUS_C_RSP_UD;
    MbusV.build_long_args.a = 0x01;
    MbusV.build_long_args.ci = MBUS_CI_RSP_VARIABLE;
    MbusV.build_long_args.data = record_body;
    MbusV.build_long_args.data_len = (uint8_t)sizeof(record_body);
    Mbus.build_long(mbus_work);
    size_t frame_len = MbusV.n;
    static uint8_t out[16];

    for (;;)
    {
        DBENCH_BANNER("mbus");
        volatile size_t sink = 0;
        MbusFrame f;
        size_t consumed = 0;

        // Short-frame builder (SND_NKE link reset): start/CS/stop over just C + A.
        MbusV.build_snd_nke_args.buf = out;
        MbusV.build_snd_nke_args.cap = sizeof(out);
        MbusV.build_snd_nke_args.a = 0x05;
        DBENCH_OP("Mbus.build_snd_nke", 100000, sink += (Mbus.build_snd_nke(mbus_work), MbusV.n));

        // Long-frame builder: framing + 8-bit sum checksum over the 23-octet record body.
        MbusV.build_long_args.buf = frame;
        MbusV.build_long_args.cap = sizeof(frame);
        MbusV.build_long_args.c = MBUS_C_RSP_UD;
        MbusV.build_long_args.a = 0x01;
        MbusV.build_long_args.ci = MBUS_CI_RSP_VARIABLE;
        MbusV.build_long_args.data = record_body;
        MbusV.build_long_args.data_len = (uint8_t)sizeof(record_body);
        DBENCH_OP("Mbus.build_long", 50000, sink += (Mbus.build_long(mbus_work), MbusV.n));

        // Parser: validates start/stop, doubled length, and re-sums the checksum. Bulk => MB/s too.
        MbusV.parse_args.buf = frame;
        MbusV.parse_args.len = frame_len;
        MbusV.parse_args.out = &f;
        MbusV.parse_args.consumed = &consumed;
        DBENCH_BULK("Mbus.parse (long)", 50000, frame_len, sink += (Mbus.parse(mbus_work), MbusV.ok));

        // Variable-data record walker: one full pass over all 4 records (DIFE/VIFE + LVAR).
        DBENCH_OP(
            "Mbus.record_walk x4", 50000, do {
                size_t p = 0;
                MbusRecord r;
                MbusV.record_next_args.body = record_body;
                MbusV.record_next_args.len = sizeof(record_body);
                MbusV.record_next_args.pos = &p;
                MbusV.record_next_args.out = &r;
                while ((Mbus.record_next(mbus_work), MbusV.ok))
                {
                    sink += r.data_len;
                }
            } while (0));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("mbus")
