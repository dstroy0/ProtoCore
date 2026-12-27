// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the EtherNet/IP encapsulation codec (services/fieldbus/enip):
// building a RegisterSession request, building a SendRRData request that wraps a CIP message
// (Common Packet Format: Null Address item + Unconnected Data item), parsing the 24-octet
// encapsulation header back off the wire, and extracting the CIP reply out of a SendRRData
// command-data block - all pure (no heap, no sockets). Worked example for performance_benching/device/<service>/:
// a pure protocol codec with no hardware involved (contrast with performance_benching/device/ads1115, a peripheral
// driver where the bus transaction itself is stubbed). Thus every call here exercises the real
// production code path. Sample byte layouts are taken from test/test_enip/test_enip.cpp
// (already known-good, spec-conformant per the Wireshark ENIP dissector).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/enip -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/enip/enip.h"

static embed_u8 enip_work[16]; // the borrow an entry takes; Enip never reads it

void dbench_run(void)
{
    // A (stub) CIP request, same bytes used by test_send_rr_data_round_trip.
    static const embed_u8 cip[] = {0x4C, 0x20, 0x01, 0x24, 0x01};
    static const embed_u8 sender_context[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    static embed_u8 reg_buf[32];
    static embed_u8 rr_buf[64];

    // Pre-build a SendRRData block once so parse/extract bench a real, valid wire capture.
    EnipV.build_send_rr_data_args.buf = rr_buf;
    EnipV.build_send_rr_data_args.cap = EMBED_SIZEOF(rr_buf);
    EnipV.build_send_rr_data_args.session_handle = 0x12345678;
    EnipV.build_send_rr_data_args.sender_context = sender_context;
    EnipV.build_send_rr_data_args.timeout = 5;
    EnipV.build_send_rr_data_args.cip = cip;
    EnipV.build_send_rr_data_args.cip_len = EMBED_SIZEOF(cip);
    Enip.build_send_rr_data(enip_work);
    embed_word rr_len = EnipV.n;

    for (;;)
    {
        DBENCH_BANNER("enip");
        volatile embed_word sink = 0;

        EnipV.build_register_session_args.buf = reg_buf;
        EnipV.build_register_session_args.cap = EMBED_SIZEOF(reg_buf);
        EnipV.build_register_session_args.sender_context = sender_context;
        DBENCH_OP("Enip.build_register_session", 100000, sink += (Enip.build_register_session(enip_work), EnipV.n));

        EnipV.build_send_rr_data_args.buf = rr_buf;
        EnipV.build_send_rr_data_args.cap = EMBED_SIZEOF(rr_buf);
        EnipV.build_send_rr_data_args.session_handle = 0x12345678;
        EnipV.build_send_rr_data_args.sender_context = sender_context;
        EnipV.build_send_rr_data_args.timeout = 5;
        EnipV.build_send_rr_data_args.cip = cip;
        EnipV.build_send_rr_data_args.cip_len = EMBED_SIZEOF(cip);
        DBENCH_OP("Enip.build_send_rr_data", 50000, sink += (Enip.build_send_rr_data(enip_work), EnipV.n));

        DBENCH_OP("Enip.parse", 100000, {
            EipHeader h;
            const embed_u8 *data;
            embed_word data_len;
            EnipV.parse_args.buf = rr_buf;
            EnipV.parse_args.len = rr_len;
            EnipV.parse_args.out = &h;
            EnipV.parse_args.data = &data;
            EnipV.parse_args.data_len = &data_len;
            Enip.parse(enip_work);
            sink += EnipV.ok ? 1 : 0;
        });

        DBENCH_OP("Enip.parse_send_rr_data", 100000, {
            EipHeader h;
            const embed_u8 *data;
            embed_word data_len;
            EnipV.parse_args.buf = rr_buf;
            EnipV.parse_args.len = rr_len;
            EnipV.parse_args.out = &h;
            EnipV.parse_args.data = &data;
            EnipV.parse_args.data_len = &data_len;
            Enip.parse(enip_work);
            const embed_u8 *out_cip;
            embed_word out_len;
            EnipV.parse_send_rr_data_args.data = data;
            EnipV.parse_send_rr_data_args.data_len = data_len;
            EnipV.parse_send_rr_data_args.cip = &out_cip;
            EnipV.parse_send_rr_data_args.cip_len = &out_len;
            Enip.parse_send_rr_data(enip_work);
            sink += EnipV.ok ? 1 : 0;
        });

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("enip")
