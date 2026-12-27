// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the CIP message codec (services/fieldbus/cip): the EPATH
// logical-segment builder (8-bit and 16-bit segment forms), the Get_Attribute_Single /
// Set_Attribute_Single request builders, and the response parser (service / status /
// additional-status / data) - pure, no heap, no sockets. This is the CIP message that rides
// inside an EtherNet/IP Unconnected Data item (services/fieldbus/enip); the ENIP/socket transport is
// out of scope here, exactly as services/fieldbus/modbus's TCP transport is out of scope for
// performance_benching/device/modbus, the worked example for a pure protocol codec with no hardware involved.
// Sample bytes are taken straight from test/test_cip/test_cip.cpp (already known-good,
// Wireshark-verified).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/cip -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/cip/cip.h"

static embed_u8 cip_work[16]; // the borrow an entry takes; Cip never reads it

void dbench_run(void)
{
    // class 1 / instance 1 / attribute 7 -> all 8-bit logical segments.
    static embed_u8 epath8[16];
    // class 0x0100 (>0xFF) / instance 1, no attribute -> 16-bit class segment + 8-bit instance segment.
    static embed_u8 epath16[16];
    static embed_u8 req[16];
    const embed_u8 set_epath[] = {0x20, 0x01, 0x24, 0x01, 0x30, 0x07};
    const embed_u8 set_data[] = {0xAB, 0xCD};

    // Get_Attribute_Single reply: service|0x80, reserved, status OK, no addl status, 4B data ("Acme").
    static const embed_u8 resp_ok[] = {0x8E, 0x00, 0x00, 0x00, 'A', 'c', 'm', 'e'};
    // Reply with 1 word of additional status ahead of the data.
    static const embed_u8 resp_addl[] = {0x8E, 0x00, 0x1F, 0x01, 0xAA, 0xBB, 0x12, 0x34};

    for (;;)
    {
        DBENCH_BANNER("cip");
        volatile embed_word sink = 0;
        CipResponse r;

        CipV.build_epath_args.buf = epath8;
        CipV.build_epath_args.cap = EMBED_SIZEOF(epath8);
        CipV.build_epath_args.class_id = 0x01;
        CipV.build_epath_args.instance_id = 0x01;
        CipV.build_epath_args.attribute_id = 0x07;
        CipV.build_epath_args.with_attribute = EMBED_TRUE;
        DBENCH_OP("Cip.build_epath 8bit", 100000, sink += (Cip.build_epath(cip_work), CipV.n));
        CipV.build_epath_args.buf = epath16;
        CipV.build_epath_args.cap = EMBED_SIZEOF(epath16);
        CipV.build_epath_args.class_id = 0x0100;
        CipV.build_epath_args.instance_id = 0x01;
        CipV.build_epath_args.attribute_id = 0;
        CipV.build_epath_args.with_attribute = EMBED_FALSE;
        DBENCH_OP("Cip.build_epath 16bit", 100000, sink += (Cip.build_epath(cip_work), CipV.n));
        CipV.build_get_attr_single_args.buf = req;
        CipV.build_get_attr_single_args.cap = EMBED_SIZEOF(req);
        CipV.build_get_attr_single_args.class_id = 0x01;
        CipV.build_get_attr_single_args.instance_id = 0x01;
        CipV.build_get_attr_single_args.attribute_id = 0x07;
        DBENCH_OP("Cip.build_get_attr_single", 100000, sink += (Cip.build_get_attr_single(cip_work), CipV.n));
        CipV.build_request_args.buf = req;
        CipV.build_request_args.cap = EMBED_SIZEOF(req);
        CipV.build_request_args.service = CIP_SC_SET_ATTR_SINGLE;
        CipV.build_request_args.epath = set_epath;
        CipV.build_request_args.epath_len = EMBED_SIZEOF(set_epath);
        CipV.build_request_args.data = set_data;
        CipV.build_request_args.data_len = EMBED_SIZEOF(set_data);
        DBENCH_OP("Cip.build_request (SET)", 100000, sink += (Cip.build_request(cip_work), CipV.n));
        CipV.parse_response_args.buf = resp_ok;
        CipV.parse_response_args.len = EMBED_SIZEOF(resp_ok);
        CipV.parse_response_args.out = &r;
        DBENCH_OP("Cip.parse_response ok", 100000, sink += (Cip.parse_response(cip_work), CipV.ok) ? 1 : 0);
        CipV.parse_response_args.buf = resp_addl;
        CipV.parse_response_args.len = EMBED_SIZEOF(resp_addl);
        CipV.parse_response_args.out = &r;
        DBENCH_OP("Cip.parse_response addl", 100000, sink += (Cip.parse_response(cip_work), CipV.ok) ? 1 : 0);
        (void)sink;

        DBENCH_DONE();
    }
}

DBENCH_MAIN("cip")
