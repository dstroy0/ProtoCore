// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the LonWorks / LON-IP network-variable codec
// (services/fieldbus/lonworks): the LonTalk application PDU ([msg-code][14-bit selector][value]) build +
// parse, and the two most-common SNVT scalar encodings, SNVT_temp (0.01 K fixed-point) and
// SNVT_switch (0..100.5% level + state). All pure, zero heap, no stdlib - like performance_benching/device/modbus,
// this is a pure protocol codec with no hardware involved. Thus every call here exercises the real
// production code path. The LON/IP UDP transport is deliberately out of scope: this rig has no
// network attached, and the codec above is what a NetVar update actually costs on the CPU.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/lonworks -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/lonworks/lonworks.h"

static embed_u8 lonworks_work[16]; // the borrow an entry takes; Lonworks never reads it

void dbench_run(void)
{
    // Known-good, spec-conformant literals lifted from test/test_lonworks/test_lonworks.cpp:
    // an NV-update carrying a 2-byte SNVT value to 14-bit selector 0x1234.
    static const embed_u8 nv_value[2] = {0xAB, 0xCD};
    // The wire PDU that protocore_lon_build_nv() produces for that update: the message bit and the
    // direction bit off LON_MSG_NV_UPDATE with selector bits 13..8, then bits 7..0, then the value.
    // 0x80 | (0x1234 >> 8) = 0x92.
    static const embed_u8 nv_pdu[4] = {0x92, 0x34, 0xAB, 0xCD};
    static embed_u8 out[16];
    // A SNVT_temp value encoding 25.0 C, and a SNVT_switch value encoding 50% / state 1.
    static const embed_u8 snvt_temp_val[2] = {0x0B, 0xAE}; // 250 tenths + 2740 = 2990 = 0x0BAE
    static const embed_u8 snvt_switch_val[2] = {100, 1};   // 50% * 2 = 100, state 1

    for (;;)
    {
        DBENCH_BANNER("lonworks");
        volatile embed_word sink = 0;
        volatile embed_i64 sink64 = 0;

        LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
        LonworksV.build_nv_args.selector = 0x1234;
        LonworksV.build_nv_args.value = nv_value;
        LonworksV.build_nv_args.value_len = EMBED_SIZEOF(nv_value);
        LonworksV.build_nv_args.out = out;
        LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Lonworks.build_nv (upd+2B)", 100000, sink += (Lonworks.build_nv(lonworks_work), LonworksV.n));

        LonNv nv;
        LonworksV.parse_nv_args.pdu = nv_pdu;
        LonworksV.parse_nv_args.len = EMBED_SIZEOF(nv_pdu);
        LonworksV.parse_nv_args.out = &nv;
        DBENCH_OP("Lonworks.parse_nv", 200000, sink += (Lonworks.parse_nv(lonworks_work), LonworksV.ok) ? 1u : 0u);

        LonworksV.snvt_temp_encode_args.tenths = 250;
        LonworksV.snvt_temp_encode_args.out = out;
        DBENCH_OP("Lonworks.snvt_temp_encode", 100000, Lonworks.snvt_temp_encode(lonworks_work));
        LonworksV.snvt_temp_decode_args.in = snvt_temp_val;
        DBENCH_OP("Lonworks.snvt_temp_decode", 200000,
                  sink64 += (Lonworks.snvt_temp_decode(lonworks_work), LonworksV.value));

        LonworksV.snvt_switch_encode_args.halves = 100;
        LonworksV.snvt_switch_encode_args.state = 1;
        LonworksV.snvt_switch_encode_args.out = out;
        DBENCH_OP("Lonworks.snvt_switch_encode", 100000, Lonworks.snvt_switch_encode(lonworks_work));
        {
            embed_u8 level = 0;
            embed_u8 st = 0;
            LonworksV.snvt_switch_decode_args.in = snvt_switch_val;
            LonworksV.snvt_switch_decode_args.halves = &level;
            LonworksV.snvt_switch_decode_args.state = &st;
            DBENCH_OP("Lonworks.snvt_switch_decode", 200000, Lonworks.snvt_switch_decode(lonworks_work));
            sink64 += level + st;
        }

        (void)sink;
        (void)sink64;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("lonworks")
