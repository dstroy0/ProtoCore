// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the raw L2 Ethernet codec (services/fieldbus/rawl2): the Ethernet II
// and 802.1Q VLAN frame builders, the frame parser, and the IEEE 802.3 FCS (CRC-32). All pure
// (no NIC / no DMA) - this is the per-frame CPU cost of framing a captured or forwarded L2 frame.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/rawl2 -t upload --upload-port COM7
// ```
#include "device_bench.h"
#include "services/fieldbus/rawl2/rawl2.h"

static embed_u8 rawl2_work[16]; // the borrow an entry takes; Rawl2 never reads it

void dbench_run(void)
{
    static const embed_u8 DST[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E};
    static const embed_u8 SRC[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    static embed_u8 payload[64];
    for (int i = 0; i < (int)EMBED_SIZEOF(payload); i++)
    {
        payload[i] = (embed_u8)(i * 7 + 1);
    }
    static embed_u8 frame[128], vframe[128];
    Rawl2V.build_args.dst = DST;
    Rawl2V.build_args.src = SRC;
    Rawl2V.build_args.ethertype = 0x88B8;
    Rawl2V.build_args.payload = payload;
    Rawl2V.build_args.payload_len = EMBED_SIZEOF(payload);
    Rawl2V.build_args.out = frame;
    Rawl2V.build_args.cap = EMBED_SIZEOF(frame);
    Rawl2.build(rawl2_work);
    embed_word flen = Rawl2V.n;
    Rawl2V.build_vlan_args.dst = DST;
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.pcp = 5;
    Rawl2V.build_vlan_args.dei = EMBED_FALSE;
    Rawl2V.build_vlan_args.vid = 100;
    Rawl2V.build_vlan_args.ethertype = 0x0800;
    Rawl2V.build_vlan_args.payload = payload;
    Rawl2V.build_vlan_args.payload_len = EMBED_SIZEOF(payload);
    Rawl2V.build_vlan_args.out = vframe;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(vframe);
    Rawl2.build_vlan(rawl2_work);

    for (;;)
    {
        DBENCH_BANNER("rawl2");
        volatile embed_word sink = 0;
        static embed_u8 out[128];
        Rawl2V.build_args.dst = DST;
        Rawl2V.build_args.src = SRC;
        Rawl2V.build_args.ethertype = 0x88B8;
        Rawl2V.build_args.payload = payload;
        Rawl2V.build_args.payload_len = EMBED_SIZEOF(payload);
        Rawl2V.build_args.out = out;
        Rawl2V.build_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Rawl2.build (64B payload)", 200000, sink += (Rawl2.build(rawl2_work), Rawl2V.n));
        Rawl2V.build_vlan_args.dst = DST;
        Rawl2V.build_vlan_args.src = SRC;
        Rawl2V.build_vlan_args.pcp = 5;
        Rawl2V.build_vlan_args.dei = EMBED_FALSE;
        Rawl2V.build_vlan_args.vid = 100;
        Rawl2V.build_vlan_args.ethertype = 0x0800;
        Rawl2V.build_vlan_args.payload = payload;
        Rawl2V.build_vlan_args.payload_len = EMBED_SIZEOF(payload);
        Rawl2V.build_vlan_args.out = out;
        Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Rawl2.build_vlan (64B)", 200000, sink += (Rawl2.build_vlan(rawl2_work), Rawl2V.n));
        EthFrame ef;
        Rawl2V.parse_args.frame = frame;
        Rawl2V.parse_args.len = flen;
        Rawl2V.parse_args.out = &ef;
        DBENCH_OP("Rawl2.parse", 200000, sink += (Rawl2.parse(rawl2_work), Rawl2V.ok));
        Rawl2V.parse_args.frame = vframe;
        Rawl2V.parse_args.len = flen + 4;
        Rawl2V.parse_args.out = &ef;
        DBENCH_OP("Rawl2.parse (vlan)", 200000, sink += (Rawl2.parse(rawl2_work), Rawl2V.ok));
        Rawl2V.fcs_args.bytes = frame;
        Rawl2V.fcs_args.len = flen;
        DBENCH_BULK("Rawl2.fcs (CRC-32)", 50000, flen, sink += (Rawl2.fcs(rawl2_work), Rawl2V.u32));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("rawl2")
