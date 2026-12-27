// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Ethernet POWERLINK basic frame codec (services/fieldbus/powerlink):
// building the four cyclic EPL messages - SoC / PReq / PRes via protocore_epl_soc/preq/pres (each a thin
// wrapper over protocore_epl_build, which lays down [messageType][dest][source][payload...]) - and parsing a
// received frame back into an EplFrame with protocore_epl_parse. All pure, zero heap, no stdlib: like
// services/fieldbus/modbus this is a pure protocol codec. Thus every call here exercises the real production code
// path. Deliberately out of scope: the raw-L2 (ethertype 0x88AB) transmit and the isochronous MN cycle
// timing (the preempting-task model) - those are the transport/scheduling half, not the frame codec, and
// this rig drives no network. Thus nothing hardware/socket-facing is touched or stubbed.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/powerlink -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/powerlink/powerlink.h"

static embed_u8 powerlink_work[16]; // the borrow an entry takes; Powerlink never reads it

void dbench_run(void)
{
    // Realistic 4-byte output/input process image (PDO), matching test/test_powerlink's roundtrip vector.
    static const embed_u8 pdo[4] = {0x11, 0x22, 0x33, 0x44};
    static embed_u8 out[64];

    // A pre-built PReq (MN 240 -> CN 5, 4-byte PDO) to feed the parse bench: [PREQ][dest][src][payload].
    static embed_u8 preq_frame[16];
    PowerlinkV.preq_args.dest_cn = 5;
    PowerlinkV.preq_args.source = EPL_NODE_MN;
    PowerlinkV.preq_args.pdo = pdo;
    PowerlinkV.preq_args.pdo_len = EMBED_SIZEOF(pdo);
    PowerlinkV.preq_args.out = preq_frame;
    PowerlinkV.preq_args.cap = EMBED_SIZEOF(preq_frame);
    Powerlink.preq(powerlink_work);
    embed_word preq_len = PowerlinkV.n;

    for (;;)
    {
        DBENCH_BANNER("powerlink");
        volatile embed_word sink = 0;
        volatile embed_bool bsink = EMBED_FALSE;

        // SoC: MN -> broadcast, no payload (start of the isochronous cycle).
        PowerlinkV.soc_args.source = EPL_NODE_MN;
        PowerlinkV.soc_args.out = out;
        PowerlinkV.soc_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Powerlink.soc", 200000, sink += (Powerlink.soc(powerlink_work), PowerlinkV.n));
        // PReq: MN -> CN 5 carrying the 4-byte output PDO.
        PowerlinkV.preq_args.dest_cn = 5;
        PowerlinkV.preq_args.source = EPL_NODE_MN;
        PowerlinkV.preq_args.pdo = pdo;
        PowerlinkV.preq_args.pdo_len = EMBED_SIZEOF(pdo);
        PowerlinkV.preq_args.out = out;
        PowerlinkV.preq_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Powerlink.preq x4B", 200000, sink += (Powerlink.preq(powerlink_work), PowerlinkV.n));
        // PRes: CN 5 -> broadcast carrying its 4-byte input PDO.
        PowerlinkV.pres_args.source_cn = 5;
        PowerlinkV.pres_args.pdo = pdo;
        PowerlinkV.pres_args.pdo_len = EMBED_SIZEOF(pdo);
        PowerlinkV.pres_args.out = out;
        PowerlinkV.pres_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Powerlink.pres x4B", 200000, sink += (Powerlink.pres(powerlink_work), PowerlinkV.n));
        // Parse the pre-built PReq back into an EplFrame.
        EplFrame f;
        PowerlinkV.parse_args.frame = preq_frame;
        PowerlinkV.parse_args.len = preq_len;
        PowerlinkV.parse_args.out = &f;
        DBENCH_OP("Powerlink.parse preq", 200000, bsink |= (Powerlink.parse(powerlink_work), PowerlinkV.ok));

        (void)sink;
        (void)bsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("powerlink")
