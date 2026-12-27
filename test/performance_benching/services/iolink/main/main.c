// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the IO-Link (SDCI, IEC 61131-9) data-link message codec
// (services/fieldbus/iolink): the M-sequence Control octet (MC) build/decode, the CKT / CKS check-octet
// builders, and the SDCI message checksum (seed 0x52, XOR every octet, then the 8->6-bit
// compression of IO-Link spec v1.1.4 Annex A.1.6) with its finalize-in-place and verify helpers.
// This is a pure protocol codec - like performance_benching/device/modbus, every call here exercises the real
// production code path. The physical wire (a UART at 4.8/38.4/230.4 kbit/s through an IO-Link
// transceiver such as a MAX14819 / L6360) is deliberately out of scope: no rig peripheral is
// touched, only the deterministic CPU-side octet math is benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/iolink -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/iolink/iolink.h"

static embed_u8 iolink_work[16]; // the borrow an entry takes; Iolink never reads it

void dbench_run(void)
{
    // A realistic master message: MC (write, Process channel, addr 0x01) + two process-data octets
    // + a type-2 CKT with its checksum field still zero (finalize fills it). check_idx = 3.
    // Layout and known-good octet values are taken straight from test/test_iolink/test_iolink.cpp.
    static embed_u8 frame[4] = {0x00,  // MC, filled below
                                0xAB,  // process data
                                0xCD,  // process data
                                0x00}; // CKT (type 2, checksum 0), filled below
    IolinkV.mc_args.read = EMBED_FALSE;
    IolinkV.mc_args.channel = IOL_CH_PROCESS;
    IolinkV.mc_args.address = 0x01;
    Iolink.mc(iolink_work);
    frame[0] = IolinkV.value;
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_2;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    frame[3] = IolinkV.value;
    static const embed_word check_idx = 3;

    // A finalized copy so protocore_iol_verify runs against a valid checksum on every iteration.
    static embed_u8 vframe[4];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (vframe), .src = (frame), .bytes = (EMBED_SIZEOF(vframe)));
    IolinkV.finalize_args.msg = vframe;
    IolinkV.finalize_args.len = EMBED_SIZEOF(vframe);
    IolinkV.finalize_args.check_idx = check_idx;
    Iolink.finalize(iolink_work);

    for (;;)
    {
        DBENCH_BANNER("iolink");
        volatile embed_u8 sink8 = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        // Control-octet builders: cheap bit-packing, large N.
        IolinkV.mc_args.read = EMBED_TRUE;
        IolinkV.mc_args.channel = IOL_CH_PAGE;
        IolinkV.mc_args.address = 0x10;
        DBENCH_OP("Iolink.mc build", 200000, sink8 += (Iolink.mc(iolink_work), IolinkV.value));
        IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_1;
        IolinkV.ckt_args.checksum6 = 0x15;
        DBENCH_OP("Iolink.ckt build", 200000, sink8 += (Iolink.ckt(iolink_work), IolinkV.value));
        IolinkV.cks_args.event = EMBED_TRUE;
        IolinkV.cks_args.pd_invalid = EMBED_FALSE;
        IolinkV.cks_args.checksum6 = 0x0A;
        DBENCH_OP("Iolink.cks build", 200000, sink8 += (Iolink.cks(iolink_work), IolinkV.value));

        // SDCI checksum over the 4-octet frame (seed 0x52 + 8->6 compression); bulk reports MB/s.
        IolinkV.checksum6_args.msg = frame;
        IolinkV.checksum6_args.len = EMBED_SIZEOF(frame);
        DBENCH_BULK("Iolink.checksum6 x4B", 100000, EMBED_SIZEOF(frame),
                    sink8 += (Iolink.checksum6(iolink_work), IolinkV.value));

        // Finalize-in-place (zero checksum field, recompute, OR in) - idempotent. Thus re-running
        // on the same buffer stays valid.
        IolinkV.finalize_args.msg = frame;
        IolinkV.finalize_args.len = EMBED_SIZEOF(frame);
        IolinkV.finalize_args.check_idx = check_idx;
        DBENCH_OP("Iolink.finalize x4B", 100000, sink8 += (Iolink.finalize(iolink_work), IolinkV.value));

        // Verify a known-good frame (recompute + compare the 6-bit field).
        IolinkV.verify_args.msg = vframe;
        IolinkV.verify_args.len = EMBED_SIZEOF(vframe);
        IolinkV.verify_args.check_idx = check_idx;
        DBENCH_OP("Iolink.verify x4B", 100000, sinkb = (Iolink.verify(iolink_work), IolinkV.ok));

        (void)sink8;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("iolink")
