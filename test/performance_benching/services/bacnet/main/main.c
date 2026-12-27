// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the BACnet/IP BVLC + NPDU codec (services/fieldbus/bacnet):
// Bacnet.bvlc_build/Bacnet.bvlc_parse frame and slice the Annex J BVLL envelope (type + function +
// big-endian length), and Bacnet.npdu_build/Bacnet.npdu_parse frame and slice the Clause 6 NPDU
// header (version + NPCI control, with optional DNET/DADR/hop-count addressing) around an APDU -
// all pure (no sockets, no heap). Worked example for performance_benching/device/<service>/: a pure protocol codec
// with no hardware involved. Thus every call here exercises the real production code path (contrast
// with performance_benching/device/ads1115, a peripheral driver where the bus transaction itself is stubbed).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/bacnet -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/bacnet/bacnet.h"

static embed_u8 bacnet_work[16]; // the borrow an entry takes; Bacnet never reads it

void dbench_run(void)
{
    // Sample bytes lifted straight from test/test_bacnet/test_bacnet.cpp (known-good, spec-conformant).
    static const embed_u8 npdu_local[] = {0x01, 0x00, 0xAA}; // version, control(0), 1-byte NSDU tail
    static const embed_u8 apdu_local[] = {0x41, 0x42, 0x43};
    static const embed_u8 dadr_routed[] = {0x0A};
    static const embed_u8 apdu_routed[] = {0x10};
    // A full dest+source NPDU frame (parser exercises both address slices + hop count skip).
    static const embed_u8 npdu_full[] = {
        0x01, 0x28,             // version, control: dest + source present
        0x00, 0x05, 0x01, 0x0A, // DNET 5, DLEN 1, DADR 0A
        0x00, 0x03, 0x01, 0x0B, // SNET 3, SLEN 1, SADR 0B
        0xFF,                   // hop count
        0x30, 0x31              // apdu
    };

    static embed_u8 bvlc_buf[32];
    static embed_u8 npdu_buf[32];

    for (;;)
    {
        DBENCH_BANNER("bacnet");
        volatile embed_word sinkz = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        BacnetV.bvlc_build_args.buf = bvlc_buf;
        BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(bvlc_buf);
        BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
        BacnetV.bvlc_build_args.npdu = npdu_local;
        BacnetV.bvlc_build_args.npdu_len = EMBED_SIZEOF(npdu_local);
        DBENCH_OP("Bacnet.bvlc_build", 50000, sinkz += (Bacnet.bvlc_build(bacnet_work), BacnetV.n));

        {
            embed_u8 func;
            const embed_u8 *p;
            embed_word plen;
            BacnetV.bvlc_parse_args.buf = bvlc_buf;
            BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(bvlc_buf);
            BacnetV.bvlc_parse_args.function = &func;
            BacnetV.bvlc_parse_args.npdu = &p;
            BacnetV.bvlc_parse_args.npdu_len = &plen;
            DBENCH_OP("Bacnet.bvlc_parse", 50000, sinkb = (Bacnet.bvlc_parse(bacnet_work), BacnetV.ok));
        }

        BacnetV.npdu_build_args.buf = npdu_buf;
        BacnetV.npdu_build_args.cap = EMBED_SIZEOF(npdu_buf);
        BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
        BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
        BacnetV.npdu_build_args.has_dest = EMBED_FALSE;
        BacnetV.npdu_build_args.dnet = 0;
        BacnetV.npdu_build_args.dadr = EMBED_NULL;
        BacnetV.npdu_build_args.dadr_len = 0;
        BacnetV.npdu_build_args.hop_count = 0;
        BacnetV.npdu_build_args.apdu = apdu_local;
        BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(apdu_local);
        DBENCH_OP("Bacnet.npdu_build local", 50000, sinkz += (Bacnet.npdu_build(bacnet_work), BacnetV.n));

        BacnetV.npdu_build_args.buf = npdu_buf;
        BacnetV.npdu_build_args.cap = EMBED_SIZEOF(npdu_buf);
        BacnetV.npdu_build_args.expecting_reply = EMBED_TRUE;
        BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
        BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
        BacnetV.npdu_build_args.dnet = 0x0005;
        BacnetV.npdu_build_args.dadr = dadr_routed;
        BacnetV.npdu_build_args.dadr_len = EMBED_SIZEOF(dadr_routed);
        BacnetV.npdu_build_args.hop_count = 0xFF;
        BacnetV.npdu_build_args.apdu = apdu_routed;
        BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(apdu_routed);
        DBENCH_OP("Bacnet.npdu_build routed", 50000, sinkz += (Bacnet.npdu_build(bacnet_work), BacnetV.n));

        {
            NpduInfo info;
            BacnetV.npdu_parse_args.buf = npdu_full;
            BacnetV.npdu_parse_args.len = EMBED_SIZEOF(npdu_full);
            BacnetV.npdu_parse_args.out = &info;
            DBENCH_OP("Bacnet.npdu_parse dest+src", 50000, sinkb = (Bacnet.npdu_parse(bacnet_work), BacnetV.ok));
        }

        (void)sinkz;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("bacnet")
