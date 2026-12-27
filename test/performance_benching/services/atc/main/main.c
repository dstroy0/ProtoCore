// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the ATC field-I/O interop snapshot codec (services/machine_tool/atc):
// serializing this device's field-I/O map as `{"inputs":[...],"outputs":[...]}` JSON for an ATC
// engine over HTTP, plus the output setter and value getter it exposes alongside the snapshot -
// all pure (no heap, no stdlib, no sockets). Worked example for performance_benching/device/<service>/: a pure
// protocol codec with no hardware involved. Thus every call here exercises the real production code
// path (contrast with performance_benching/device/ads1115, a peripheral driver where the bus transaction itself is
// stubbed). There is nothing to stub here: the ATC service reads/writes an in-memory AtcFieldIo
// table the caller owns - no transport or bus dependency exists to fake out.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/atc -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/machine_tool/atc/atc.h"

void dbench_run(void)
{
    // A small, realistic field-I/O table (detectors as inputs, phase drivers as outputs) - the
    // same shape used in test/test_atc/test_atc.cpp's test_snapshot_json().
    static AtcPoint pts[] = {
        {"det.1", EMBED_FALSE, 1},         // input
        {"det.2", EMBED_FALSE, 0},         // input
        {"phase.1.green", EMBED_TRUE, 0},  // output
        {"phase.1.yellow", EMBED_TRUE, 0}, // output
        {"phase.2.green", EMBED_TRUE, 0},  // output
        {"phase.2.red", EMBED_TRUE, 1},    // output
    };
    AtcFieldIo io = {pts, EMBED_SIZEOF(pts) / EMBED_SIZEOF(pts[0])};

    static char buf[256];
    // Prime once so we know the serialized length to report bulk throughput against.
    embed_word snap_len = protocore_atc_snapshot_json(&io, buf, EMBED_SIZEOF(buf));
    if (snap_len == 0)
    {
        snap_len = 1; // guard against div-by-zero in DBENCH_BULK if the table/buffer ever mismatch
    }

    for (;;)
    {
        DBENCH_BANNER("atc");
        volatile embed_word sinkz = 0;
        volatile embed_bool sinkb = EMBED_FALSE;
        volatile embed_u8 sink8 = 0;

        DBENCH_BULK("protocore_atc_snapshot_json", 20000, snap_len,
                    sinkz += protocore_atc_snapshot_json(&io, buf, EMBED_SIZEOF(buf)));
        DBENCH_OP("protocore_atc_set_output", 100000, sinkb |= protocore_atc_set_output(&io, "phase.1.green", 1));
        DBENCH_OP("protocore_atc_get", 100000, sink8 += protocore_atc_get(&io, "det.1", EMBED_NULL));

        (void)sinkz;
        (void)sinkb;
        (void)sink8;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("atc")
