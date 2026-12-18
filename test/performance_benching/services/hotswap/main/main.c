// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the removable-storage hot-swap state machine
// (server/storage/hotswap): the ABSENT/READY/FAULTED safeties that fault a volume after a run of
// consecutive I/O errors, reset the run on any success, rate-limit remount probes, and serialize a
// one-line /health status. Everything benched here is the pure host-testable core - each core
// function takes an explicit `now` and touches no clock, and protocore_hotswap_json() reads only the
// statically-initialized owned singleton - so there is no filesystem, no SD/SPI bus, and no
// protocore_millis() call on any path. The device binding (protocore_hotswap_begin / _poll / _io) is
// deliberately out of scope: it exists only to drive an app's mount/unmount/card-detect callbacks
// against real removable media, which this rig has none of, and it does no CPU work of its own worth
// timing beyond the core transitions already measured below.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/hotswap -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/storage/hotswap/hotswap.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    // Two cores parked in known, stable states so every timing block does the identical branch each
    // iteration (values copied straight from test/test_hotswap: threshold 3, 2000 ms probe interval).
    static HotswapCore ready;  // parked READY for the per-write io / redundant-probe hot paths
    static HotswapCore absent; // parked not-READY so due() exercises the wrap-safe unsigned delta
    static HotswapCore scratch;
    static char json[64];
    // The bytes of the module, taken once. Every entry below gets them.
    uint8_t *w = protocore_hotswap_span();

    for (;;)
    {
        // Re-establish the known states at the top of each run.
        HotswapV.core_init_args.c = &ready;
        HotswapV.core_init_args.fail_threshold = 3;
        HotswapV.core_init_args.probe_interval_ms = 2000;
        HotswapV.core_init_args.now = 100000;
        Hotswap.core_init(protocore_hotswap_span());
        HotswapV.core_probe_args.c = &ready;
        HotswapV.core_probe_args.present = true;
        HotswapV.core_probe_args.mounted = true;
        HotswapV.core_probe_args.now = 100000;
        Hotswap.core_probe(protocore_hotswap_span()); // -> READY
        HotswapV.core_init_args.c = &absent;
        HotswapV.core_init_args.fail_threshold = 3;
        HotswapV.core_init_args.probe_interval_ms = 2000;
        HotswapV.core_init_args.now = 100000;
        Hotswap.core_init(protocore_hotswap_span()); // stays ABSENT

        DBENCH_BANNER("hotswap");
        volatile uint32_t sink = 0;

        // The steady-state per-write outcome: a success while READY clears the failure run and keeps the volume READY.
        // Thus this is the exact branch a healthy filesystem write takes every time. The bench sets the arguments
        // outside the timed expression and calls the entry inside it. Thus the time is the time of one call, and not of
        // the work before it.
        HotswapV.core_io_args.c = &ready;
        HotswapV.core_io_args.ok = true;
        DBENCH_OP("Hotswap.core_io ok", 200000, (Hotswap.core_io(w), sink += HotswapV.ok ? 1u : 0u));

        // A redundant probe of an already-mounted volume: the full mount-decision work with no
        // transition. Thus it stays READY and repeats identically.
        HotswapV.core_probe_args.c = &ready;
        HotswapV.core_probe_args.present = true;
        HotswapV.core_probe_args.mounted = true;
        HotswapV.core_probe_args.now = 100000;
        DBENCH_OP("Hotswap.core_probe mount", 200000, (Hotswap.core_probe(w), sink += HotswapV.ok ? 1u : 0u));

        // The cheap per-loop "is a remount due?" check; a not-READY core reaches the wrap-safe
        // (now - last_probe_ms) >= interval delta and not the READY early-out.
        HotswapV.core_due_args.c = &absent;
        HotswapV.core_due_args.now = 105000;
        DBENCH_OP("Hotswap.core_due", 200000, (Hotswap.core_due(w), sink += HotswapV.ok ? 1u : 0u));

        // Cold init of a fresh core (clamps the threshold, back-dates the first probe).
        HotswapV.core_init_args.c = &scratch;
        HotswapV.core_init_args.fail_threshold = 3;
        HotswapV.core_init_args.probe_interval_ms = 2000;
        HotswapV.core_init_args.now = 100000;
        DBENCH_OP("Hotswap.core_init", 200000, Hotswap.core_init(w));

        // The /health serializer: snprintf of `{"storage":..,"mounts":N,"faults":N}` from the owned
        // singleton - the heaviest pure op here, hence the smaller N.
        HotswapV.json_args.out = json;
        HotswapV.json_args.cap = sizeof(json);
        DBENCH_OP("Hotswap.json", 50000, (Hotswap.json(w), sink += HotswapV.n));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("hotswap")
