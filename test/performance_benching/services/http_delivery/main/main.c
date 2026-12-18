// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the HTTP delivery cores (services/file_transfer/http_delivery): the three
// pure, zero-heap, zero-stdlib functions that make HTTP serving cheaper on a constrained device -
//   - protocore_delivery_swr():          RFC 5861 stale-while-revalidate freshness decision (FRESH /
//                                  serve-stale-and-revalidate / EXPIRED) from age + max-age + swr.
//   - protocore_delivery_cache_control(): builds the matching "public, max-age=N[, stale-while-revalidate=M]"
//                                  header into a caller buffer.
//   - protocore_delivery_sw_manifest():  serializes the versioned {"version":..,"precache":[..]} JSON a
//                                  generated service worker precaches the app shell from.
// All three are pure math/string-building. Thus every call here exercises the real production code
// path - like performance_benching/device/modbus, a pure codec with no hardware involved. The Arduino-only route
// registration half (protocore_delivery_serve_sw, http_delivery_routes.cpp) needs a live PC server + real
// sockets and is deliberately OUT OF SCOPE on this rig. Only the deterministic cores are benched.
// Byte-range/206 serving is network_drivers/application/http_range.h's job, not this service's. Thus it is not benched
// here.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/http_delivery -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/file_transfer/http_delivery/http_delivery.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t http_delivery_work[16]; // the borrow an entry takes; HttpDelivery never reads it

void dbench_run(void)
{
    // Realistic inputs copied from test/test_http_delivery/test_http_delivery.cpp (known-good, spec-
    // conformant): max-age=60 / swr=30, and the {"/","/app.js","/style.css"} @ "v42" precache list.
    static const char *const paths[3] = {"/", "/app.js", "/style.css"};
    static char cc[64];                              // Cache-Control header build target
    static char mf[PROTOCORE_DELIVERY_MANIFEST_BUF]; // precache manifest build target (shipped buffer size)

    for (;;)
    {
        DBENCH_BANNER("http_delivery");
        volatile int sinkv = 0;
        volatile size_t sinkn = 0;

        // Freshness verdict: a single branch + one uint64 add, the per-request hot path. Cheap -> large N.
        DBENCH_OP("HttpDelivery.swr (stale)", 200000, {
            HttpDeliveryV.swr_args.age_s = 75;
            HttpDeliveryV.swr_args.max_age_s = 60;
            HttpDeliveryV.swr_args.swr_s = 30;
            HttpDelivery.swr(delivery_work);
            sinkv += (int)HttpDeliveryV.value;
        });
        // Cache-Control builder: hand-rolled decimal format of two windows into a small buffer.
        DBENCH_OP("HttpDelivery.cache_control", 100000, {
            HttpDeliveryV.cache_control_args.max_age_s = 60;
            HttpDeliveryV.cache_control_args.swr_s = 30;
            HttpDeliveryV.cache_control_args.out = cc;
            HttpDeliveryV.cache_control_args.cap = sizeof(cc);
            HttpDelivery.cache_control(delivery_work);
            sinkn += HttpDeliveryV.n;
        });
        // SW precache manifest: JSON-escaped serialization of the versioned path list (per /precache.json request).
        DBENCH_OP("HttpDelivery.sw_manifest x3", 50000, {
            HttpDeliveryV.sw_manifest_args.paths = paths;
            HttpDeliveryV.sw_manifest_args.n = 3;
            HttpDeliveryV.sw_manifest_args.version = "v42";
            HttpDeliveryV.sw_manifest_args.out = mf;
            HttpDeliveryV.sw_manifest_args.cap = sizeof(mf);
            HttpDelivery.sw_manifest(delivery_work);
            sinkn += HttpDeliveryV.n;
        });

        (void)sinkv;
        (void)sinkn;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("http_delivery")
