// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the per-IP brute-force auth lockout (server/security/auth_lockout):
// auth_lockout_fail() / auth_lockout_remaining_ms() / auth_lockout_succeed() / auth_lockout_reset()
// are the exponential-backoff lockout state machine over a fixed 16-slot BSS bucket table, keyed by
// the full family-tagged protocore_ip - pure (the millisecond clock is passed in by the caller), no heap, no
// network, no Arduino I/O. Like performance_benching/device/modbus, this is a worked example of a pure protocol/state
// codec with no hardware involved. Thus every call here exercises the real production code path
// (contrast with performance_benching/device/ads1115, a peripheral driver where the bus transaction is stubbed) -
// there is nothing to stub for this service.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/auth_lockout -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/security/auth_lockout/auth_lockout.h"
#include "shared/ip/ip.h"

// Build a v4 protocore_ip from a host-order word (0x0A000001 -> 10.0.0.1). Mirrors the v4w() helper in
// test/test_auth_lockout/test_auth_lockout.cpp (already known-good).
static protocore_ip v4w(embed_u32 host_order)
{
    return protocore_ip_from_v4_octets((embed_u8)(host_order >> 24), (embed_u8)(host_order >> 16),
                                       (embed_u8)(host_order >> 8), (embed_u8)host_order);
}

void dbench_run(void)
{
    protocore_ip attacker = v4w(0x0A000001u); // 10.0.0.1 - driven past the lockout threshold each cycle
    protocore_ip stranger = v4w(0x0A0000FFu); // 10.0.0.255 - never recorded a failure (always a table miss)

    for (;;)
    {
        // Re-arm: reset the whole table, then drive `attacker` past PROTOCORE_AUTH_LOCKOUT_THRESHOLD so
        // the steady-state benches below sit in the locked (post-threshold, exponential-backoff)
        // code path - the state an active brute-force source occupies for the rest of its window.
        AuthLockout.reset(protocore_auth_lockout_span());
        AuthLockoutV.args.ip = &attacker;
        AuthLockoutV.args.now_ms = 0;
        for (int i = 0; i < PROTOCORE_AUTH_LOCKOUT_THRESHOLD; i++)
        {
            AuthLockout.fail(protocore_auth_lockout_span());
        }

        DBENCH_BANNER("auth_lockout");

        // Hot path 1: recording a failure from an address already past the threshold (the common
        // case while an attacker's lockout window is active and it keeps retrying).
        DBENCH_OP("auth_lockout_fail (locked)", 50000, AuthLockout.fail(protocore_auth_lockout_span()));

        volatile embed_u32 sink = 0;
        // Hot path 2: the per-request lockout check for a locked address (bucket found, still
        // inside its window).
        DBENCH_OP("auth_lockout_remaining_ms (hit)", 200000,
                  (AuthLockout.remaining(protocore_auth_lockout_span()), sink += AuthLockoutV.ms));
        AuthLockoutV.args.ip = &stranger;
        // Hot path 3: the per-request lockout check for an address with no bucket at all - the
        // common case for ordinary (non-attacking) traffic, and the full 16-slot scan's worst case.
        DBENCH_OP("auth_lockout_remaining_ms (miss)", 200000,
                  (AuthLockout.remaining(protocore_auth_lockout_span()), sink += AuthLockoutV.ms));
        (void)sink;

        // Full-table reset cost (16 slots) - bounds the fixed per-slot clear cost independent of
        // whatever state the table was in.
        DBENCH_OP("auth_lockout_reset (16 slots)", 100000, AuthLockout.reset(protocore_auth_lockout_span()));

        DBENCH_DONE();
    }
}

DBENCH_MAIN("auth_lockout")
