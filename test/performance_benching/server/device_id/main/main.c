// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the MAC-derived device UUID codec (server/signaling/device_id):
// DeviceId.from_mac() builds an RFC 4122 version-5 UUID from a 6-byte MAC (namespace = the RFC
// 4122 DNS namespace, name = lowercase MAC hex) via a single-block SHA-1 - pure (no heap, no
// hardware). Worked example for performance_benching/device/<service>/: like services/fieldbus/modbus, this is a pure
// protocol/format codec. Thus every call here exercises the real production code path. Out of
// scope: DeviceId.uuid(), the vendor-gated call that reads this chip's factory MAC via
// esp_read_mac() - that's a one-time cold read of a provisioned eFuse value, not a repeatable
// codec operation, and it is exactly the part test_matrix.json carves out as untestable on the
// host (only DeviceId.from_mac() is checked there against Python's uuid.uuid5 reference values).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/device_id -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/signaling/device_id/device_id.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t device_id_work[16]; // the borrow an entry takes; DeviceId never reads it

void dbench_run(void)
{
    // Known-good MAC vectors from test/test_device_id/test_device_id.cpp (checked against
    // Python's uuid.uuid5 reference values).
    static const uint8_t mac_a[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    static const uint8_t mac_b[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    static char out[PROTOCORE_UUID_STR_LEN];

    DeviceIdV.args.out = out;

    for (;;)
    {
        DBENCH_BANNER("device_id");
        DeviceIdV.args.mac = mac_a;
        DBENCH_OP("DeviceId.from_mac (aabbccddeeff)", 20000, DeviceId.from_mac(device_id_work));
        DeviceIdV.args.mac = mac_b;
        DBENCH_OP("DeviceId.from_mac (001122334455)", 20000, DeviceId.from_mac(device_id_work));
        DBENCH_DONE();
    }
}

DBENCH_MAIN("device_id")
