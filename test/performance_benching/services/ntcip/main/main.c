// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the NTCIP object layer (services/transportation/ntcip): protocore_ntcip_oid()
// copies an NTCIP 1202/1203 object root (the arcs under 1.3.6.1.4.1.1206.4.2) and appends an instance/row index to
// produce a full object OID for the shipped SNMP agent. This is pure OID data - zero heap, no SNMP transport, no
// sockets - so every call here exercises the real production code path, like the performance_benching/device/modbus
// worked example (a pure protocol codec). The const OID arc arrays themselves are just static data. Thus there is
// nothing else to bench: only the OID builder does work at runtime, and there is no hardware or transport dependency to
// stub.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ntcip -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/transportation/ntcip/ntcip.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    static uint32_t out[24];

    for (;;)
    {
        DBENCH_BANNER("ntcip");
        volatile size_t sink = 0;

        // Scalar object (.0 instance): 1202 maxPhases root (12 arcs) + instance index.
        DBENCH_OP("protocore_ntcip_oid 1202 scalar", 200000,
                  sink += protocore_ntcip_oid(NTCIP_1202_MAX_PHASES, NTCIP_1202_MAX_PHASES_LEN, 0, out,
                                              sizeof(out) / sizeof(out[0])));
        // Table column (row index): 1202 phaseMinimumGreen root (13 arcs) + row 4.
        DBENCH_OP("protocore_ntcip_oid 1202 phase.4", 200000,
                  sink += protocore_ntcip_oid(NTCIP_1202_PHASE_MIN_GREEN, NTCIP_1202_PHASE_MIN_GREEN_LEN, 4, out,
                                              sizeof(out) / sizeof(out[0])));
        // Longest root: 1203 dmsMessageMultiString table column (14 arcs) + row 1.
        DBENCH_OP("protocore_ntcip_oid 1203 dms.1", 200000,
                  sink += protocore_ntcip_oid(NTCIP_1203_DMS_MESSAGE_MULTI, NTCIP_1203_DMS_MESSAGE_MULTI_LEN, 1, out,
                                              sizeof(out) / sizeof(out[0])));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ntcip")
