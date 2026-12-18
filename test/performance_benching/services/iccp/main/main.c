// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the ICCP / TASE.2 (IEC 60870-6) Data_Value codec
// (services/energy/iccp): protocore_iccp_state_q() builds the StateQ indication-point BER structure (a 2-bit
// discrete state + quality-flags byte, optional 4-octet timestamp) and protocore_iccp_real_q() builds the
// RealQ structure (a scaled signed INTEGER in milli-units + quality, optional timestamp). Both are
// pure, zero-heap, no-stdlib BER blob builders - the byte-for-byte production code path, benched
// with the exact spec-conformant inputs from test/test_iccp. This is a pure protocol codec: there
// is no hardware, socket, or MMS transport involved. Thus the TASE.2 bilateral table and the MMS Read
// wrapper (protocore_mms_read_response) are deliberately out of scope here - only the deterministic
// CPU-side data-value encoder is timed.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/iccp -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/energy/iccp/iccp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    // 4-octet TASE.2 TimeStamp (big-endian seconds since 1970), matching test_state_q_with_time.
    static const uint8_t time4[4] = {0x66, 0x00, 0x00, 0x00};
    static uint8_t out[32];

    for (;;)
    {
        DBENCH_BANNER("iccp");
        volatile size_t sink = 0;

        // StateQ without timestamp: A2 { 85 01 <state<<6 | quality> } - the minimal indication point.
        DBENCH_OP("protocore_iccp_state_q no-time", 200000,
                  sink += protocore_iccp_state_q(ICCP_STATE_ON, ICCP_QUAL_VALID, NULL, out, sizeof(out)));
        // StateQ with the optional 4-octet TimeStamp TLV appended.
        DBENCH_OP("protocore_iccp_state_q +time", 200000,
                  sink += protocore_iccp_state_q(ICCP_STATE_OFF, ICCP_QUAL_SUSPECT, time4, out, sizeof(out)));
        // RealQ, small positive value: exercises the minimal-length signed-INTEGER content path.
        DBENCH_OP("protocore_iccp_real_q +12345", 200000,
                  sink += protocore_iccp_real_q(12345, ICCP_QUAL_VALID, NULL, out, sizeof(out)));
        // RealQ, negative value + timestamp: two's-complement trimming plus the time TLV (worst case).
        DBENCH_OP("protocore_iccp_real_q -256 +time", 200000,
                  sink += protocore_iccp_real_q(-256, ICCP_QUAL_SUSPECT, time4, out, sizeof(out)));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("iccp")
