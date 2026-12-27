// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SCP/RCP control-line codec (network_drivers/application/scp): parse and
// build the `C<mode> <size> <name>` transfer control line (octal mode, decimal size, name). Pure
// string logic - the SSH channel/file plumbing is elsewhere; only the per-file control-line codec
// is benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/scp -t upload --upload-port COM7
// ```
#include "device_bench.h"
#include "network_drivers/application/scp/scp/scp.h"

static embed_u8 scp_work[16]; // the borrow an entry takes; Scp never reads it

void dbench_run(void)
{
    static const char cline[] = "C0644 262144 firmware.bin\n";

    for (;;)
    {
        DBENCH_BANNER("scp");
        volatile embed_word sink = 0;
        embed_u32 mode;
        embed_u64 size;
        char name[64];
        DBENCH_OP("protocore_scp_parse_cline", 200000,
                  sink +=
                  Scp.parse_cline(scp_work, cline, EMBED_SIZEOF(cline) - 1, &mode, &size, name, EMBED_SIZEOF(name)));
        static char out[64];
        DBENCH_OP("protocore_scp_build_cline", 200000,
                  sink += Scp.build_cline(scp_work, 0644, 262144, "firmware.bin", out, EMBED_SIZEOF(out)));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("scp")
