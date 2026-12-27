// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the OpenThread Spinel codec (services/radio/thread): the Spinel FCS
// (HDLC-Lite CRC-16), the packed-unsigned-int encode/decode, and the command-frame build. Pure; the
// NCP UART link is out of scope.
//
// Build/flash:  idf.py -C test/performance_benching/thread -t upload --upload-port COM7
#include "device_bench.h"
#include "services/radio/thread/thread.h"

static embed_u8 thread_work[16]; // the borrow an entry takes; Thread never reads it

void dbench_run(void)
{
    static const embed_u8 val[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

    for (;;)
    {
        DBENCH_BANNER("thread");
        volatile embed_u32 sink = 0;
        DBENCH_BULK("protocore_spinel_fcs (8B)", 200000, EMBED_SIZEOF(val),
                    sink += Thread.spinel_fcs(thread_work, val, EMBED_SIZEOF(val)));
        static embed_u8 pk[8];
        DBENCH_OP("protocore_spinel_pack_uint", 200000,
                  sink += Thread.spinel_pack_uint(thread_work, 0x1234u, pk, EMBED_SIZEOF(pk)));
        embed_u32 uv;
        DBENCH_OP("protocore_spinel_unpack_uint", 200000,
                  sink += Thread.spinel_unpack_uint(thread_work, pk, EMBED_SIZEOF(pk), &uv));
        static embed_u8 out[64];
        DBENCH_OP("protocore_spinel_command_build", 200000,
                  sink +=
                  Thread.spinel_command_build(thread_work, 0x81, 0x02 /*PROP_VALUE_SET*/, 0x24 /*PROP_MAC_15_4_PANID*/,
                                              val, EMBED_SIZEOF(val), out, EMBED_SIZEOF(out)));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("thread")
