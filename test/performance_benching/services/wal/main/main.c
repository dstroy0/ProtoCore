// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the write-ahead log (services/storage/wal): the CRC-32 and the record
// encode - the pure per-record CPU ops. The store append/checkpoint path is deliberately not benched
// here: it is I/O-bound (its real cost is the flash/SD write, not CPU) and needs a large backing
// device. Thus it is covered by the host bench (performance_benching/bench_datastore.cpp) over a RAM disk instead.
//
// Build/flash:  idf.py -C test/performance_benching/wal -t upload --upload-port COM7
#include "device_bench.h"
#include "services/storage/wal/wal/wal.h"

void dbench_run(void)
{
    static embed_u8 src[1024];
    for (embed_word i = 0; i < EMBED_SIZEOF(src); i++)
    {
        src[i] = (embed_u8)(i * 31 + 7);
    }

    for (;;)
    {
        DBENCH_BANNER("wal");
        volatile embed_u32 sink = 0;
        DBENCH_BULK("protocore_wal_crc32 (1 KiB)", 100000, 1024, sink += protocore_wal_crc32(src, 1024));
        DBENCH_BULK("protocore_wal_crc32 (128 B)", 200000, 128, sink += protocore_wal_crc32(src, 128));
        static embed_u8 rec[256];
        DBENCH_OP("protocore_wal_record_encode (128B)", 200000,
                  sink += (embed_u32)protocore_wal_record_encode(rec, EMBED_SIZEOF(rec), 1, src, 128));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("wal")
