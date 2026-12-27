// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SQLite file-format reader primitives (services/storage/sqlite):
// the record varint decode/encode and the serial-type size lookup - the per-cell hot ops when
// walking a b-tree page. Pure byte math. No filesystem (the full page-reader is exercised in the
// host bench with a real DB fixture that is not synced to this build).
//
// Build/flash:  idf.py -C test/performance_benching/sqlite -t upload --upload-port COM7
#include "device_bench.h"
#include "services/storage/sqlite/sqlite_format/sqlite_format.h"

void dbench_run(void)
{
    static const embed_u8 vi1[] = {0x7F};                                                 // 1-byte varint (127)
    static const embed_u8 vi2[] = {0x83, 0x5E};                                           // 2-byte varint (0x35E)
    static const embed_u8 vi9[] = {0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x7F}; // 9-byte varint

    for (;;)
    {
        DBENCH_BANNER("sqlite");
        volatile embed_u64 sink = 0;
        embed_u64 v;
        DBENCH_OP("protocore_sqlite_varint_decode (1B)", 200000, sink += protocore_sqlite_varint_decode(vi1, 1, &v));
        DBENCH_OP("protocore_sqlite_varint_decode (2B)", 200000, sink += protocore_sqlite_varint_decode(vi2, 2, &v));
        DBENCH_OP("protocore_sqlite_varint_decode (9B)", 200000, sink += protocore_sqlite_varint_decode(vi9, 9, &v));
        static embed_u8 out[9];
        DBENCH_OP("protocore_sqlite_varint_encode", 200000,
                  sink += protocore_sqlite_varint_encode(0x123456789ull, out, EMBED_SIZEOF(out)));
        DBENCH_OP("protocore_sqlite_serial_type_size", 200000, sink += protocore_sqlite_serial_type_size(6));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("sqlite")
