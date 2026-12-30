// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the mounted storage (server/storage/mnt) over the RAM backend
// (server/storage/mnt_ram):
// write_file / read_file / exists. The RAM backend keeps everything in memory (no flash I/O). Thus this
// measures the pure VFS bookkeeping + copy cost. The backends of the flash and of an SD card have the latency of the
// device.
//
// Build/flash:  pio run -d performance_benching/services/mnt -t upload --upload-port COM7
#include "device_bench.h"
#include "server/storage/filesystem/filesystem.h"
#include "server/storage/mnt_ram/mnt_ram.h"

void dbench_run(void)
{
    static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt and MntRam never read it
    static embed_u8 data[256];
    for (int i = 0; i < 256; i++)
    {
        data[i] = (embed_u8)(i * 13 + 7);
    }

    for (;;)
    {
        DBENCH_BANNER("mnt");
        const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(mnt_work);
        MntV.args.backend = mnt_ram_backend;
        Mnt.mount(mnt_work);
        MntRam.format(mnt_work);
        Fs.mount = "";
        Fs.begin(protocore_filesystem_span());
        const int root = Fs.i32;

        // The operands a write takes do not change between iterations. So they are set once and
        // the timed region is the call - which is what the number is supposed to be about.
        Fs.path.root = root;
        Fs.path.dir = "";
        Fs.path.name = "cfg.bin";
        Fs.io.wbuf = data;
        Fs.io.n = EMBED_SIZEOF(data);
        Fs.write_file(protocore_filesystem_span());
        volatile long sink = 0;
        DBENCH_OP("Fs.write_file (256B)", 50000, Fs.write_file(protocore_filesystem_span()); sink += Fs.ok ? 1 : 0);

        static embed_u8 rd[256];
        Fs.io.buf = rd;
        Fs.io.n = EMBED_SIZEOF(rd);
        DBENCH_OP("Fs.read_file (256B)", 50000, Fs.read_file(protocore_filesystem_span()); sink += Fs.len);

        DBENCH_OP("Fs.exists", 200000, Fs.exists(protocore_filesystem_span()); sink += Fs.ok ? 1 : 0);
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("mnt")
