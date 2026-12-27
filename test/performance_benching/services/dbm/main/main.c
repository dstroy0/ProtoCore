// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the dbm log-structured key-value store (services/storage/dbm): put
// (overwrite an existing key), get, contains, delete, and the index rebuild that protocore_dbm_open performs
// by replaying the WAL - all pure CPU-side work (hashing, open-addressed probing, WAL record framing)
// with no flash/SD hardware involved. The WAL's block-device seam (WalDev) is backed by a plain static
// RAM buffer here, exactly the way test/test_dbm/test_dbm.cpp drives it on the host (a RamDisk with
// read/write/sync function pointers) - this rig has no SD card attached. Thus the durable-storage half of
// the stack (FS/SPI) is out of scope everywhere; only the deterministic codec above that seam is
// benched. put/delete each append one WAL record. Thus the RAM disk is reformatted at the top of every
// pass to keep each run's log growth bounded and repeatable.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/dbm -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "services/storage/dbm/dbm.h"
#include "services/storage/wal/wal_store/wal_store.h"

// RAM-backed WalDev (same shape as test/test_dbm/test_dbm.cpp's RamDisk) - satisfies the WAL's
// block-device seam with a plain buffer instead of a real FS/SD transaction.
typedef struct RamDisk
{
    embed_u8 *buf;
    embed_u64 size;
} RamDisk;

static embed_word ram_read(void *ctx, embed_u64 off, embed_u8 *buf, embed_word len)
{
    RamDisk *d = (RamDisk *)ctx;
    if (off + len > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (d->buf + off), .bytes = (len));
    return len;
}
static embed_word ram_write(void *ctx, embed_u64 off, const embed_u8 *buf, embed_word len)
{
    RamDisk *d = (RamDisk *)ctx;
    if (off + len > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (d->buf + off), .src = (buf), .bytes = (len));
    return len;
}
static embed_bool ram_sync(void *)
{
    return EMBED_TRUE; // RAM has no durability barrier to wait on
}
static WalDev dev_over(RamDisk *d)
{
    WalDev v;
    v.read = ram_read;
    v.write = ram_write;
    v.sync = ram_sync;
    v.ctx = d;
    v.size = d->size;
    return v;
}

static embed_u8 g_disk[131072]; // 128 KiB: comfortably covers one pass's put/fill/delete traffic below
static RamDisk g_ramdisk = {g_disk, EMBED_SIZEOF(g_disk)};
static WalDev g_dev;
static WalStore g_wal;
static protocore_dbm g_db;

static embed_bool put_s(const char *k, const char *v)
{
    return protocore_dbm_put(
        &g_db, k, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX),
        (const embed_u8 *)v, (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v), .cap = MMGR_CARCER_MAX));
}

// Steps a shared counter through "s00000".."s00255" (PROTOCORE_DBM_SLOTS distinct keys, the same fill pattern
// test_dbm.cpp uses to saturate the index) so each of the 256 delete calls below removes a real, still-
// live key instead of repeatedly missing on an already-gone one.
static int g_del_idx = 0;
static embed_bool del_next(void)
{
    char k[16];
    ((void)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                      .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                   {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                   MMGR_END},
                      .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(g_del_idx))}, .nvals = 1u));
    g_del_idx++;
    return protocore_dbm_del(&g_db, k,
                             (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX));
}

void dbench_run(void)
{
    for (;;)
    {
        // Fresh log + index each pass. Thus a repeating run never accumulates dead space or exhausts
        // g_disk across cycles.
        g_dev = dev_over(&g_ramdisk);
        protocore_wal_store_format(&g_wal, &g_dev);
        protocore_dbm_open(&g_db, &g_wal);
        put_s("alpha", "one"); // seed the key the put/get/contains benches below overwrite/read
        g_del_idx = 0;

        DBENCH_BANNER("dbm");

        volatile embed_bool sinkb = EMBED_FALSE;
        volatile long sinkl = 0;
        static embed_u8 getbuf[PROTOCORE_DBM_VAL_MAX];

        // Overwrite an existing key: each call still appends one WAL record (write amplification is
        // real). Thus N is sized (with g_disk) to stay well inside one pass's capacity.
        DBENCH_OP("protocore_dbm_put (overwrite)", 1000,
                  sinkb = protocore_dbm_put(&g_db, "alpha", 5, (const embed_u8 *)"ONE-UPDATED", 11));

        // Read path: index lookup + a pread of the value back out of the WAL data region. Does not
        // append. Thus it is free to run at a much larger N.
        DBENCH_OP("protocore_dbm_get (existing key)", 50000,
                  sinkl = protocore_dbm_get(&g_db, "alpha", 5, getbuf, EMBED_SIZEOF(getbuf)));

        // Existence check: same probe as get, without the value read.
        DBENCH_OP("protocore_dbm_contains", 50000, sinkb = protocore_dbm_contains(&g_db, "alpha", 5));

        // Fill the index to its PROTOCORE_DBM_SLOTS capacity (same "s%05d" pattern test_dbm.cpp uses) so the
        // delete bench below has 256 real, distinct live keys to remove.
        for (int i = 0; i < PROTOCORE_DBM_SLOTS; i++)
        {
            char k[16];
            ((void)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                              .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                           {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                           MMGR_END},
                              .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
            put_s(k, "x");
        }
        // Delete path: tombstones one WAL record per call and drops the key from the index. 255 loop
        // iterations plus the macro's one warm-up call walks all 256 filled keys exactly once each.
        DBENCH_OP("protocore_dbm_del (256 distinct keys)", 255, sinkb = del_next());

        // Boot-time cost: rebuild the whole in-RAM index by replaying every record currently in the
        // WAL (puts, the overwrite churn, and the tombstones above). Pure read of the log; repeating it
        // does not grow the log further.
        DBENCH_OP("protocore_dbm_open (index rebuild)", 200, sinkb = protocore_dbm_open(&g_db, &g_wal));

        (void)sinkb;
        (void)sinkl;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dbm")
