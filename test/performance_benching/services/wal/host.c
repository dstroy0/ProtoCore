// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host microbenchmarks for the embedded data-store stack (WAL / dbm / docstore / SQLite reader / RESP). A deterministic
// ns/op CPU baseline for docs/FEATURE_PERFORMANCE.md: it measures the *compute* cost of each hot op over a RAM-backed
// device. With the measured SD I/O envelope (section 1), it shows where the real-world cost lives. The stores are
// I/O-bound, and the CPU cost is tiny. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_WAL=1 -DPROTOCORE_ENABLE_DBM=1 -DPROTOCORE_ENABLE_DOCSTORE=1 -DPROTOCORE_ENABLE_SQLITE=1
//   -DPROTOCORE_ENABLE_REDIS=1 test/performance_benching/services/wal/host.c src/services/storage/wal/wal.c
//   src/services/storage/wal/wal_store.c src/services/storage/dbm/dbm.c src/services/storage/docstore/docstore.c
//   src/network_drivers/presentation/codec/json/json.c src/services/storage/sqlite/sqlite_format.c
//   src/services/iot/redis_resp/redis_resp.c src/memoria_operor/memoria_operor.h.c
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "numeros_scribo/numeros_scribo.h"
//   src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/bench_ds && /tmp/bench_ds
// ```

#include "services/iot/redis_resp/redis_resp.h"
#include "services/storage/dbm/dbm.h"
#include "services/storage/docstore/docstore.h"
#include "services/storage/sqlite/sqlite_format/sqlite_format.h"
#include "services/storage/wal/wal_store/wal_store.h"

#include "host_bench.h"

// The 40-row, 2-level b-tree fixture the sqlite table scan reads, shared with the unit suite.
#include "unit/storage/test_sqlite/db_multipage.h"

static embed_u8 redis_resp_work[16]; // the borrow an entry takes; Resp never reads it
// The disk of each section of the bench. Each section formats its own store over it, one after the other.
#define BENCH_DISK_BYTES (32u * 1024u * 1024u)
static embed_u8 s_bench_disk[BENCH_DISK_BYTES];
_Static_assert(200000u * (WAL_RECORD_HEADER + 64u) + 4096u <= BENCH_DISK_BYTES,
               "BENCH_DISK_BYTES is short of the append section - raise it");

// A RAM-backed WalDev over a caller buffer (no I/O; measures pure CPU cost).
struct RamDisk
{
    embed_u8 *buf;
    embed_u64 size;
};

static embed_word ram_read(void *ctx, embed_u64 off, embed_u8 *b, embed_word n)
{
    struct RamDisk *d = (struct RamDisk *)ctx;
    if (off + n > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b), .src = (d->buf + off), .bytes = (n));
    return n;
}

static embed_word ram_write(void *ctx, embed_u64 off, const embed_u8 *b, embed_word n)
{
    struct RamDisk *d = (struct RamDisk *)ctx;
    if (off + n > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (d->buf + off), .src = (b), .bytes = (n));
    return n;
}

static embed_bool ram_sync(void *ctx)
{
    (void)ctx;
    return EMBED_TRUE;
}

static WalDev dev_over(struct RamDisk *d)
{
    WalDev v = {ram_read, ram_write, ram_sync, d, d->size};
    return v;
}

static embed_bool mem_read(void *ctx, embed_u32 pgno, embed_u8 *page, embed_u32 page_size)
{
    struct RamDisk *m = (struct RamDisk *)ctx;
    embed_u64 off = (embed_u64)(pgno - 1) * page_size;
    if (pgno < 1 || off + page_size > m->size)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (page), .src = (m->buf + off), .bytes = (page_size));
    return EMBED_TRUE;
}

/** @brief Encode @p argc bulk strings, sized by @p lens, as one command into @p out; the octets written. */
static embed_word resp_encode(char *out, embed_word cap, const char *const *argv, const embed_word *lens,
                              embed_word argc)
{
    RespV.out.buf = out;
    RespV.out.cap = cap;
    RespV.command.argv = argv;
    RespV.command.argv_len = lens;
    RespV.command.argc = argc;
    Resp.encode_command(redis_resp_work);
    return RespV.n;
}

/** @brief Decode the one value at the head of @p buf into @p r; the octets it consumed, 0 on a refusal. */
static embed_word resp_take(RespReply *r, const embed_u8 *buf, embed_word len)
{
    RespV.wire.buf = buf;
    RespV.wire.len = len;
    Resp.parse_reply(redis_resp_work);
    *r = RespV.reply;
    return RespV.ok ? RespV.n : 0;
}

int main(void)
{
    hbench_header();

    // ---- WAL ----
    {
        const embed_word N = 1024;
        embed_u8 src[1024];
        for (embed_word i = 0; i < N; i++)
        {
            src[i] = (embed_u8)(i * 31 + 7);
        }
        volatile embed_u32 sink = 0;
        double ns = 0.0;
        HBENCH_NS(500000, sink += protocore_wal_crc32(src, N), ns);
        hbench_row("wal", "crc32 (1 KiB)", ns, (double)N);

        embed_u8 rec[256];
        double ns2 = 0.0;
        HBENCH_NS(2000000, sink += (embed_u32)protocore_wal_record_encode(rec, EMBED_SIZEOF(rec), 1, src, 128), ns2);
        hbench_row("wal", "record_encode (128 B)", ns2, 128.0);
        (void)sink;
    }
    {
        // append into a disk large enough for the whole run (measure the append CPU path).
        const embed_u64 ITERS = 200000;
        const embed_u32 PLEN = 64;
        embed_u64 cap = ITERS * (WAL_RECORD_HEADER + PLEN) + 4096;
        embed_u8 *disk = s_bench_disk;
        struct RamDisk d = {disk, cap};
        WalDev dev = dev_over(&d);
        WalStore s;
        protocore_wal_store_format(&s, &dev);
        embed_u8 pay[64];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0xAB), .bytes = (PLEN));
        double ns = 0.0;
        HBENCH_NS(ITERS, protocore_wal_store_append(&s, pay, PLEN), ns);
        hbench_row("wal", "store_append (64 B)", ns, (double)PLEN);
        // checkpoint cost in isolation
        double nc = 0.0;
        HBENCH_NS(200000, protocore_wal_store_checkpoint(&s), nc);
        hbench_row("wal", "store_checkpoint", nc, 0);
    }

    // ---- dbm (steady state over a 100-key working set) ----
    {
        embed_u8 *disk = s_bench_disk;
        struct RamDisk d = {disk, 16u * 1024 * 1024};
        WalDev dev = dev_over(&d);
        static WalStore wal;
        static protocore_dbm db;
        protocore_wal_store_format(&wal, &dev);
        protocore_dbm_open(&db, &wal);
        char keys[100][8];
        embed_u8 val[64];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (val), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(val)));
        for (int k = 0; k < 100; k++)
        {
            ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(keys[k]),
                             .cap = (embed_word)(EMBED_SIZEOF(keys[k])),
                             .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("k") - 1u), "k"},
                                                          {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                          MMGR_END},
                             .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(k))}, .nvals = 1u));
        }
        for (int k = 0; k < 100; k++)
        {
            protocore_dbm_put(
                &db, keys[k],
                (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (keys[k]), .cap = MMGR_CARCER_MAX), val,
                EMBED_SIZEOF(val));
        }
        int idx = 0;
        double nput = 0.0;
        HBENCH_NS(
            500000,
            {
                protocore_dbm_put(
                    &db, keys[idx],
                    (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (keys[idx]), .cap = MMGR_CARCER_MAX), val,
                    EMBED_SIZEOF(val));
                idx = (idx + 1) % 100;
            },
            nput);
        hbench_row("dbm", "put (16B key/64B val)", nput, 0);
        embed_u8 out[64];
        volatile long sink = 0;
        idx = 0;
        double nget = 0.0;
        HBENCH_NS(
            2000000,
            {
                sink += protocore_dbm_get(
                    &db, keys[idx],
                    (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (keys[idx]), .cap = MMGR_CARCER_MAX), out,
                    EMBED_SIZEOF(out));
                idx = (idx + 1) % 100;
            },
            nget);
        hbench_row("dbm", "get", nget, 0);
        (void)sink;
    }

    // ---- docstore field query (scan 100 JSON docs) ----
    {
        embed_u8 *disk = s_bench_disk;
        struct RamDisk d = {disk, 16u * 1024 * 1024};
        WalDev dev = dev_over(&d);
        static WalStore wal;
        static protocore_dbm db;
        static protocore_doc_store ds;
        protocore_wal_store_format(&wal, &dev);
        protocore_dbm_open(&db, &wal);
        protocore_docstore_open(&ds, &db);
        for (int k = 0; k < 100; k++)
        {
            char id[8];
            char doc[80];
            ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(id), .cap = (embed_word)(EMBED_SIZEOF(id)),
                             .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("u") - 1u), "u"},
                                                          {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                          MMGR_END},
                             .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(k))}, .nvals = 1u));
            ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(doc), .cap = (embed_word)(EMBED_SIZEOF(doc)),
                             .spec =
                                 (const mmgr_field[]){
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"city\":\"") - 1u), "{\"city\":\""},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"age\":") - 1u), "\",\"age\":"},
                                     MMGR_I64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"n\":") - 1u), ",\"n\":"},
                                     MMGR_I64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
                                     MMGR_END},
                             .vals =
                                 (const mmgr_fval[]){MMGR_VSTR((const char *)((k % 2) ? "paris" : "lyon")),
                                                     MMGR_VI64((embed_i64)(20 + k % 40)), MMGR_VI64((embed_i64)(k))},
                             .nvals = 3u));
            protocore_docstore_put(
                &ds, id, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (id), .cap = MMGR_CARCER_MAX),
                (const embed_u8 *)doc,
                (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX));
        }
        volatile embed_u32 sink = 0;
        double nf = 0.0;
        HBENCH_NS(20000, sink += protocore_docstore_find_str(&ds, "city", "paris", EMBED_NULL, EMBED_NULL), nf);
        hbench_row("docstore", "find_str (scan 100)", nf, 0);
        hbench_row("docstore", "  -> per doc scanned", nf / 100.0, 0);
        (void)sink;
    }

    // ---- SQLite reader ----
    {
        const embed_u8 vi[] = {0x83, 0x5e};
        volatile embed_u64 s = 0;
        double nv = 0.0;
        HBENCH_NS(
            5000000,
            {
                embed_u64 v;
                s += protocore_sqlite_varint_decode(vi, 2, &v);
            },
            nv);
        hbench_row("sqlite", "varint_decode", nv, 0);

        // A full table scan of the 40-row, 2-level b-tree fixture: ns per row.
        struct RamDisk m = {(embed_u8 *)DB_MULTIPAGE, EMBED_SIZEOF(DB_MULTIPAGE)};
        double ns = 0.0;
        HBENCH_NS(
            20000,
            {
                static embed_u8 leaf[512];
                static embed_u8 work[512];
                SqliteTableCursor c;
                protocore_sqlite_table_cursor_begin(&c, mem_read, &m, DB_MP_PAGE_SIZE, 0, 2, leaf, work);
                embed_u64 rid;
                SqliteRecordCursor rec;
                embed_u64 st;
                const embed_u8 *v;
                embed_u32 vl;
                while (protocore_sqlite_table_cursor_next(&c, &rid, &rec))
                {
                    while (protocore_sqlite_record_next(&rec, &st, &v, &vl))
                    {
                        s += st;
                    }
                }
            },
            ns);
        hbench_row("sqlite", "table scan (40 rows)", ns, 0);
        hbench_row("sqlite", "  -> per row (+cols)", ns / (double)DB_MP_ROWS, 0);
        (void)s;
    }

    // ---- Redis RESP ----
    {
        char out[128];
        const char *const args[] = {"SET", "session:42", "hello-world-value"};
        const embed_word lens[] = {3, 10, 17};
        volatile embed_word sink = 0;
        double ne = 0.0;
        HBENCH_NS(2000000, sink += resp_encode(out, EMBED_SIZEOF(out), args, lens, 3), ne);
        hbench_row("resp", "encode_command (3 args)", ne, (double)(3 + 10 + 17));

        const embed_u8 bulk[] = "$17\r\nhello-world-value\r\n";
        double np = 0.0;
        HBENCH_NS(
            5000000,
            {
                RespReply r;
                if (resp_take(&r, bulk, EMBED_SIZEOF(bulk) - 1))
                {
                    sink += r.str_len;
                }
            },
            np);
        hbench_row("resp", "parse bulk reply", np, 0);
        (void)sink;
    }

    return 0;
}
