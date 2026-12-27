// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "services/storage/wal/wal_store/wal_store.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

typedef struct
{
    embed_u8 *buf;
    embed_u64 size;
    int syncs;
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
static embed_bool ram_sync(void *ctx)
{
    ((RamDisk *)ctx)->syncs++;
    return EMBED_TRUE;
}

static WalDev make_dev(RamDisk *d)
{
    WalDev dev;
    dev.read = ram_read;
    dev.write = ram_write;
    dev.sync = ram_sync;
    dev.ctx = d;
    dev.size = d->size;
    return dev;
}

static embed_u8 g_disk[4096];

static const embed_u32 REC = (embed_u32)WAL_RECORD_HEADER;

typedef struct
{
    embed_u8 *buf;
    embed_u64 size;
    embed_u64 read_fail_ge;
    embed_word read_fail_len;
    embed_u64 write_fail_ge;
    embed_u64 write_fail_lt;
    int sync_calls;
    int sync_fail_on;
} FaultDisk;
static embed_word fault_read(void *ctx, embed_u64 off, embed_u8 *buf, embed_word len)
{
    FaultDisk *d = (FaultDisk *)ctx;
    if (off >= d->read_fail_ge)
    {
        return 0;
    }
    if (d->read_fail_len && len >= d->read_fail_len)
    {
        return 0;
    }
    if (off + len > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (d->buf + off), .bytes = (len));
    return len;
}
static embed_word fault_write(void *ctx, embed_u64 off, const embed_u8 *buf, embed_word len)
{
    FaultDisk *d = (FaultDisk *)ctx;
    if (off >= d->write_fail_ge)
    {
        return 0;
    }
    if (off < d->write_fail_lt)
    {
        return 0;
    }
    if (off + len > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (d->buf + off), .src = (buf), .bytes = (len));
    return len;
}
static embed_bool fault_sync(void *ctx)
{
    FaultDisk *d = (FaultDisk *)ctx;
    d->sync_calls++;
    return !(d->sync_fail_on && d->sync_calls == d->sync_fail_on);
}
static FaultDisk make_fault(embed_u8 *buf, embed_u64 size)
{
    FaultDisk d;
    d.buf = buf;
    d.size = size;
    d.read_fail_ge = 0xFFFFFFFFFFFFFFFFull;
    d.read_fail_len = 0;
    d.write_fail_ge = 0xFFFFFFFFFFFFFFFFull;
    d.write_fail_lt = 0;
    d.sync_calls = 0;
    d.sync_fail_on = 0;
    return d;
}
static WalDev make_fault_dev(FaultDisk *d)
{
    WalDev dev;
    dev.read = fault_read;
    dev.write = fault_write;
    dev.sync = fault_sync;
    dev.ctx = d;
    dev.size = d->size;
    return dev;
}

static int g_scan_count;
static embed_u64 g_scan_seq[4];
static embed_u32 g_scan_len[4];
static void scan_cb(embed_u64 seq, embed_u64 data_off, const embed_u8 *payload, embed_u32 len, void *ctx)
{
    (void)data_off;
    (void)payload;
    (void)ctx;
    if (g_scan_count < 4)
    {
        g_scan_seq[g_scan_count] = seq;
        g_scan_len[g_scan_count] = len;
    }
    g_scan_count++;
}

void test_format_then_mount_empty(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_used(&s));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_committed(&s));

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_used(&m));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_committed(&m));
}

void test_mount_unformatted_fails(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_disk), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(g_disk)));
    WalDev dev = make_dev(&d);
    WalStore m;
    TEST_ASSERT_FALSE(protocore_wal_store_mount(&m, &dev));
}

void test_append_without_checkpoint_recovers_via_tail(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"alpha", 5));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"bravo", 5));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"c", 1));
    embed_u64 expect = (REC + 5) + (REC + 5) + (REC + 1);
    TEST_ASSERT_EQUAL_UINT64(expect, protocore_wal_store_used(&s));

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(expect, protocore_wal_store_used(&m));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_committed(&m));
}

void test_checkpoint_commits_then_tail(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"one", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"two", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    embed_u64 committed = 2 * (REC + 3);
    TEST_ASSERT_EQUAL_UINT64(committed, protocore_wal_store_committed(&s));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"three", 5));

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(committed, protocore_wal_store_committed(&m));
    TEST_ASSERT_EQUAL_UINT64(committed + REC + 5, protocore_wal_store_used(&m));
}

void test_torn_tail_recovers_to_last_good(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"one", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"two", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"three", 5));
    embed_u64 good = 2 * (REC + 3);

    g_disk[WAL_DATA_OFFSET + good + WAL_RECORD_HEADER + 1] ^= 0xFF;

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(good, protocore_wal_store_used(&m));
}

void test_ab_superblock_fallback(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"one", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"two", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    embed_u64 committed = 2 * (REC + 3);
    TEST_ASSERT_EQUAL_INT(0, s.ab);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_disk + 0 * WAL_SUPER_SIZE), .val = (embed_u8)(0xFF),
               .bytes = (WAL_SUPER_SIZE));

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(REC + 3, protocore_wal_store_committed(&m));
    TEST_ASSERT_EQUAL_UINT64(committed, protocore_wal_store_used(&m));
}

void test_append_full_fails_closed(void)
{
    static embed_u8 tiny[WAL_DATA_OFFSET + 100];
    RamDisk d = {tiny, EMBED_SIZEOF(tiny), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_EQUAL_UINT64(100, protocore_wal_store_capacity(&s));

    int ok = 0;
    for (int i = 0; i < 10; i++)
    {
        if (protocore_wal_store_append(&s, EMBED_NULL, 0))
        {
            ok++;
        }
    }
    TEST_ASSERT_EQUAL_INT(5, ok);
    TEST_ASSERT_TRUE(protocore_wal_store_used(&s) <= protocore_wal_store_capacity(&s));

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(5 * REC, protocore_wal_store_used(&m));
}

void test_format_and_mount_too_small(void)
{
    RamDisk d = {g_disk, WAL_DATA_OFFSET, 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_FALSE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_FALSE(protocore_wal_store_format(&s, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_wal_store_mount(&s, &dev));
    TEST_ASSERT_FALSE(protocore_wal_store_mount(&s, EMBED_NULL));
}

void test_format_write_b_unwired_fails(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    dev.write = EMBED_NULL;
    WalStore s;
    TEST_ASSERT_FALSE(protocore_wal_store_format(&s, &dev));
}

void test_format_write_super_a_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    fd.write_fail_lt = WAL_SUPER_SIZE;
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_FALSE(protocore_wal_store_format(&s, &dev));
}

void test_null_sync_still_commits(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    dev.sync = EMBED_NULL;
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"one", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    TEST_ASSERT_EQUAL_UINT64(REC + 3, protocore_wal_store_committed(&s));
    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(REC + 3, protocore_wal_store_committed(&m));
}

void test_mount_read_unwired_fails(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    WalDev bad = dev;
    bad.read = EMBED_NULL;
    WalStore m;
    TEST_ASSERT_FALSE(protocore_wal_store_mount(&m, &bad));
}

void test_mount_super_crc_mismatch(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    g_disk[4] ^= 0xFF;
    WalStore m;
    TEST_ASSERT_FALSE(protocore_wal_store_mount(&m, &dev));
}

void test_mount_head_past_capacity_rejected(void)
{
    RamDisk big = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev bigdev = make_dev(&big);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &bigdev));
    static embed_u8 blob[3000];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (blob), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(blob)));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, blob, EMBED_SIZEOF(blob)));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));

    RamDisk small = {g_disk, 2000, 0};
    WalDev smalldev = make_dev(&small);
    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &smalldev));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_committed(&m));
}

void test_replay_truncated_len_stops(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"x", 1));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_disk + WAL_DATA_OFFSET + 12), .val = (embed_u8)(0xFF), .bytes = (4));
    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_used(&m));
}

void test_replay_header_read_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    fd.read_fail_ge = WAL_DATA_OFFSET;
    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_used(&m));
}

void test_replay_payload_read_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"hello", 5));
    fd.read_fail_ge = WAL_DATA_OFFSET + WAL_RECORD_HEADER;
    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(0, protocore_wal_store_used(&m));
}

void test_append_header_write_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    fd.write_fail_ge = WAL_DATA_OFFSET;
    TEST_ASSERT_FALSE(protocore_wal_store_append(&s, (const embed_u8 *)"x", 1));
}

void test_append_payload_write_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    fd.write_fail_ge = WAL_DATA_OFFSET + WAL_RECORD_HEADER;
    TEST_ASSERT_FALSE(protocore_wal_store_append(&s, (const embed_u8 *)"hello", 5));
}

void test_checkpoint_super_write_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    fd.write_fail_ge = 0;
    TEST_ASSERT_FALSE(protocore_wal_store_checkpoint(&s));
}

void test_checkpoint_second_sync_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    fd.sync_calls = 0;
    fd.sync_fail_on = 2;
    TEST_ASSERT_FALSE(protocore_wal_store_checkpoint(&s));
}

void test_scan_reads_records(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"alpha", 5));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"bravo", 5));
    g_scan_count = 0;
    embed_u8 scratch[128];
    TEST_ASSERT_EQUAL_UINT(2, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
    TEST_ASSERT_EQUAL_INT(2, g_scan_count);
    TEST_ASSERT_EQUAL_UINT64(0, g_scan_seq[0]);
    TEST_ASSERT_EQUAL_UINT64(1, g_scan_seq[1]);
    TEST_ASSERT_EQUAL_UINT32(5, g_scan_len[0]);
}

void test_scan_null_callback_counts(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"one", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"two", 3));
    embed_u8 scratch[128];
    TEST_ASSERT_EQUAL_UINT(2, protocore_wal_store_scan(&s, EMBED_NULL, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
}

void test_scan_scratch_too_small(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"x", 1));
    embed_u8 scratch[WAL_RECORD_HEADER];
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, WAL_RECORD_HEADER - 1));
}

void test_scan_header_read_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"x", 1));
    fd.read_fail_ge = WAL_DATA_OFFSET;
    g_scan_count = 0;
    embed_u8 scratch[128];
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
    TEST_ASSERT_EQUAL_INT(0, g_scan_count);
}

void test_scan_full_read_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"hi", 2));
    fd.read_fail_len = WAL_RECORD_HEADER + 1;
    embed_u8 scratch[128];
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
}

void test_scan_bad_magic_stops(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"x", 1));
    g_disk[WAL_DATA_OFFSET] ^= 0xFF;
    embed_u8 scratch[128];
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
}

void test_scan_crc_mismatch_stops(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"hello", 5));
    g_disk[WAL_DATA_OFFSET + WAL_RECORD_HEADER + 1] ^= 0xFF;
    embed_u8 scratch[128];
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
}

void test_mount_picks_newer_generation_a(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"one", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"two", 3));
    TEST_ASSERT_TRUE(protocore_wal_store_checkpoint(&s));
    TEST_ASSERT_EQUAL_INT(0, s.ab);
    embed_u64 committed = 2 * (REC + 3);

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_INT(0, m.ab);
    TEST_ASSERT_EQUAL_UINT64(committed, protocore_wal_store_committed(&m));
}

void test_replay_tail_seq_not_bumped_when_not_newer(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));

    embed_u8 buf[128];
    embed_word n0 = protocore_wal_record_encode(buf, EMBED_SIZEOF(buf), 5, (const embed_u8 *)"one", 3);
    embed_word n1 = protocore_wal_record_encode(buf + n0, EMBED_SIZEOF(buf) - n0, 2, (const embed_u8 *)"two", 3);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_disk + WAL_DATA_OFFSET), .src = (buf), .bytes = (n0 + n1));

    WalStore m;
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&m, &dev));
    TEST_ASSERT_EQUAL_UINT64(n0 + n1, protocore_wal_store_used(&m));
    TEST_ASSERT_EQUAL_UINT64(6, m.next_seq);
}

void test_format_sync_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    fd.sync_fail_on = 1;
    WalStore s;
    TEST_ASSERT_FALSE(protocore_wal_store_format(&s, &dev));
}

void test_checkpoint_first_sync_fails(void)
{
    FaultDisk fd = make_fault(g_disk, EMBED_SIZEOF(g_disk));
    WalDev dev = make_fault_dev(&fd);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    fd.sync_calls = 0;
    fd.sync_fail_on = 1;
    TEST_ASSERT_FALSE(protocore_wal_store_checkpoint(&s));
}

void test_scan_stops_on_length_overrun(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"hi", 2));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_disk + WAL_DATA_OFFSET + 12), .val = (embed_u8)(0xFF), .bytes = (4));
    embed_u8 scratch[128];
    g_scan_count = 0;
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
    TEST_ASSERT_EQUAL_INT(0, g_scan_count);
}

void test_scan_stops_when_record_exceeds_scratch(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"hello world!", 12));
    embed_u8 scratch[WAL_RECORD_HEADER + 4];
    g_scan_count = 0;
    TEST_ASSERT_EQUAL_UINT(0, protocore_wal_store_scan(&s, scan_cb, EMBED_NULL, scratch, EMBED_SIZEOF(scratch)));
    TEST_ASSERT_EQUAL_INT(0, g_scan_count);
}

void test_pread_in_and_out_of_range(void)
{
    RamDisk d = {g_disk, EMBED_SIZEOF(g_disk), 0};
    WalDev dev = make_dev(&d);
    WalStore s;
    TEST_ASSERT_TRUE(protocore_wal_store_format(&s, &dev));
    TEST_ASSERT_TRUE(protocore_wal_store_append(&s, (const embed_u8 *)"hello", 5));
    embed_u8 buf[8];
    TEST_ASSERT_TRUE(protocore_wal_store_pread(&s, WAL_RECORD_HEADER, buf, 5));
    TEST_ASSERT_EQUAL_MEMORY("hello", buf, 5);
    TEST_ASSERT_FALSE(protocore_wal_store_pread(&s, protocore_wal_store_capacity(&s) - 2, buf, 5));
    TEST_ASSERT_FALSE(
        protocore_wal_store_pread(&s, 0xFFFFFFFFFFFFFFFFull - 2u, buf, 5)); // a sum with this offset wraps
}
