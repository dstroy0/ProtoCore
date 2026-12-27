// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "services/storage/dbm/dbm.h"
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
} RamDisk;

static embed_bool g_fail_read = EMBED_FALSE;
static embed_bool g_fail_sync = EMBED_FALSE;

static embed_word ram_read(void *ctx, embed_u64 off, embed_u8 *buf, embed_word len)
{
    if (g_fail_read)
    {
        return 0;
    }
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
    return !g_fail_sync;
}

static embed_u8 g_disk[64 * 1024];
static RamDisk g_d;
static WalDev g_dev;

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

static WalStore g_wal;
static protocore_dbm g_db;
static void fresh_sized(embed_u64 bytes)
{
    g_d.buf = g_disk;
    g_d.size = bytes;
    g_dev = dev_over(&g_d);
    TEST_ASSERT_TRUE(protocore_wal_store_format(&g_wal, &g_dev));
    TEST_ASSERT_TRUE(protocore_dbm_open(&g_db, &g_wal));
}
static void fresh(void)
{
    fresh_sized(EMBED_SIZEOF(g_disk));
}

static embed_bool reboot(void)
{
    g_dev = dev_over(&g_d);
    if (!protocore_wal_store_mount(&g_wal, &g_dev))
    {
        return EMBED_FALSE;
    }
    return protocore_dbm_open(&g_db, &g_wal);
}

static embed_bool put_s(const char *k, const char *v)
{
    return protocore_dbm_put(
        &g_db, k, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX),
        (const embed_u8 *)v, (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v), .cap = MMGR_CARCER_MAX));
}

static embed_bool get_eq(const char *k, const char *expect)
{
    embed_u8 buf[PROTOCORE_DBM_VAL_MAX];
    long n = protocore_dbm_get(&g_db, k,
                               (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX),
                               buf, EMBED_SIZEOF(buf));
    if (n < 0)
    {
        return EMBED_FALSE;
    }
    return (embed_word)n == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (expect), .cap = MMGR_CARCER_MAX) &&
           ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (buf), .other = (expect), .bytes = (n))) == 0;
}

void test_put_get_overwrite(void)
{
    fresh();
    TEST_ASSERT_TRUE(put_s("alpha", "one"));
    TEST_ASSERT_TRUE(put_s("beta", "two"));
    TEST_ASSERT_TRUE(get_eq("alpha", "one"));
    TEST_ASSERT_TRUE(get_eq("beta", "two"));
    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));

    TEST_ASSERT_TRUE(put_s("alpha", "ONE-UPDATED"));
    TEST_ASSERT_TRUE(get_eq("alpha", "ONE-UPDATED"));
    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));

    embed_u8 b[8];
    TEST_ASSERT_EQUAL_INT(-1, protocore_dbm_get(&g_db, "missing", 7, b, EMBED_SIZEOF(b)));
}

void test_delete_and_contains(void)
{
    fresh();
    put_s("k1", "v1");
    put_s("k2", "v2");
    TEST_ASSERT_TRUE(protocore_dbm_contains(&g_db, "k1", 2));
    TEST_ASSERT_TRUE(protocore_dbm_del(&g_db, "k1", 2));
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "k1", 2));
    TEST_ASSERT_FALSE(protocore_dbm_del(&g_db, "k1", 2));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_dbm_count(&g_db));

    TEST_ASSERT_TRUE(put_s("k1", "again"));
    TEST_ASSERT_TRUE(get_eq("k1", "again"));
    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));
}

void test_persist_across_reboot_with_checkpoint(void)
{
    fresh();
    put_s("name", "pc");
    put_s("role", "server");
    put_s("name", "pc2");
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));

    TEST_ASSERT_TRUE(reboot());
    TEST_ASSERT_TRUE(get_eq("name", "pc2"));
    TEST_ASSERT_TRUE(get_eq("role", "server"));
    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));
}

void test_persist_across_reboot_without_checkpoint(void)
{
    fresh();
    put_s("a", "1");
    put_s("b", "2");
    put_s("c", "3");

    TEST_ASSERT_TRUE(reboot());
    TEST_ASSERT_TRUE(get_eq("a", "1"));
    TEST_ASSERT_TRUE(get_eq("b", "2"));
    TEST_ASSERT_TRUE(get_eq("c", "3"));
    TEST_ASSERT_EQUAL_UINT32(3, protocore_dbm_count(&g_db));
}

void test_delete_persists_across_reboot(void)
{
    fresh();
    put_s("keep", "y");
    put_s("drop", "n");
    TEST_ASSERT_TRUE(protocore_dbm_del(&g_db, "drop", 4));
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));

    TEST_ASSERT_TRUE(reboot());
    TEST_ASSERT_TRUE(protocore_dbm_contains(&g_db, "keep", 4));
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "drop", 4));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_dbm_count(&g_db));
}

void test_many_keys_and_collisions(void)
{
    fresh();
    const int N = 100;
    char k[16], v[16];
    for (int i = 0; i < N; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("key") - 1u), "key"},
                                                      {MMGR_FK_DEC, 4u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(v), .cap = (embed_word)(EMBED_SIZEOF(v)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("val") - 1u), "val"},
                                                      MMGR_I64,
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i * 7))}, .nvals = 1u));
        TEST_ASSERT_TRUE(put_s(k, v));
    }
    TEST_ASSERT_EQUAL_UINT32((embed_u32)N, protocore_dbm_count(&g_db));
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));
    TEST_ASSERT_TRUE(reboot());
    for (int i = 0; i < N; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("key") - 1u), "key"},
                                                      {MMGR_FK_DEC, 4u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(v), .cap = (embed_word)(EMBED_SIZEOF(v)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("val") - 1u), "val"},
                                                      MMGR_I64,
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i * 7))}, .nvals = 1u));
        TEST_ASSERT_TRUE(get_eq(k, v));
    }
    TEST_ASSERT_EQUAL_UINT32((embed_u32)N, protocore_dbm_count(&g_db));
}

void test_index_full_fails_closed(void)
{
    fresh();
    char k[16];

    for (int i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                      {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(put_s(k, "x"));
    }
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_DBM_SLOTS, protocore_dbm_count(&g_db));

    TEST_ASSERT_FALSE(put_s("overflow-key", "x"));

    TEST_ASSERT_TRUE(put_s("s00000", "updated"));
    TEST_ASSERT_TRUE(get_eq("s00000", "updated"));
}

void test_bounds_and_empty_value(void)
{
    fresh();
    char bigk[PROTOCORE_DBM_KEY_MAX + 2];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bigk), .val = (embed_u8)('k'), .bytes = (EMBED_SIZEOF(bigk)));
    TEST_ASSERT_FALSE(protocore_dbm_put(&g_db, bigk, PROTOCORE_DBM_KEY_MAX + 1, (const embed_u8 *)"v", 1));

    embed_u8 bigv[PROTOCORE_DBM_VAL_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bigv), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(bigv)));
    TEST_ASSERT_FALSE(protocore_dbm_put(&g_db, "k", 1, bigv, PROTOCORE_DBM_VAL_MAX + 1));

    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, "empty", 5, EMBED_NULL, 0));
    embed_u8 b[4];
    TEST_ASSERT_EQUAL_INT(0, protocore_dbm_get(&g_db, "empty", 5, b, EMBED_SIZEOF(b)));
    TEST_ASSERT_TRUE(protocore_dbm_contains(&g_db, "empty", 5));
}

void test_max_value_roundtrip(void)
{
    fresh();
    embed_u8 val[PROTOCORE_DBM_VAL_MAX];
    for (int i = 0; i < PROTOCORE_DBM_VAL_MAX; i++)
    {
        val[i] = (embed_u8)(i * 13 + 7);
    }
    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, "big", 3, val, PROTOCORE_DBM_VAL_MAX));
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));
    TEST_ASSERT_TRUE(reboot());
    embed_u8 out[PROTOCORE_DBM_VAL_MAX];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DBM_VAL_MAX, protocore_dbm_get(&g_db, "big", 3, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(val, out, PROTOCORE_DBM_VAL_MAX);

    embed_u8 small[4];
    TEST_ASSERT_EQUAL_INT(-1, protocore_dbm_get(&g_db, "big", 3, small, EMBED_SIZEOF(small)));
}

static embed_u8 g_disk2[64 * 1024];
static RamDisk g_d2;
static WalDev g_dev2;
static WalStore g_wal2;
static WalStore *fresh_dest(embed_u64 size)
{
    g_d2.buf = g_disk2;
    g_d2.size = size;
    g_dev2 = dev_over(&g_d2);
    TEST_ASSERT_TRUE(protocore_wal_store_format(&g_wal2, &g_dev2));
    return &g_wal2;
}

void test_compact_reclaims_space(void)
{
    fresh();
    put_s("k1", "v1");
    put_s("k2", "v2");
    put_s("k3", "v3");
    put_s("k4", "v4");

    for (int i = 0; i < 30; i++)
    {
        char v[32];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(v), .cap = (embed_word)(EMBED_SIZEOF(v)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("k1-value-revision-") - 1u),
                                          "k1-value-revision-"},
                                         MMGR_I64,
                                         MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(put_s("k1", v));
    }
    TEST_ASSERT_TRUE(protocore_dbm_del(&g_db, "k3", 2));
    TEST_ASSERT_EQUAL_UINT32(3, protocore_dbm_count(&g_db));

    embed_u64 used_before = protocore_wal_store_used(&g_wal);
    embed_u64 live = protocore_dbm_live_bytes(&g_db);
    TEST_ASSERT_TRUE(live < used_before);

    WalStore *dst = fresh_dest(EMBED_SIZEOF(g_disk2));
    TEST_ASSERT_TRUE(protocore_dbm_compact(&g_db, dst));

    TEST_ASSERT_EQUAL_UINT32(3, protocore_dbm_count(&g_db));
    TEST_ASSERT_TRUE(get_eq("k1", "k1-value-revision-29"));
    TEST_ASSERT_TRUE(get_eq("k2", "v2"));
    TEST_ASSERT_TRUE(get_eq("k4", "v4"));
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "k3", 2));

    embed_u64 used_after = protocore_wal_store_used(&g_wal2);
    TEST_ASSERT_TRUE(used_after < used_before);
    TEST_ASSERT_TRUE(used_after >= live);

    TEST_ASSERT_TRUE(put_s("k5", "v5"));
    TEST_ASSERT_TRUE(get_eq("k5", "v5"));
}

void test_compact_dest_too_small_fails_closed(void)
{
    fresh();
    char big[200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('Z'), .bytes = (EMBED_SIZEOF(big)));
    for (int i = 0; i < 4; i++)
    {
        char k[8];
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("key") - 1u), "key"},
                                                      MMGR_I64,
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(protocore_dbm_put(
            &g_db, k, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX),
            (const embed_u8 *)big, EMBED_SIZEOF(big)));
    }
    TEST_ASSERT_EQUAL_UINT32(4, protocore_dbm_count(&g_db));

    WalStore *dst = fresh_dest(512);
    TEST_ASSERT_FALSE(protocore_dbm_compact(&g_db, dst));

    TEST_ASSERT_EQUAL_UINT32(4, protocore_dbm_count(&g_db));
    embed_u8 out[256];
    TEST_ASSERT_EQUAL_INT(200, protocore_dbm_get(&g_db, "key0", 4, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(big, out, 200);
}

void test_compact_source_read_failure(void)
{

    fresh();
    put_s("a", "one");
    put_s("b", "two");
    put_s("a", "one-updated");
    WalStore *dst = fresh_dest(EMBED_SIZEOF(g_disk2));

    g_fail_read = EMBED_TRUE;
    TEST_ASSERT_FALSE(protocore_dbm_compact(&g_db, dst));
    g_fail_read = EMBED_FALSE;

    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));
    TEST_ASSERT_TRUE(get_eq("a", "one-updated"));
    TEST_ASSERT_TRUE(get_eq("b", "two"));
}

void test_compact_checkpoint_failure(void)
{

    fresh();
    put_s("x", "10");
    put_s("y", "20");
    WalStore *dst = fresh_dest(EMBED_SIZEOF(g_disk2));

    g_fail_sync = EMBED_TRUE;
    TEST_ASSERT_FALSE(protocore_dbm_compact(&g_db, dst));
    g_fail_sync = EMBED_FALSE;

    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));
    TEST_ASSERT_TRUE(get_eq("x", "10"));
    TEST_ASSERT_TRUE(get_eq("y", "20"));

    WalStore *dst2 = fresh_dest(EMBED_SIZEOF(g_disk2));
    TEST_ASSERT_TRUE(protocore_dbm_compact(&g_db, dst2));
    TEST_ASSERT_TRUE(get_eq("x", "10"));
    TEST_ASSERT_TRUE(get_eq("y", "20"));
}

static const embed_word DBM_RECORD_HDR = 1 + 2 + 4;
static embed_bool raw_append(embed_u8 op, embed_u16 key_len_field, embed_u32 val_len_field, const void *tail,
                             embed_word tail_len)
{
    embed_u8 rec[DBM_RECORD_HDR + PROTOCORE_DBM_KEY_MAX + PROTOCORE_DBM_VAL_MAX];
    rec[0] = op;
    rec[1] = (embed_u8)key_len_field;
    rec[2] = (embed_u8)(key_len_field >> 8);
    rec[3] = (embed_u8)val_len_field;
    rec[4] = (embed_u8)(val_len_field >> 8);
    rec[5] = (embed_u8)(val_len_field >> 16);
    rec[6] = (embed_u8)(val_len_field >> 24);
    if (tail_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec + DBM_RECORD_HDR), .src = (tail), .bytes = (tail_len));
    }
    return protocore_wal_store_append(&g_wal, rec, (embed_u32)(DBM_RECORD_HDR + tail_len));
}

void test_replay_skips_malformed_records(void)
{

    fresh();
    TEST_ASSERT_TRUE(put_s("good", "yes"));

    embed_u8 stub[3] = {0, 0, 0};
    TEST_ASSERT_TRUE(protocore_wal_store_append(&g_wal, stub, EMBED_SIZEOF(stub)));
    TEST_ASSERT_TRUE(raw_append(0, 0, 0, EMBED_NULL, 0));
    TEST_ASSERT_TRUE(raw_append(0, PROTOCORE_DBM_KEY_MAX + 1, 0, EMBED_NULL, 0));
    TEST_ASSERT_TRUE(raw_append(0, 4, 100, "abcd", 4));
    TEST_ASSERT_TRUE(raw_append(7, 4, 0, "abcd", 4));
    TEST_ASSERT_TRUE(raw_append(1, 5, 0, "ghost", 5));
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));

    TEST_ASSERT_TRUE(reboot());
    TEST_ASSERT_TRUE(get_eq("good", "yes"));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_dbm_count(&g_db));
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "abcd", 4));
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "ghost", 5));
}

void test_reopen_rejects_a_log_with_more_keys_than_slots(void)
{

    fresh();
    char k[16];
    for (int i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                      {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(put_s(k, "x"));
    }
    TEST_ASSERT_TRUE(raw_append(0, 5, 0, "extra", 5));
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));

    g_dev = dev_over(&g_d);
    TEST_ASSERT_TRUE(protocore_wal_store_mount(&g_wal, &g_dev));
    TEST_ASSERT_FALSE(protocore_dbm_open(&g_db, &g_wal));
}

void test_probe_walks_a_saturated_table_for_an_absent_key(void)
{

    fresh();
    char k[16];
    for (int i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                      {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(put_s(k, "x"));
    }
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "absent", 6));
    embed_u8 b[8];
    TEST_ASSERT_EQUAL_INT(-1, protocore_dbm_get(&g_db, "absent", 6, b, EMBED_SIZEOF(b)));
    TEST_ASSERT_TRUE(get_eq("s00000", "x"));
}

void test_insert_reuses_a_tombstone_in_a_saturated_table(void)
{

    fresh();
    char k[16];
    for (int i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                      {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(put_s(k, "x"));
    }
    for (int i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"},
                                                      {MMGR_FK_DEC, 5u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        TEST_ASSERT_TRUE(protocore_dbm_del(
            &g_db, k, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX)));
    }
    TEST_ASSERT_EQUAL_UINT32(0, protocore_dbm_count(&g_db));

    TEST_ASSERT_TRUE(put_s("recycled", "v"));
    TEST_ASSERT_TRUE(get_eq("recycled", "v"));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_dbm_count(&g_db));
}

void test_hash_collision_slots_are_walked_past(void)
{

    fresh();
    const char *key = "collide-me";
    const embed_u16 klen = (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (key), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(put_s(key, "v1"));

    int j = -1;
    for (embed_u32 i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        if (g_db.slots[i].state == 1 && g_db.slots[i].key_len == klen &&
            ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (g_db.slots[i].key), .other = (key), .bytes = (klen))) == 0)
        {
            j = (int)i;
        }
    }
    TEST_ASSERT_TRUE(j >= 0);
    const embed_u64 h = g_db.slots[j].hash;
    const int j1 = (j + 1) % PROTOCORE_DBM_SLOTS;
    const int j2 = (j + 2) % PROTOCORE_DBM_SLOTS;
    TEST_ASSERT_EQUAL_UINT8(0, g_db.slots[j1].state);
    TEST_ASSERT_EQUAL_UINT8(0, g_db.slots[j2].state);

    g_db.slots[j].key_len = (embed_u16)(klen + 1);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_db.slots[j].key), .src = ("collide-me!"), .bytes = (klen + 1));
    g_db.slots[j1] = g_db.slots[j];
    g_db.slots[j1].key_len = klen;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_db.slots[j1].key), .src = ("collide-mE"), .bytes = (klen));
    g_db.slots[j1].hash = h;
    g_db.count = 2;

    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, key, klen));

    TEST_ASSERT_TRUE(put_s(key, "v2"));
    TEST_ASSERT_EQUAL_UINT8(1, g_db.slots[j2].state);
    TEST_ASSERT_EQUAL_UINT16(klen + 1, g_db.slots[j].key_len);
    TEST_ASSERT_EQUAL_INT(0, ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (g_db.slots[j1].key),
                                              .other = ("collide-mE"), .bytes = (klen))));
    TEST_ASSERT_TRUE(get_eq(key, "v2"));
    TEST_ASSERT_EQUAL_UINT32(3, protocore_dbm_count(&g_db));
}

void test_put_rejects_an_empty_key(void)
{

    fresh();
    TEST_ASSERT_FALSE(protocore_dbm_put(&g_db, "", 0, (const embed_u8 *)"v", 1));
    TEST_ASSERT_EQUAL_UINT32(0, protocore_dbm_count(&g_db));
}

void test_put_fails_closed_when_the_log_is_full(void)
{

    fresh_sized(1024);
    embed_u8 val[200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (val), .val = (embed_u8)('V'), .bytes = (EMBED_SIZEOF(val)));
    char k[8];
    int stored = 0;
    for (int i = 0; i < 32; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("k") - 1u), "k"},
                                                      {MMGR_FK_DEC, 2u, 0u, EMBED_NULL},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        if (!protocore_dbm_put(&g_db, k,
                               (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX),
                               val, EMBED_SIZEOF(val)))
        {
            break;
        }
        stored++;
    }
    TEST_ASSERT_TRUE(stored > 0);
    TEST_ASSERT_TRUE(stored < 32);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)stored, protocore_dbm_count(&g_db));

    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(k), .cap = (embed_word)(EMBED_SIZEOF(k)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("k") - 1u), "k"},
                                                  {MMGR_FK_DEC, 2u, 0u, EMBED_NULL},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(stored))}, .nvals = 1u));
    TEST_ASSERT_FALSE(protocore_dbm_contains(
        &g_db, k, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (k), .cap = MMGR_CARCER_MAX)));
    embed_u8 out[256];
    TEST_ASSERT_EQUAL_INT((long)EMBED_SIZEOF(val), protocore_dbm_get(&g_db, "k00", 3, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(val, out, EMBED_SIZEOF(val));
}

void test_get_fails_when_the_value_cannot_be_read_back(void)
{

    fresh();
    TEST_ASSERT_TRUE(put_s("v", "payload"));
    embed_u8 out[16];
    g_fail_read = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(-1, protocore_dbm_get(&g_db, "v", 1, out, EMBED_SIZEOF(out)));
    g_fail_read = EMBED_FALSE;
    TEST_ASSERT_TRUE(get_eq("v", "payload"));
}

typedef struct
{
    int seen;
    int stop_after;
} IterCtx;
static embed_bool iter_cb(const char *key, embed_u16 key_len, void *ctx)
{
    (void)key;
    (void)key_len;
    IterCtx *c = (IterCtx *)ctx;
    c->seen++;
    return c->stop_after == 0 || c->seen < c->stop_after;
}

void test_iterate_visits_live_keys_and_honours_an_early_stop(void)
{

    fresh();
    put_s("a", "1");
    put_s("b", "2");
    put_s("c", "3");
    TEST_ASSERT_TRUE(protocore_dbm_del(&g_db, "b", 1));

    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_iterate(&g_db, EMBED_NULL, EMBED_NULL));

    IterCtx all = {0, 0};
    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_iterate(&g_db, iter_cb, &all));
    TEST_ASSERT_EQUAL_INT(2, all.seen);

    IterCtx one = {0, 1};
    TEST_ASSERT_EQUAL_UINT32(1, protocore_dbm_iterate(&g_db, iter_cb, &one));
    TEST_ASSERT_EQUAL_INT(1, one.seen);
}

void test_compact_carries_empty_values(void)
{

    fresh();
    TEST_ASSERT_TRUE(put_s("a", "1"));
    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, "empty", 5, EMBED_NULL, 0));

    WalStore *dst = fresh_dest(EMBED_SIZEOF(g_disk2));
    TEST_ASSERT_TRUE(protocore_dbm_compact(&g_db, dst));
    TEST_ASSERT_EQUAL_UINT32(2, protocore_dbm_count(&g_db));
    TEST_ASSERT_TRUE(get_eq("a", "1"));
    embed_u8 b[4];
    TEST_ASSERT_EQUAL_INT(0, protocore_dbm_get(&g_db, "empty", 5, b, EMBED_SIZEOF(b)));
    TEST_ASSERT_TRUE(protocore_dbm_contains(&g_db, "empty", 5));
}

// The value length of a record has 32 bits. A sum with the length wraps in 32 bits, and the reader must refuse it on
// each target.
void test_replay_skips_a_value_length_near_two_to_the_32(void)
{
    fresh();
    TEST_ASSERT_TRUE(put_s("good", "yes"));
    TEST_ASSERT_TRUE(raw_append(0, 4, 0xFFFFFFFCu, "abcd", 4));
    TEST_ASSERT_TRUE(raw_append(0, 8, 0, "abcd", 4)); // the key runs past the record
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));
    TEST_ASSERT_TRUE(reboot());
    TEST_ASSERT_TRUE(get_eq("good", "yes"));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_dbm_count(&g_db));
    TEST_ASSERT_FALSE(protocore_dbm_contains(&g_db, "abcd", 4));
}
