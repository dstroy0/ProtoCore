// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "numeros_scribo/numeros_scribo.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_sd/edge_cache_sd.h"
#include "services/storage/dbm/dbm.h"
#include "services/storage/wal/wal_store/wal_store.h"
#include "shared/http_date/http_date.h"

#include <unity.h>

static embed_u8 edge_cache_work[16]; // the borrow an entry takes; EdgeCache never reads it

static embed_u8 edge_cache_sd_work[16]; // the borrow an entry takes; EdgeCacheSd never reads it

static embed_u8 tw[4096];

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
// While this is true, the disk refuses each write, as a full card does.
static embed_bool g_refuses;
static embed_word ram_write(void *ctx, embed_u64 off, const embed_u8 *buf, embed_word len)
{
    RamDisk *d = (RamDisk *)ctx;
    if (g_refuses || off + len > d->size)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (d->buf + off), .src = (buf), .bytes = (len));
    return len;
}
static embed_bool ram_sync(void *)
{
    return EMBED_TRUE;
}

static embed_u8 g_disk[128 * 1024];
static RamDisk g_d;
static WalDev g_dev;
static WalStore g_wal;
static protocore_dbm g_db;
static embed_u8 g_scratch[PROTOCORE_EDGE_SD_VALUE_MAX];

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

static void mkcanon(char *out, embed_word cap, const char *path)
{
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(out), .cap = (embed_word)(cap),
                     .spec =
                         (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET\nexample.com\n") - 1u),
                                               "GET\nexample.com\n"},
                                              MMGR_STR,
                                              MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path))}, .nvals = 1u));
}

static void fill_entry(EdgeEntry *e, const char *canon, const char *etag, const embed_u8 *body, embed_u16 body_len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (e), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*e)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->key), .src = (canon), .cap = (EMBED_SIZEOF(e->key)));
    EdgeCacheV.key_digest_args.digest_work = tw;
    EdgeCacheV.key_digest_args.canon = e->key;
    EdgeCacheV.key_digest_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (e->key), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.key_digest_args.digest = e->digest;
    EdgeCache.key_digest(edge_cache_work);
    e->status = 200;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->content_type), .src = ("text/plain"),
               .cap = (EMBED_SIZEOF(e->content_type)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->etag), .src = (etag), .cap = (EMBED_SIZEOF(e->etag)));
    if (body && body_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->body), .src = (body), .bytes = (body_len));
    }
    e->body_len = body_len;
}

static embed_bool digest_eq(const embed_u8 a[32], const embed_u8 b[32])
{
    return ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (32))) == 0;
}

void test_serialize_roundtrip_all_fields(void)
{
    EdgeEntry in;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&in), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(in)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/img.png?w=64");
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.key), .src = (canon), .cap = (EMBED_SIZEOF(in.key)));
    EdgeCacheV.key_digest_args.digest_work = tw;
    EdgeCacheV.key_digest_args.canon = in.key;
    EdgeCacheV.key_digest_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (in.key), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.key_digest_args.digest = in.digest;
    EdgeCache.key_digest(edge_cache_work);
    in.status = 200;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.content_type), .src = ("image/png"),
               .cap = (EMBED_SIZEOF(in.content_type)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.etag), .src = ("\"v1-abc\""), .cap = (EMBED_SIZEOF(in.etag)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.last_modified), .src = ("Wed, 01 Jan 2025 00:00:00 GMT"),
               .cap = (EMBED_SIZEOF(in.last_modified)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.content_encoding), .src = ("gzip"),
               .cap = (EMBED_SIZEOF(in.content_encoding)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_names), .src = ("Accept-Encoding"),
               .cap = (EMBED_SIZEOF(in.vary_names)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_vals), .src = ("Accept-Encoding\x1egzip\x1f"),
               .cap = (EMBED_SIZEOF(in.vary_vals)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = in.cache_control, .src = "public, max-age=600",
               .cap = EMBED_SIZEOF(in.cache_control));
    embed_u8 body[300];
    for (int i = 0; i < 300; i++)
    {
        body[i] = (embed_u8)(i * 7 + 3);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (in.body), .src = (body), .bytes = (EMBED_SIZEOF(body)));
    in.body_len = EMBED_SIZEOF(body);

    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word n = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(n > 0);

    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(out)));
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);

    TEST_ASSERT_EQUAL_STRING(in.key, out.key);
    TEST_ASSERT_EQUAL_INT(in.status, out.status);
    TEST_ASSERT_EQUAL_STRING(in.content_type, out.content_type);
    TEST_ASSERT_EQUAL_STRING(in.etag, out.etag);
    TEST_ASSERT_EQUAL_STRING(in.last_modified, out.last_modified);
    TEST_ASSERT_EQUAL_STRING(in.content_encoding, out.content_encoding);
    TEST_ASSERT_EQUAL_STRING(in.vary_names, out.vary_names);
    TEST_ASSERT_EQUAL_STRING(in.vary_vals, out.vary_vals);
    TEST_ASSERT_EQUAL_STRING(in.cache_control, out.cache_control);
    TEST_ASSERT_EQUAL_UINT16(in.body_len, out.body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(in.body, out.body, in.body_len);
    TEST_ASSERT_TRUE(digest_eq(in.digest, out.digest));
}

// A text of the record longer than its field gets a refusal, and no part of it goes into the entry.
void test_a_text_past_its_field_is_a_refusal(void)
{
    static embed_u8 record[PROTOCORE_EDGE_KEY_MAX + 16u];
    static EdgeEntry entry;
    static const EdgeEntry EMPTY;
    EdgeCacheSdV.serialize_args.e = &EMPTY;
    EdgeCacheSdV.serialize_args.out = record;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(record);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.n > 0u);
    // The length of the key, in the two octets behind the version and the status, in either order of the octets
    record[3] = PROTOCORE_EDGE_KEY_MAX;
    record[4] = 0u;
    for (embed_u32 order = 0u; order < 2u; order++)
    {
        EdgeCacheSdV.deserialize_args.entry_buf = tw;
        EdgeCacheSdV.deserialize_args.buf = record;
        EdgeCacheSdV.deserialize_args.len = EMBED_SIZEOF(record);
        EdgeCacheSdV.deserialize_args.e = &entry;
        EdgeCacheSd.deserialize(edge_cache_sd_work);
        TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
        TEST_ASSERT_EQUAL_STRING("", entry.key);
        record[3] = 0u;
        record[4] = PROTOCORE_EDGE_KEY_MAX;
    }
}

void test_serialize_max_body(void)
{
    EdgeEntry in;
    embed_u8 body[PROTOCORE_EDGE_BODY_MAX];
    for (int i = 0; i < PROTOCORE_EDGE_BODY_MAX; i++)
    {
        body[i] = (embed_u8)(i * 131 + 17);
    }
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/big.bin");
    fill_entry(&in, canon, "\"big\"", body, PROTOCORE_EDGE_BODY_MAX);

    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word n = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(n > 0);
    EdgeEntry out;
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_EDGE_BODY_MAX, out.body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(body, out.body, PROTOCORE_EDGE_BODY_MAX);
}

void test_serialize_too_small_scratch_fails(void)
{
    EdgeEntry in;
    embed_u8 body[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (body), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(body)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/x");
    fill_entry(&in, canon, "\"e\"", body, EMBED_SIZEOF(body));
    embed_u8 tiny[16];
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = tiny;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(tiny);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeCacheSdV.n);
}

void test_deserialize_corrupt_fails_closed(void)
{
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/y");
    fill_entry(&in, canon, "\"e\"", (const embed_u8 *)"hello", 5);
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word n = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(n > 0);

    EdgeEntry out;
    embed_u8 bad = g_scratch[0];
    g_scratch[0] = 0x42;
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    g_scratch[0] = bad;
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = 2;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n - 3;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

void test_put_get_roundtrip(void)
{
    fresh();
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/a.txt");
    fill_entry(&in, canon, "\"a1\"", (const embed_u8 *)"payload-A", 9);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);

    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_EQUAL_STRING(canon, out.key);
    TEST_ASSERT_EQUAL_STRING("\"a1\"", out.etag);
    TEST_ASSERT_EQUAL_UINT16(9, out.body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("payload-A", out.body, 9);

    EdgeEntry in2;
    char c2[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(c2, EMBED_SIZEOF(c2), "/cdn/never");
    fill_entry(&in2, c2, "\"n\"", (const embed_u8 *)"x", 1);
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in2.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

void test_no_validator_not_spilled(void)
{
    fresh();
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/novalidator");
    fill_entry(&in, canon, "", (const embed_u8 *)"body", 4);
    in.last_modified[0] = '\0';
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);

    EdgeEntry out;
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

void test_oversize_body_stays_l1_only(void)
{
    fresh();

    EdgeEntry in;
    embed_u8 body[PROTOCORE_EDGE_BODY_MAX];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (body), .val = (embed_u8)('Z'), .bytes = (EMBED_SIZEOF(body)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/toobig");
    fill_entry(&in, canon, "\"big\"", body, PROTOCORE_EDGE_BODY_MAX);
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word serialized = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(serialized > PROTOCORE_DBM_VAL_MAX);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

static embed_u32 g_spills = 0;
static void spill_cb(void *ctx, const EdgeEntry *v)
{
    (void)ctx;
    EdgeCacheSdV.put_args.db = (struct protocore_dbm *)ctx;
    EdgeCacheSdV.put_args.e = v;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    if (EdgeCacheSdV.ok)
    {
        g_spills++;
    }
}

static EdgeEntry *store_mk(EdgeCacheStore *s, const char *path, const char *etag, const char *body)
{
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), path);
    EdgeCacheV.store_alloc_args.s = s;
    EdgeCacheV.store_alloc_args.canon = canon;
    EdgeCacheV.store_alloc_args.vary_key = "";
    EdgeCache.store_alloc(edge_cache_work);
    EdgeEntry *e = EdgeCacheV.entry;
    TEST_ASSERT_NOT_NULL(e);
    e->status = 200;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->content_type), .src = ("text/plain"),
               .cap = (EMBED_SIZEOF(e->content_type)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->etag), .src = (etag), .cap = (EMBED_SIZEOF(e->etag)));
    embed_word bl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->body), .src = (body), .bytes = (bl));
    e->body_len = (embed_u16)bl;
    return e;
}

void test_spill_on_evict_and_promote(void)
{
    fresh();
    g_spills = 0;
    EdgeCacheStore store;
    EdgeCacheV.store_init_args.s = &store;
    EdgeCache.store_init(edge_cache_work);
    store.on_evict = spill_cb;
    store.evict_ctx = &g_db;

    char first_canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(first_canon, EMBED_SIZEOF(first_canon), "/cdn/e0");
    embed_u8 first_digest[32];
    EdgeCacheV.key_digest_args.digest_work = tw;
    EdgeCacheV.key_digest_args.canon = first_canon;
    EdgeCacheV.key_digest_args.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (first_canon), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.key_digest_args.digest = first_digest;
    EdgeCache.key_digest(edge_cache_work);

    for (int i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        char path[24];
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(path), .cap = (embed_word)(EMBED_SIZEOF(path)),
                         .spec =
                             (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/cdn/e") - 1u), "/cdn/e"},
                                                  MMGR_I64,
                                                  MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        char et[16];
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(et), .cap = (embed_word)(EMBED_SIZEOF(et)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"e") - 1u), "\"e"},
                                                      MMGR_I64,
                                                      {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"") - 1u), "\""},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        store_mk(&store, path, et, "body");
    }
    TEST_ASSERT_EQUAL_UINT32(0, g_spills);
    store_mk(&store, "/cdn/eN", "\"eN\"", "body");
    TEST_ASSERT_EQUAL_UINT32(1, g_spills);

    EdgeEntry out;
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = first_digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_EQUAL_STRING(first_canon, out.key);
    TEST_ASSERT_EQUAL_STRING("\"e0\"", out.etag);

    char last_canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(last_canon, EMBED_SIZEOF(last_canon), "/cdn/eN");
    embed_u8 last_digest[32];
    EdgeCacheV.key_digest_args.digest_work = tw;
    EdgeCacheV.key_digest_args.canon = last_canon;
    EdgeCacheV.key_digest_args.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (last_canon), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.key_digest_args.digest = last_digest;
    EdgeCache.key_digest(edge_cache_work);
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = last_digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

void test_transient_entry_not_spilled(void)
{
    fresh();
    g_spills = 0;
    EdgeCacheStore store;
    EdgeCacheV.store_init_args.s = &store;
    EdgeCache.store_init(edge_cache_work);
    store.on_evict = spill_cb;
    store.evict_ctx = &g_db;

    for (int i = 0; i <= PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        EdgeCacheV.store_alloc_args.s = &store;
        EdgeCacheV.store_alloc_args.canon = "";
        EdgeCacheV.store_alloc_args.vary_key = "";
        EdgeCache.store_alloc(edge_cache_work);
        EdgeEntry *e = EdgeCacheV.entry;
        TEST_ASSERT_NOT_NULL(e);
        e->body_len = 4;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->body), .src = ("data"), .bytes = (4));
    }
    TEST_ASSERT_EQUAL_UINT32(0, g_spills);
}

void test_survives_reboot(void)
{
    fresh();
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/persist");
    fill_entry(&in, canon, "\"p9\"", (const embed_u8 *)"survive-me", 10);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.last_modified), .src = ("Wed, 01 Jan 2025 00:00:00 GMT"),
               .cap = (EMBED_SIZEOF(in.last_modified)));
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_TRUE(protocore_dbm_sync(&g_db));

    TEST_ASSERT_TRUE(reboot());
    EdgeEntry out;
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_EQUAL_STRING(canon, out.key);
    TEST_ASSERT_EQUAL_STRING("\"p9\"", out.etag);
    TEST_ASSERT_EQUAL_STRING("Wed, 01 Jan 2025 00:00:00 GMT", out.last_modified);
    TEST_ASSERT_EQUAL_UINT16(10, out.body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("survive-me", out.body, 10);
}

void test_del(void)
{
    fresh();
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/del");
    fill_entry(&in, canon, "\"d\"", (const embed_u8 *)"gone", 4);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    EdgeCacheSdV.del_args.db = &g_db;
    EdgeCacheSdV.del_args.digest = in.digest;
    EdgeCacheSd.del(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    EdgeEntry out;
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.del_args.db = &g_db;
    EdgeCacheSdV.del_args.digest = in.digest;
    EdgeCacheSd.del(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

static void put_path(const char *path)
{
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), path);
    fill_entry(&in, canon, "\"v\"", (const embed_u8 *)"x", 1);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
}
static embed_bool has_path(const char *path)
{
    EdgeEntry in, out;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), path);
    fill_entry(&in, canon, "\"v\"", (const embed_u8 *)"x", 1);
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    return EdgeCacheSdV.ok;
}

void test_purge_prefix(void)
{
    fresh();
    put_path("/cdn/a");
    put_path("/cdn/b");
    put_path("/other/c");
    EdgeCacheSdV.purge_prefix_args.db = &g_db;
    EdgeCacheSdV.purge_prefix_args.path_prefix = "/cdn/";
    EdgeCacheSdV.purge_prefix_args.scratch = g_scratch;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(2, EdgeCacheSdV.count);
    TEST_ASSERT_FALSE(has_path("/cdn/a"));
    TEST_ASSERT_FALSE(has_path("/cdn/b"));
    TEST_ASSERT_TRUE(has_path("/other/c"));
}

void test_purge_prefix_multipass(void)
{
    fresh();

    const int N = 20;
    char path[24];
    for (int i = 0; i < N; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(path), .cap = (embed_word)(EMBED_SIZEOF(path)),
                         .spec =
                             (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/cdn/p") - 1u), "/cdn/p"},
                                                  MMGR_I64,
                                                  MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        put_path(path);
    }
    put_path("/keep/one");
    EdgeCacheSdV.purge_prefix_args.db = &g_db;
    EdgeCacheSdV.purge_prefix_args.path_prefix = "/cdn/";
    EdgeCacheSdV.purge_prefix_args.scratch = g_scratch;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)N, EdgeCacheSdV.count);
    for (int i = 0; i < N; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(path), .cap = (embed_word)(EMBED_SIZEOF(path)),
                         .spec =
                             (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/cdn/p") - 1u), "/cdn/p"},
                                                  MMGR_I64,
                                                  MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        TEST_ASSERT_FALSE(has_path(path));
    }
    TEST_ASSERT_TRUE(has_path("/keep/one"));
}

// More records than one batch has, on a disk that takes no write: the purge ends, and it reports no record.
void test_purge_ends_when_the_disk_refuses_each_delete(void)
{
    fresh();
    char path[] = "/cdn/pa";
    for (char last = 'a'; last < 'm'; last++)
    {
        path[EMBED_SIZEOF(path) - 2u] = last;
        put_path(path);
    }
    g_refuses = EMBED_TRUE;
    EdgeCacheSdV.purge_prefix_args.db = &g_db;
    EdgeCacheSdV.purge_prefix_args.path_prefix = "/cdn/";
    EdgeCacheSdV.purge_prefix_args.scratch = g_scratch;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    g_refuses = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT32(0, EdgeCacheSdV.count);
    TEST_ASSERT_TRUE(has_path("/cdn/pa"));
}

void test_purge_all(void)
{
    fresh();
    put_path("/cdn/a");
    put_path("/cdn/b");
    put_path("/x/y");
    EdgeCacheSdV.purge_all_args.db = &g_db;
    EdgeCacheSd.purge_all(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(3, EdgeCacheSdV.count);
    TEST_ASSERT_FALSE(has_path("/cdn/a"));
    TEST_ASSERT_FALSE(has_path("/x/y"));
}

void test_shared_dbm_foreign_value_untouched(void)
{
    fresh();

    embed_u8 foreign_key[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (foreign_key), .val = (embed_u8)(0xA5),
               .bytes = (EMBED_SIZEOF(foreign_key)));
    embed_u8 foreign_val[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (foreign_val), .val = (embed_u8)(0xFF),
               .bytes = (EMBED_SIZEOF(foreign_val)));
    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, (const char *)foreign_key, 32, foreign_val, EMBED_SIZEOF(foreign_val)));
    put_path("/cdn/mine");

    EdgeCacheSdV.purge_all_args.db = &g_db;
    EdgeCacheSd.purge_all(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(1, EdgeCacheSdV.count);
    TEST_ASSERT_FALSE(has_path("/cdn/mine"));
    embed_u8 out[16];
    TEST_ASSERT_EQUAL_INT(16, protocore_dbm_get(&g_db, (const char *)foreign_key, 32, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(foreign_val, out, 16);
}

void test_serialize_null_guards_and_every_overflow_point(void)
{
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/caps");
    fill_entry(&in, canon, "\"c\"", (const embed_u8 *)"hello", 5);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.last_modified), .src = ("Wed, 01 Jan 2025 00:00:00 GMT"),
               .cap = (EMBED_SIZEOF(in.last_modified)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.content_encoding), .src = ("gzip"),
               .cap = (EMBED_SIZEOF(in.content_encoding)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_names), .src = ("Accept-Encoding"),
               .cap = (EMBED_SIZEOF(in.vary_names)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_vals),
               .src = ("accept-encoding\x1e"
                       "gzip\x1f"),
               .cap = (EMBED_SIZEOF(in.vary_vals)));

    EdgeCacheSdV.serialize_args.e = EMBED_NULL;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeCacheSdV.n);
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = EMBED_NULL;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeCacheSdV.n);
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = 2;
    EdgeCacheSd.serialize(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeCacheSdV.n);

    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word n = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(n > 3);

    for (embed_word cap = 3; cap < n; cap++)
    {
        EdgeCacheSdV.serialize_args.e = &in;
        EdgeCacheSdV.serialize_args.out = g_scratch;
        EdgeCacheSdV.serialize_args.cap = cap;
        EdgeCacheSd.serialize(edge_cache_sd_work);
        TEST_ASSERT_EQUAL_UINT(0, EdgeCacheSdV.n);
    }
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = n;
    EdgeCacheSd.serialize(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT(n, EdgeCacheSdV.n);
}

void test_deserialize_null_guards_and_every_truncation(void)
{
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/trunc");
    fill_entry(&in, canon, "\"t\"", (const embed_u8 *)"body-bytes", 10);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.last_modified), .src = ("Wed, 01 Jan 2025 00:00:00 GMT"),
               .cap = (EMBED_SIZEOF(in.last_modified)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.content_encoding), .src = ("br"),
               .cap = (EMBED_SIZEOF(in.content_encoding)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_names), .src = ("Accept-Encoding"),
               .cap = (EMBED_SIZEOF(in.vary_names)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_vals),
               .src = ("accept-encoding\x1e"
                       "br\x1f"),
               .cap = (EMBED_SIZEOF(in.vary_vals)));
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word n = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(n > 0);

    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = EMBED_NULL;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = EMBED_NULL;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);

    for (embed_word l = 0; l < n; l++)
    {
        EdgeCacheSdV.deserialize_args.entry_buf = tw;
        EdgeCacheSdV.deserialize_args.buf = g_scratch;
        EdgeCacheSdV.deserialize_args.len = l;
        EdgeCacheSdV.deserialize_args.e = &out;
        EdgeCacheSd.deserialize(edge_cache_sd_work);
        TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    }
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_EQUAL_STRING(canon, out.key);
}

void test_deserialize_rejects_field_longer_than_its_slot(void)
{

    embed_u8 buf[512];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)('k'), .bytes = (EMBED_SIZEOF(buf)));
    buf[0] = 1;
    buf[1] = 200;
    buf[2] = 0;
    buf[3] = (embed_u8)(PROTOCORE_EDGE_KEY_MAX & 0xFF);
    buf[4] = (embed_u8)(PROTOCORE_EDGE_KEY_MAX >> 8);
    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = buf;
    EdgeCacheSdV.deserialize_args.len = EMBED_SIZEOF(buf);
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

void test_deserialize_rejects_oversize_body_length(void)
{
    EdgeEntry in;
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/blen");
    fill_entry(&in, canon, "\"b\"", (const embed_u8 *)"z", 1);
    EdgeCacheSdV.serialize_args.e = &in;
    EdgeCacheSdV.serialize_args.out = g_scratch;
    EdgeCacheSdV.serialize_args.cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.serialize(edge_cache_sd_work);
    embed_word n = EdgeCacheSdV.n;
    TEST_ASSERT_TRUE(n > 3);

    g_scratch[n - 3] = 0xFF;
    g_scratch[n - 2] = 0xFF;
    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    EdgeCacheSdV.deserialize_args.entry_buf = tw;
    EdgeCacheSdV.deserialize_args.buf = g_scratch;
    EdgeCacheSdV.deserialize_args.len = n;
    EdgeCacheSdV.deserialize_args.e = &out;
    EdgeCacheSd.deserialize(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
}

void test_dbm_api_null_guards(void)
{
    fresh();
    EdgeEntry in;
    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/guards");
    fill_entry(&in, canon, "\"g\"", (const embed_u8 *)"v", 1);

    EdgeCacheSdV.put_args.db = EMBED_NULL;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = EMBED_NULL;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = EMBED_NULL;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &in;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = 8;
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);

    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = EMBED_NULL;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = EMBED_NULL;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = EMBED_NULL;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = in.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = EMBED_NULL;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);

    EdgeCacheSdV.del_args.db = EMBED_NULL;
    EdgeCacheSdV.del_args.digest = in.digest;
    EdgeCacheSd.del(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);
    EdgeCacheSdV.del_args.db = &g_db;
    EdgeCacheSdV.del_args.digest = EMBED_NULL;
    EdgeCacheSd.del(edge_cache_sd_work);
    TEST_ASSERT_FALSE(EdgeCacheSdV.ok);

    EdgeCacheSdV.purge_prefix_args.db = EMBED_NULL;
    EdgeCacheSdV.purge_prefix_args.path_prefix = "/cdn/";
    EdgeCacheSdV.purge_prefix_args.scratch = g_scratch;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(0, EdgeCacheSdV.count);
    EdgeCacheSdV.purge_prefix_args.db = &g_db;
    EdgeCacheSdV.purge_prefix_args.path_prefix = EMBED_NULL;
    EdgeCacheSdV.purge_prefix_args.scratch = g_scratch;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(0, EdgeCacheSdV.count);
    EdgeCacheSdV.purge_prefix_args.db = &g_db;
    EdgeCacheSdV.purge_prefix_args.path_prefix = "/cdn/";
    EdgeCacheSdV.purge_prefix_args.scratch = EMBED_NULL;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(0, EdgeCacheSdV.count);
    EdgeCacheSdV.purge_all_args.db = EMBED_NULL;
    EdgeCacheSd.purge_all(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(0, EdgeCacheSdV.count);
}

void test_purge_skips_foreign_and_unreadable_records(void)
{
    fresh();

    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, "short-key", 9, (const embed_u8 *)"x", 1));

    embed_u8 empty_key[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (empty_key), .val = (embed_u8)(0x11), .bytes = (EMBED_SIZEOF(empty_key)));
    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, (const char *)empty_key, 32, EMBED_NULL, 0));

    embed_u8 stub_key[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (stub_key), .val = (embed_u8)(0x22), .bytes = (EMBED_SIZEOF(stub_key)));
    embed_u8 stub[2] = {1, 0};
    TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, (const char *)stub_key, 32, stub, EMBED_SIZEOF(stub)));

    put_path("/cdn/real");
    EdgeCacheSdV.purge_all_args.db = &g_db;
    EdgeCacheSd.purge_all(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(1, EdgeCacheSdV.count);

    embed_u8 v[8];
    TEST_ASSERT_EQUAL_INT(1, protocore_dbm_get(&g_db, "short-key", 9, v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_INT(0, protocore_dbm_get(&g_db, (const char *)empty_key, 32, v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_INT(2, protocore_dbm_get(&g_db, (const char *)stub_key, 32, v, EMBED_SIZEOF(v)));
}

void test_purge_prefix_skips_key_without_a_path(void)
{
    fresh();

    EdgeEntry odd;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&odd), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(odd)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (odd.key), .src = ("malformed-key"),
               .cap = (EMBED_SIZEOF(odd.key)));
    EdgeCacheV.key_digest_args.digest_work = tw;
    EdgeCacheV.key_digest_args.canon = odd.key;
    EdgeCacheV.key_digest_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (odd.key), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.key_digest_args.digest = odd.digest;
    EdgeCache.key_digest(edge_cache_work);
    odd.status = 200;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (odd.etag), .src = ("\"o\""), .cap = (EMBED_SIZEOF(odd.etag)));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (odd.body), .src = ("x"), .bytes = (1));
    odd.body_len = 1;
    EdgeCacheSdV.put_args.db = &g_db;
    EdgeCacheSdV.put_args.e = &odd;
    EdgeCacheSdV.put_args.scratch = g_scratch;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.put(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    put_path("/cdn/keepme");

    EdgeCacheSdV.purge_prefix_args.db = &g_db;
    EdgeCacheSdV.purge_prefix_args.path_prefix = "malformed";
    EdgeCacheSdV.purge_prefix_args.scratch = g_scratch;
    EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.purge_prefix(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(0, EdgeCacheSdV.count);
    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    EdgeCacheSdV.get_args.entry_buf = tw;
    EdgeCacheSdV.get_args.db = &g_db;
    EdgeCacheSdV.get_args.digest = odd.digest;
    EdgeCacheSdV.get_args.e = &out;
    EdgeCacheSdV.get_args.scratch = g_scratch;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(g_scratch);
    EdgeCacheSd.get(edge_cache_sd_work);
    TEST_ASSERT_TRUE(EdgeCacheSdV.ok);
    TEST_ASSERT_TRUE(has_path("/cdn/keepme"));

    EdgeCacheSdV.purge_all_args.db = &g_db;
    EdgeCacheSd.purge_all(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(2, EdgeCacheSdV.count);
}

void test_purge_counts_only_the_deletes_that_were_logged(void)
{

    fresh_sized(1024);
    put_path("/cdn/f0");
    put_path("/cdn/f1");
    const embed_u32 before = protocore_dbm_count(&g_db);
    TEST_ASSERT_EQUAL_UINT32(2, before);

    const embed_u64 DBM_PAYLOAD_HDR = 1 + 2 + 4;
    const embed_u64 TOMB = WAL_RECORD_HEADER + DBM_PAYLOAD_HDR + 32;
    const embed_u64 PAD_REC_HDR = WAL_RECORD_HEADER + DBM_PAYLOAD_HDR + 4;
    const embed_u64 leave = 2 * TOMB - 1;

    embed_u8 pad[PROTOCORE_DBM_VAL_MAX];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pad), .val = (embed_u8)('P'), .bytes = (EMBED_SIZEOF(pad)));
    embed_u64 room = protocore_wal_store_capacity(&g_wal) - protocore_wal_store_used(&g_wal);
    TEST_ASSERT_TRUE(room > leave + PAD_REC_HDR);
    for (int i = 0; room > leave; i++)
    {
        TEST_ASSERT_TRUE(room - leave >= PAD_REC_HDR);
        embed_u64 want = room - leave - PAD_REC_HDR;
        embed_u32 vlen = want > (embed_u64)PROTOCORE_DBM_VAL_MAX ? (embed_u32)PROTOCORE_DBM_VAL_MAX : (embed_u32)want;
        char key[8];
        (void)EMBED_CALL(numer.build, NumerosCfg, .out = key, .cap = EMBED_SIZEOF(key),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, 3u, "pad"}, MMGR_I64, MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)i)}, .nvals = 1u);
        TEST_ASSERT_EQUAL_UINT(4, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (key), .cap = MMGR_CARCER_MAX));
        TEST_ASSERT_TRUE(protocore_dbm_put(&g_db, key, 4, pad, vlen));
        room = protocore_wal_store_capacity(&g_wal) - protocore_wal_store_used(&g_wal);
    }
    TEST_ASSERT_EQUAL_UINT64(leave, room);
    const embed_u32 live = protocore_dbm_count(&g_db);

    EdgeCacheSdV.purge_all_args.db = &g_db;
    EdgeCacheSd.purge_all(edge_cache_sd_work);
    TEST_ASSERT_EQUAL_UINT32(1, EdgeCacheSdV.count);
    TEST_ASSERT_EQUAL_UINT32(live - 1, protocore_dbm_count(&g_db));
    TEST_ASSERT_TRUE(has_path("/cdn/f0") != has_path("/cdn/f1"));
}
