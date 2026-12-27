// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "services/storage/dbm/dbm.h"
#include "services/storage/docstore/docstore.h"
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
    return EMBED_TRUE;
}

static embed_u8 g_disk[64 * 1024];
static RamDisk g_d;
static WalDev g_dev;
static WalStore g_wal;
static protocore_dbm g_db;
static protocore_doc_store g_ds;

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
static void fresh(void)
{
    g_d.buf = g_disk;
    g_d.size = sizeof(g_disk);
    g_dev = dev_over(&g_d);
    TEST_ASSERT_TRUE(protocore_wal_store_format(&g_wal, &g_dev));
    TEST_ASSERT_TRUE(protocore_dbm_open(&g_db, &g_wal));
    protocore_docstore_open(&g_ds, &g_db);
}
static embed_bool reboot(void)
{
    g_dev = dev_over(&g_d);
    if (!protocore_wal_store_mount(&g_wal, &g_dev))
    {
        return EMBED_FALSE;
    }
    if (!protocore_dbm_open(&g_db, &g_wal))
    {
        return EMBED_FALSE;
    }
    protocore_docstore_open(&g_ds, &g_db);
    return EMBED_TRUE;
}

static embed_bool put_doc(const char *id, const char *json)
{
    return protocore_docstore_put(
        &g_ds, id, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (id), .cap = MMGR_CARCER_MAX),
        (const embed_u8 *)json,
        (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (json), .cap = MMGR_CARCER_MAX));
}
static embed_bool get_eq(const char *id, const char *expect)
{
    embed_u8 buf[PROTOCORE_DBM_VAL_MAX + 1];
    long n = protocore_docstore_get(
        &g_ds, id, (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (id), .cap = MMGR_CARCER_MAX), buf,
        sizeof(buf));
    if (n < 0)
    {
        return EMBED_FALSE;
    }
    return (embed_word)n == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (expect), .cap = MMGR_CARCER_MAX) &&
           ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (buf), .other = (expect), .bytes = (n))) == 0;
}

typedef struct
{
    int n;
    char ids[8][16];
} Collected;
static embed_bool collect(const char *id, embed_u16 id_len, const embed_u8 *json, embed_u32 json_len, void *ctx)
{
    (void)json;
    (void)json_len;
    Collected *c = (Collected *)ctx;
    if (c->n < 8 && id_len < 16)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (c->ids[c->n]), .src = (id), .bytes = (id_len));
        c->ids[c->n][id_len] = 0;
        c->n++;
    }
    return EMBED_TRUE;
}
static embed_bool has_id(const Collected *c, const char *id)
{
    for (int i = 0; i < c->n; i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (c->ids[i]), .other = (id), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

void test_put_get_del(void)
{
    fresh();
    TEST_ASSERT_TRUE(put_doc("u1", "{\"name\":\"alice\",\"age\":30,\"admin\":true}"));
    TEST_ASSERT_TRUE(put_doc("u2", "{\"name\":\"bob\",\"age\":25,\"admin\":false}"));
    TEST_ASSERT_TRUE(get_eq("u1", "{\"name\":\"alice\",\"age\":30,\"admin\":true}"));
    TEST_ASSERT_EQUAL_UINT32(2, protocore_docstore_count(&g_ds));

    TEST_ASSERT_TRUE(protocore_docstore_del(&g_ds, "u2", 2));
    TEST_ASSERT_FALSE(protocore_docstore_contains(&g_ds, "u2", 2));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_docstore_count(&g_ds));

    TEST_ASSERT_TRUE(put_doc("u1", "{\"name\":\"alice2\",\"age\":31}"));
    TEST_ASSERT_TRUE(get_eq("u1", "{\"name\":\"alice2\",\"age\":31}"));
}

void test_find_by_field(void)
{
    fresh();
    put_doc("u1", "{\"name\":\"alice\",\"age\":30,\"city\":\"paris\"}");
    put_doc("u2", "{\"name\":\"bob\",\"age\":30,\"city\":\"paris\"}");
    put_doc("u3", "{\"name\":\"carol\",\"age\":25,\"city\":\"lyon\"}");

    Collected c = {0};
    embed_u32 m = protocore_docstore_find_str(&g_ds, "city", "paris", collect, &c);
    TEST_ASSERT_EQUAL_UINT32(2, m);
    TEST_ASSERT_EQUAL_INT(2, c.n);
    TEST_ASSERT_TRUE(has_id(&c, "u1"));
    TEST_ASSERT_TRUE(has_id(&c, "u2"));
    TEST_ASSERT_FALSE(has_id(&c, "u3"));

    Collected c2 = {0};
    m = protocore_docstore_find_int(&g_ds, "age", 30, collect, &c2);
    TEST_ASSERT_EQUAL_UINT32(2, m);
    TEST_ASSERT_TRUE(has_id(&c2, "u1"));
    TEST_ASSERT_TRUE(has_id(&c2, "u2"));

    Collected c3 = {0};
    m = protocore_docstore_find_str(&g_ds, "city", "berlin", collect, &c3);
    TEST_ASSERT_EQUAL_UINT32(0, m);
    TEST_ASSERT_EQUAL_INT(0, c3.n);
}

void test_find_bool(void)
{
    fresh();
    put_doc("a", "{\"on\":true,\"n\":1}");
    put_doc("b", "{\"on\":false,\"n\":2}");
    put_doc("c", "{\"on\":true,\"n\":3}");
    Collected c = {0};
    embed_u32 m = protocore_docstore_find_bool(&g_ds, "on", EMBED_TRUE, collect, &c);
    TEST_ASSERT_EQUAL_UINT32(2, m);
    TEST_ASSERT_TRUE(has_id(&c, "a"));
    TEST_ASSERT_TRUE(has_id(&c, "c"));
}

void test_persist_and_query_across_reboot(void)
{
    fresh();
    put_doc("u1", "{\"name\":\"alice\",\"role\":\"admin\"}");
    put_doc("u2", "{\"name\":\"bob\",\"role\":\"user\"}");
    put_doc("u3", "{\"name\":\"carol\",\"role\":\"admin\"}");
    TEST_ASSERT_TRUE(protocore_docstore_sync(&g_ds));

    TEST_ASSERT_TRUE(reboot());
    TEST_ASSERT_EQUAL_UINT32(3, protocore_docstore_count(&g_ds));
    TEST_ASSERT_TRUE(get_eq("u2", "{\"name\":\"bob\",\"role\":\"user\"}"));

    Collected c = {0};
    embed_u32 m = protocore_docstore_find_str(&g_ds, "role", "admin", collect, &c);
    TEST_ASSERT_EQUAL_UINT32(2, m);
    TEST_ASSERT_TRUE(has_id(&c, "u1"));
    TEST_ASSERT_TRUE(has_id(&c, "u3"));
}

typedef struct
{
    int seen;
} Once;
static embed_bool stop_after_one(const char *name, embed_u16 nlen, const embed_u8 *doc, embed_u32 len, void *ctx)
{
    (void)name;
    (void)nlen;
    (void)doc;
    (void)len;
    ((Once *)ctx)->seen++;
    return EMBED_FALSE;
}

void test_find_early_stop(void)
{
    fresh();
    for (int i = 0; i < 5; i++)
    {
        char id[8], doc[48];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(id), .cap = (embed_word)(sizeof(id)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("d") - 1u), "d"}, MMGR_I64, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(doc), .cap = (embed_word)(sizeof(doc)),
                         .spec =
                             (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("{\"grp\":\"x\",\"i\":") - 1u),
                                                   "{\"grp\":\"x\",\"i\":"},
                                                  MMGR_I64,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("}") - 1u), "}"},
                                                  MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        put_doc(id, doc);
    }

    Once once = {0};
    embed_u32 m = protocore_docstore_find_str(&g_ds, "grp", "x", stop_after_one, &once);
    TEST_ASSERT_EQUAL_UINT32(1, m);
    TEST_ASSERT_EQUAL_INT(1, once.seen);
}

void test_find_field_absent(void)
{
    fresh();
    put_doc("a", "{\"name\":\"x\",\"age\":5,\"on\":true}");
    put_doc("b", "{\"other\":\"y\"}");

    Collected cs = {0};
    TEST_ASSERT_EQUAL_UINT32(1, protocore_docstore_find_str(&g_ds, "name", "x", collect, &cs));
    TEST_ASSERT_TRUE(has_id(&cs, "a"));
    TEST_ASSERT_FALSE(has_id(&cs, "b"));

    Collected ci = {0};
    TEST_ASSERT_EQUAL_UINT32(1, protocore_docstore_find_int(&g_ds, "age", 5, collect, &ci));
    TEST_ASSERT_TRUE(has_id(&ci, "a"));

    Collected cb = {0};
    TEST_ASSERT_EQUAL_UINT32(1, protocore_docstore_find_bool(&g_ds, "on", EMBED_TRUE, collect, &cb));
    TEST_ASSERT_TRUE(has_id(&cb, "a"));
}

void test_find_count_only_null_cb(void)
{
    fresh();
    put_doc("u1", "{\"grp\":\"x\"}");
    put_doc("u2", "{\"grp\":\"x\"}");
    put_doc("u3", "{\"grp\":\"y\"}");
    TEST_ASSERT_EQUAL_UINT32(2, protocore_docstore_find_str(&g_ds, "grp", "x", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(1, protocore_docstore_find_str(&g_ds, "grp", "y", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(0, protocore_docstore_find_str(&g_ds, "grp", "z", EMBED_NULL, EMBED_NULL));
}

void test_find_skips_unreadable_document(void)
{
    fresh();
    put_doc("a", "{\"grp\":\"x\"}");
    put_doc("b", "{\"grp\":\"x\"}");

    g_d.size = 4;

    Collected c = {0};
    embed_u32 m = protocore_docstore_find_str(&g_ds, "grp", "x", collect, &c);
    TEST_ASSERT_EQUAL_UINT32(0, m);
    TEST_ASSERT_EQUAL_INT(0, c.n);
}
