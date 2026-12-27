// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file docstore.c
 * @brief Local JSON document store on the WAL: dbm + top-level JSON field queries (see docstore.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DOCSTORE

#include "services/storage/docstore/docstore.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.eq: the string-field find compare
#include "network_drivers/presentation/codec/json/json.h"

EMBED_BEGIN_DECLS

static embed_u8 json_work[16]; // the borrow an entry takes; Json never reads it

void protocore_docstore_open(protocore_doc_store *ds, struct protocore_dbm *db)
{
    ds->db = db;
}

embed_bool protocore_docstore_put(protocore_doc_store *ds, const char *id, embed_u16 id_len, const embed_u8 *json,
                                  embed_u32 json_len)
{
    return protocore_dbm_put(ds->db, id, id_len, json, json_len);
}

long protocore_docstore_get(const protocore_doc_store *ds, const char *id, embed_u16 id_len, embed_u8 *buf,
                            embed_word cap)
{
    return protocore_dbm_get(ds->db, id, id_len, buf, cap);
}

embed_bool protocore_docstore_del(protocore_doc_store *ds, const char *id, embed_u16 id_len)
{
    return protocore_dbm_del(ds->db, id, id_len);
}

embed_bool protocore_docstore_contains(const protocore_doc_store *ds, const char *id, embed_u16 id_len)
{
    return protocore_dbm_contains(ds->db, id, id_len);
}

embed_u32 protocore_docstore_count(const protocore_doc_store *ds)
{
    return protocore_dbm_count(ds->db);
}

embed_bool protocore_docstore_sync(protocore_doc_store *ds)
{
    return protocore_dbm_sync(ds->db);
}

EMBED_ENUM_BYTE(FindKind, FIND_STR, FIND_INT, FIND_BOOL);

// Per-scan state carried through protocore_dbm_iterate. `doc` reads each document's JSON body (NUL-terminated
// for the reader); `fieldtmp` extracts a string field for comparison. Both are bounded (no heap).
typedef struct
{
    struct protocore_dbm *db;
    const char *field;
    FindKind kind;
    const char *sval;
    long ival;
    embed_bool bval;
    protocore_doc_match_cb user_cb;
    void *user_ctx;
    embed_u32 matches;
    embed_u8 doc[PROTOCORE_DBM_VAL_MAX + 1];
    char fieldtmp[PROTOCORE_DOCSTORE_FIELD_MAX + 1];
} FindCtx;

static embed_bool find_cb(const char *key, embed_u16 key_len, void *vctx)
{
    FindCtx *f = (FindCtx *)vctx;
    long n = protocore_dbm_get(f->db, key, key_len, f->doc, PROTOCORE_DBM_VAL_MAX);
    if (n < 0)
    {
        return EMBED_TRUE; // unreadable (shouldn't happen mid-iteration) - skip
    }
    f->doc[n] = 0; // the JSON reader wants a NUL-terminated body
    const char *json = (const char *)f->doc;

    embed_bool match = EMBED_FALSE;
    if (f->kind == FIND_STR)
    {
        JsonV.get_str_args.json = json;
        JsonV.get_str_args.key = f->field;
        JsonV.get_str_args.out = f->fieldtmp;
        JsonV.get_str_args.out_cap = EMBED_SIZEOF(f->fieldtmp);
        Json.get_str(json_work);
        if (JsonV.ok)
        {
            match = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = f->fieldtmp, .other = f->sval,
                               .cap = EMBED_SIZEOF(f->fieldtmp), .ci = EMBED_FALSE);
        }
    }
    else if (f->kind == FIND_INT)
    {
        long v = 0;
        JsonV.get_int_args.json = json;
        JsonV.get_int_args.key = f->field;
        JsonV.get_int_args.out = &v;
        Json.get_int(json_work);
        if (JsonV.ok)
        {
            match = (v == f->ival);
        }
    }
    else
    {
        embed_bool b = EMBED_FALSE;
        JsonV.get_bool_args.json = json;
        JsonV.get_bool_args.key = f->field;
        JsonV.get_bool_args.out = &b;
        Json.get_bool(json_work);
        if (JsonV.ok)
        {
            match = (b == f->bval);
        }
    }

    if (match)
    {
        f->matches++;
        if (f->user_cb && !f->user_cb(key, key_len, f->doc, (embed_u32)n, f->user_ctx))
        {
            return EMBED_FALSE; // caller asked to stop
        }
    }
    return EMBED_TRUE;
}

static embed_u32 run_find(FindCtx *f)
{
    f->matches = 0;
    protocore_dbm_iterate(f->db, find_cb, f);
    return f->matches;
}

embed_u32 protocore_docstore_find_str(protocore_doc_store *ds, const char *field, const char *value,
                                      protocore_doc_match_cb cb, void *ctx)
{
    FindCtx f;
    f.db = ds->db;
    f.field = field;
    f.kind = FIND_STR;
    f.sval = value;
    f.user_cb = cb;
    f.user_ctx = ctx;
    return run_find(&f);
}

embed_u32 protocore_docstore_find_int(protocore_doc_store *ds, const char *field, long value, protocore_doc_match_cb cb,
                                      void *ctx)
{
    FindCtx f;
    f.db = ds->db;
    f.field = field;
    f.kind = FIND_INT;
    f.ival = value;
    f.user_cb = cb;
    f.user_ctx = ctx;
    return run_find(&f);
}

embed_u32 protocore_docstore_find_bool(protocore_doc_store *ds, const char *field, embed_bool value,
                                       protocore_doc_match_cb cb, void *ctx)
{
    FindCtx f;
    f.db = ds->db;
    f.field = field;
    f.kind = FIND_BOOL;
    f.bval = value;
    f.user_cb = cb;
    f.user_ctx = ctx;
    return run_find(&f);
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DOCSTORE
