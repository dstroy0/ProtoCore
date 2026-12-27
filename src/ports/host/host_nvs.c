// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_nvs.c
 * @brief Host backend for hal/nvs.h: a fixed table. Thus every caller above the seam is testable.
 *
 * PROTOCORE_CONFIG_MAX_ENTRIES rows of PROTOCORE_CONFIG_KEY_MAX name and PROTOCORE_CONFIG_VAL_MAX bytes, in BSS. An
 * entry is addressed by namespace and key together. Thus two namespaces holding the same key name
 * hold two values, exactly as NVS does. Values do not survive the process, which is the one way
 * this differs from the device: a test that wants a reboot calls protocore_nvs_clear().
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "ports/nvs.h"

#if !PROTOCORE_VENDOR_ESP

typedef struct
{
    char ns[PROTOCORE_CONFIG_KEY_MAX];
    char key[PROTOCORE_CONFIG_KEY_MAX];
    embed_u8 val[PROTOCORE_CONFIG_VAL_MAX];
    embed_word len;
    embed_bool used;
} HostNvsEntry;

// The whole store, owned by one instance (internal linkage): one named owner, unreachable
// from any other translation unit.
typedef struct
{
    HostNvsEntry tbl[PROTOCORE_CONFIG_MAX_ENTRIES];
} HostNvsCtx;
static HostNvsCtx s_nvs;

// NVS caps a name at PROTOCORE_CONFIG_KEY_MAX including the terminator; a longer one is refused rather
// than truncated into a different name.
static embed_bool name_ok(const char *name)
{
    return name && name[0] &&
           EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (name), .cap = (PROTOCORE_CONFIG_KEY_MAX)) <
               PROTOCORE_CONFIG_KEY_MAX;
}

// Returns a mutable entry (callers write through it). Thus it takes the owner by non-const pointer.
static HostNvsEntry *find(HostNvsCtx *c, const char *ns, const char *key)
{
    for (int i = 0; i < PROTOCORE_CONFIG_MAX_ENTRIES; i++)
    {
        if (c->tbl[i].used &&
            (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (c->tbl[i].ns), .other = (ns), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0 &&
            (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (c->tbl[i].key), .other = (key), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0)
        {
            return &c->tbl[i];
        }
    }
    return EMBED_NULL;
}

static HostNvsEntry *find_or_alloc(HostNvsCtx *c, const char *ns, const char *key)
{
    HostNvsEntry *e = find(c, ns, key);
    if (e)
    {
        return e;
    }
    for (int i = 0; i < PROTOCORE_CONFIG_MAX_ENTRIES; i++)
    {
        if (!c->tbl[i].used)
        {
            c->tbl[i].used = EMBED_TRUE;
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (c->tbl[i].ns), .src = (ns),
                       .cap = (PROTOCORE_CONFIG_KEY_MAX));
            c->tbl[i].ns[PROTOCORE_CONFIG_KEY_MAX - 1] = '\0';
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (c->tbl[i].key), .src = (key),
                       .cap = (PROTOCORE_CONFIG_KEY_MAX));
            c->tbl[i].key[PROTOCORE_CONFIG_KEY_MAX - 1] = '\0';
            c->tbl[i].len = 0;
            return &c->tbl[i];
        }
    }
    return EMBED_NULL; // table full
}

static embed_bool store(const char *ns, const char *key, const void *data, embed_word len)
{
    if (!name_ok(ns) || !name_ok(key) || len > PROTOCORE_CONFIG_VAL_MAX)
    {
        return EMBED_FALSE;
    }
    HostNvsEntry *e = find_or_alloc(&s_nvs, ns, key);
    if (!e)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->val), .src = (data), .bytes = (len));
    e->len = len;
    return EMBED_TRUE;
}

static HostNvsEntry *lookup(const char *ns, const char *key)
{
    if (!name_ok(ns) || !name_ok(key))
    {
        return EMBED_NULL;
    }
    return find(&s_nvs, ns, key);
}

embed_bool protocore_nvs_has(const char *ns, const char *key)
{
    return lookup(ns, key) != EMBED_NULL;
}

embed_word protocore_nvs_get_blob(const char *ns, const char *key, void *out, embed_word cap)
{
    const HostNvsEntry *e = lookup(ns, key);
    if (!e || !out || cap == 0)
    {
        return 0;
    }
    embed_word n = e->len < cap ? e->len : cap;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (e->val), .bytes = (n));
    return n;
}

embed_bool protocore_nvs_put_blob(const char *ns, const char *key, const void *in, embed_word len)
{
    if (!in)
    {
        return EMBED_FALSE;
    }
    return store(ns, key, in, len);
}

embed_word protocore_nvs_get_str(const char *ns, const char *key, char *out, embed_word cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    const HostNvsEntry *e = lookup(ns, key);
    if (!e)
    {
        out[0] = '\0';
        return 0;
    }
    // The terminator is stored with the value. Thus the run is measured and not assumed: a blob
    // written through put_blob and read back as a string stops at the first zero byte.
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ((const char *)e->val), .cap = (e->len));
    if (n > cap - 1)
    {
        n = cap - 1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (e->val), .bytes = (n));
    out[n] = '\0';
    return n;
}

embed_bool protocore_nvs_put_str(const char *ns, const char *key, const char *val)
{
    if (!val)
    {
        return EMBED_FALSE;
    }
    return store(ns, key, val,
                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (val), .cap = (PROTOCORE_CONFIG_VAL_MAX - 1)) +
                     1); // the terminator is stored
}

// The object, not a byte layout: this table never leaves the process. Thus the two halves below only
// have to agree with each other. The device backend stores through NVS's own u32 and shares no
// representation with this one either.
embed_u32 protocore_nvs_get_u32(const char *ns, const char *key, embed_u32 def)
{
    const HostNvsEntry *e = lookup(ns, key);
    if (!e || e->len != EMBED_SIZEOF(embed_u32))
    {
        return def;
    }
    embed_u32 v = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (&v), .src = (e->val), .bytes = (EMBED_SIZEOF(v)));
    return v;
}

embed_bool protocore_nvs_put_u32(const char *ns, const char *key, embed_u32 val)
{
    return store(ns, key, &val, EMBED_SIZEOF(val));
}

embed_bool protocore_nvs_erase(const char *ns, const char *key)
{
    HostNvsEntry *e = lookup(ns, key);
    if (!e)
    {
        return EMBED_FALSE;
    }
    e->used = EMBED_FALSE;
    e->len = 0;
    return EMBED_TRUE;
}

embed_bool protocore_nvs_clear(const char *ns)
{
    if (!name_ok(ns))
    {
        return EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_CONFIG_MAX_ENTRIES; i++)
    {
        if (s_nvs.tbl[i].used && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (s_nvs.tbl[i].ns), .other = (ns),
                                              .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
        {
            s_nvs.tbl[i].used = EMBED_FALSE;
            s_nvs.tbl[i].len = 0;
        }
    }
    return EMBED_TRUE;
}

#endif // !PROTOCORE_VENDOR_ESP
