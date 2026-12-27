// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dbm.c
 * @brief Log-structured hash key-value store on the WAL (see dbm.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DBM

#include "memoria_operor/memoria_operor.h"
#include "services/storage/dbm/dbm.h"

EMBED_BEGIN_DECLS

// dbm record payload header: op u8 | key_len u16 | val_len u32.
static const embed_word DBM_HDR = 7;

static void put_u16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)v;
    p[1] = (embed_u8)(v >> 8);
}
static void put_u32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)v;
    p[1] = (embed_u8)(v >> 8);
    p[2] = (embed_u8)(v >> 16);
    p[3] = (embed_u8)(v >> 24);
}
static embed_u16 get_u16(const embed_u8 *p)
{
    return (embed_u16)((embed_u16)p[0] | ((embed_u16)p[1] << 8));
}
static embed_u32 get_u32(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}

// FNV-1a 64-bit over the key.
static embed_u64 key_hash(const char *key, embed_u16 len)
{
    embed_u64 h = 0xcbf29ce484222325ULL;
    for (embed_u16 i = 0; i < len; i++)
    {
        h ^= (embed_u8)key[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

// Find a live slot for (hash,key). Linear probe, stopping at the first empty. -1 if absent.
static int find_live(const struct protocore_dbm *db, embed_u64 hash, const char *key, embed_u16 key_len)
{
    const embed_word n = PROTOCORE_DBM_SLOTS;
    embed_word start = (embed_word)(hash % n);
    for (embed_word i = 0; i < n; i++)
    {
        embed_word j = (start + i) % n;
        const protocore_dbm_slot *s = &db->slots[j];
        if (s->state == 0)
        {
            return -1; // empty -> the probe chain ends, key not present
        }
        if (s->state == 1 && s->hash == hash && s->key_len == key_len &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = s->key, .other = key, .bytes = key_len) == 0)
        {
            return (int)j;
        }
    }
    return -1;
}

// Find the slot to write (hash,key): an existing live match, or the first reusable slot (tombstone/empty).
// Sets *is_new when the returned slot is not already this key. -1 if the table has no room for a new key.
static int reserve(const struct protocore_dbm *db, embed_u64 hash, const char *key, embed_u16 key_len,
                   embed_bool *is_new)
{
    const embed_word n = PROTOCORE_DBM_SLOTS;
    embed_word start = (embed_word)(hash % n);
    int first_free = -1;
    for (embed_word i = 0; i < n; i++)
    {
        embed_word j = (start + i) % n;
        const protocore_dbm_slot *s = &db->slots[j];
        if (s->state == 1)
        {
            if (s->hash == hash && s->key_len == key_len &&
                EMBED_CALL(memor.cmp, MemoriaCfg, .src = s->key, .other = key, .bytes = key_len) == 0)
            {
                *is_new = EMBED_FALSE;
                return (int)j;
            }
            continue;
        }
        if (s->state == 2)
        {
            if (first_free < 0)
            {
                first_free = (int)j; // reusable tombstone; keep probing for a live match
            }
            continue;
        }
        // empty: the key is not present -> insert at the earliest reusable slot (tombstone or here)
        *is_new = EMBED_TRUE;
        return first_free >= 0 ? first_free : (int)j;
    }
    // No empty slot seen (table saturated with live/tombstones); only a tombstone can hold a new key.
    *is_new = EMBED_TRUE;
    return first_free;
}

typedef struct
{
    struct protocore_dbm *db;
    embed_bool overflow;
} ReplayCtx;

static void replay_cb(embed_u64 seq, embed_u64 data_off, const embed_u8 *payload, embed_u32 len, void *ctx)
{
    (void)seq;
    ReplayCtx *rc = (ReplayCtx *)ctx;
    struct protocore_dbm *db = rc->db;
    if (len < DBM_HDR)
    {
        return;
    }
    embed_u8 op = payload[0];
    embed_u16 klen = get_u16(payload + 1);
    embed_u32 vlen = get_u32(payload + 3);
    if (klen == 0 || klen > PROTOCORE_DBM_KEY_MAX)
    {
        return;
    }
    // The record gives the lengths. A sum with vlen can wrap where embed_word has 32 bits, and the difference cannot.
    if (klen > len - DBM_HDR || vlen > len - DBM_HDR - klen)
    {
        return; // truncated / malformed payload
    }
    const char *key = (const char *)(payload + DBM_HDR);
    embed_u64 h = key_hash(key, klen);
    if (op == 0) // put
    {
        embed_bool is_new = EMBED_FALSE;
        int slot = reserve(db, h, key, klen, &is_new);
        if (slot < 0)
        {
            rc->overflow = EMBED_TRUE;
            return;
        }
        protocore_dbm_slot *s = &db->slots[slot];
        if (s->state != 1)
        {
            db->count++;
        }
        s->state = 1;
        s->hash = h;
        s->key_len = klen;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->key, .src = key, .bytes = klen);
        s->val_off = data_off + WAL_RECORD_HEADER + DBM_HDR + klen;
        s->val_len = vlen;
    }
    else if (op == 1) // delete
    {
        int slot = find_live(db, h, key, klen);
        if (slot >= 0)
        {
            db->slots[slot].state = 2;
            db->count--;
        }
    }
}

embed_bool protocore_dbm_open(struct protocore_dbm *db, WalStore *wal)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = db, .val = 0, .bytes = EMBED_SIZEOF(*db));
    db->wal = wal;
    ReplayCtx rc = {db, EMBED_FALSE};
    embed_u8 scratch[WAL_RECORD_HEADER + DBM_HDR + PROTOCORE_DBM_KEY_MAX + PROTOCORE_DBM_VAL_MAX];
    protocore_wal_store_scan(wal, replay_cb, &rc, scratch, EMBED_SIZEOF(scratch));
    return !rc.overflow;
}

embed_bool protocore_dbm_put(struct protocore_dbm *db, const char *key, embed_u16 key_len, const embed_u8 *val,
                             embed_u32 val_len)
{
    if (key_len == 0 || key_len > PROTOCORE_DBM_KEY_MAX || val_len > PROTOCORE_DBM_VAL_MAX)
    {
        return EMBED_FALSE;
    }
    embed_u64 h = key_hash(key, key_len);
    embed_bool is_new = EMBED_FALSE;
    int slot = reserve(db, h, key, key_len, &is_new);
    if (slot < 0)
    {
        return EMBED_FALSE; // index full: do not append an orphan record
    }

    embed_u8 rec[DBM_HDR + PROTOCORE_DBM_KEY_MAX + PROTOCORE_DBM_VAL_MAX];
    rec[0] = 0;
    put_u16(rec + 1, key_len);
    put_u32(rec + 3, val_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rec + DBM_HDR, .src = key, .bytes = key_len);
    if (val_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rec + DBM_HDR + key_len, .src = val, .bytes = val_len);
    }
    embed_u64 old_head = protocore_wal_store_used(db->wal);
    if (!protocore_wal_store_append(db->wal, rec, (embed_u32)(DBM_HDR + key_len + val_len)))
    {
        return EMBED_FALSE; // WAL full: index unchanged
    }

    protocore_dbm_slot *s = &db->slots[slot];
    if (s->state != 1)
    {
        db->count++;
    }
    s->state = 1;
    s->hash = h;
    s->key_len = key_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->key, .src = key, .bytes = key_len);
    s->val_off = old_head + WAL_RECORD_HEADER + DBM_HDR + key_len;
    s->val_len = val_len;
    return EMBED_TRUE;
}

long protocore_dbm_get(const struct protocore_dbm *db, const char *key, embed_u16 key_len, embed_u8 *buf,
                       embed_word cap)
{
    embed_u64 h = key_hash(key, key_len);
    int slot = find_live(db, h, key, key_len);
    if (slot < 0)
    {
        return -1;
    }
    const protocore_dbm_slot *s = &db->slots[slot];
    if (s->val_len > cap)
    {
        return -1;
    }
    if (s->val_len && !protocore_wal_store_pread(db->wal, s->val_off, buf, s->val_len))
    {
        return -1;
    }
    return (long)s->val_len;
}

embed_bool protocore_dbm_del(struct protocore_dbm *db, const char *key, embed_u16 key_len)
{
    embed_u64 h = key_hash(key, key_len);
    int slot = find_live(db, h, key, key_len);
    if (slot < 0)
    {
        return EMBED_FALSE;
    }
    embed_u8 rec[DBM_HDR + PROTOCORE_DBM_KEY_MAX];
    rec[0] = 1;
    put_u16(rec + 1, key_len);
    put_u32(rec + 3, 0);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rec + DBM_HDR, .src = key, .bytes = key_len);
    if (!protocore_wal_store_append(db->wal, rec, (embed_u32)(DBM_HDR + key_len)))
    {
        return EMBED_FALSE; // WAL full: key stays live
    }
    db->slots[slot].state = 2;
    db->count--;
    return EMBED_TRUE;
}

embed_bool protocore_dbm_contains(const struct protocore_dbm *db, const char *key, embed_u16 key_len)
{
    return find_live(db, key_hash(key, key_len), key, key_len) >= 0;
}

embed_u32 protocore_dbm_count(const struct protocore_dbm *db)
{
    return db->count;
}

embed_bool protocore_dbm_sync(struct protocore_dbm *db)
{
    return protocore_wal_store_checkpoint(db->wal);
}

embed_u32 protocore_dbm_iterate(const struct protocore_dbm *db, protocore_dbm_iter_cb cb, void *ctx)
{
    embed_u32 visited = 0;
    for (embed_u32 i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        const protocore_dbm_slot *s = &db->slots[i];
        if (s->state != 1)
        {
            continue;
        }
        visited++;
        if (cb && !cb(s->key, s->key_len, ctx))
        {
            break;
        }
    }
    return visited;
}

embed_u64 protocore_dbm_live_bytes(const struct protocore_dbm *db)
{
    embed_u64 bytes = 0;
    for (embed_u32 i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        const protocore_dbm_slot *s = &db->slots[i];
        if (s->state == 1)
        {
            bytes += WAL_RECORD_HEADER + DBM_HDR + s->key_len + s->val_len; // one framed record per live key
        }
    }
    return bytes;
}

embed_bool protocore_dbm_compact(struct protocore_dbm *db, WalStore *dst)
{
    // Copy each live key (latest value, no tombstones) into the fresh destination. Read the value straight
    // from the old log so this needs no per-key RAM beyond one record buffer, the same the put path uses.
    embed_u8 rec[DBM_HDR + PROTOCORE_DBM_KEY_MAX + PROTOCORE_DBM_VAL_MAX];
    for (embed_u32 i = 0; i < PROTOCORE_DBM_SLOTS; i++)
    {
        const protocore_dbm_slot *s = &db->slots[i];
        if (s->state != 1)
        {
            continue;
        }
        rec[0] = 0; // put
        put_u16(rec + 1, s->key_len);
        put_u32(rec + 3, s->val_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rec + DBM_HDR, .src = s->key, .bytes = s->key_len);
        // On any failure, return before rebinding so db keeps using its intact original log (no data loss).
        if (s->val_len && !protocore_wal_store_pread(db->wal, s->val_off, rec + DBM_HDR + s->key_len, s->val_len))
        {
            return EMBED_FALSE;
        }
        if (!protocore_wal_store_append(dst, rec, (embed_u32)(DBM_HDR + s->key_len + s->val_len)))
        {
            return EMBED_FALSE; // destination too small
        }
    }
    if (!protocore_wal_store_checkpoint(dst))
    {
        return EMBED_FALSE;
    }
    return protocore_dbm_open(db, dst); // rebind to the compacted log + rebuild the index with fresh offsets
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DBM
