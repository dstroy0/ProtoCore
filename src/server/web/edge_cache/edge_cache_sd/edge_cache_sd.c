// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_cache_sd.c
 * @brief CDN edge-cache tier - L2 SD persistence. See edge_cache_sd.h.
 */

#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "shared/http_date/http_date.h"

#if PROTOCORE_ENABLE_EDGE_CACHE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_sd/edge_cache_sd.h"
#include "services/storage/dbm/dbm.h"

EMBED_BEGIN_DECLS

#define PROTOCORE_EDGE_SD_VERSION 2

static void put_u16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v & 0xFF);
    p[1] = (embed_u8)(v >> 8);
}
static embed_u16 get_u16(const embed_u8 *p)
{
    return (embed_u16)((embed_u16)p[0] | ((embed_u16)p[1] << 8));
}

// Append a u16 length prefix + the NUL-terminated string @p s. False (no write) on overflow.
static embed_bool put_str(embed_u8 *out, embed_word cap, embed_word *pos, const char *s)
{
    // Each string is a terminated field of an EdgeEntry. The asserts hold each field under the 16-bit prefix. Thus the
    // cast of sl to embed_u16 keeps the value.
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_KEY_MAX <= 0xFFFFu, "the key must fit the 16-bit length prefix");
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_VARY_MAX <= 0xFFFFu, "the Vary fields must fit the 16-bit length prefix");
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_CTYPE_MAX <= 0xFFFFu, "the Content-Type must fit the 16-bit length prefix");
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_ETAG_MAX <= 0xFFFFu, "the ETag must fit the 16-bit length prefix");
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_LASTMOD_MAX <= 0xFFFFu, "the Last-Modified must fit the 16-bit length prefix");
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_CENC_MAX <= 0xFFFFu, "the Content-Encoding must fit the 16-bit length prefix");
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_CCTL_MAX <= 0xFFFFu, "the Cache-Control must fit the 16-bit length prefix");
    embed_word sl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap);
    if (*pos + 2 + sl > cap)
    {
        return EMBED_FALSE;
    }
    put_u16(out + *pos, (embed_u16)sl);
    *pos += 2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *pos, .src = s, .bytes = sl);
    *pos += sl;
    return EMBED_TRUE;
}

// Read a u16-prefixed string into @p out (NUL-terminated). False if short or it would not fit (no truncation).
static embed_bool get_str(const embed_u8 *buf, embed_word len, embed_word *pos, char *out, embed_word out_cap)
{
    if (*pos + 2 > len)
    {
        return EMBED_FALSE;
    }
    embed_u16 sl = get_u16(buf + *pos);
    *pos += 2;
    if (*pos + sl > len || sl >= out_cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = buf + *pos, .bytes = sl);
    out[sl] = '\0';
    *pos += sl;
    return EMBED_TRUE;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_edge_cache_sd_deserialize(const embed_u8 *work);
void protocore_edge_cache_sd_serialize(const embed_u8 *work);

void protocore_edge_cache_sd_serialize(const embed_u8 *work)
{
    (void)work;
    const EdgeEntry *e = EdgeCacheSdV.serialize_args.e;
    embed_u8 *out = EdgeCacheSdV.serialize_args.out;
    embed_word cap = EdgeCacheSdV.serialize_args.cap;

    if (!e || !out || cap < 3)
    {
        EdgeCacheSdV.n = 0;
        return;
    }
    embed_word pos = 0;
    out[pos++] = PROTOCORE_EDGE_SD_VERSION;
    put_u16(out + pos, (embed_u16)e->status);
    pos += 2;
    if (!put_str(out, cap, &pos, e->key) || !put_str(out, cap, &pos, e->content_type) ||
        !put_str(out, cap, &pos, e->etag) || !put_str(out, cap, &pos, e->last_modified) ||
        !put_str(out, cap, &pos, e->content_encoding) || !put_str(out, cap, &pos, e->vary_names) ||
        !put_str(out, cap, &pos, e->vary_vals) || !put_str(out, cap, &pos, e->cache_control))
    {
        EdgeCacheSdV.n = 0;
        return;
    }
    if (pos + 2 + e->body_len > cap)
    {
        EdgeCacheSdV.n = 0;
        return;
    }
    put_u16(out + pos, e->body_len);
    pos += 2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = e->body, .bytes = e->body_len);
    pos += e->body_len;
    EdgeCacheSdV.n = pos;
}

void protocore_edge_cache_sd_deserialize(const embed_u8 *work)
{
    (void)work;
    embed_u8 *entry_buf = EdgeCacheSdV.deserialize_args.entry_buf;
    const embed_u8 *buf = EdgeCacheSdV.deserialize_args.buf;
    embed_word len = EdgeCacheSdV.deserialize_args.len;
    EdgeEntry *e = EdgeCacheSdV.deserialize_args.e;

    if (!buf || !e || len < 3 || buf[0] != PROTOCORE_EDGE_SD_VERSION)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    embed_word pos = 1;
    e->status = get_u16(buf + pos);
    pos += 2;
    if (!get_str(buf, len, &pos, e->key, EMBED_SIZEOF(e->key)) ||
        !get_str(buf, len, &pos, e->content_type, EMBED_SIZEOF(e->content_type)) ||
        !get_str(buf, len, &pos, e->etag, EMBED_SIZEOF(e->etag)) ||
        !get_str(buf, len, &pos, e->last_modified, EMBED_SIZEOF(e->last_modified)) ||
        !get_str(buf, len, &pos, e->content_encoding, EMBED_SIZEOF(e->content_encoding)) ||
        !get_str(buf, len, &pos, e->vary_names, EMBED_SIZEOF(e->vary_names)) ||
        !get_str(buf, len, &pos, e->vary_vals, EMBED_SIZEOF(e->vary_vals)) ||
        !get_str(buf, len, &pos, e->cache_control, EMBED_SIZEOF(e->cache_control)))
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    if (pos + 2 > len)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    embed_u16 bl = get_u16(buf + pos);
    pos += 2;
    if (bl > PROTOCORE_EDGE_BODY_MAX || pos + bl > len)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->body, .src = buf + pos, .bytes = bl);
    e->body_len = bl;
    // The SHA-256 workspace is the entry buffer of the caller. The borrow here is nominal, and the workspace
    // does not fit in it.
    EdgeCacheV.key_digest_args.digest_work = entry_buf;
    EdgeCacheV.key_digest_args.canon = e->key;
    EdgeCacheV.key_digest_args.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = e->key, .cap = EMBED_SIZEOF(e->key));
    EdgeCacheV.key_digest_args.digest = e->digest;
    EdgeCache.key_digest(work);
    EdgeCacheSdV.ok = EMBED_TRUE;
}

#if PROTOCORE_ENABLE_DBM

// The L2 key is the entry's SHA-256 digest, which must fit a dbm key exactly.
EMBED_STATIC_ASSERT(PROTOCORE_DBM_KEY_MAX >= 32, "edge cache L2 uses a 32-byte SHA-256 digest as the dbm key");

// The path portion of a canonical key "METHOD\nhost\npath[\nquery]" (after the 2nd '\n'), or nullptr.
static const char *canon_path(const char *canon)
{
    int nl = 0;
    for (const char *p = canon; *p; p++)
    {
        if (*p != '\n')
        {
            continue;
        }
        if (++nl == 2)
        {
            return p + 1;
        }
    }
    return EMBED_NULL;
}

// True if @p buf is a valid edge serialization; if so copies its canonical key into @p canon_out.
static embed_bool peek_canon(const embed_u8 *buf, embed_word len, char *canon_out, embed_word cap)
{
    if (len < 3 || buf[0] != PROTOCORE_EDGE_SD_VERSION)
    {
        return EMBED_FALSE;
    }
    embed_word pos = 3; // version(1) + status(2)
    return get_str(buf, len, &pos, canon_out, cap);
}

// Batch of L2 keys collected during an iteration for deletion afterward (dbm forbids delete-in-iterate).
#define PROTOCORE_EDGE_SD_PURGE_BATCH 8
typedef struct
{
    struct protocore_dbm *db;
    const char *prefix; // nullptr = match every edge entry
    embed_word plen;
    embed_u8 *scratch;
    embed_word scratch_cap;
    embed_u8 batch[PROTOCORE_EDGE_SD_PURGE_BATCH][32];
    int count;
    embed_bool full; // the batch is at its cap: the purge needs another pass
} CollectCtx;

static embed_bool collect_cb(const char *key, embed_u16 key_len, void *vctx)
{
    CollectCtx *c = (CollectCtx *)vctx;
    if (key_len != 32)
    {
        return EMBED_TRUE; // not an edge digest key (shared dbm) - leave it be
    }
    long n = protocore_dbm_get(c->db, key, key_len, c->scratch, c->scratch_cap);
    if (n <= 0)
    {
        return EMBED_TRUE;
    }
    char canon[PROTOCORE_EDGE_KEY_MAX];
    if (!peek_canon(c->scratch, (embed_word)n, canon, EMBED_SIZEOF(canon)))
    {
        return EMBED_TRUE; // not an edge value - do not touch it
    }
    if (c->prefix)
    {
        const char *path = canon_path(canon);
        if (!path || !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = path, .other = c->prefix, .cap = c->plen,
                                 .ci = EMBED_FALSE))
        {
            return EMBED_TRUE; // path does not match the purge prefix
        }
    }
    if (c->count >= PROTOCORE_EDGE_SD_PURGE_BATCH)
    {
        c->full = EMBED_TRUE;
        return EMBED_FALSE; // stop this pass; the caller deletes the batch then re-iterates
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->batch[c->count++], .src = key, .bytes = 32);
    return EMBED_TRUE;
}

static embed_u32 purge_matching(struct protocore_dbm *db, const char *prefix, embed_u8 *scratch, embed_word scratch_cap)
{
    embed_u32 total = 0;
    embed_u32 dropped = 0;
    CollectCtx c;
    // A full batch leaves more to read. A full log and a card with a fault refuse each delete, and the next pass
    // then gets the same batch. Thus a pass that drops no record ends the loop.
    do
    {
        c.db = db;
        c.prefix = prefix;
        c.plen = prefix ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = prefix, .cap = PROTOCORE_EDGE_KEY_MAX) : 0;
        c.scratch = scratch;
        c.scratch_cap = scratch_cap;
        c.count = 0;
        c.full = EMBED_FALSE;
        dropped = 0;
        protocore_dbm_iterate(db, collect_cb, &c);
        for (int i = 0; i < c.count; i++)
        {
            if (protocore_dbm_del(db, (const char *)c.batch[i], 32))
            {
                dropped++;
            }
        }
        total += dropped;
    } while (c.full && dropped != 0u);
    return total;
}

void protocore_edge_cache_sd_put(const embed_u8 *work)
{
    (void)work;
    struct protocore_dbm *db = EdgeCacheSdV.put_args.db;
    const EdgeEntry *e = EdgeCacheSdV.put_args.e;
    embed_u8 *scratch = EdgeCacheSdV.put_args.scratch;
    embed_word scratch_cap = EdgeCacheSdV.put_args.scratch_cap;

    if (!db || !e || !scratch)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    EdgeCacheV.entry_has_validator_args.e = e;
    EdgeCache.entry_has_validator(work);
    if (!EdgeCacheV.ok)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return; // only spill what a cheap 304 can refresh after a reboot
    }
    EdgeCacheSdV.serialize_args.e = e;
    EdgeCacheSdV.serialize_args.out = scratch;
    EdgeCacheSdV.serialize_args.cap = scratch_cap;
    protocore_edge_cache_sd_serialize(work);
    embed_word n = EdgeCacheSdV.n;
    if (n == 0 || n > PROTOCORE_DBM_VAL_MAX)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return; // too large for the L2 value bound -> stays L1-only
    }
    EdgeCacheSdV.ok = protocore_dbm_put(db, (const char *)e->digest, 32, scratch, (embed_u32)n);
}

void protocore_edge_cache_sd_get(const embed_u8 *work)
{
    (void)work;
    embed_u8 *entry_buf = EdgeCacheSdV.get_args.entry_buf;
    const struct protocore_dbm *db = EdgeCacheSdV.get_args.db;
    const embed_u8 *digest = EdgeCacheSdV.get_args.digest;
    EdgeEntry *e = EdgeCacheSdV.get_args.e;
    embed_u8 *scratch = EdgeCacheSdV.get_args.scratch;
    embed_word scratch_cap = EdgeCacheSdV.get_args.scratch_cap;

    if (!db || !digest || !e || !scratch)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    long n = protocore_dbm_get(db, (const char *)digest, 32, scratch, scratch_cap);
    if (n < 0)
    {
        EdgeCacheSdV.ok = EMBED_FALSE;
        return;
    }
    EdgeCacheSdV.deserialize_args.entry_buf = entry_buf;
    EdgeCacheSdV.deserialize_args.buf = scratch;
    EdgeCacheSdV.deserialize_args.len = (embed_word)n;
    EdgeCacheSdV.deserialize_args.e = e;
    protocore_edge_cache_sd_deserialize(work);
}

void protocore_edge_cache_sd_del(const embed_u8 *work)
{
    (void)work;
    struct protocore_dbm *db = EdgeCacheSdV.del_args.db;
    const embed_u8 *digest = EdgeCacheSdV.del_args.digest;

    EdgeCacheSdV.ok = db && digest && protocore_dbm_del(db, (const char *)digest, 32);
}

void protocore_edge_cache_sd_purge_prefix(const embed_u8 *work)
{
    (void)work;
    struct protocore_dbm *db = EdgeCacheSdV.purge_prefix_args.db;
    const char *path_prefix = EdgeCacheSdV.purge_prefix_args.path_prefix;
    embed_u8 *scratch = EdgeCacheSdV.purge_prefix_args.scratch;
    embed_word scratch_cap = EdgeCacheSdV.purge_prefix_args.scratch_cap;

    if (!db || !path_prefix || !scratch)
    {
        EdgeCacheSdV.count = 0;
        return;
    }
    EdgeCacheSdV.count = purge_matching(db, path_prefix, scratch, scratch_cap);
}

void protocore_edge_cache_sd_purge_all(const embed_u8 *work)
{
    (void)work;
    struct protocore_dbm *db = EdgeCacheSdV.purge_all_args.db;

    if (!db)
    {
        EdgeCacheSdV.count = 0;
        return;
    }
    // purge_all reads each value into a scratch buffer. It deletes the value only when it is an edge serialization.
    // Thus a shared dbm is safe.
    embed_u8 scratch[PROTOCORE_EDGE_SD_VALUE_MAX];
    EdgeCacheSdV.count = purge_matching(db, EMBED_NULL, scratch, EMBED_SIZEOF(scratch));
}

#endif // PROTOCORE_ENABLE_DBM

// Designated. Thus a member's position in the struct does not decide what it binds to. The five
// store operations exist only where the flag compiled the database backend in.
/** @brief The operands and the outcome. */
EdgeCacheSdVars EdgeCacheSdV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EDGE_CACHE
