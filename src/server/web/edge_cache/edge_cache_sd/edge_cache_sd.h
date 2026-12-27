// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_cache_sd.h
 * @brief CDN edge-cache tier - L2 SD persistence (PROTOCORE_ENABLE_EDGE_CACHE && PROTOCORE_ENABLE_DBM).
 *
 * The persistent second tier behind the bounded L1 RAM store (edge_cache): an evicted L1 entry is
 * written back to a dbm key-value store on the WAL (services/storage/dbm, SD-card backed on device, a RAM WalDev
 * for host tests), and an L1 miss is served by promoting the entry back from L2. Because the store is
 * log-structured on the WAL, the cached set survives a reboot (dbm rebuilds its index by replaying the
 * log on open).
 *
 * The L2 key is the entry's 32-byte SHA-256 digest (== PROTOCORE_DBM_KEY_MAX). Thus no key is re-derived. The
 * value is a compact, versioned, little-endian serialization of the entry's response metadata + body.
 *
 * These are pure functions over a caller-owned dbm handle and a caller-owned scratch buffer (no
 * file-scope state). The proxy glue (edge_cache_proxy) owns the dbm and the buffer and installs the
 * write-back / promote wiring.
 *
 * Reboot note: the monotonic insert time is meaningless across a reboot (no wall clock). Thus a promoted
 * entry is always treated as stale by the caller and revalidated - which is why only entries carrying a
 * validator (ETag / Last-Modified) are spilled: they are exactly the ones a cheap 304 can refresh.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_EDGE_CACHE_SD_H
#define PROTOCORE_EDGE_CACHE_SD_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_EDGE_CACHE

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief EdgeEntry, as the caller already knows it. */
struct EdgeEntry;

/** @brief What serialize takes: e, out, cap. */
typedef struct
{
    const struct EdgeEntry *e;
    embed_u8 *out;
    embed_word cap;
} EdgeCacheSdSerializeArgs;

/** @brief What deserialize takes: entry_buf, buf, len, e. */
typedef struct
{
    embed_u8 *entry_buf; ///< scratch the entry is decoded into
    const embed_u8 *buf;
    embed_word len;
    struct EdgeEntry *e;
} EdgeCacheSdDeserializeArgs;

/** @brief What put takes: db, e, scratch, scratch_cap. */
typedef struct
{
    struct protocore_dbm *db;
    const struct EdgeEntry *e;
    embed_u8 *scratch;
    embed_word scratch_cap;
} EdgeCacheSdPutArgs;

/** @brief What get takes: entry_buf, db, digest, e, scratch, scratch_cap. */
typedef struct
{
    embed_u8 *entry_buf; ///< scratch the entry is decoded into
    struct protocore_dbm *db;
    const embed_u8 *digest; ///< 32 bytes.
    struct EdgeEntry *e;
    embed_u8 *scratch;
    embed_word scratch_cap;
} EdgeCacheSdGetArgs;

/** @brief What del takes: db, digest. */
typedef struct
{
    struct protocore_dbm *db;
    const embed_u8 *digest; ///< 32 bytes.
} EdgeCacheSdDelArgs;

/** @brief What purge_prefix takes: db, path_prefix, scratch, ... */
typedef struct
{
    struct protocore_dbm *db;
    const char *path_prefix;
    embed_u8 *scratch;
    embed_word scratch_cap;
} EdgeCacheSdPurgePrefixArgs;

/** @brief What purge_all takes: db. */
typedef struct
{
    struct protocore_dbm *db;
} EdgeCacheSdPurgeAllArgs;

/**
 * @brief CDN edge-cache tier - L2 SD persistence (PROTOCORE_ENABLE_EDGE_CACHE && PROTOCORE_ENABLE_DBM). The persistent
 * ...
 *
 * A caller sets the members a call takes, invokes it through ::EdgeCacheSd with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   EdgeCacheSd.serialize_args.e = ...;
 *   EdgeCacheSd.serialize_args.out = ...;
 *   EdgeCacheSd.serialize_args.cap = ...;
 *   EdgeCacheSd.serialize(work);
 *   // Result: EdgeCacheSd.n
 * @endcode
 *
 * @var EdgeCacheSdVars::serialize_args
 *                                       what serialize takes: e, out, cap
 * @var EdgeCacheSdVars::deserialize_args
 *                                         what deserialize takes: entry_buf, buf, len, e
 * @var EdgeCacheSdVars::put_args
 *                                 what put takes: db, e, scratch, scratch_cap
 * @var EdgeCacheSdVars::get_args
 *                                 what get takes: entry_buf, db, digest, e, scratch, scratch_cap
 * @var EdgeCacheSdVars::del_args
 *                                 what del takes: db, digest
 * @var EdgeCacheSdVars::purge_prefix_args
 *                                          what purge_prefix takes: db, path_prefix, scratch,
 * @var EdgeCacheSdVars::purge_all_args
 *                                       what purge_all takes: db
 * @var EdgeCacheSdVars::ok
 *                           false on a short/corrupt/oversized buffer or a version mismatch ...
 * @var EdgeCacheSdVars::n
 *                          the byte length written, or 0 if it would not fit cap. ...
 * @var EdgeCacheSdVars::count
 *                              what a call reports
 * @var EdgeCacheSdNs::serialize
 *                                serialize e's response metadata + body into out (little-endian, ...
 * @var EdgeCacheSdNs::deserialize
 *                                  rehydrate an entry from buf (as produced by ::edge_sd_serialize) ...
 * @var EdgeCacheSdNs::put
 *                          write e back to the L2 store (keyed by its digest), using scratch ...
 * @var EdgeCacheSdNs::get
 *                          promote the entry stored under digest from L2 into e (via scratch)
 * @var EdgeCacheSdNs::del
 *                          drop the L2 entry stored under digest. true if one existed
 * @var EdgeCacheSdNs::purge_prefix
 *                                   drop every L2 entry whose stored request path begins with prefix ...
 * @var EdgeCacheSdNs::purge_all
 *                                drop every L2 entry. the number purged
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    EdgeCacheSdSerializeArgs serialize_args;
    EdgeCacheSdDeserializeArgs deserialize_args;
    EdgeCacheSdPutArgs put_args;
    EdgeCacheSdGetArgs get_args;
    EdgeCacheSdDelArgs del_args;
    EdgeCacheSdPurgePrefixArgs purge_prefix_args;
    EdgeCacheSdPurgeAllArgs purge_all_args;
    embed_bool ok;
    embed_word n;
    embed_u32 count;
    // The store operations are the only part that needs a key/value database behind it. Thus they
    // are the only part the flag gates. The codec above is pure and is always here.
#if PROTOCORE_ENABLE_DBM
#endif
} EdgeCacheSdVars;

/** @brief The operands and the outcome. */
extern EdgeCacheSdVars EdgeCacheSdV;

/** @brief The entries. */
typedef struct
{
    void (*const serialize)(const embed_u8 *work);
    void (*const deserialize)(const embed_u8 *work);
    void (*const put)(const embed_u8 *work);
    void (*const get)(const embed_u8 *work);
    void (*const del)(const embed_u8 *work);
    void (*const purge_prefix)(const embed_u8 *work);
    void (*const purge_all)(const embed_u8 *work);
} EdgeCacheSdNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in EdgeCacheSdV, or a region of the borrow at a fixed offset.
void protocore_edge_cache_sd_serialize(const embed_u8 *work);
void protocore_edge_cache_sd_deserialize(const embed_u8 *work);
#if PROTOCORE_ENABLE_DBM
void protocore_edge_cache_sd_put(const embed_u8 *work);
void protocore_edge_cache_sd_get(const embed_u8 *work);
void protocore_edge_cache_sd_del(const embed_u8 *work);
void protocore_edge_cache_sd_purge_prefix(const embed_u8 *work);
void protocore_edge_cache_sd_purge_all(const embed_u8 *work);
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `EdgeCacheSd.serialize(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const EdgeCacheSdNs EdgeCacheSd __attribute__((unused)) = {
    .serialize = protocore_edge_cache_sd_serialize,
    .deserialize = protocore_edge_cache_sd_deserialize,
#if PROTOCORE_ENABLE_DBM
    .put = protocore_edge_cache_sd_put,
    .get = protocore_edge_cache_sd_get,
    .del = protocore_edge_cache_sd_del,
    .purge_prefix = protocore_edge_cache_sd_purge_prefix,
    .purge_all = protocore_edge_cache_sd_purge_all,
#else
    .put = EMBED_NULL,
    .get = EMBED_NULL,
    .del = EMBED_NULL,
    .purge_prefix = EMBED_NULL,
    .purge_all = EMBED_NULL,
#endif
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EDGE_CACHE

#endif // PROTOCORE_EDGE_CACHE_SD_H
