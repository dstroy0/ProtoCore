// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_EDGE_CACHE_PROXY_H
#define PROTOCORE_EDGE_CACHE_PROXY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file edge_cache_proxy.h
 * @brief CDN edge-cache tier - server glue (PROTOCORE_ENABLE_EDGE_CACHE).
 *
 * Wires the pure engine (edge_cache) + async fetch (edge_fetch) into a PC: registers the
 * cache as a middleware and installs the async-fetch poll hook, maps request path prefixes to upstream
 * origins (fetched over protocore_client), and serves hits with the constant-memory send-pump. A miss or a
 * stale-entry revalidation suspends the client request and drives the origin fetch from the slot's poll,
 * so the worker never stalls. Every failure path fails open. Purge + stats round it out.
 *
 * @c work is PROTOCORE_EDGE_PROXY_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// Named at file scope first: a struct whose first mention is a parameter list is scoped to that one
// prototype. Thus the table's members and the functions below would each name a different type.
struct protocore_dbm;
struct EdgeCacheStats;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*enable)(embed_u8 *);
    embed_bool (*map)(embed_u8 *, const char *, const char *);
    void (*bind_sd)(embed_u8 *, struct protocore_dbm *);
    embed_bool (*add_peer)(embed_u8 *, const char *, embed_u16);
    void (*mesh_serve)(embed_u8 *);
    void (*reset)(embed_u8 *);
    embed_bool (*purge)(embed_u8 *, const char *);
    embed_u32 (*purge_prefix)(embed_u8 *, const char *);
    void (*stats)(embed_u8 *, struct EdgeCacheStats *);
} EdgeProxyNs;
PROTOCORE_NS_LAYOUT(EdgeProxyNs, enable, map, bind_sd, add_peer, mesh_serve, reset, purge, purge_prefix, stats);

/**
 * @brief Enable the edge cache on server: register the cache middleware + .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_edge_proxy_enable(embed_u8 *work);
/**
 * @brief Map a request path prefix to an upstream origin (e.g. "/cdn/" -> .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param path_prefix Path prefix
 * @param origin_base_url Origin base url
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_edge_proxy_map(embed_u8 *work, const char *path_prefix, const char *origin_base_url);
/**
 * @brief Bind an L2 persistent tier: an opened dbm handle (on a mounted WAL .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param dbm Dbm
 */
void protocore_edge_proxy_bind_sd(embed_u8 *work, struct protocore_dbm *dbm);
/**
 * @brief Add a sibling peer to query on a full local miss before hitting the .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param host Host
 * @param port Port
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_edge_proxy_add_peer(embed_u8 *work, const char *host, embed_u16 port);
/**
 * @brief Serve sibling queries: register the PROTO_MESH handler so this node .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_edge_proxy_mesh_serve(embed_u8 *work);
/**
 * @brief Clear the L1 store, the L2 store (if bound), all route maps, and .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_edge_proxy_reset(embed_u8 *work);
/**
 * @brief Invalidate a single canonical key. true if an entry was purged.
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param canonical_key Canonical key
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_edge_proxy_purge(embed_u8 *work, const char *canonical_key);
/**
 * @brief Invalidate every entry whose request path begins with prefix. the .
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param path_prefix Path prefix
 * @return The embed_u32.
 */
embed_u32 protocore_edge_proxy_purge_prefix(embed_u8 *work, const char *path_prefix);
/**
 * @brief Snapshot the cache counters.
 * @param work PROTOCORE_EDGE_PROXY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 */
void protocore_edge_proxy_stats(embed_u8 *work, struct EdgeCacheStats *out);

/**
 * @brief The PROTOCORE_EDGE_PROXY_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_edge_cache_proxy_span(void);

/** @brief Module namespace. */
PROTOCORE_NS EdgeProxyNs EdgeProxy PROTOCORE_UNUSED = {.enable = protocore_edge_proxy_enable,
                                                       .map = protocore_edge_proxy_map,
                                                       .bind_sd = protocore_edge_proxy_bind_sd,
                                                       .add_peer = protocore_edge_proxy_add_peer,
                                                       .mesh_serve = protocore_edge_proxy_mesh_serve,
                                                       .reset = protocore_edge_proxy_reset,
                                                       .purge = protocore_edge_proxy_purge,
                                                       .purge_prefix = protocore_edge_proxy_purge_prefix,
                                                       .stats = protocore_edge_proxy_stats};

EMBED_END_DECLS

#endif // PROTOCORE_EDGE_CACHE_PROXY_H
