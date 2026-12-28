// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_cache_proxy.c
 * @brief CDN edge-cache tier - server glue. See edge_cache_proxy.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_EDGE_CACHE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "ports/board_profiles/dram2_pools.h" // protocore_dram2_start: the zero of the cellblock of the span
#include "server/core/worker/worker.h"        // The persistent end that holds the cached bytes.
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_proxy/edge_cache_proxy.h"
#include "services/storage/dbm/dbm.h"
#include "shared/http_date/http_date.h"
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder

#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/presentation/http/http.h"                    // Http.set_edge_poll
#include "network_drivers/presentation/http/http_parser/http_parser.h" // HttpReq, HttpParser.get_header, http_pool
#include "network_drivers/session/session.h"                           // http_resp_sink
#include "network_drivers/transport/tcp/client/client.h"               // TcpClient: the dialed connection
#include "network_drivers/transport/tcp/common/common.h"               // conn_pool: the serial
#include "network_drivers/transport/tcp/protocol/protocol.h"           // ConnPool: the accepted connection
#include "network_drivers/transport/tcp/tcp.h"                         // protocore_client_*
#include "protocore.h"                                                 // PC, Middleware, MwResult, ChunkSource
#include "server/clock/clock.h"                                        // protocore_millis
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"
#if PROTOCORE_ENABLE_DBM
#include "server/web/edge_cache/edge_cache_sd/edge_cache_sd.h" // L2 SD tier
#endif
#include "network_drivers/application/http_range/http_range.h" // http_parse_byte_range (Range/206 support)
#include "services/net/http_client/http_client.h"              // HttpClient.parse_target_uri
#include "shared/mime/mime.h"                                  // PROTOCORE_MIME_TEXT_PLAIN
#if PROTOCORE_ENABLE_EDGE_MESH
#include "network_drivers/session/session.h"           // Protocols: the registry, owned by the session layer
#include "server/core/proto_handler/proto_handler.h"   // ProtoHandler / Session.proto->add(PROTO_MESH server)
#include "server/web/edge_cache/edge_mesh/edge_mesh.h" // mesh sibling-cache codec + peer-query engine
#endif

typedef struct
{
    embed_bool used;
    char prefix[MAX_PATH_LEN];
    char origin_host[PROTOCORE_EDGE_ORIGIN_URL_MAX];
    embed_u16 origin_port;
} EdgeRouteMap;

#if PROTOCORE_ENABLE_EDGE_MESH
// A fetch runs the mesh phase (query siblings) first on a full miss, then falls to the origin.
EMBED_ENUM_BYTE(EdgeFetchPhase, EDGE_FETCH_PHASE_MESH, EDGE_FETCH_PHASE_ORIGIN, );
#endif

typedef struct
{
    embed_bool used;
    EdgeFetch f;
    embed_u8 client_slot;
    embed_u32 conn_serial;  // The serial of the client. A new client on the entry gets no answer of this fetch.
    EdgeEntry *reval_entry; // The stale entry in validation, or EMBED_NULL for a miss.
    const EdgeFetchTransport *transport; // plaintext or TLS transport, chosen per route at start_fetch
    char canon[PROTOCORE_EDGE_KEY_MAX];
    // The origin route, stable in EDGE_CACHE_PROXY_CTX(work)->maps. With it, the origin fetch can begin later.
    EdgeRouteMap *route;
    // The request path/query, captured at mw time. By poll time, another request uses `http_pool[slot]`.
    char path[MAX_PATH_LEN];
    char query[MAX_QUERY_LEN];
#if PROTOCORE_ENABLE_EDGE_MESH
    EdgeFetchPhase phase;
    EdgeMeshFetch mf;
    embed_u8 peer_idx;                          // the sibling of the current query
    embed_u8 mreq[PROTOCORE_EDGE_MESH_REQ_MAX]; // the mesh request, built once (reused across peers)
    embed_word mreq_len;
#endif
} EdgeFetchSlot;

typedef struct
{
    embed_bool active;
    embed_u8 fetch_idx;
} EdgePending;

// The ChunkSource ctx for a paged send. It must last longer than the response. Thus it is in the owned Ctx.
typedef struct
{
    embed_bool active;
    EdgeEntry *entry;
    embed_u32 off;
    embed_u32 end;
} EdgeServeCursor;

#if PROTOCORE_ENABLE_EDGE_MESH
// A configured sibling peer to query on a local miss.
typedef struct
{
    embed_bool used;
    char host[PROTOCORE_MESH_HOST_MAX];
    embed_u16 port;
} MeshPeer;

// One in-flight inbound peer-serve connection: accumulate the request, answer from the local cache, page out.
typedef struct
{
    embed_bool active;
    embed_u8 conn_slot;
    embed_u16 req_len; // request bytes accumulated
    embed_u8 reqbuf[PROTOCORE_EDGE_MESH_REQ_MAX];
    embed_bool responded; // the whole response is ready (out_len), and pages out
    embed_u16 out_off, out_len;
    embed_u8 outbuf[PROTOCORE_EDGE_MESH_RESP_MAX];
} MeshConn;
#endif

// The conditional fields of one validation, and the fixed text of one origin request with its NUL.
#define EDGE_CONDITION_MAX 192u
#define EDGE_REQUEST_TEXT 96u

// The single owned file-static: all of this subsystem's mutable state.
typedef struct
{
    embed_bool registered;
    EdgeCacheStore store;
    EdgeRouteMap maps[PROTOCORE_EDGE_MAP_MAX];
    EdgeFetchSlot fetches[PROTOCORE_EDGE_FETCH_SLOTS];
    EdgePending pending[MAX_CONNS];
    EdgeServeCursor serve[MAX_CONNS];
    EdgeFetchTransport transport;
    // One origin request, with room for the longest part of each kind
    char reqbuf[MAX_PATH_LEN + MAX_QUERY_LEN + PROTOCORE_EDGE_ORIGIN_URL_MAX + EDGE_CONDITION_MAX + EDGE_REQUEST_TEXT];
#if PROTOCORE_ENABLE_DBM
    struct protocore_dbm *l2;                     // the persistent L2 tier (nullptr = L1-only)
    embed_u8 sd_buf[PROTOCORE_EDGE_SD_VALUE_MAX]; // serialize/deserialize scratch for one L2 value
#endif
#if PROTOCORE_ENABLE_EDGE_MESH
    MeshPeer peers[PROTOCORE_MESH_MAX_PEERS]; // static sibling list queried on a full miss
    MeshConn mesh_conns[PROTOCORE_MESH_MAX_CONNS];
    char mesh_hdrs[PROTOCORE_MESH_HDRS_MAX]; // scratch: the header snapshot of a request (one serve at a time)
    embed_bool mesh_registered;              // true after the install of the PROTO_MESH server handler
#endif
} EdgeCacheProxyCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define EDGE_CACHE_PROXY_OFF_CTX 0u
// The store, the fetches and the scratch have the sizes of the PROTOCORE_EDGE_ settings. Thus the span takes the size
// of the context.
#ifndef PROTOCORE_EDGE_PROXY_BORROW
#define PROTOCORE_EDGE_PROXY_BORROW (EDGE_CACHE_PROXY_OFF_CTX + EMBED_SIZEOF(EdgeCacheProxyCtx))
#endif
EMBED_STATIC_ASSERT(EDGE_CACHE_PROXY_OFF_CTX + EMBED_SIZEOF(EdgeCacheProxyCtx) <= PROTOCORE_EDGE_PROXY_BORROW,
                    "PROTOCORE_EDGE_PROXY_BORROW of this build is short of the module context");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    EDGE_CACHE_PROXY_OFF_CTX % EMBED_ALIGNOF(EdgeCacheProxyCtx) == 0,
    "EDGE_CACHE_PROXY_OFF_CTX is not a multiple of alignof(EdgeCacheProxyCtx) - EDGE_CACHE_PROXY_CTX() would "
    "return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define EDGE_CACHE_PROXY_CTX(w)                                                                                        \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const EdgeCacheProxyCtx *)(const void *)((w) + EDGE_CACHE_PROXY_OFF_CTX),                   \
        default: (EdgeCacheProxyCtx *)(void *)((w) + EDGE_CACHE_PROXY_OFF_CTX))

#if PROTOCORE_ENABLE_DBM
// L1 write-back hook: spill an evicted victim to L2 (edge_sd_put skips no-validator / oversize entries).
static void edge_on_evict(void *ctx, const EdgeEntry *victim)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    (void)ctx;
    EdgeCacheSdV.put_args.db = EDGE_CACHE_PROXY_CTX(work)->l2;
    EdgeCacheSdV.put_args.e = victim;
    EdgeCacheSdV.put_args.scratch = EDGE_CACHE_PROXY_CTX(work)->sd_buf;
    EdgeCacheSdV.put_args.scratch_cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->sd_buf);
    EdgeCacheSd.put(protocore_edge_cache_proxy_span());
    if (EDGE_CACHE_PROXY_CTX(work)->l2 && EdgeCacheSdV.ok)
    {
        EDGE_CACHE_PROXY_CTX(work)->store.stats.l2_spills++;
    }
}
#endif

// --- protocore_client transport seam -------------------------------------------------------------------
static int t_open(void *c, const char *host, embed_u16 port, embed_u32 timeout)
{
    (void)c;
    DialV.dial.host = host;
    DialV.dial.port = port;
    DialV.dial.timeout_ms = timeout;
    Dial.open(protocore_tcp_client_span());
    if (DialV.state == PROTOCORE_DNS_BUSY)
    {
        return PROTOCORE_EDGE_FETCH_OPEN_BUSY; // the name of the origin resolves; the caller asks again
    }
    return (DialV.i32 >= 0) ? DialV.i32 : -1;
}
static embed_bool t_connected(void *c, int cid)
{
    (void)c;
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    return TcpClientV.ok;
}
static embed_bool t_send(void *c, int cid, const void *d, embed_word l)
{
    (void)c;
    TcpClientV.cid = cid;
    TcpClientV.io.data = d;
    TcpClientV.io.len = l;
    TcpClient.send(protocore_tcp_client_span());
    return TcpClientV.ok;
}
static embed_word t_read(void *c, int cid, embed_u8 *b, embed_word cap)
{
    (void)c;
    TcpClientV.cid = cid;
    TcpClientV.io.buf = b;
    TcpClientV.io.cap = cap;
    TcpClient.read(protocore_tcp_client_span());
    return TcpClientV.n;
}
static embed_bool t_closed(void *c, int cid)
{
    (void)c;
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    return TcpClientV.ok;
}
static void t_close(void *c, int cid)
{
    (void)c;
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
}

// Request-header lookup used to (re)serialize the Vary secondary key; ctx is the client HttpReq. A field can be absent
// because the table had no room for it. The key then has a text that no request has, and no stored entry matches.
static const char *req_lookup(void *ctx, const char *name)
{
    const HttpReq *const req = (const HttpReq *)ctx;
    const char *const value = HttpParser.get_header(protocore_http_parser_span(), req, name);
    return (value == EMBED_NULL && req->headers_lost != 0u) ? "\x01" : value;
}

static EdgeRouteMap *map_match(embed_u8 *work, const char *path)
{
    for (int i = 0; i < PROTOCORE_EDGE_MAP_MAX; i++)
    {
        if (!EDGE_CACHE_PROXY_CTX(work)->maps[i].used)
        {
            continue;
        }
        if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = path, .other = EDGE_CACHE_PROXY_CTX(work)->maps[i].prefix,
                       .cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->maps[i].prefix), .ci = EMBED_FALSE))
        {
            return &EDGE_CACHE_PROXY_CTX(work)->maps[i];
        }
    }
    return EMBED_NULL;
}

static int alloc_fetch(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_EDGE_FETCH_SLOTS; i++)
    {
        if (!EDGE_CACHE_PROXY_CTX(work)->fetches[i].used)
        {
            return i;
        }
    }
    return -1;
}

// True while a validation or a response in flight reads entry @p e.
static embed_bool entry_in_use(const EdgeEntry *e)
{
    // The signature belongs to the store. Thus the borrow comes from the accessor and not a parameter.
    const embed_u8 *const work = protocore_edge_cache_proxy_span();
    for (embed_u8 i = 0u; i < PROTOCORE_EDGE_FETCH_SLOTS; i++)
    {
        if (EDGE_CACHE_PROXY_CTX(work)->fetches[i].used && EDGE_CACHE_PROXY_CTX(work)->fetches[i].reval_entry == e)
        {
            return EMBED_TRUE;
        }
    }
    for (embed_u8 i = 0u; i < MAX_CONNS; i++)
    {
        if (EDGE_CACHE_PROXY_CTX(work)->serve[i].active && EDGE_CACHE_PROXY_CTX(work)->serve[i].entry == e &&
            protocore_resp_holds_slot(i))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The ChunkSource: page the cached body to the client. On completion (or exhaustion) release a
// transient passthrough entry (key ""). A dropped connection leaves the transient LRU-reclaimable.
static embed_word edge_chunk_source(embed_u8 *buf, embed_word cap, void *ctx)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    EdgeServeCursor *c = (EdgeServeCursor *)ctx;
    embed_word remaining = c->end - c->off;
    if (remaining == 0)
    {
        c->active = EMBED_FALSE;
        if (c->entry->key[0] == '\0') // transient passthrough entry -> free its store entry
        {
            EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
            EdgeCacheV.store_free_entry_args.e = c->entry;
            EdgeCache.store_free_entry(protocore_edge_cache_proxy_span());
        }
        c->entry = EMBED_NULL;
        return 0;
    }
    embed_word n = remaining < cap ? remaining : cap;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = c->entry->body + c->off, .bytes = n);
    c->off += n;
    return n;
}

// The answer to the client where the origin gives none that the proxy can pass on whole.
static void bad_gateway(embed_u8 slot)
{
    send_text(slot, 502, PROTOCORE_MIME_TEXT_PLAIN, "Bad Gateway");
}

// Serve a cache entry, with its validators + Age again, tagged with @p xcache. The answer to a client `Range` request
// (PROTOCORE_ENABLE_RANGE) is a 206 window, or 416 if unsatisfiable. For other requests, a full 200.
static void serve_hit(embed_u8 *work, embed_u8 slot, EdgeEntry *e, embed_u32 now, const char *xcache)
{
    EdgeServeCursor *c = &EDGE_CACHE_PROXY_CTX(work)->serve[slot];
    c->active = EMBED_TRUE;
    c->entry = e;
    c->off = 0;
    c->end = e->body_len;
    int status = 200;

#if PROTOCORE_ENABLE_RANGE
    const char *const range = HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot], "Range");
    if (range != EMBED_NULL)
    {
        embed_word rs = 0;
        embed_word re = 0;
        int http_range_n = HttpRange.http_parse_byte_range(work, range, e->body_len, &rs, &re);
        int rr = http_range_n;
        if (rr < 0) // syntactically valid but unsatisfiable -> 416, no body window served
        {
            char cr[48];
            embed_word sb_cr = 0;
            sb_cr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr,
                               .text = "bytes */");
            sb_cr = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr,
                               .val = (embed_u32)((unsigned)e->body_len));
            // The text has 38 octets at most. Thus it always fits.
            (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr);
            proto_add_response_header(slot, "Content-Range", cr);
            c->active = EMBED_FALSE;
            c->entry = EMBED_NULL;
            send_text(slot, 416, PROTOCORE_MIME_TEXT_PLAIN, "Range Not Satisfiable");
            return;
        }
        if (rr > 0) // satisfiable -> 206 with just the requested window [rs, re]
        {
            status = 206;
            c->off = (embed_u32)rs;
            c->end = (embed_u32)re + 1;
            char cr[48];
            embed_word sb_cr2 = 0;
            sb_cr2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2,
                                .text = "bytes ");
            sb_cr2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2,
                                .val = (embed_u32)((unsigned)rs));
            sb_cr2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2,
                                .text = "-");
            sb_cr2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2,
                                .val = (embed_u32)((unsigned)re));
            sb_cr2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2,
                                .text = "/");
            sb_cr2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2,
                                .val = (embed_u32)((unsigned)e->body_len));
            // The text has 38 octets at most. Thus it always fits.
            (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = cr, .cap = EMBED_SIZEOF(cr), .at = sb_cr2);
            proto_add_response_header(slot, "Content-Range", cr);
        }
    }
    proto_add_response_header(slot, "Accept-Ranges", "bytes"); // advertise range support
#endif

    // RFC 9111 sec 5.2: a proxy passes each cache directive on. The caches behind this one then obey the origin too.
    if (e->cache_control[0])
    {
        proto_add_response_header(slot, "Cache-Control", e->cache_control);
    }
    if (e->vary_names[0])
    {
        proto_add_response_header(slot, "Vary", e->vary_names);
    }
    proto_add_response_header(slot, "X-Cache", xcache);
    if (e->etag[0])
    {
        proto_add_response_header(slot, "ETag", e->etag);
    }
    if (e->last_modified[0])
    {
        proto_add_response_header(slot, "Last-Modified", e->last_modified);
    }
    if (e->content_encoding[0])
    {
        proto_add_response_header(slot, "Content-Encoding", e->content_encoding);
    }
    EdgeCacheV.current_age_args.initial_age = e->initial_age;
    EdgeCacheV.current_age_args.insert_ms = e->insert_ms;
    EdgeCacheV.current_age_args.now_ms = now;
    EdgeCache.current_age(work);
    char agebuf[12]; // current_age() holds the count to 2^31 - 1
    embed_word sb_agebuf = 0;
    sb_agebuf = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = agebuf, .cap = EMBED_SIZEOF(agebuf),
                           .at = sb_agebuf, .sval = (embed_i64)EdgeCacheV.secs);
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = agebuf, .cap = EMBED_SIZEOF(agebuf), .at = sb_agebuf);
    proto_add_response_header(slot, "Age", agebuf);
    const char *ct = e->content_type[0] ? e->content_type : "application/octet-stream";
    send_chunked(slot, status, ct, edge_chunk_source, c);
}

// Read the list field @p name of the answer of the origin into @p out. False when the field does not fit. An answer
// with no such field gives an empty text.
static embed_bool field_read(const embed_u8 *work, const EdgeFetch *f, const char *name, char *out, embed_word cap)
{
    EdgeCacheV.header_list_args.hdrs = (const char *)f->buf;
    EdgeCacheV.header_list_args.len = f->head_len;
    EdgeCacheV.header_list_args.name = name;
    EdgeCacheV.header_list_args.out = out;
    EdgeCacheV.header_list_args.out_cap = cap;
    EdgeCache.header_list(work);
    return (embed_bool)!EdgeCacheV.too_long;
}

// The line that takes the place of a Cache-Control that does not fit. The buffer of the extra headers has its room.
#define EDGE_NO_STORE_LINE "Cache-Control: no-store\r\n"
EMBED_STATIC_ASSERT(EXTRA_HDR_BUF_SIZE > EMBED_SIZEOF(EDGE_NO_STORE_LINE),
                    "EXTRA_HDR_BUF_SIZE is short of one Cache-Control line");

// Pass the field @p name of the origin on to the client, and take its octets from @p room. False when the origin sent a
// field that does not fit the extra headers of the answer.
static embed_bool field_pass(embed_u8 *work, embed_u8 slot, const EdgeFetch *f, const char *name, embed_word *room)
{
    char *const value = EDGE_CACHE_PROXY_CTX(work)->reqbuf; // no fetch reads it after its start
    const embed_word cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->reqbuf);
    if (!field_read(work, f, name, value, cap))
    {
        return EMBED_FALSE;
    }
    if (value[0] == '\0')
    {
        return EMBED_TRUE;
    }
    const embed_word line = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = cap) +
                            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = cap) + EMBED_SIZEOF(": \r\n") -
                            1u;
    if (line > *room)
    {
        return EMBED_FALSE;
    }
    *room -= line;
    proto_add_response_header(slot, name, value);
    return EMBED_TRUE;
}

// Serve a non-cacheable / non-200 origin response through a transient store entry with no index. Thus the serve source
// lasts longer than the fetch (which the caller frees), and the cache never serves no-store content again.
static void serve_passthrough(embed_u8 *work, embed_u8 slot, const EdgeFetch *f)
{
    if (f->status == 204)
    {
        send_empty(slot, 204);
        return;
    }
    // A 304 answers a condition, and this request had none. A body past the entry would lose its end.
    if (f->status == 304 || f->body_len > PROTOCORE_EDGE_BODY_MAX)
    {
        bad_gateway(slot);
        return;
    }
    EdgeCacheV.store_alloc_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_alloc_args.canon = "";
    EdgeCacheV.store_alloc_args.vary_key = "";
    EdgeCache.store_alloc(work);
    EdgeEntry *e = EdgeCacheV.entry; // key "" -> never matched by a lookup
    if (!e)
    {
        bad_gateway(slot);
        return;
    }
    EDGE_CACHE_PROXY_CTX(work)->store.stats.stores--; // a transient is not a cache store
    // Without its target, a redirect goes nowhere. Without its coding, the client cannot read a body.
    embed_word room = EXTRA_HDR_BUF_SIZE - EMBED_SIZEOF(EDGE_NO_STORE_LINE);
    if (!field_pass(work, slot, f, "Location", &room) || !field_pass(work, slot, f, "Content-Encoding", &room))
    {
        EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
        EdgeCacheV.store_free_entry_args.e = e;
        EdgeCache.store_free_entry(work);
        bad_gateway(slot);
        return;
    }
    // RFC 9111 sec 5.2: a proxy passes each cache directive on. A client that does not get one must not store the
    // answer.
    const embed_bool vary_whole = field_pass(work, slot, f, "Vary", &room);
    const embed_bool control_whole = field_pass(work, slot, f, "Cache-Control", &room);
    if (!vary_whole || !control_whole)
    {
        proto_add_response_header(slot, "Cache-Control", "no-store");
    }
    if (!field_read(work, f, "Content-Type", e->content_type, EMBED_SIZEOF(e->content_type)) ||
        e->content_type[0] == '\0')
    {
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->content_type, .src = "application/octet-stream",
                   .cap = EMBED_SIZEOF(e->content_type));
    }
    e->status = f->status;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->body, .src = f->buf + f->body_off, .bytes = f->body_len);
    e->body_len = (embed_u16)f->body_len; // Explicit cast: the test above holds the length to the body of an entry

    EdgeServeCursor *c = &EDGE_CACHE_PROXY_CTX(work)->serve[slot];
    c->active = EMBED_TRUE;
    c->entry = e;
    c->off = 0;
    c->end = e->body_len;
    proto_add_response_header(slot, "X-Cache", "MISS");
    send_chunked(slot, e->status, e->content_type, edge_chunk_source, c);
}

// Store a cacheable 200 response into a fresh entry and serve it.
static void store_response(embed_u8 *work, embed_u8 slot, const EdgeFetchSlot *fs, HttpReq *req,
                           const protocore_cache_control *cc, const char *vary_hdr, embed_u32 now)
{
    const EdgeFetch *f = &fs->f;
    const char *head = (const char *)f->buf;
    embed_word head_len = f->head_len;

    char vary_vals[PROTOCORE_EDGE_VARY_MAX];
    EdgeCacheV.vary_serialize_args.vary_header = vary_hdr[0] ? vary_hdr : EMBED_NULL;
    EdgeCacheV.vary_serialize_args.lookup = req_lookup;
    EdgeCacheV.vary_serialize_args.ctx = req;
    EdgeCacheV.vary_serialize_args.out = vary_vals;
    EdgeCacheV.vary_serialize_args.out_cap = EMBED_SIZEOF(vary_vals);
    EdgeCache.vary_serialize(work);
    if (!EdgeCacheV.ok)
    {
        serve_passthrough(work, slot, f); // no key holds the request fields that the answer varies on
        return;
    }

    // The new answer replaces the stored one of the same key. A lookup of two entries finds the old one first.
    EdgeCacheV.store_lookup_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_lookup_args.canon = fs->canon;
    EdgeCacheV.store_lookup_args.vary_key = vary_vals;
    EdgeCacheV.store_lookup_args.now_ms = now;
    EdgeCache.store_lookup(work);
    EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_free_entry_args.e = EdgeCacheV.entry;
    EdgeCache.store_free_entry(work);

    EdgeCacheV.store_alloc_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_alloc_args.canon = fs->canon;
    EdgeCacheV.store_alloc_args.vary_key = vary_vals;
    EdgeCache.store_alloc(work);
    EdgeEntry *e = EdgeCacheV.entry;
    if (!e)
    {
        serve_passthrough(work, slot, f);
        return;
    }
    e->status = 200;
    // An entry that cannot replay a field whole must not answer. The client then gets the answer of the origin only.
    if (!field_read(work, f, "Content-Type", e->content_type, EMBED_SIZEOF(e->content_type)) ||
        !field_read(work, f, "Content-Encoding", e->content_encoding, EMBED_SIZEOF(e->content_encoding)) ||
        !field_read(work, f, "Cache-Control", e->cache_control, EMBED_SIZEOF(e->cache_control)))
    {
        EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
        EdgeCacheV.store_free_entry_args.e = e;
        EdgeCache.store_free_entry(work);
        EDGE_CACHE_PROXY_CTX(work)->store.stats.stores--;
        serve_passthrough(work, slot, f);
        return;
    }
    EdgeCacheV.header_value_args.hdrs = head;
    EdgeCacheV.header_value_args.len = head_len;
    EdgeCacheV.header_value_args.name = "ETag";
    EdgeCacheV.header_value_args.out = e->etag;
    EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(e->etag);
    EdgeCache.header_value(work);
    EdgeCacheV.header_value_args.hdrs = head;
    EdgeCacheV.header_value_args.len = head_len;
    EdgeCacheV.header_value_args.name = "Last-Modified";
    EdgeCacheV.header_value_args.out = e->last_modified;
    EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(e->last_modified);
    EdgeCache.header_value(work);
    // The two buffers have one size, and is_storeable() holds the body to the body of an entry.
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->vary_names, .src = vary_hdr, .cap = EMBED_SIZEOF(e->vary_names));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->body, .src = f->buf + f->body_off, .bytes = f->body_len);
    e->body_len = (embed_u16)f->body_len; // Explicit cast: the entry holds the length, thus it fits 16 bits
    EDGE_CACHE_PROXY_CTX(work)->store.stats.bytes_stored += f->body_len;

    embed_i64 date = -1;
    embed_i64 last_mod = -1;
    embed_i32 age = 0;
    char v[64];
    EdgeCacheV.header_value_args.hdrs = head;
    EdgeCacheV.header_value_args.len = head_len;
    EdgeCacheV.header_value_args.name = "Date";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(v);
    EdgeCache.header_value(work);
    if (EdgeCacheV.ok)
    {
        HttpDateV.parse_args.text = v;
        HttpDateV.parse_args.text_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = EMBED_SIZEOF(v));
        HttpDate.parse(work);
        date = HttpDateV.epoch;
    }
    EdgeCacheV.response_expires_args.hdrs = head;
    EdgeCacheV.response_expires_args.len = head_len;
    EdgeCache.response_expires(work);
    const embed_i64 expires = EdgeCacheV.epoch;
    if (e->last_modified[0])
    {
        HttpDateV.parse_args.text = e->last_modified;
        HttpDateV.parse_args.text_len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = e->last_modified, .cap = EMBED_SIZEOF(e->last_modified));
        HttpDate.parse(work);
        last_mod = HttpDateV.epoch;
    }
    EdgeCacheV.header_value_args.hdrs = head;
    EdgeCacheV.header_value_args.len = head_len;
    EdgeCacheV.header_value_args.name = "Age";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(v);
    EdgeCache.header_value(work);
    if (EdgeCacheV.ok)
    {
        EdgeCacheV.age_seconds_args.s = v;
        EdgeCacheV.age_seconds_args.cap = EMBED_SIZEOF(v);
        EdgeCache.age_seconds(work);
        // Explicit cast keeps the value, which age_seconds clamps at 2147483647, in the embed_i32 of the age
        age = (embed_i32)EdgeCacheV.secs;
    }
    EdgeCacheV.entry_set_freshness_args.e = e;
    EdgeCacheV.entry_set_freshness_args.cc = cc;
    EdgeCacheV.entry_set_freshness_args.shared = /*shared=*/EMBED_TRUE;
    EdgeCacheV.entry_set_freshness_args.date_epoch = date;
    EdgeCacheV.entry_set_freshness_args.expires_epoch = expires;
    EdgeCacheV.entry_set_freshness_args.last_modified_epoch = last_mod;
    EdgeCacheV.entry_set_freshness_args.age_hdr = age;
    EdgeCacheV.entry_set_freshness_args.response_time_epoch = /*response_time=*/-1;
    EdgeCacheV.entry_set_freshness_args.now_ms = now;
    EdgeCache.entry_set_freshness(work);
    serve_hit(work, slot, e, now, "MISS");
}

// A completed origin fetch: revalidation 304 / store 200 / pass through anything else.
static void on_fetch_done(embed_u8 *work, embed_u8 slot, EdgeFetchSlot *fs, embed_u32 now)
{
    const EdgeFetch *f = &fs->f;
    const char *head = (const char *)f->buf;
    embed_word head_len = f->head_len;
    HttpReq *req = &http_pool[slot];

    if (f->status == 304 && fs->reval_entry)
    {
        EdgeCacheV.apply_304_args.e = fs->reval_entry;
        EdgeCacheV.apply_304_args.new_hdrs = head;
        EdgeCacheV.apply_304_args.hdr_len = head_len;
        EdgeCacheV.apply_304_args.response_time_epoch = -1;
        EdgeCacheV.apply_304_args.now_ms = now;
        EdgeCache.apply_304(work);
        EDGE_CACHE_PROXY_CTX(work)->store.stats.revalidations_304++;
        serve_hit(work, slot, fs->reval_entry, now, "REVALIDATED");
        return;
    }
    if (f->status == 200)
    {
        protocore_cache_control cc;
        EdgeCacheV.response_control_args.hdrs = head;
        EdgeCacheV.response_control_args.len = head_len;
        EdgeCacheV.response_control_args.cc = &cc;
        EdgeCache.response_control(work);
        char vary_hdr[PROTOCORE_EDGE_VARY_MAX];
        EdgeCacheV.header_list_args.hdrs = head;
        EdgeCacheV.header_list_args.len = head_len;
        EdgeCacheV.header_list_args.name = "Vary";
        EdgeCacheV.header_list_args.out = vary_hdr;
        EdgeCacheV.header_list_args.out_cap = EMBED_SIZEOF(vary_hdr);
        EdgeCache.header_list(work);
        const embed_bool vary_known = !EdgeCacheV.too_long;
        EdgeCacheV.is_storeable_args.status = 200;
        EdgeCacheV.is_storeable_args.method = "GET";
        EdgeCacheV.is_storeable_args.cc = &cc;
        EdgeCacheV.is_storeable_args.vary_header = vary_hdr[0] ? vary_hdr : EMBED_NULL;
        EdgeCacheV.is_storeable_args.body_len = f->body_len;
        EdgeCache.is_storeable(work);
        // RFC 9111 sec 4.1: the key of an entry has each field that Vary names. A request that lost a field has no such
        // key, and its answer goes to the client alone.
        const embed_bool key_whole = (embed_bool)(vary_hdr[0] == '\0' || req->headers_lost == 0u);
        if (EdgeCacheV.ok && vary_known && key_whole)
        {
            if (fs->reval_entry) // 200 on a revalidation replaces the stale entry
            {
                EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
                EdgeCacheV.store_free_entry_args.e = fs->reval_entry;
                EdgeCache.store_free_entry(work);
                EDGE_CACHE_PROXY_CTX(work)->store.stats.replaces_200++;
            }
            store_response(work, slot, fs, req, &cc, vary_hdr, now);
            return;
        }
        serve_passthrough(work, slot, f); // 200 but not storeable
        return;
    }
    serve_passthrough(work, slot, f); // non-200 status
}

// Forward decls for the seam functions installed by protocore_edge_cache_enable().
static MwResult edge_cache_mw(embed_u8 slot, HttpReq *req);
static embed_bool edge_cache_poll(embed_u8 slot);

// Build and begin the origin fetch for @p fs from its captured route/path/query. Thus it can begin immediately at mw
// time, or later, after the mesh phase tried all its peers. Picks the plaintext or TLS transport. A revalidation adds
// the conditional headers. @return false if no fetch could start (fail open).
static embed_bool begin_origin_fetch(embed_u8 *work, EdgeFetchSlot *fs, embed_u32 now)
{
    const EdgeRouteMap *m = fs->route;
    const EdgeFetchTransport *tport = &EDGE_CACHE_PROXY_CTX(work)->transport;
    char cond[EDGE_CONDITION_MAX];
    cond[0] = '\0';
    if (fs->reval_entry)
    {
        EdgeCacheV.build_conditional_args.e = fs->reval_entry;
        EdgeCacheV.build_conditional_args.out = cond;
        EdgeCacheV.build_conditional_args.cap = EMBED_SIZEOF(cond);
        EdgeCache.build_conditional(work);
    }
    char *const sb_reqbuf_out = EDGE_CACHE_PROXY_CTX(work)->reqbuf;
    const embed_word sb_reqbuf_cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->reqbuf);
    embed_word sb_reqbuf = 0;
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = "GET ");
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = fs->path);
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = fs->query[0] ? "?" : "");
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = fs->query);
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = " HTTP/1.1\r\nHost: ");
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = m->origin_host);
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = "\r\nUser-Agent: PC-EdgeCache\r\nConnection: close\r\n");
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = cond);
    sb_reqbuf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap,
                           .at = sb_reqbuf, .text = "\r\n");
    // The buffer has the room of each part. Thus the text always fits.
    const embed_word request_len =
        EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_reqbuf_out, .cap = sb_reqbuf_cap, .at = sb_reqbuf);
    EdgeFetcher.begin(work, &fs->f, tport, m->origin_host, m->origin_port, sb_reqbuf_out, request_len, now);
    if (fs->f.st == EDGE_FETCH_STATUS_FAILED)
    {
        EdgeFetcher.end(work, &fs->f, tport);
        return EMBED_FALSE;
    }
    fs->transport = tport;
    return EMBED_TRUE;
}

#if PROTOCORE_ENABLE_EDGE_MESH
static int mesh_peer_count(embed_u8 *work)
{
    int n = 0;
    for (int i = 0; i < PROTOCORE_MESH_MAX_PEERS; i++)
    {
        if (EDGE_CACHE_PROXY_CTX(work)->peers[i].used)
        {
            n++;
        }
    }
    return n;
}

// The @p n-th used peer in table order, or nullptr.
static MeshPeer *mesh_peer_nth(embed_u8 *work, int n)
{
    for (int i = 0; i < PROTOCORE_MESH_MAX_PEERS; i++)
    {
        if (EDGE_CACHE_PROXY_CTX(work)->peers[i].used && n-- == 0)
        {
            return &EDGE_CACHE_PROXY_CTX(work)->peers[i];
        }
    }
    return EMBED_NULL;
}

// Snapshot the request headers as `name RS value US ...`. Thus a peer can run the Vary matcher again. The code drops
// the headers past the cap. At worst, that gives a safe mesh miss, and never wrong content.
static void mesh_snapshot_headers(const HttpReq *req, char *out, embed_word cap)
{
    embed_word pos = 0;
    out[0] = '\0';
    for (embed_u8 i = 0; i < req->header_count; i++)
    {
        const char *k = req->headers[i].key;
        const char *v = req->headers[i].val;
        embed_word kl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = k, .cap = MAX_KEY_LEN);
        embed_word vl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = MAX_VAL_LEN);
        if (pos + kl + 1 + vl + 1 >= cap)
        {
            break;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = k, .bytes = kl);
        pos += kl;
        out[pos++] = '\x1e';
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = v, .bytes = vl);
        pos += vl;
        out[pos++] = '\x1f';
    }
    out[pos] = '\0';
}

// The peer query uses the origin response buffer of the connection again, because the mesh and origin phases never run
// together.
#if PROTOCORE_EDGE_FETCH_BUF < PROTOCORE_EDGE_MESH_RESP_MAX
#error "PROTOCORE_EDGE_FETCH_BUF must hold a mesh response (>= PROTOCORE_EDGE_MESH_RESP_MAX). It defaults to that "\
       "floor, so this only fires if you pinned it lower; raise PROTOCORE_EDGE_FETCH_BUF or lower PROTOCORE_EDGE_BODY_MAX."
#endif

// Begin the mesh query against the peer at fs->peer_idx. @return false if there is no such peer.
static embed_bool mesh_begin_peer(embed_u8 *work, EdgeFetchSlot *fs, embed_u32 now)
{
    MeshPeer *p = mesh_peer_nth(work, fs->peer_idx);
    if (!p)
    {
        return EMBED_FALSE;
    }
    EdgeMeshV.fetch_begin_args.m = &fs->mf;
    EdgeMeshV.fetch_begin_args.t = &EDGE_CACHE_PROXY_CTX(work)->transport;
    EdgeMeshV.fetch_begin_args.host = p->host;
    EdgeMeshV.fetch_begin_args.port = p->port;
    EdgeMeshV.fetch_begin_args.request = fs->mreq;
    EdgeMeshV.fetch_begin_args.req_len = fs->mreq_len;
    EdgeMeshV.fetch_begin_args.buf = fs->f.buf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(fs->f.buf);
    EdgeMeshV.fetch_begin_args.now_ms = now;
    EdgeMesh.fetch_begin(work);
    return EMBED_TRUE;
}

// A peer HIT: rehydrate the entry into a new L1 entry. Verify that it matches the request, and serve it as fresh (age
// propagated). @return true after the serve. Returns false if it is corrupt / wrong / already stale, and frees the
// entry.
static embed_bool mesh_store_and_serve(embed_u8 *work, embed_u8 slot, EdgeFetchSlot *fs, embed_u32 now)
{
    EdgeCacheV.store_alloc_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_alloc_args.canon = fs->canon;
    EdgeCacheV.store_alloc_args.vary_key = "";
    EdgeCache.store_alloc(work);
    EdgeEntry *e = EdgeCacheV.entry;
    if (!e)
    {
        return EMBED_FALSE;
    }
    EdgeMeshV.deserialize_entry_args.entry_buf = EDGE_CACHE_PROXY_CTX(work)->store.digest_work;
    EdgeMeshV.deserialize_entry_args.buf = fs->mf.buf + fs->mf.entry_off;
    EdgeMeshV.deserialize_entry_args.len = fs->mf.entry_len;
    EdgeMeshV.deserialize_entry_args.e = e;
    EdgeMeshV.deserialize_entry_args.now_ms = now;
    EdgeMesh.deserialize_entry(work);
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = now;
    EdgeCache.entry_fresh(work);
    if (!EdgeMeshV.ok ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = e->key, .other = fs->canon, .cap = EMBED_SIZEOF(fs->canon),
                    .ci = EMBED_FALSE) ||
        !EdgeCacheV.ok)
    {
        EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
        EdgeCacheV.store_free_entry_args.e = e;
        EdgeCache.store_free_entry(work);
        return EMBED_FALSE;
    }
    EDGE_CACHE_PROXY_CTX(work)->store.stats.bytes_stored += e->body_len;
    serve_hit(work, slot, e, now, "MESH");
    return EMBED_TRUE;
}

// The current peer query ended without a served hit: try the next sibling, else begin the origin fetch.
// @return true if the connection still owns work (the mesh continues, or the origin began); false = stop.
static embed_bool mesh_advance_or_origin(embed_u8 *work, EdgeFetchSlot *fs, embed_u32 now)
{
    fs->peer_idx++;
    if (mesh_begin_peer(work, fs, now))
    {
        return EMBED_TRUE; // query of the next sibling (still MESH phase)
    }
    EDGE_CACHE_PROXY_CTX(work)->store.stats.mesh_misses++;
    if (begin_origin_fetch(work, fs, now))
    {
        fs->phase = EDGE_FETCH_PHASE_ORIGIN;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}
#endif // PROTOCORE_ENABLE_EDGE_MESH

static embed_bool start_fetch(embed_u8 *work, embed_u8 slot, const HttpReq *req, EdgeRouteMap *m, const char *canon,
                              EdgeEntry *reval, embed_u32 now)
{
    int fi = alloc_fetch(work);
    if (fi < 0)
    {
        return EMBED_FALSE;
    }
    EdgeFetchSlot *fs = &EDGE_CACHE_PROXY_CTX(work)->fetches[fi];
    fs->client_slot = slot;
    fs->conn_serial = conn_pool[slot].serial;
    fs->reval_entry = reval;
    fs->route = m;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fs->canon, .src = canon,
               .bytes = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canon, .cap = EMBED_SIZEOF(fs->canon) - 1) + 1);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = fs->path, .src = req->path, .cap = EMBED_SIZEOF(fs->path));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = fs->query, .src = req->query, .cap = EMBED_SIZEOF(fs->query));

#if PROTOCORE_ENABLE_EDGE_MESH
    // On a full miss (not a revalidation) with >= 1 sibling, query the mesh before the origin.
    if (!reval && mesh_peer_count(work) > 0)
    {
        embed_u8 digest[32];
        EdgeCacheV.key_digest_args.digest_work = EDGE_CACHE_PROXY_CTX(work)->store.digest_work;
        EdgeCacheV.key_digest_args.canon = canon;
        EdgeCacheV.key_digest_args.len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canon, .cap = PROTOCORE_EDGE_KEY_MAX);
        EdgeCacheV.key_digest_args.digest = digest;
        EdgeCache.key_digest(work);
        mesh_snapshot_headers(req, EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs,
                              EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs));
        EdgeMeshV.build_request_args.digest = digest;
        EdgeMeshV.build_request_args.canon = canon;
        EdgeMeshV.build_request_args.req_hdrs = EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs;
        EdgeMeshV.build_request_args.out = fs->mreq;
        EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(fs->mreq);
        EdgeMesh.build_request(work);
        fs->mreq_len = EdgeMeshV.n;
        fs->peer_idx = 0;
        if (fs->mreq_len > 0 && mesh_begin_peer(work, fs, now))
        {
            fs->phase = EDGE_FETCH_PHASE_MESH;
            fs->used = EMBED_TRUE;
            EDGE_CACHE_PROXY_CTX(work)->pending[slot].active = EMBED_TRUE;
            EDGE_CACHE_PROXY_CTX(work)->pending[slot].fetch_idx = (embed_u8)fi;
            return EMBED_TRUE;
        }
    }
    fs->phase = EDGE_FETCH_PHASE_ORIGIN;
#endif
    if (!begin_origin_fetch(work, fs, now))
    {
        return EMBED_FALSE; // fs->used stays false -> the pool takes the entry back
    }
    fs->used = EMBED_TRUE;
    EDGE_CACHE_PROXY_CTX(work)->pending[slot].active = EMBED_TRUE;
    EDGE_CACHE_PROXY_CTX(work)->pending[slot].fetch_idx = (embed_u8)fi;
    return EMBED_TRUE;
}

#if PROTOCORE_ENABLE_DBM
// Promote an entry that survived a reboot from L2 into a new L1 entry. Force it stale, and thus the caller revalidates
// it. The monotonic insert time has no sense across a reboot. @return the promoted entry, or nullptr.
static EdgeEntry *try_promote_l2(embed_u8 *work, const char *canon, embed_u32 now)
{
    embed_u8 digest[32];
    EdgeCacheV.key_digest_args.digest_work = EDGE_CACHE_PROXY_CTX(work)->store.digest_work;
    EdgeCacheV.key_digest_args.canon = canon;
    EdgeCacheV.key_digest_args.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canon, .cap = PROTOCORE_EDGE_KEY_MAX);
    EdgeCacheV.key_digest_args.digest = digest;
    EdgeCache.key_digest(work);
    EdgeCacheV.store_alloc_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_alloc_args.canon = canon;
    EdgeCacheV.store_alloc_args.vary_key = "";
    EdgeCache.store_alloc(work);
    EdgeEntry *e = EdgeCacheV.entry; // may evict + write-back an L1 victim first
    if (!e)
    {
        return EMBED_NULL;
    }
    EdgeCacheSdV.get_args.entry_buf = EDGE_CACHE_PROXY_CTX(work)->store.digest_work;
    EdgeCacheSdV.get_args.db = EDGE_CACHE_PROXY_CTX(work)->l2;
    EdgeCacheSdV.get_args.digest = digest;
    EdgeCacheSdV.get_args.e = e;
    EdgeCacheSdV.get_args.scratch = EDGE_CACHE_PROXY_CTX(work)->sd_buf;
    EdgeCacheSdV.get_args.scratch_cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->sd_buf);
    EdgeCacheSd.get(work);
    if (!EdgeCacheSdV.ok || !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = e->key, .other = canon,
                                        .cap = EMBED_SIZEOF(e->key), .ci = EMBED_FALSE))
    {
        EdgeCacheV.store_free_entry_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
        EdgeCacheV.store_free_entry_args.e = e;
        EdgeCache.store_free_entry(work); // L2 miss or digest collision -> not promoted
        return EMBED_NULL;
    }
    // The L2 record holds no freshness and no directive. Thus the entry has no known lifetime, which is stale, and
    // it gives no stale answer. The origin validates it first.
    e->lifetime_s = -1;
    e->no_stale = EMBED_TRUE;
    e->initial_age = 0;
    e->date_epoch = e->expires_epoch = -1;
    e->age_hdr = 0;
    e->insert_ms = now;
    e->last_used_ms = now;
    EDGE_CACHE_PROXY_CTX(work)->store.stats.l2_promotes++;
    return e;
}
#endif

// The cache middleware: fresh hit -> serve; stale/miss -> start an async origin fetch (suspend); else
// fall through (fail open).
static MwResult edge_cache_mw(embed_u8 slot, HttpReq *req)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

#if PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3
    // An HTTP/2 or HTTP/3 request takes its whole answer while the server dispatches it. A fetch gives its answer
    // later, thus the cache leaves such a request to the routes.
    if (http_resp_sink[slot] != EMBED_NULL)
    {
        return MW_NEXT;
    }
#endif

    embed_bool is_get = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "GET",
                                   .cap = EMBED_SIZEOF("GET"), .ci = EMBED_FALSE);
    embed_bool is_head = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "HEAD",
                                    .cap = EMBED_SIZEOF("HEAD"), .ci = EMBED_FALSE);
    if (!is_get && !is_head)
    {
        return MW_NEXT; // only cache safe methods
    }
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Authorization");
    if (http_parser_text)
    {
        return MW_NEXT; // never cache authorized/private requests
    }
    EdgeRouteMap *m = map_match(work, req->path);
    if (!m)
    {
        return MW_NEXT; // not a mapped origin
    }

    const char *http_parser_text2 = HttpParser.get_header(protocore_http_parser_span(), req, "Host");
    const char *host = http_parser_text2;
    if (!host)
    {
        host = "";
    }
    char canon[PROTOCORE_EDGE_KEY_MAX];
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = host;
    EdgeCacheV.key_canon_args.path = req->path;
    EdgeCacheV.key_canon_args.query = req->query;
    EdgeCacheV.key_canon_args.include_query = /*include_query=*/EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = canon;
    EdgeCacheV.key_canon_args.out_cap = EMBED_SIZEOF(canon);
    EdgeCache.key_canon(protocore_edge_cache_proxy_span());
    if (EdgeCacheV.n == 0)
    {
        return MW_NEXT; // key too long -> uncacheable, fail open
    }

    embed_u32 now = Clock.ms;
    EdgeCacheV.store_find_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_find_args.canon = canon;
    EdgeCacheV.store_find_args.lookup = req_lookup;
    EdgeCacheV.store_find_args.ctx = req;
    EdgeCacheV.store_find_args.now_ms = now;
    EdgeCache.store_find(protocore_edge_cache_proxy_span());
    EdgeEntry *e = EdgeCacheV.entry;
    EdgeCacheV.entry_fresh_args.e = e;
    EdgeCacheV.entry_fresh_args.now_ms = now;
    EdgeCache.entry_fresh(protocore_edge_cache_proxy_span());
    if (e && EdgeCacheV.ok)
    {
        EDGE_CACHE_PROXY_CTX(work)->store.stats.hits++;
        serve_hit(work, slot, e, now, "HIT");
        return MW_HALT;
    }
#if PROTOCORE_ENABLE_DBM
    if (!e && EDGE_CACHE_PROXY_CTX(work)
                  ->l2) // L1 miss: try to promote an entry from L2 that survived a reboot (force-stale -> revalidate)
    {
        e = try_promote_l2(work, canon, now);
    }
#endif
    EDGE_CACHE_PROXY_CTX(work)->store.stats.misses++;
    EdgeCacheV.entry_has_validator_args.e = e;
    EdgeCache.entry_has_validator(protocore_edge_cache_proxy_span());
    EdgeEntry *reval = (e && EdgeCacheV.ok) ? e : EMBED_NULL;
    if (!start_fetch(work, slot, req, m, canon, reval, now))
    {
        return MW_NEXT; // no fetch entry / origin open failed -> fail open to normal dispatch
    }
    return MW_HALT; // client request suspended until the fetch completes
}

// End the fetch @p fs of connection @p slot with no answer.
static void fetch_drop(embed_u8 *work, embed_u8 slot, EdgeFetchSlot *fs)
{
#if PROTOCORE_ENABLE_EDGE_MESH
    if (fs->phase == EDGE_FETCH_PHASE_MESH)
    {
        EdgeMeshV.fetch_end_args.m = &fs->mf;
        EdgeMeshV.fetch_end_args.t = &EDGE_CACHE_PROXY_CTX(work)->transport;
        EdgeMesh.fetch_end(work);
    }
    else
#endif
    {
        EdgeFetcher.end(work, &fs->f, fs->transport);
    }
    fs->used = EMBED_FALSE;
    EDGE_CACHE_PROXY_CTX(work)->pending[slot].active = EMBED_FALSE;
}

// Per-connection poll hook: drive an in-flight sibling query, then the origin fetch, then serve. Returns true while it
// owns the connection.
static embed_bool edge_cache_poll(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    if (!EDGE_CACHE_PROXY_CTX(work)->pending[slot].active)
    {
        return EMBED_FALSE;
    }
    embed_u8 fi = EDGE_CACHE_PROXY_CTX(work)->pending[slot].fetch_idx;
    EdgeFetchSlot *fs = &EDGE_CACHE_PROXY_CTX(work)->fetches[fi];
    embed_u32 now = Clock.ms;

    // The client left. A new client can hold the entry of the pool already, and it gets no answer of this fetch.
    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok || conn_pool[slot].serial != fs->conn_serial)
    {
        const embed_bool own_request = (embed_bool)(conn_pool[slot].serial == fs->conn_serial);
        fetch_drop(work, slot, fs);
        if (own_request)
        {
            HttpConnV.slot = slot; // no route answers a request whose client is not there
            HttpConn.reset(protocore_http_conn_span());
        }
        return EMBED_FALSE;
    }

#if PROTOCORE_ENABLE_EDGE_MESH
    if (fs->phase == EDGE_FETCH_PHASE_MESH)
    {
        EdgeMeshV.fetch_pump_args.m = &fs->mf;
        EdgeMeshV.fetch_pump_args.t = &EDGE_CACHE_PROXY_CTX(work)->transport;
        EdgeMeshV.fetch_pump_args.now_ms = now;
        EdgeMesh.fetch_pump(protocore_edge_cache_proxy_span());
        EdgeMeshStatus ms = EdgeMeshV.status;
        if (ms == EDGE_MESH_STATUS_PENDING)
        {
            return EMBED_TRUE; // the query of this sibling continues
        }
        embed_bool served = (ms == EDGE_MESH_STATUS_HIT) && mesh_store_and_serve(work, slot, fs, now);
        EdgeMeshV.fetch_end_args.m = &fs->mf;
        EdgeMeshV.fetch_end_args.t = &EDGE_CACHE_PROXY_CTX(work)->transport;
        EdgeMesh.fetch_end(protocore_edge_cache_proxy_span());
        if (served)
        {
            EDGE_CACHE_PROXY_CTX(work)->store.stats.mesh_hits++;
            fs->used = EMBED_FALSE;
            EDGE_CACHE_PROXY_CTX(work)->pending[slot].active = EMBED_FALSE;
            return EMBED_TRUE;
        }
        if (mesh_advance_or_origin(work, fs, now)) // try the next sibling, else begin the origin fetch
        {
            return EMBED_TRUE;
        }
        bad_gateway(slot); // no sibling + origin start failed
        fs->used = EMBED_FALSE;
        EDGE_CACHE_PROXY_CTX(work)->pending[slot].active = EMBED_FALSE;
        return EMBED_TRUE;
    }
#endif

    const EdgeFetchTransport *tport = fs->transport; // the transport chosen for this fetch (plaintext or TLS)
    EdgeFetchStatus edge_fetcher_status = EdgeFetcher.pump(protocore_edge_cache_proxy_span(), &fs->f, tport, now);
    EdgeFetchStatus st = edge_fetcher_status;
    if (st == EDGE_FETCH_STATUS_PENDING)
    {
        return EMBED_TRUE; // the receive continues; owns the connection
    }

    if (st == EDGE_FETCH_STATUS_DONE)
    {
        on_fetch_done(work, slot, fs, now);
    }
    else if (st == EDGE_FETCH_STATUS_FAILED && fs->reval_entry && !fs->reval_entry->no_stale)
    {
        serve_hit(work, slot, fs->reval_entry, now, "STALE"); // stale-if-error: serve the last good copy
    }
    else // FAILED miss / OVERSIZE
    {
        bad_gateway(slot);
    }
    EdgeFetcher.end(protocore_edge_cache_proxy_span(), &fs->f, tport);
    fs->used = EMBED_FALSE;
    EDGE_CACHE_PROXY_CTX(work)->pending[slot].active = EMBED_FALSE;
    return EMBED_TRUE;
}

#if PROTOCORE_ENABLE_EDGE_MESH
// --- PROTO_MESH server side: answer the query of a sibling from the LOCAL cache only (one hop, never recurses to
//     this node's own origin or peers. Thus the fleet cannot loop) -------------------------------------------

// EdgeHdrLookup over a request-header snapshot blob (`name RS value US ...`); ctx is a MeshLookupCtx. The returned
// pointer is valid until the next call. edge_vary_serialize copies each value before the next lookup.
typedef struct
{
    const char *blob;
    char valbuf[MAX_VAL_LEN];
} MeshLookupCtx;
static const char *mesh_hdr_lookup(void *ctx, const char *name)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    MeshLookupCtx *lc = (MeshLookupCtx *)ctx;
    embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = MAX_KEY_LEN);
    const char *p = lc->blob;
    while (*p)
    {
        const char *rs =
            EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = p,
                       .cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs) - (embed_word)(p - lc->blob),
                       .other = "\x1e", .other_cap = EMBED_SIZEOF("\x1e"), .ci = EMBED_FALSE);
        if (!rs)
        {
            break;
        }
        const char *us =
            EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = rs + 1,
                       .cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs) - (embed_word)(rs + 1 - lc->blob),
                       .other = "\x1f", .other_cap = EMBED_SIZEOF("\x1f"), .ci = EMBED_FALSE);
        if (!us)
        {
            break;
        }
        // The name ends at the RS, and the RS is readable. Thus each side holds nl + 1 readable bytes.
        if ((embed_word)(rs - p) == nl && EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = p, .cap = nl + 1u,
                                                     .other = name, .other_cap = nl + 1u, .ci = EMBED_TRUE))
        {
            embed_word vl = (embed_word)(us - (rs + 1));
            if (vl >= EMBED_SIZEOF(lc->valbuf))
            {
                vl = EMBED_SIZEOF(lc->valbuf) - 1;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = lc->valbuf, .src = rs + 1, .bytes = vl);
            lc->valbuf[vl] = '\0';
            return lc->valbuf;
        }
        p = us + 1;
    }
    return EMBED_NULL;
}

static MeshConn *mesh_conn_by_slot(embed_u8 *work, embed_u8 slot)
{
    for (int i = 0; i < PROTOCORE_MESH_MAX_CONNS; i++)
    {
        if (EDGE_CACHE_PROXY_CTX(work)->mesh_conns[i].active &&
            EDGE_CACHE_PROXY_CTX(work)->mesh_conns[i].conn_slot == slot)
        {
            return &EDGE_CACHE_PROXY_CTX(work)->mesh_conns[i];
        }
    }
    return EMBED_NULL;
}

// Build the response for a parsed request into mc->outbuf: a HIT with a fresh local variant, else a MISS.
static void mesh_answer(embed_u8 *work, MeshConn *mc, const embed_u8 digest[32], const char *canon, embed_u32 now)
{
    embed_bool hit = EMBED_FALSE;
    embed_u8 verify[32];
    EdgeCacheV.key_digest_args.digest_work = EDGE_CACHE_PROXY_CTX(work)->store.digest_work;
    EdgeCacheV.key_digest_args.canon = canon;
    EdgeCacheV.key_digest_args.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canon, .cap = PROTOCORE_EDGE_KEY_MAX);
    EdgeCacheV.key_digest_args.digest = verify;
    EdgeCache.key_digest(work);
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = verify, .other = digest, .bytes = 32) ==
        0) // integrity: the canonical key must hash to the advertised digest
    {
        MeshLookupCtx lc;
        lc.blob = EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs;
        EdgeCacheV.store_find_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
        EdgeCacheV.store_find_args.canon = canon;
        EdgeCacheV.store_find_args.lookup = mesh_hdr_lookup;
        EdgeCacheV.store_find_args.ctx = &lc;
        EdgeCacheV.store_find_args.now_ms = now;
        EdgeCache.store_find(work);
        EdgeEntry *e = EdgeCacheV.entry;
        EdgeCacheV.entry_fresh_args.e = e;
        EdgeCacheV.entry_fresh_args.now_ms = now;
        EdgeCache.entry_fresh(work);
        if (e && EdgeCacheV.ok)
        {
            EdgeCacheV.current_age_args.initial_age = e->initial_age;
            EdgeCacheV.current_age_args.insert_ms = e->insert_ms;
            EdgeCacheV.current_age_args.now_ms = now;
            EdgeCache.current_age(work);
            const long age = EdgeCacheV.secs;
            // Serialize the entry directly after the 6-byte response header to avoid a large stack temp.
            EdgeMeshV.serialize_entry_args.e = e;
            EdgeMeshV.serialize_entry_args.current_age = age;
            EdgeMeshV.serialize_entry_args.out = mc->outbuf + 6;
            EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(mc->outbuf) - 6;
            EdgeMesh.serialize_entry(work);
            embed_word fn = EdgeMeshV.n;
            if (fn > 0 && fn <= 0xFFFFu)
            {
                mc->outbuf[0] = PROTOCORE_EDGE_MESH_MAGIC0;
                mc->outbuf[1] = PROTOCORE_EDGE_MESH_MAGIC1;
                mc->outbuf[2] = PROTOCORE_EDGE_MESH_VERSION;
                mc->outbuf[3] = 1; // HIT
                mc->outbuf[4] = (embed_u8)(fn & 0xFF);
                mc->outbuf[5] = (embed_u8)(fn >> 8);
                mc->out_len = (embed_u16)(6 + fn);
                hit = EMBED_TRUE;
            }
        }
    }
    if (!hit)
    {
        EdgeMeshV.build_response_args.hit = EMBED_FALSE;
        EdgeMeshV.build_response_args.entry = EMBED_NULL;
        EdgeMeshV.build_response_args.entry_len = 0;
        EdgeMeshV.build_response_args.out = mc->outbuf;
        EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(mc->outbuf);
        EdgeMesh.build_response(work);
        mc->out_len = (embed_u16)EdgeMeshV.n;
    }
    mc->out_off = 0;
    mc->responded = EMBED_TRUE;
}

static void mesh_serve_end(MeshConn *mc)
{
    mc->active = EMBED_FALSE;
    ConnPoolV.slot = mc->conn_slot;
    ConnPool.close(protocore_conn_pool_span());
}

// Drive one serve connection: accumulate the request, answer it, then page the response out with backpressure.
static void mesh_serve_pump(embed_u8 *work, MeshConn *mc)
{
    embed_u8 slot = mc->conn_slot;
    if (!mc->responded)
    {
        ConnPoolV.slot = slot;
        ConnPool.available(protocore_conn_pool_span());
        if (ConnPoolV.n && mc->req_len < EMBED_SIZEOF(mc->reqbuf))
        {
            ConnPoolV.slot = slot;
            ConnPoolV.io.buf = mc->reqbuf + mc->req_len;
            ConnPoolV.io.cap = EMBED_SIZEOF(mc->reqbuf) - mc->req_len;
            ConnPool.read(protocore_conn_pool_span());
            mc->req_len += (embed_u16)ConnPoolV.n;
        }
        embed_u8 digest[32];
        char canon[PROTOCORE_EDGE_KEY_MAX];
        EdgeMeshV.parse_request_args.buf = mc->reqbuf;
        EdgeMeshV.parse_request_args.len = mc->req_len;
        EdgeMeshV.parse_request_args.digest_out = digest;
        EdgeMeshV.parse_request_args.canon_out = canon;
        EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(canon);
        EdgeMeshV.parse_request_args.hdrs_out = EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs;
        EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->mesh_hdrs);
        EdgeMesh.parse_request(work);
        EdgeMeshParse p = EdgeMeshV.parse;
        if (p == EDGE_MESH_PARSE_INCOMPLETE)
        {
            if (mc->req_len >= EMBED_SIZEOF(mc->reqbuf))
            {
                mesh_serve_end(mc); // full buffer, still short -> junk, drop
            }
            return; // otherwise wait for more
        }
        if (p != EDGE_MESH_PARSE_HIT)
        {
            mesh_serve_end(mc); // malformed
            return;
        }
        mesh_answer(work, mc, digest, canon, Clock.ms);
    }
    while (mc->out_off < mc->out_len)
    {
        ConnPoolV.slot = slot;
        ConnPool.sndbuf(protocore_conn_pool_span());
        embed_u16 room = ConnPoolV.u16;
        if (room == 0)
        {
            return; // backpressure; retry next poll
        }
        embed_u16 remaining = (embed_u16)(mc->out_len - mc->out_off);
        embed_u16 n = remaining < room ? remaining : room;
        ConnPoolV.slot = slot;
        ConnPoolV.io.data = mc->outbuf + mc->out_off;
        ConnPoolV.io.len = n;
        ConnPool.send(protocore_conn_pool_span());
        if (!ConnPoolV.ok)
        {
            return; // retry next poll
        }
        mc->out_off = (embed_u16)(mc->out_off + n);
    }
    // Whole response queued. Flush it out, then dwell in CONN_CLOSING until the peer ACKs. A plain Tcp.conn->close
    // sends RST, and discards the response that the peer did not read yet. Tcp.conn->send already COPY'd the bytes into
    // the TCP buffer, and the graceful finalize does not call on_close. Thus free the MeshConn now, because the
    // transport owns the drain from here.
    ConnPoolV.slot = slot;
    ConnPool.flush(protocore_conn_pool_span());
    ConnPoolV.slot = slot;
    ConnPool.begin_close(protocore_conn_pool_span());
    mc->active = EMBED_FALSE;
}

static void mesh_on_accept(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    for (int i = 0; i < PROTOCORE_MESH_MAX_CONNS; i++)
    {
        if (!EDGE_CACHE_PROXY_CTX(work)->mesh_conns[i].active)
        {
            MeshConn *mc = &EDGE_CACHE_PROXY_CTX(work)->mesh_conns[i];
            mc->active = EMBED_TRUE;
            mc->conn_slot = slot;
            mc->req_len = 0;
            mc->responded = EMBED_FALSE;
            mc->out_off = 0;
            mc->out_len = 0;
            return;
        }
    }
    ConnPoolV.slot = slot;
    ConnPool.close(protocore_conn_pool_span()); // no free serve entry
}

static void mesh_on_data(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    MeshConn *mc = mesh_conn_by_slot(work, slot);
    if (mc)
    {
        mesh_serve_pump(work, mc);
    }
}

static void mesh_on_poll(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }
    MeshConn *mc = mesh_conn_by_slot(work, slot);
    if (mc)
    {
        mesh_serve_pump(work, mc);
    }
}

static void mesh_on_close(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_edge_cache_proxy_span();

    MeshConn *mc = mesh_conn_by_slot(work, slot);
    if (mc)
    {
        mc->active = EMBED_FALSE; // the transport owns the connection in its close
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to. on_abort is
// unset: a null one falls back to on_close.
static const ProtoHandler s_mesh_handler = {
    .on_accept = mesh_on_accept, .on_data = mesh_on_data, .on_close = mesh_on_close, .on_poll = mesh_on_poll};
#endif // PROTOCORE_ENABLE_EDGE_MESH

// --- public API ----------------------------------------------------------------------------------

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_EDGE_PROXY_BORROW persistent PLAINTEXT bytes
} EdgeProxyOwnCtx;
static EdgeProxyOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE_LARGE(edge_proxy_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_EDGE_PROXY_BORROW));
LocusCarcerum(edge_proxy_span_site, MMGR_MINIMUM_SECURITY(edge_proxy_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_edge_cache_proxy_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        protocore_dram2_start();
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&edge_proxy_span_site.edge_proxy_span_cells,
                                                              PROTOCORE_EDGE_PROXY_BORROW);
    }
    return s_own.span;
}

// A second call has no effect. Thus it cannot take the entry of a fetch or of a body in flight.
void protocore_edge_proxy_enable(embed_u8 *work)
{
    if (EDGE_CACHE_PROXY_CTX(work)->registered)
    {
        return;
    }
    EdgeCacheV.store_init_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCache.store_init(work);
    EDGE_CACHE_PROXY_CTX(work)->store.in_use = entry_in_use;
    for (int i = 0; i < PROTOCORE_EDGE_FETCH_SLOTS; i++)
    {
        EDGE_CACHE_PROXY_CTX(work)->fetches[i].used = EMBED_FALSE;
        EDGE_CACHE_PROXY_CTX(work)->fetches[i].f.cid = -1;
    }
    for (int i = 0; i < MAX_CONNS; i++)
    {
        EDGE_CACHE_PROXY_CTX(work)->pending[i].active = EMBED_FALSE;
        EDGE_CACHE_PROXY_CTX(work)->serve[i].active = EMBED_FALSE;
        EDGE_CACHE_PROXY_CTX(work)->serve[i].entry = EMBED_NULL;
    }
    EDGE_CACHE_PROXY_CTX(work)->transport.open = t_open;
    EDGE_CACHE_PROXY_CTX(work)->transport.connected = t_connected;
    EDGE_CACHE_PROXY_CTX(work)->transport.send = t_send;
    EDGE_CACHE_PROXY_CTX(work)->transport.read = t_read;
    EDGE_CACHE_PROXY_CTX(work)->transport.closed = t_closed;
    EDGE_CACHE_PROXY_CTX(work)->transport.close = t_close;
    EDGE_CACHE_PROXY_CTX(work)->transport.ctx = EMBED_NULL;
#if PROTOCORE_ENABLE_DBM
    EDGE_CACHE_PROXY_CTX(work)->store.on_evict =
        EDGE_CACHE_PROXY_CTX(work)->l2 ? edge_on_evict : EMBED_NULL; // re-arm write-back after edge_store_init
    EDGE_CACHE_PROXY_CTX(work)->store.evict_ctx = EMBED_NULL;
#endif
#if PROTOCORE_ENABLE_EDGE_MESH
    for (int i = 0; i < PROTOCORE_MESH_MAX_CONNS; i++)
    {
        EDGE_CACHE_PROXY_CTX(work)->mesh_conns[i].active = EMBED_FALSE;
    }
#endif
    use(edge_cache_mw);
    HttpV.edge_poll = edge_cache_poll;
    Http.set_edge_poll(protocore_http_span());
    EDGE_CACHE_PROXY_CTX(work)->registered = EMBED_TRUE;
}

#if PROTOCORE_ENABLE_DBM
void protocore_edge_proxy_bind_sd(embed_u8 *work, struct protocore_dbm *dbm)
{

    EDGE_CACHE_PROXY_CTX(work)->l2 = dbm;
    EDGE_CACHE_PROXY_CTX(work)->store.on_evict = dbm ? edge_on_evict : EMBED_NULL;
    EDGE_CACHE_PROXY_CTX(work)->store.evict_ctx = EMBED_NULL;
}
#endif

embed_bool protocore_edge_proxy_map(embed_u8 *work, const char *path_prefix, const char *origin_base_url)
{
    embed_bool ok = EMBED_FALSE;
    if (!path_prefix || !origin_base_url)
    {
        return EMBED_FALSE;
    }
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path_prefix,
                   .cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->maps[0].prefix)) >=
        EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->maps[0].prefix))
    {
        return EMBED_FALSE;
    }
    char host[PROTOCORE_EDGE_ORIGIN_URL_MAX];
    char ignore_path[256];
    HttpClientV.target.url = origin_base_url;
    HttpClientV.target.host = host;
    HttpClientV.target.host_cap = EMBED_SIZEOF(host);
    HttpClientV.target.path = ignore_path;
    HttpClientV.target.path_cap = EMBED_SIZEOF(ignore_path);
    // parse_target_uri reads the caller's buffer and holds nothing. Thus it takes no borrow.
    HttpClient.parse_target_uri(work);
    if (!HttpClientV.ok)
    {
        return EMBED_FALSE;
    }
    const embed_bool https = HttpClientV.target.https;
    const embed_u16 port = HttpClientV.target.port;
    if (https)
    {
        return EMBED_FALSE; // plaintext origins only: the library ships no client-side TLS engine
    }
    for (int i = 0; i < PROTOCORE_EDGE_MAP_MAX; i++)
    {
        if (EDGE_CACHE_PROXY_CTX(work)->maps[i].used)
        {
            continue;
        }
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = EDGE_CACHE_PROXY_CTX(work)->maps[i].prefix, .src = path_prefix,
                   .cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->maps[i].prefix));
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = EDGE_CACHE_PROXY_CTX(work)->maps[i].origin_host, .src = host,
                   .cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->maps[i].origin_host));
        EDGE_CACHE_PROXY_CTX(work)->maps[i].origin_port = port;
        EDGE_CACHE_PROXY_CTX(work)->maps[i].used = EMBED_TRUE;
        return EMBED_TRUE;
    }
    ok = EMBED_FALSE; // map table full
    return ok;
}

#if PROTOCORE_ENABLE_EDGE_MESH
embed_bool protocore_edge_proxy_add_peer(embed_u8 *work, const char *host, embed_u16 port)
{
    embed_bool ok = EMBED_FALSE;
    if (!host)
    {
        return EMBED_FALSE;
    }
    embed_word hl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = host, .cap = PROTOCORE_MESH_HOST_MAX + 1);
    if (hl == 0 || hl >= PROTOCORE_MESH_HOST_MAX)
    {
        return EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_MESH_MAX_PEERS; i++)
    {
        if (!EDGE_CACHE_PROXY_CTX(work)->peers[i].used)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = EDGE_CACHE_PROXY_CTX(work)->peers[i].host, .src = host,
                       .bytes = hl + 1);
            EDGE_CACHE_PROXY_CTX(work)->peers[i].port = port;
            EDGE_CACHE_PROXY_CTX(work)->peers[i].used = EMBED_TRUE;
            return EMBED_TRUE;
        }
    }
    ok = EMBED_FALSE; // peer table full
    return ok;
}

void protocore_edge_proxy_mesh_serve(embed_u8 *work)
{
    if (!EDGE_CACHE_PROXY_CTX(work)->mesh_registered)
    {
        ProtocolsV.proto = PROTO_MESH;
        ProtocolsV.h = &s_mesh_handler;
        Protocols.add(protocore_session_span());
        EDGE_CACHE_PROXY_CTX(work)->mesh_registered = EMBED_TRUE;
    }
}
#endif // PROTOCORE_ENABLE_EDGE_MESH

// The store gives each entry back, and it does not write over the bytes. Thus a body in flight goes out whole.
void protocore_edge_proxy_reset(embed_u8 *work)
{
    EdgeCacheStore *const store = &EDGE_CACHE_PROXY_CTX(work)->store;
    for (embed_u16 i = 0u; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        EdgeCacheV.store_free_entry_args.s = store;
        EdgeCacheV.store_free_entry_args.e = &store->entries[i];
        EdgeCache.store_free_entry(work);
    }
    store->stats = (EdgeCacheStats){0};
#if PROTOCORE_ENABLE_DBM
    if (EDGE_CACHE_PROXY_CTX(work)->l2)
    {
        EdgeCacheSdV.purge_all_args.db = EDGE_CACHE_PROXY_CTX(work)->l2;
        EdgeCacheSd.purge_all(work);
    }
#endif
    for (int i = 0; i < PROTOCORE_EDGE_MAP_MAX; i++)
    {
        EDGE_CACHE_PROXY_CTX(work)->maps[i].used = EMBED_FALSE;
    }
#if PROTOCORE_ENABLE_EDGE_MESH
    for (int i = 0; i < PROTOCORE_MESH_MAX_PEERS; i++)
    {
        EDGE_CACHE_PROXY_CTX(work)->peers[i].used = EMBED_FALSE;
    }
#endif
}

embed_bool protocore_edge_proxy_purge(embed_u8 *work, const char *canonical_key)
{
    if (!canonical_key)
    {
        return EMBED_FALSE;
    }
    EdgeCacheV.store_purge_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_purge_args.canon = canonical_key;
    EdgeCache.store_purge(work);
    embed_bool purged = EdgeCacheV.count > 0;
#if PROTOCORE_ENABLE_DBM
    if (EDGE_CACHE_PROXY_CTX(work)->l2)
    {
        embed_u8 digest[32];
        EdgeCacheV.key_digest_args.digest_work = EDGE_CACHE_PROXY_CTX(work)->store.digest_work;
        EdgeCacheV.key_digest_args.canon = canonical_key;
        EdgeCacheV.key_digest_args.len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canonical_key, .cap = PROTOCORE_EDGE_KEY_MAX);
        EdgeCacheV.key_digest_args.digest = digest;
        EdgeCache.key_digest(work);
        EdgeCacheSdV.del_args.db = EDGE_CACHE_PROXY_CTX(work)->l2;
        EdgeCacheSdV.del_args.digest = digest;
        EdgeCacheSd.del(work);
        if (EdgeCacheSdV.ok)
        {
            purged = EMBED_TRUE;
        }
    }
#endif
    return purged;
}

embed_u32 protocore_edge_proxy_purge_prefix(embed_u8 *work, const char *path_prefix)
{
    if (!path_prefix)
    {
        return 0;
    }
    EdgeCacheV.store_purge_prefix_args.s = &EDGE_CACHE_PROXY_CTX(work)->store;
    EdgeCacheV.store_purge_prefix_args.prefix = path_prefix;
    EdgeCache.store_purge_prefix(work);
    embed_u32 n = EdgeCacheV.count;
#if PROTOCORE_ENABLE_DBM
    if (EDGE_CACHE_PROXY_CTX(work)->l2)
    {
        EdgeCacheSdV.purge_prefix_args.db = EDGE_CACHE_PROXY_CTX(work)->l2;
        EdgeCacheSdV.purge_prefix_args.path_prefix = path_prefix;
        EdgeCacheSdV.purge_prefix_args.scratch = EDGE_CACHE_PROXY_CTX(work)->sd_buf;
        EdgeCacheSdV.purge_prefix_args.scratch_cap = EMBED_SIZEOF(EDGE_CACHE_PROXY_CTX(work)->sd_buf);
        EdgeCacheSd.purge_prefix(work);
        n += EdgeCacheSdV.count;
    }
#endif
    return n;
}

void protocore_edge_proxy_stats(embed_u8 *work, struct EdgeCacheStats *out)
{

    if (out)
    {
        *out = EDGE_CACHE_PROXY_CTX(work)->store.stats;
    }
}

#endif // PROTOCORE_ENABLE_EDGE_CACHE
