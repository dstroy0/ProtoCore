// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_mesh.h
 * @brief CDN edge-cache tier - mesh (sibling-cache) wire codec + async peer-query engine
 *        (PROTOCORE_ENABLE_EDGE_MESH).
 *
 * Lets a fleet of edge nodes share one warm cache. On a full local miss, a node queries its sibling peers
 * with a content-addressed request, over a plaintext ProtoConn::PROTO_MESH TCP link. It pulls a fresh copy
 * from the peer that has it, and does not fetch the origin again. Pull (read-through) only: no push, no
 * invalidation. The transfer carries the object and its freshness/age. Thus an object that is fresh on a
 * sibling serves for the rest of its lifetime with zero origin contact (RFC 9111 age propagation).
 *
 * This file is the pure, host-testable half: the request/response frame codec, the freshness-carrying entry
 * frame (the shared ::edge_sd_serialize body plus a fixed timing trailer), and the async requester engine
 * over the same EdgeFetchTransport seam the origin fetch uses (protocore_client on device, a mock in host tests).
 * The server glue (the peer table, the pre-origin query phase, and the PROTO_MESH serving listener) lives in
 * edge_cache_proxy. Zero heap; fixed buffers.
 *
 * Wire format (little-endian, versioned; magic 'E','M'):
 * @code{.unparsed}
 *   request : 'E' 'M' | ver=1 | op=GET(1) | digest[32] | u16 key_len + key | u16 hdrs_len + req_hdrs
 *   response: 'E' 'M' | ver=1 | status (MISS=0 / HIT=1) | [ u16 entry_len + entry_frame ]   (entry on HIT)
 *   entry   : timing trailer (i64 date | i64 expires | u32 lifetime_s | u32 age_hdr | u32 current_age)
 *             followed by an ::edge_sd_serialize body (content: key/status/ct/validators/encoding/Vary/body)
 * @endcode
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_EDGE_MESH_H
#define PROTOCORE_EDGE_MESH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_EDGE_MESH

EMBED_BEGIN_DECLS

// This module holds nothing between calls, and thus it carves no borrow and states none. An
// entry takes one all the same, and never reads it. Thus a caller calls each namespace in the
// tree the same way.

#define PROTOCORE_EDGE_MESH_MAGIC0 ('E')

#define PROTOCORE_EDGE_MESH_MAGIC1 ('M')

#define PROTOCORE_EDGE_MESH_VERSION 1

#define PROTOCORE_EDGE_MESH_OP_GET 1 ///< the only request opcode: fetch by content address

#define PROTOCORE_EDGE_MESH_REQ_MAX (2 + 1 + 1 + 32 + 2 + PROTOCORE_EDGE_KEY_MAX + 2 + PROTOCORE_MESH_HDRS_MAX)

/** @brief Tri-state parse result for the length-delimited frames (partial reads accumulate to complete). */
EMBED_ENUM_BYTE(
    EdgeMeshParse,
    EDGE_MESH_PARSE_MALFORMED = -1, ///< bad magic/version/opcode, or a field that cannot fit the destination
    EDGE_MESH_PARSE_INCOMPLETE = 0, ///< a valid prefix so far - need more bytes
    EDGE_MESH_PARSE_MISS = 1,       ///< a complete response with no object
    EDGE_MESH_PARSE_HIT = 2,        ///< a complete request (outputs filled) / a complete response carrying an entry
);

/** @brief Peer-query progress. */
EMBED_ENUM_BYTE(EdgeMeshStatus,
                EDGE_MESH_STATUS_PENDING, ///< still connecting / receiving
                EDGE_MESH_STATUS_HIT,     ///< a complete entry frame arrived (entry_off / entry_len valid)
                EDGE_MESH_STATUS_MISS,    ///< the peer does not have (a fresh copy of) the object
                EDGE_MESH_STATUS_FAILED,  ///< connect / send / timeout / closed-before-complete / malformed
);

/**
 * @brief One in-flight peer query (zero-heap). The response accumulates into a caller-owned @c buf (>=
 *        PROTOCORE_EDGE_MESH_RESP_MAX) supplied at begin - a fetch slot reuses its origin buffer, since the mesh and
 *        origin phases never run at once.
 */
typedef struct
{
    EdgeMeshStatus st;
    int cid;
    embed_u32 start_ms;
    embed_word got;       ///< response bytes accumulated
    embed_word entry_off; ///< offset of the entry frame within buf (valid on HIT)
    embed_word entry_len; ///< length of the entry frame (valid on HIT)
    embed_u8 *buf;        ///< caller-owned accumulation buffer
    embed_word cap;       ///< its capacity (must be >= PROTOCORE_EDGE_MESH_RESP_MAX)
} EdgeMeshFetch;

/** @brief EdgeEntry, as the caller already knows it. */
struct EdgeEntry;

/** @brief EdgeFetchTransport, as the caller already knows it. */
struct EdgeFetchTransport;

/** @brief What build_request takes: digest, canon, req_hdrs, out, cap. */
typedef struct
{
    const embed_u8 *digest; ///< 32 bytes.
    const char *canon;
    const char
        *req_hdrs; ///< the requester's header snapshot (name RS value US ...) so the peer can match Vary variants; ...
    embed_u8 *out;
    embed_word cap;
} EdgeMeshBuildRequestArgs;

/** @brief What parse_request takes: buf, len, digest_out, canon_out, ... */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_u8 *digest_out; ///< 32 bytes.
    char *canon_out;
    embed_word canon_cap;
    char *hdrs_out;
    embed_word hdrs_cap;
} EdgeMeshParseRequestArgs;

/** @brief What serialize_entry takes: e, current_age, out, cap. */
typedef struct
{
    const struct EdgeEntry *e;
    long current_age; ///< the sender's corrected age for e at send time (RFC 9111 sec 4.2.3), clamped >= 0
    embed_u8 *out;
    embed_word cap;
} EdgeMeshSerializeEntryArgs;

/** @brief What deserialize_entry takes: entry_buf, buf, len, e, now_ms. */
typedef struct
{
    embed_u8 *entry_buf;
    const embed_u8 *buf;
    embed_word len;
    struct EdgeEntry *e;
    embed_u32 now_ms;
} EdgeMeshDeserializeEntryArgs;

/** @brief What build_response takes: hit, entry, entry_len, out, cap. */
typedef struct
{
    embed_bool hit;
    const embed_u8 *entry;
    embed_word entry_len;
    embed_u8 *out;
    embed_word cap;
} EdgeMeshBuildResponseArgs;

/** @brief What parse_response takes: buf, len, entry_off, entry_len. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_word *entry_off;
    embed_word *entry_len;
} EdgeMeshParseResponseArgs;

/** @brief What fetch_begin takes: m, t, host, port, request, req_len, ... */
typedef struct
{
    EdgeMeshFetch *m;
    const struct EdgeFetchTransport *t;
    const char *host;
    embed_u16 port;
    const embed_u8 *request;
    embed_word req_len;
    embed_u8 *buf;
    embed_word cap;
    embed_u32 now_ms;
} EdgeMeshFetchBeginArgs;

/** @brief What fetch_pump takes: m, t, now_ms. */
typedef struct
{
    EdgeMeshFetch *m;
    const struct EdgeFetchTransport *t;
    embed_u32 now_ms;
} EdgeMeshFetchPumpArgs;

/** @brief What fetch_end takes: m, t. */
typedef struct
{
    EdgeMeshFetch *m;
    const struct EdgeFetchTransport *t;
} EdgeMeshFetchEndArgs;

/**
 * @brief CDN edge-cache tier - mesh (sibling-cache) wire codec + async peer-query engine (PROTOCORE_ENABLE_EDGE_MESH).
 * ...
 *
 * A caller sets the members a call takes, invokes it through ::EdgeMesh with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   EdgeMesh.build_request_args.digest = ...;
 *   EdgeMesh.build_request_args.canon = ...;
 *   EdgeMesh.build_request_args.req_hdrs = ...;
 *   EdgeMesh.build_request_args.out = ...;
 *   EdgeMesh.build_request_args.cap = ...;
 *   EdgeMesh.build_request(work);
 *   // Result: EdgeMesh.n
 * @endcode
 *
 * @var EdgeMeshVars::build_request_args
 *                                        what build_request takes: digest, canon, req_hdrs, out, cap
 * @var EdgeMeshVars::parse_request_args
 *                                        what parse_request takes: buf, len, digest_out, canon_out,
 * @var EdgeMeshVars::serialize_entry_args
 *                                          what serialize_entry takes: e, current_age, out, cap
 * @var EdgeMeshVars::deserialize_entry_args
 *                                            what deserialize_entry takes: entry_buf, buf, len, e, now_ms
 * @var EdgeMeshVars::build_response_args
 *                                         what build_response takes: hit, entry, entry_len, out, cap
 * @var EdgeMeshVars::parse_response_args
 *                                         what parse_response takes: buf, len, entry_off, entry_len
 * @var EdgeMeshVars::fetch_begin_args
 *                                      what fetch_begin takes: m, t, host, port, request, req_len,
 * @var EdgeMeshVars::fetch_pump_args
 *                                     what fetch_pump takes: m, t, now_ms
 * @var EdgeMeshVars::fetch_end_args
 *                                    what fetch_end takes: m, t
 * @var EdgeMeshVars::ok
 *                        a call's true/false outcome
 * @var EdgeMeshVars::n
 *                       the entry-frame length, or 0 if it would not fit cap
 * @var EdgeMeshVars::parse
 *                           EDGE_MESH_PARSE_HIT with digest_out / canon_out / hdrs_out filled ...
 * @var EdgeMeshVars::status
 *                            what a call reports
 * @var EdgeMeshNs::build_request
 *                                 build a GET request for digest / canon into out
 * @var EdgeMeshNs::parse_request
 *                                 parse an accumulated request buffer
 * @var EdgeMeshNs::serialize_entry
 *                                   serialize e (content via the shared ::edge_sd_serialize) plus a ...
 * @var EdgeMeshNs::deserialize_entry
 *                                     rehydrate e from an entry frame: content via ::edge_sd_deserialize, ...
 * @var EdgeMeshNs::build_response
 *                                  build a response (hit -> carry entry / entry_len; else a MISS). ...
 * @var EdgeMeshNs::parse_response
 *                                  parse an accumulated response buffer
 * @var EdgeMeshNs::fetch_begin
 *                               dial host:port, send request, begin receiving into buf (cap >= ...
 * @var EdgeMeshNs::fetch_pump
 *                              drain available bytes and advance; honors PROTOCORE_MESH_QUERY_MS. ...
 * @var EdgeMeshNs::fetch_end
 *                             release the peer connection (idempotent)
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing
 * between calls, and thus there is no state to keep and nothing to wipe. The parameter lets a
 * caller drive each namespace the same way.
 */
typedef struct
{
    EdgeMeshBuildRequestArgs build_request_args;
    EdgeMeshParseRequestArgs parse_request_args;
    EdgeMeshSerializeEntryArgs serialize_entry_args;
    EdgeMeshDeserializeEntryArgs deserialize_entry_args;
    EdgeMeshBuildResponseArgs build_response_args;
    EdgeMeshParseResponseArgs parse_response_args;
    EdgeMeshFetchBeginArgs fetch_begin_args;
    EdgeMeshFetchPumpArgs fetch_pump_args;
    EdgeMeshFetchEndArgs fetch_end_args;
    embed_bool ok;
    embed_word n;
    EdgeMeshParse parse;
    EdgeMeshStatus status;
} EdgeMeshVars;

/** @brief The operands and the outcome. */
extern EdgeMeshVars EdgeMeshV;

/** @brief The entries. */
typedef struct
{
    void (*const build_request)(const embed_u8 *work);
    void (*const parse_request)(const embed_u8 *work);
    void (*const serialize_entry)(const embed_u8 *work);
    void (*const deserialize_entry)(const embed_u8 *work);
    void (*const build_response)(const embed_u8 *work);
    void (*const parse_response)(const embed_u8 *work);
    void (*const fetch_begin)(const embed_u8 *work);
    void (*const fetch_pump)(const embed_u8 *work);
    void (*const fetch_end)(const embed_u8 *work);
} EdgeMeshNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in EdgeMeshV, or a region of the borrow at a fixed offset.
void protocore_edge_mesh_build_request(const embed_u8 *work);
void protocore_edge_mesh_parse_request(const embed_u8 *work);
void protocore_edge_mesh_serialize_entry(const embed_u8 *work);
void protocore_edge_mesh_deserialize_entry(const embed_u8 *work);
void protocore_edge_mesh_build_response(const embed_u8 *work);
void protocore_edge_mesh_parse_response(const embed_u8 *work);
void protocore_edge_mesh_fetch_begin(const embed_u8 *work);
void protocore_edge_mesh_fetch_pump(const embed_u8 *work);
void protocore_edge_mesh_fetch_end(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `EdgeMesh.build_request(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const EdgeMeshNs EdgeMesh __attribute__((unused)) = {
    .build_request = protocore_edge_mesh_build_request,
    .parse_request = protocore_edge_mesh_parse_request,
    .serialize_entry = protocore_edge_mesh_serialize_entry,
    .deserialize_entry = protocore_edge_mesh_deserialize_entry,
    .build_response = protocore_edge_mesh_build_response,
    .parse_response = protocore_edge_mesh_parse_response,
    .fetch_begin = protocore_edge_mesh_fetch_begin,
    .fetch_pump = protocore_edge_mesh_fetch_pump,
    .fetch_end = protocore_edge_mesh_fetch_end,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EDGE_MESH

#endif // PROTOCORE_EDGE_MESH_H
