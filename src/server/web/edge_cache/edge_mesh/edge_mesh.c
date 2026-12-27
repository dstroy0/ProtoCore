// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_mesh.c
 * @brief CDN edge-cache tier - mesh sibling-cache wire codec + async peer-query engine. See edge_mesh.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_EDGE_MESH

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_sd/edge_cache_sd.h"
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"
#include "server/web/edge_cache/edge_mesh/edge_mesh.h"
#include "services/storage/dbm/dbm.h"

EMBED_BEGIN_DECLS

static void put_u16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v & 0xFF);
    p[1] = (embed_u8)(v >> 8);
}
static embed_u16 get_u16(const embed_u8 *p)
{
    return (embed_u16)((embed_u16)p[0] | ((embed_u16)p[1] << 8));
}
static void put_u32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)v;
    p[1] = (embed_u8)(v >> 8);
    p[2] = (embed_u8)(v >> 16);
    p[3] = (embed_u8)(v >> 24);
}
static embed_u32 get_u32(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}
static void put_i64(embed_u8 *p, embed_i64 v)
{
    embed_u64 u = (embed_u64)v;
    for (int i = 0; i < 8; i++)
    {
        p[i] = (embed_u8)(u >> (8 * i));
    }
}
static embed_i64 get_i64(const embed_u8 *p)
{
    embed_u64 u = 0;
    for (int i = 0; i < 8; i++)
    {
        u |= (embed_u64)p[i] << (8 * i);
    }
    return (embed_i64)u;
}

// True (and stops) once buf[0..min(len,4)] diverges from the fixed request/response magic+version prefix.
static embed_bool magic_bad(const embed_u8 *buf, embed_word len)
{
    if (len >= 1 && buf[0] != PROTOCORE_EDGE_MESH_MAGIC0)
    {
        return EMBED_TRUE;
    }
    if (len >= 2 && buf[1] != PROTOCORE_EDGE_MESH_MAGIC1)
    {
        return EMBED_TRUE;
    }
    if (len >= 3 && buf[2] != PROTOCORE_EDGE_MESH_VERSION)
    {
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// --- frame codec ---------------------------------------------------------------------------------

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_edge_mesh_parse_response(const embed_u8 *work);

void protocore_edge_mesh_build_request(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *digest = EdgeMeshV.build_request_args.digest;
    const char *canon = EdgeMeshV.build_request_args.canon;
    const char *req_hdrs = EdgeMeshV.build_request_args.req_hdrs;
    embed_u8 *out = EdgeMeshV.build_request_args.out;
    embed_word cap = EdgeMeshV.build_request_args.cap;

    if (!digest || !canon || !out)
    {
        EdgeMeshV.n = 0;
        return;
    }
    const char *hdrs = req_hdrs ? req_hdrs : "";
    embed_word kl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canon, .cap = PROTOCORE_EDGE_KEY_MAX);
    embed_word hl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = hdrs, .cap = PROTOCORE_MESH_HDRS_MAX);
    // Both lengths are strnlen-capped to PROTOCORE_EDGE_KEY_MAX (128) and PROTOCORE_MESH_HDRS_MAX, neither of
    // which is within three orders of magnitude of the 16-bit wire limit. Thus neither arm can be
    // taken in any build this library is sized for. The guard is what keeps the u16 length prefixes
    // below honest if either cap is ever raised.
    if (kl > 0xFFFFu || hl > 0xFFFFu)
    {
        EdgeMeshV.n = 0;
        return;
    }
    embed_word need = 2 + 1 + 1 + 32 + 2 + kl + 2 + hl;
    if (need > cap)
    {
        EdgeMeshV.n = 0;
        return;
    }
    embed_word pos = 0;
    out[pos++] = PROTOCORE_EDGE_MESH_MAGIC0;
    out[pos++] = PROTOCORE_EDGE_MESH_MAGIC1;
    out[pos++] = PROTOCORE_EDGE_MESH_VERSION;
    out[pos++] = PROTOCORE_EDGE_MESH_OP_GET;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = digest, .bytes = 32);
    pos += 32;
    put_u16(out + pos, (embed_u16)kl);
    pos += 2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = canon, .bytes = kl);
    pos += kl;
    put_u16(out + pos, (embed_u16)hl);
    pos += 2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = hdrs, .bytes = hl);
    pos += hl;
    EdgeMeshV.n = pos;
}

void protocore_edge_mesh_parse_request(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = EdgeMeshV.parse_request_args.buf;
    embed_word len = EdgeMeshV.parse_request_args.len;
    embed_u8 *digest_out = EdgeMeshV.parse_request_args.digest_out;
    char *canon_out = EdgeMeshV.parse_request_args.canon_out;
    embed_word canon_cap = EdgeMeshV.parse_request_args.canon_cap;
    char *hdrs_out = EdgeMeshV.parse_request_args.hdrs_out;
    embed_word hdrs_cap = EdgeMeshV.parse_request_args.hdrs_cap;

    if (magic_bad(buf, len))
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return;
    }
    if (len < 4)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    if (buf[3] != PROTOCORE_EDGE_MESH_OP_GET)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return;
    }
    embed_word pos = 4;
    if (pos + 32 > len)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_word digest_off = pos;
    pos += 32;
    if (pos + 2 > len)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_u16 kl = get_u16(buf + pos);
    pos += 2;
    if (kl >= canon_cap)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return; // cannot fit the destination key buffer
    }
    if (pos + kl > len)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_word key_off = pos;
    pos += kl;
    if (pos + 2 > len)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_u16 hl = get_u16(buf + pos);
    pos += 2;
    if (hl >= hdrs_cap)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return;
    }
    if (pos + hl > len)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_word hdrs_off = pos;
    if (digest_out)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = digest_out, .src = buf + digest_off, .bytes = 32);
    }
    if (canon_out)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = canon_out, .src = buf + key_off, .bytes = kl);
        canon_out[kl] = '\0';
    }
    if (hdrs_out)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdrs_out, .src = buf + hdrs_off, .bytes = hl);
        hdrs_out[hl] = '\0';
    }
    EdgeMeshV.parse = EDGE_MESH_PARSE_HIT;
    return; // a complete, valid request
}

void protocore_edge_mesh_serialize_entry(const embed_u8 *work)
{
    (void)work;
    const EdgeEntry *e = EdgeMeshV.serialize_entry_args.e;
    long current_age = EdgeMeshV.serialize_entry_args.current_age;
    embed_u8 *out = EdgeMeshV.serialize_entry_args.out;
    embed_word cap = EdgeMeshV.serialize_entry_args.cap;

    if (!e || !out || cap < PROTOCORE_EDGE_MESH_TRAILER)
    {
        EdgeMeshV.n = 0;
        return;
    }
    if (current_age < 0)
    {
        current_age = 0;
    }
    put_i64(out + 0, e->date_epoch);
    put_i64(out + 8, e->expires_epoch);
    put_u32(out + 16, (embed_u32)(e->lifetime_s < 0 ? 0 : e->lifetime_s));
    put_u32(out + 20, (embed_u32)(e->age_hdr < 0 ? 0 : e->age_hdr));
    put_u32(out + 24, (embed_u32)current_age);
    EdgeCacheSdV.serialize_args.e = e;
    EdgeCacheSdV.serialize_args.out = out + PROTOCORE_EDGE_MESH_TRAILER;
    EdgeCacheSdV.serialize_args.cap = cap - PROTOCORE_EDGE_MESH_TRAILER;
    EdgeCacheSd.serialize(work);
    embed_word n = EdgeCacheSdV.n;
    if (n == 0)
    {
        EdgeMeshV.n = 0;
        return;
    }
    EdgeMeshV.n = PROTOCORE_EDGE_MESH_TRAILER + n;
}

void protocore_edge_mesh_deserialize_entry(const embed_u8 *work)
{
    (void)work;
    embed_u8 *entry_buf = EdgeMeshV.deserialize_entry_args.entry_buf;
    const embed_u8 *buf = EdgeMeshV.deserialize_entry_args.buf;
    embed_word len = EdgeMeshV.deserialize_entry_args.len;
    EdgeEntry *e = EdgeMeshV.deserialize_entry_args.e;
    embed_u32 now_ms = EdgeMeshV.deserialize_entry_args.now_ms;

    if (!buf || !e || len < PROTOCORE_EDGE_MESH_TRAILER)
    {
        EdgeMeshV.ok = EMBED_FALSE;
        return;
    }
    embed_i64 date = get_i64(buf + 0);
    embed_i64 expires = get_i64(buf + 8);
    embed_u32 lifetime = get_u32(buf + 16);
    embed_u32 age_hdr = get_u32(buf + 20);
    embed_u32 current_age = get_u32(buf + 24);
    EdgeCacheSdV.deserialize_args.entry_buf = entry_buf;
    EdgeCacheSdV.deserialize_args.buf = buf + PROTOCORE_EDGE_MESH_TRAILER;
    EdgeCacheSdV.deserialize_args.len = len - PROTOCORE_EDGE_MESH_TRAILER;
    EdgeCacheSdV.deserialize_args.e = e;
    EdgeCacheSd.deserialize(work);
    if (!EdgeCacheSdV.ok)
    {
        EdgeMeshV.ok = EMBED_FALSE;
        return;
    }
    e->date_epoch = date;
    e->expires_epoch = expires;
    e->lifetime_s = (long)lifetime;
    e->no_stale = EMBED_TRUE; // the frame carries no directive of the origin
    e->age_hdr = (embed_i32)age_hdr;
    e->initial_age = (long)current_age; // the sender's age at transfer -> receiver keeps propagating it
    e->insert_ms = now_ms;
    e->last_used_ms = now_ms;
    EdgeMeshV.ok = EMBED_TRUE;
}

void protocore_edge_mesh_build_response(const embed_u8 *work)
{
    (void)work;
    embed_bool hit = EdgeMeshV.build_response_args.hit;
    const embed_u8 *entry = EdgeMeshV.build_response_args.entry;
    embed_word entry_len = EdgeMeshV.build_response_args.entry_len;
    embed_u8 *out = EdgeMeshV.build_response_args.out;
    embed_word cap = EdgeMeshV.build_response_args.cap;

    if (!out || cap < 4)
    {
        EdgeMeshV.n = 0;
        return;
    }
    embed_word pos = 0;
    out[pos++] = PROTOCORE_EDGE_MESH_MAGIC0;
    out[pos++] = PROTOCORE_EDGE_MESH_MAGIC1;
    out[pos++] = PROTOCORE_EDGE_MESH_VERSION;
    out[pos++] = hit ? 1 : 0;
    if (hit)
    {
        if (!entry || entry_len == 0 || entry_len > 0xFFFFu || pos + 2 + entry_len > cap)
        {
            EdgeMeshV.n = 0;
            return;
        }
        put_u16(out + pos, (embed_u16)entry_len);
        pos += 2;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = entry, .bytes = entry_len);
        pos += entry_len;
    }
    EdgeMeshV.n = pos;
}

void protocore_edge_mesh_parse_response(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = EdgeMeshV.parse_response_args.buf;
    embed_word len = EdgeMeshV.parse_response_args.len;
    embed_word *entry_off = EdgeMeshV.parse_response_args.entry_off;
    embed_word *entry_len = EdgeMeshV.parse_response_args.entry_len;

    if (magic_bad(buf, len))
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return;
    }
    if (len < 4)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_u8 status = buf[3];
    if (status == 0)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MISS;
        return;
    }
    if (status != 1)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return;
    }
    if (len < 6)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    embed_u16 el = get_u16(buf + 4);
    if (el == 0)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_MALFORMED;
        return;
    }
    if (len < (embed_word)6 + el)
    {
        EdgeMeshV.parse = EDGE_MESH_PARSE_INCOMPLETE;
        return;
    }
    if (entry_off)
    {
        *entry_off = 6;
    }
    if (entry_len)
    {
        *entry_len = el;
    }
    EdgeMeshV.parse = EDGE_MESH_PARSE_HIT;
}

// --- async requester engine ----------------------------------------------------------------------

void protocore_edge_mesh_fetch_begin(const embed_u8 *work)
{
    (void)work;
    EdgeMeshFetch *m = EdgeMeshV.fetch_begin_args.m;
    const EdgeFetchTransport *t = EdgeMeshV.fetch_begin_args.t;
    const char *host = EdgeMeshV.fetch_begin_args.host;
    embed_u16 port = EdgeMeshV.fetch_begin_args.port;
    const embed_u8 *request = EdgeMeshV.fetch_begin_args.request;
    embed_word req_len = EdgeMeshV.fetch_begin_args.req_len;
    embed_u8 *buf = EdgeMeshV.fetch_begin_args.buf;
    embed_word cap = EdgeMeshV.fetch_begin_args.cap;
    embed_u32 now_ms = EdgeMeshV.fetch_begin_args.now_ms;

    m->st = EDGE_MESH_STATUS_PENDING;
    m->cid = -1;
    m->start_ms = now_ms;
    m->got = 0;
    m->entry_off = 0;
    m->entry_len = 0;
    m->buf = buf;
    m->cap = cap;
    if (!t || !host || !request || req_len == 0 || !buf || cap < PROTOCORE_EDGE_MESH_RESP_MAX)
    {
        m->st = EDGE_MESH_STATUS_FAILED;
        return;
    }
    int cid =
        t->open(t->ctx, host, port, PROTOCORE_MESH_QUERY_MS); // blocking connect (LAN sibling), bounded by the timeout
    if (cid < 0)
    {
        m->st = EDGE_MESH_STATUS_FAILED;
        return;
    }
    m->cid = cid;
    if (!t->send(t->ctx, cid, request, req_len))
    {
        t->close(t->ctx, cid);
        m->cid = -1;
        m->st = EDGE_MESH_STATUS_FAILED;
    }
}

void protocore_edge_mesh_fetch_pump(const embed_u8 *work)
{
    (void)work;
    EdgeMeshFetch *m = EdgeMeshV.fetch_pump_args.m;
    const EdgeFetchTransport *t = EdgeMeshV.fetch_pump_args.t;
    embed_u32 now_ms = EdgeMeshV.fetch_pump_args.now_ms;

    if (m->st != EDGE_MESH_STATUS_PENDING)
    {
        EdgeMeshV.status = m->st;
        return;
    }
    if (!t || m->cid < 0)
    {
        m->st = EDGE_MESH_STATUS_FAILED;
        EdgeMeshV.status = m->st;
        return;
    }
    if (now_ms - m->start_ms > PROTOCORE_MESH_QUERY_MS)
    {
        m->st = EDGE_MESH_STATUS_FAILED; // query deadline
        EdgeMeshV.status = m->st;
        return;
    }

    if (m->got < m->cap)
    {
        m->got += t->read(t->ctx, m->cid, m->buf + m->got, m->cap - m->got);
    }

    embed_word eoff = 0;
    embed_word elen = 0;
    EdgeMeshV.parse_response_args.buf = m->buf;
    EdgeMeshV.parse_response_args.len = m->got;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    protocore_edge_mesh_parse_response(work);
    EdgeMeshV.parse_response_args.entry_len = EMBED_NULL;
    EdgeMeshV.parse_response_args.entry_off = EMBED_NULL;
    EdgeMeshParse p = EdgeMeshV.parse;
    if (p == EDGE_MESH_PARSE_HIT)
    {
        m->entry_off = eoff;
        m->entry_len = elen;
        m->st = EDGE_MESH_STATUS_HIT;
    }
    else if (p == EDGE_MESH_PARSE_MISS)
    {
        m->st = EDGE_MESH_STATUS_MISS;
    }
    else if (p == EDGE_MESH_PARSE_MALFORMED)
    {
        m->st = EDGE_MESH_STATUS_FAILED;
    }
    else if (m->got >= m->cap || t->closed(t->ctx, m->cid))
    {
        m->st = EDGE_MESH_STATUS_FAILED; // buffer full still short, or peer closed before a complete frame
    }
    EdgeMeshV.status = m->st;
}

void protocore_edge_mesh_fetch_end(const embed_u8 *work)
{
    (void)work;
    EdgeMeshFetch *m = EdgeMeshV.fetch_end_args.m;
    const EdgeFetchTransport *t = EdgeMeshV.fetch_end_args.t;

    if (m->cid >= 0 && t)
    {
        t->close(t->ctx, m->cid);
    }
    m->cid = -1;
}

/** @brief The operands and the outcome. */
EdgeMeshVars EdgeMeshV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EDGE_MESH
