// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "numeros_scribo/numeros_scribo.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_sd/edge_cache_sd.h"
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"
#include "server/web/edge_cache/edge_mesh/edge_mesh.h"
#include "shared/http_date/http_date.h"

#include <unity.h>

static embed_u8 edge_cache_work[16]; // the borrow an entry takes; EdgeCache never reads it

static embed_u8 edge_mesh_work[16]; // the borrow an entry takes; EdgeMesh never reads it

static embed_u8 tw[4096];

void setUp()
{
}
void tearDown()
{
}

static void mkcanon(char *out, embed_word cap, const char *path)
{
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(out), .cap = (embed_word)(cap),
                     .spec =
                         (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET\nexample.com\n") - 1u),
                                               "GET\nexample.com\n"},
                                              MMGR_STR,
                                              MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path))}, .nvals = 1u));
}

static void fill_entry(EdgeEntry *e, const char *canon, const char *etag, const embed_u8 *body, embed_u16 body_len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (e), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*e)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->key), .src = (canon), .cap = (EMBED_SIZEOF(e->key)));
    EdgeCacheV.key_digest_args.digest_work = tw;
    EdgeCacheV.key_digest_args.canon = e->key;
    EdgeCacheV.key_digest_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (e->key), .cap = MMGR_CARCER_MAX);
    EdgeCacheV.key_digest_args.digest = e->digest;
    EdgeCache.key_digest(edge_cache_work);
    e->status = 200;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->content_type), .src = ("text/plain"),
               .cap = (EMBED_SIZEOF(e->content_type)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (e->etag), .src = (etag), .cap = (EMBED_SIZEOF(e->etag)));
    if (body && body_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->body), .src = (body), .bytes = (body_len));
    }
    e->body_len = body_len;
    e->date_epoch = -1;
    e->expires_epoch = -1;
    e->age_hdr = 0;
    e->lifetime_s = 60;
    e->initial_age = 0;
    e->insert_ms = 0;
}

void test_request_roundtrip()
{
    embed_u8 digest[32];
    for (int i = 0; i < 32; i++)
    {
        digest[i] = (embed_u8)(i * 7 + 1);
    }
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/app.js?v=2");
    const char *vary = "Accept-Encoding\x1egzip\x1f";

    embed_u8 req[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = vary;
    EdgeMeshV.build_request_args.out = req;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(req);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 d2[32];
    char c2[PROTOCORE_EDGE_KEY_MAX];
    char v2[PROTOCORE_MESH_HDRS_MAX];
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_HIT, EdgeMeshV.parse);
    TEST_ASSERT_EQUAL_MEMORY(digest, d2, 32);
    TEST_ASSERT_EQUAL_STRING(canon, c2);
    TEST_ASSERT_EQUAL_STRING(vary, v2);
}

void test_request_incomplete_then_complete()
{
    embed_u8 digest[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (digest), .val = (embed_u8)(0xAB), .bytes = (32));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/x");
    embed_u8 req[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "Accept\x1e*\x1f";
    EdgeMeshV.build_request_args.out = req;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(req);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 3);

    embed_u8 d2[32];
    char c2[PROTOCORE_EDGE_KEY_MAX];
    char v2[PROTOCORE_MESH_HDRS_MAX];

    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = 2;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n - 1;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_HIT, EdgeMeshV.parse);
}

void test_request_malformed()
{
    embed_u8 digest[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (digest), .val = (embed_u8)(1), .bytes = (32));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/y");
    embed_u8 req[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "";
    EdgeMeshV.build_request_args.out = req;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(req);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;

    embed_u8 d2[32];
    char c2[PROTOCORE_EDGE_KEY_MAX];
    char v2[PROTOCORE_MESH_HDRS_MAX];
    embed_u8 bad = req[0];
    req[0] = 'X';
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
    req[0] = bad;
    req[3] = 9;
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
    req[3] = PROTOCORE_EDGE_MESH_OP_GET;

    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = 4;
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
}

void test_entry_frame_roundtrip()
{
    static const embed_u8 body[] = {0x00, 0xFF, 0x10, 'a', 0x00, 'z', 0x7F, 0x80};
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/img.png");
    EdgeEntry in;
    fill_entry(&in, canon, "\"etag-v1\"", body, EMBED_SIZEOF(body));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.content_encoding), .src = ("gzip"),
               .cap = (EMBED_SIZEOF(in.content_encoding)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.last_modified), .src = ("Wed, 21 Oct 2026 07:28:00 GMT"),
               .cap = (EMBED_SIZEOF(in.last_modified)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_names), .src = ("Accept-Encoding"),
               .cap = (EMBED_SIZEOF(in.vary_names)));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (in.vary_vals), .src = ("Accept-Encoding\x1egzip\x1f"),
               .cap = (EMBED_SIZEOF(in.vary_vals)));
    in.date_epoch = 1000000;
    in.expires_epoch = 1000060;
    in.age_hdr = 3;
    in.lifetime_s = 60;

    long cur = 12;
    embed_u8 frame[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    EdgeMeshV.serialize_entry_args.e = &in;
    EdgeMeshV.serialize_entry_args.current_age = cur;
    EdgeMeshV.serialize_entry_args.out = frame;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(frame);
    EdgeMesh.serialize_entry(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);

    EdgeEntry out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    embed_u32 now2 = 50000;
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = frame;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &out;
    EdgeMeshV.deserialize_entry_args.now_ms = now2;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_TRUE(EdgeMeshV.ok);

    TEST_ASSERT_EQUAL_STRING(in.key, out.key);
    TEST_ASSERT_EQUAL_INT(in.status, out.status);
    TEST_ASSERT_EQUAL_STRING(in.content_type, out.content_type);
    TEST_ASSERT_EQUAL_STRING(in.etag, out.etag);
    TEST_ASSERT_EQUAL_STRING(in.content_encoding, out.content_encoding);
    TEST_ASSERT_EQUAL_STRING(in.last_modified, out.last_modified);
    TEST_ASSERT_EQUAL_STRING(in.vary_names, out.vary_names);
    TEST_ASSERT_EQUAL_STRING(in.vary_vals, out.vary_vals);
    TEST_ASSERT_EQUAL_UINT(in.body_len, out.body_len);
    TEST_ASSERT_EQUAL_MEMORY(in.body, out.body, in.body_len);
    TEST_ASSERT_EQUAL_MEMORY(in.digest, out.digest, 32);

    TEST_ASSERT_EQUAL_INT64(in.date_epoch, out.date_epoch);
    TEST_ASSERT_EQUAL_INT64(in.expires_epoch, out.expires_epoch);
    TEST_ASSERT_EQUAL_INT(in.lifetime_s, out.lifetime_s);
    TEST_ASSERT_EQUAL_INT(in.age_hdr, out.age_hdr);
    TEST_ASSERT_EQUAL_INT(cur, out.initial_age);
    TEST_ASSERT_EQUAL_UINT32(now2, out.insert_ms);
}

void test_age_propagation()
{
    static const embed_u8 body[] = {'h', 'i'};
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/z");
    EdgeEntry peer;
    fill_entry(&peer, canon, "\"v1\"", body, EMBED_SIZEOF(body));
    peer.lifetime_s = 60;
    peer.initial_age = 5;
    peer.insert_ms = 10000;

    embed_u32 send_now = 10000 + 12000;
    EdgeCacheV.current_age_args.initial_age = peer.initial_age;
    EdgeCacheV.current_age_args.insert_ms = peer.insert_ms;
    EdgeCacheV.current_age_args.now_ms = send_now;
    EdgeCache.current_age(edge_cache_work);
    long cur = EdgeCacheV.secs;
    TEST_ASSERT_EQUAL_INT(17, cur);

    embed_u8 frame[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    EdgeMeshV.serialize_entry_args.e = &peer;
    EdgeMeshV.serialize_entry_args.current_age = cur;
    EdgeMeshV.serialize_entry_args.out = frame;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(frame);
    EdgeMesh.serialize_entry(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    EdgeEntry recv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&recv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(recv)));
    embed_u32 recv_now = 999000;
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = frame;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &recv;
    EdgeMeshV.deserialize_entry_args.now_ms = recv_now;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_TRUE(EdgeMeshV.ok);

    EdgeCacheV.current_age_args.initial_age = recv.initial_age;
    EdgeCacheV.current_age_args.insert_ms = recv.insert_ms;
    EdgeCacheV.current_age_args.now_ms = recv_now;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT(17, EdgeCacheV.secs);
    EdgeCacheV.current_age_args.initial_age = recv.initial_age;
    EdgeCacheV.current_age_args.insert_ms = recv.insert_ms;
    EdgeCacheV.current_age_args.now_ms = recv_now + 30000;
    EdgeCache.current_age(edge_cache_work);
    TEST_ASSERT_EQUAL_INT(17 + 30, EdgeCacheV.secs);

    EdgeCacheV.entry_fresh_args.e = &recv;
    EdgeCacheV.entry_fresh_args.now_ms = recv_now;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.entry_fresh_args.e = &recv;
    EdgeCacheV.entry_fresh_args.now_ms = recv_now + 42000;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_TRUE(EdgeCacheV.ok);
    EdgeCacheV.entry_fresh_args.e = &recv;
    EdgeCacheV.entry_fresh_args.now_ms = recv_now + 44000;
    EdgeCache.entry_fresh(edge_cache_work);
    TEST_ASSERT_FALSE(EdgeCacheV.ok);
}

static void build_hit_frame(embed_u8 *frame, embed_word cap, embed_word *fn_out, long current_age)
{
    static const embed_u8 body[] = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/r");
    EdgeEntry e;
    fill_entry(&e, canon, "\"rv\"", body, EMBED_SIZEOF(body));
    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = current_age;
    EdgeMeshV.serialize_entry_args.out = frame;
    EdgeMeshV.serialize_entry_args.cap = cap;
    EdgeMesh.serialize_entry(edge_mesh_work);
    *fn_out = EdgeMeshV.n;
}

void test_response_roundtrip()
{
    embed_u8 frame[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    embed_word fn = 0;
    build_hit_frame(frame, EMBED_SIZEOF(frame), &fn, 0);
    TEST_ASSERT_TRUE(fn > 0);

    embed_u8 resp[PROTOCORE_EDGE_MESH_RESP_MAX];
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = frame;
    EdgeMeshV.build_response_args.entry_len = fn;
    EdgeMeshV.build_response_args.out = resp;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(resp);
    EdgeMesh.build_response(edge_mesh_work);
    embed_word rn = EdgeMeshV.n;
    TEST_ASSERT_TRUE(rn > 0);

    embed_word eoff = 0;
    embed_word elen = 0;
    EdgeMeshV.parse_response_args.buf = resp;
    EdgeMeshV.parse_response_args.len = rn;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_HIT, EdgeMeshV.parse);
    TEST_ASSERT_EQUAL_UINT(fn, elen);
    TEST_ASSERT_EQUAL_MEMORY(frame, resp + eoff, fn);

    EdgeMeshV.parse_response_args.buf = resp;
    EdgeMeshV.parse_response_args.len = 5;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_response_args.buf = resp;
    EdgeMeshV.parse_response_args.len = rn - 1;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);

    embed_u8 miss[8];
    EdgeMeshV.build_response_args.hit = EMBED_FALSE;
    EdgeMeshV.build_response_args.entry = EMBED_NULL;
    EdgeMeshV.build_response_args.entry_len = 0;
    EdgeMeshV.build_response_args.out = miss;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(miss);
    EdgeMesh.build_response(edge_mesh_work);
    embed_word mn = EdgeMeshV.n;
    EdgeMeshV.parse_response_args.buf = miss;
    EdgeMeshV.parse_response_args.len = mn;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MISS, EdgeMeshV.parse);
}

void test_response_malformed()
{
    embed_word eoff = 0;
    embed_word elen = 0;
    embed_u8 bad_magic[6] = {'X', 'M', PROTOCORE_EDGE_MESH_VERSION, 1, 0, 0};
    EdgeMeshV.parse_response_args.buf = bad_magic;
    EdgeMeshV.parse_response_args.len = 6;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
    embed_u8 bad_status[6] = {'E', 'M', PROTOCORE_EDGE_MESH_VERSION, 5, 0, 0};
    EdgeMeshV.parse_response_args.buf = bad_status;
    EdgeMeshV.parse_response_args.len = 6;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
    embed_u8 zero_len[6] = {'E', 'M', PROTOCORE_EDGE_MESH_VERSION, 1, 0, 0};
    EdgeMeshV.parse_response_args.buf = zero_len;
    EdgeMeshV.parse_response_args.len = 6;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
}

typedef struct
{
    const embed_u8 *data;
    embed_word len, cursor, throttle;
    embed_bool closes;
    int open_ret;
    embed_bool send_ok;
    int reads;
} MockPeer;
static int p_open(void *c, const char *h, embed_u16 p, embed_u32 t)
{
    (void)h;
    (void)p;
    (void)t;
    return ((MockPeer *)c)->open_ret;
}
static embed_bool p_send(void *c, int cid, const void *d, embed_word l)
{
    (void)cid;
    (void)d;
    (void)l;
    return ((MockPeer *)c)->send_ok;
}
static embed_word p_read(void *c, int cid, embed_u8 *buf, embed_word cap)
{
    (void)cid;
    MockPeer *m = (MockPeer *)c;
    m->reads++;
    embed_word avail = m->len - m->cursor;
    embed_word n = avail < cap ? avail : cap;
    if (m->throttle && n > m->throttle)
    {
        n = m->throttle;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (m->data + m->cursor), .bytes = (n));
    m->cursor += n;
    return n;
}
static embed_bool p_closed(void *c, int cid)
{
    (void)cid;
    MockPeer *m = (MockPeer *)c;
    return m->closes && m->cursor >= m->len;
}
static void p_close(void *c, int cid)
{
    (void)c;
    (void)cid;
}

static embed_bool p_connected(void *c, int cid)
{
    (void)cid;
    return ((MockPeer *)c)->open_ret >= 0;
}
static EdgeFetchTransport peer_transport(MockPeer *m)
{
    EdgeFetchTransport t;
    t.open = p_open;
    t.connected = p_connected;
    t.send = p_send;
    t.read = p_read;
    t.closed = p_closed;
    t.close = p_close;
    t.ctx = m;
    return t;
}
static EdgeMeshStatus run_mesh(EdgeMeshFetch *m, const EdgeFetchTransport *t, embed_u32 now)
{
    for (int i = 0; i < 100000 && m->st == EDGE_MESH_STATUS_PENDING; i++)
    {
        EdgeMeshV.fetch_pump_args.m = m;
        EdgeMeshV.fetch_pump_args.t = t;
        EdgeMeshV.fetch_pump_args.now_ms = now;
        EdgeMesh.fetch_pump(edge_mesh_work);
    }
    return m->st;
}

static embed_u8 g_rbuf[PROTOCORE_EDGE_MESH_RESP_MAX];

void test_requester_hit()
{
    embed_u8 frame[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    embed_word fn = 0;
    build_hit_frame(frame, EMBED_SIZEOF(frame), &fn, 3);
    embed_u8 resp[PROTOCORE_EDGE_MESH_RESP_MAX];
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = frame;
    EdgeMeshV.build_response_args.entry_len = fn;
    EdgeMeshV.build_response_args.out = resp;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(resp);
    EdgeMesh.build_response(edge_mesh_work);
    embed_word rn = EdgeMeshV.n;

    MockPeer m = {resp, rn, 0, 4, EMBED_TRUE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = resp;
    EdgeMeshV.fetch_begin_args.req_len = 8;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_HIT, run_mesh(&mf, &t, 1000));
    TEST_ASSERT_EQUAL_UINT(fn, mf.entry_len);

    EdgeEntry got;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = mf.buf + mf.entry_off;
    EdgeMeshV.deserialize_entry_args.len = mf.entry_len;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 2000;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_TRUE(EdgeMeshV.ok);
    TEST_ASSERT_EQUAL_MEMORY(frame, mf.buf + mf.entry_off, fn);
    TEST_ASSERT_EQUAL_UINT(7, got.body_len);
    TEST_ASSERT_EQUAL_MEMORY("payload", got.body, 7);
    EdgeMeshV.fetch_end_args.m = &mf;
    EdgeMeshV.fetch_end_args.t = &t;
    EdgeMesh.fetch_end(edge_mesh_work);
}

void test_requester_miss()
{
    embed_u8 resp[8];
    EdgeMeshV.build_response_args.hit = EMBED_FALSE;
    EdgeMeshV.build_response_args.entry = EMBED_NULL;
    EdgeMeshV.build_response_args.entry_len = 0;
    EdgeMeshV.build_response_args.out = resp;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(resp);
    EdgeMesh.build_response(edge_mesh_work);
    embed_word rn = EdgeMeshV.n;
    MockPeer m = {resp, rn, 0, 0, EMBED_TRUE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = resp;
    EdgeMeshV.fetch_begin_args.req_len = 8;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_MISS, run_mesh(&mf, &t, 1000));
}

void test_requester_open_fail()
{
    MockPeer m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, -1, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
}

void test_requester_send_fail()
{
    MockPeer m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, 7, EMBED_FALSE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
}

void test_requester_timeout()
{

    embed_u8 partial[4] = {'E', 'M', PROTOCORE_EDGE_MESH_VERSION, 1};
    MockPeer m = {partial, EMBED_SIZEOF(partial), 0, 0, EMBED_FALSE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = &t;
    EdgeMeshV.fetch_pump_args.now_ms = 1000;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_PENDING, EdgeMeshV.status);
    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = &t;
    EdgeMeshV.fetch_pump_args.now_ms = 1000 + PROTOCORE_MESH_QUERY_MS + 1;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, EdgeMeshV.status);
}

void test_requester_peer_closed_early()
{
    embed_u8 partial[5] = {'E', 'M', PROTOCORE_EDGE_MESH_VERSION, 1, 0};
    MockPeer m = {partial, EMBED_SIZEOF(partial), 0, 0, EMBED_TRUE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, run_mesh(&mf, &t, 1000));
}

void test_requester_malformed()
{
    embed_u8 junk[6] = {'X', 'X', 0, 0, 0, 0};
    MockPeer m = {junk, EMBED_SIZEOF(junk), 0, 0, EMBED_TRUE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, run_mesh(&mf, &t, 1000));
}

void test_parse_short_and_bad_prefixes()
{
    embed_word eoff = 0;
    embed_word elen = 0;

    embed_u8 ok[6] = {'E', 'M', PROTOCORE_EDGE_MESH_VERSION, 0, 0, 0};
    EdgeMeshV.parse_response_args.buf = ok;
    EdgeMeshV.parse_response_args.len = 0;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_response_args.buf = ok;
    EdgeMeshV.parse_response_args.len = 1;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_response_args.buf = ok;
    EdgeMeshV.parse_response_args.len = 2;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_response_args.buf = ok;
    EdgeMeshV.parse_response_args.len = 3;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);

    embed_u8 m1[4] = {'E', 'X', PROTOCORE_EDGE_MESH_VERSION, 0};
    EdgeMeshV.parse_response_args.buf = m1;
    EdgeMeshV.parse_response_args.len = 1;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_response_args.buf = m1;
    EdgeMeshV.parse_response_args.len = 2;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);

    embed_u8 v1[4] = {'E', 'M', (embed_u8)(PROTOCORE_EDGE_MESH_VERSION + 1), 0};
    EdgeMeshV.parse_response_args.buf = v1;
    EdgeMeshV.parse_response_args.len = 2;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    EdgeMeshV.parse_response_args.buf = v1;
    EdgeMeshV.parse_response_args.len = 3;
    EdgeMeshV.parse_response_args.entry_off = &eoff;
    EdgeMeshV.parse_response_args.entry_len = &elen;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
}

void test_build_request_guards()
{
    embed_u8 digest[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (digest), .val = (embed_u8)(5), .bytes = (EMBED_SIZEOF(digest)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/g");
    embed_u8 out[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = EMBED_NULL;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "";
    EdgeMeshV.build_request_args.out = out;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_request(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = EMBED_NULL;
    EdgeMeshV.build_request_args.req_hdrs = "";
    EdgeMeshV.build_request_args.out = out;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_request(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "";
    EdgeMeshV.build_request_args.out = EMBED_NULL;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_request(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "";
    EdgeMeshV.build_request_args.out = out;
    EdgeMeshV.build_request_args.cap = 8;
    EdgeMesh.build_request(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);

    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = EMBED_NULL;
    EdgeMeshV.build_request_args.out = out;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_EQUAL_UINT(
        2 + 1 + 1 + 32 + 2 + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (canon), .cap = MMGR_CARCER_MAX) + 2, n);
}

void test_parse_request_incomplete_at_every_field()
{
    embed_u8 digest[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (digest), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(digest)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/cdn/fields");
    embed_u8 req[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "A\x1e"
                                            "b\x1f";
    EdgeMeshV.build_request_args.out = req;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(req);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 d2[32];
    char c2[PROTOCORE_EDGE_KEY_MAX];
    char v2[PROTOCORE_MESH_HDRS_MAX];

    for (embed_word l = 4; l < n; l++)
    {
        EdgeMeshV.parse_request_args.buf = req;
        EdgeMeshV.parse_request_args.len = l;
        EdgeMeshV.parse_request_args.digest_out = d2;
        EdgeMeshV.parse_request_args.canon_out = c2;
        EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
        EdgeMeshV.parse_request_args.hdrs_out = v2;
        EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
        EdgeMesh.parse_request(edge_mesh_work);
        TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_INCOMPLETE, EdgeMeshV.parse);
    }
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_HIT, EdgeMeshV.parse);
}

void test_parse_request_hdrs_too_long_for_destination()
{
    embed_u8 digest[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (digest), .val = (embed_u8)(1), .bytes = (EMBED_SIZEOF(digest)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/h");
    char hdrs[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hdrs), .val = (embed_u8)('h'), .bytes = (EMBED_SIZEOF(hdrs) - 1));
    hdrs[EMBED_SIZEOF(hdrs) - 1] = '\0';
    embed_u8 req[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = hdrs;
    EdgeMeshV.build_request_args.out = req;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(req);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 d2[32];
    char c2[PROTOCORE_EDGE_KEY_MAX];
    char v2[16];
    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = d2;
    EdgeMeshV.parse_request_args.canon_out = c2;
    EdgeMeshV.parse_request_args.canon_cap = EMBED_SIZEOF(c2);
    EdgeMeshV.parse_request_args.hdrs_out = v2;
    EdgeMeshV.parse_request_args.hdrs_cap = EMBED_SIZEOF(v2);
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_MALFORMED, EdgeMeshV.parse);
}

void test_parse_request_null_outputs()
{
    embed_u8 digest[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (digest), .val = (embed_u8)(9), .bytes = (EMBED_SIZEOF(digest)));
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/n");
    embed_u8 req[PROTOCORE_EDGE_MESH_REQ_MAX];
    EdgeMeshV.build_request_args.digest = digest;
    EdgeMeshV.build_request_args.canon = canon;
    EdgeMeshV.build_request_args.req_hdrs = "x";
    EdgeMeshV.build_request_args.out = req;
    EdgeMeshV.build_request_args.cap = EMBED_SIZEOF(req);
    EdgeMesh.build_request(edge_mesh_work);
    embed_word n = EdgeMeshV.n;

    EdgeMeshV.parse_request_args.buf = req;
    EdgeMeshV.parse_request_args.len = n;
    EdgeMeshV.parse_request_args.digest_out = EMBED_NULL;
    EdgeMeshV.parse_request_args.canon_out = EMBED_NULL;
    EdgeMeshV.parse_request_args.canon_cap = PROTOCORE_EDGE_KEY_MAX;
    EdgeMeshV.parse_request_args.hdrs_out = EMBED_NULL;
    EdgeMeshV.parse_request_args.hdrs_cap = PROTOCORE_MESH_HDRS_MAX;
    EdgeMesh.parse_request(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_HIT, EdgeMeshV.parse);
}

void test_serialize_entry_guards_and_clamps()
{
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/s");
    EdgeEntry e;
    fill_entry(&e, canon, "\"s\"", (const embed_u8 *)"body", 4);
    embed_u8 out[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    EdgeMeshV.serialize_entry_args.e = EMBED_NULL;
    EdgeMeshV.serialize_entry_args.current_age = 0;
    EdgeMeshV.serialize_entry_args.out = out;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.serialize_entry(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = 0;
    EdgeMeshV.serialize_entry_args.out = EMBED_NULL;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.serialize_entry(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = 0;
    EdgeMeshV.serialize_entry_args.out = out;
    EdgeMeshV.serialize_entry_args.cap = PROTOCORE_EDGE_MESH_TRAILER - 1;
    EdgeMesh.serialize_entry(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = 0;
    EdgeMeshV.serialize_entry_args.out = out;
    EdgeMeshV.serialize_entry_args.cap = PROTOCORE_EDGE_MESH_TRAILER + 4;
    EdgeMesh.serialize_entry(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);

    EdgeEntry got;

    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = -5;
    EdgeMeshV.serialize_entry_args.out = out;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.serialize_entry(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = out;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 1234;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_TRUE(EdgeMeshV.ok);
    TEST_ASSERT_EQUAL_INT(0, got.initial_age);

    e.lifetime_s = -1;
    e.age_hdr = -2;
    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = 0;
    EdgeMeshV.serialize_entry_args.out = out;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.serialize_entry(edge_mesh_work);
    n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = out;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 1234;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_TRUE(EdgeMeshV.ok);
    TEST_ASSERT_EQUAL_INT(0, got.lifetime_s);
    TEST_ASSERT_EQUAL_INT(0, got.age_hdr);
}

void test_deserialize_entry_guards()
{
    char canon[PROTOCORE_EDGE_KEY_MAX];
    mkcanon(canon, EMBED_SIZEOF(canon), "/d");
    EdgeEntry e;
    fill_entry(&e, canon, "\"d\"", (const embed_u8 *)"xy", 2);
    embed_u8 frame[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    EdgeMeshV.serialize_entry_args.e = &e;
    EdgeMeshV.serialize_entry_args.current_age = 1;
    EdgeMeshV.serialize_entry_args.out = frame;
    EdgeMeshV.serialize_entry_args.cap = EMBED_SIZEOF(frame);
    EdgeMesh.serialize_entry(edge_mesh_work);
    embed_word n = EdgeMeshV.n;
    TEST_ASSERT_TRUE(n > 0);

    EdgeEntry got;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = EMBED_NULL;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 0;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_FALSE(EdgeMeshV.ok);
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = frame;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = EMBED_NULL;
    EdgeMeshV.deserialize_entry_args.now_ms = 0;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_FALSE(EdgeMeshV.ok);
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = frame;
    EdgeMeshV.deserialize_entry_args.len = PROTOCORE_EDGE_MESH_TRAILER - 1;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 0;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_FALSE(EdgeMeshV.ok);

    embed_u8 save = frame[PROTOCORE_EDGE_MESH_TRAILER];
    frame[PROTOCORE_EDGE_MESH_TRAILER] = 0x7F;
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = frame;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 0;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_FALSE(EdgeMeshV.ok);
    frame[PROTOCORE_EDGE_MESH_TRAILER] = save;
    EdgeMeshV.deserialize_entry_args.entry_buf = tw;
    EdgeMeshV.deserialize_entry_args.buf = frame;
    EdgeMeshV.deserialize_entry_args.len = n;
    EdgeMeshV.deserialize_entry_args.e = &got;
    EdgeMeshV.deserialize_entry_args.now_ms = 0;
    EdgeMesh.deserialize_entry(edge_mesh_work);
    TEST_ASSERT_TRUE(EdgeMeshV.ok);
}

void test_build_response_guards()
{
    embed_u8 out[64];
    embed_u8 entry[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EdgeMeshV.build_response_args.hit = EMBED_FALSE;
    EdgeMeshV.build_response_args.entry = EMBED_NULL;
    EdgeMeshV.build_response_args.entry_len = 0;
    EdgeMeshV.build_response_args.out = EMBED_NULL;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_response_args.hit = EMBED_FALSE;
    EdgeMeshV.build_response_args.entry = EMBED_NULL;
    EdgeMeshV.build_response_args.entry_len = 0;
    EdgeMeshV.build_response_args.out = out;
    EdgeMeshV.build_response_args.cap = 3;
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = EMBED_NULL;
    EdgeMeshV.build_response_args.entry_len = 8;
    EdgeMeshV.build_response_args.out = out;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = entry;
    EdgeMeshV.build_response_args.entry_len = 0;
    EdgeMeshV.build_response_args.out = out;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = entry;
    EdgeMeshV.build_response_args.entry_len = 0x10000;
    EdgeMeshV.build_response_args.out = out;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = entry;
    EdgeMeshV.build_response_args.entry_len = 100;
    EdgeMeshV.build_response_args.out = out;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(0, EdgeMeshV.n);
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = entry;
    EdgeMeshV.build_response_args.entry_len = 8;
    EdgeMeshV.build_response_args.out = out;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(out);
    EdgeMesh.build_response(edge_mesh_work);
    TEST_ASSERT_EQUAL_UINT(4 + 2 + 8, EdgeMeshV.n);
}

void test_parse_response_null_outputs()
{
    embed_u8 frame[PROTOCORE_EDGE_MESH_ENTRY_MAX];
    embed_word fn = 0;
    build_hit_frame(frame, EMBED_SIZEOF(frame), &fn, 0);
    TEST_ASSERT_TRUE(fn > 0);
    embed_u8 resp[PROTOCORE_EDGE_MESH_RESP_MAX];
    EdgeMeshV.build_response_args.hit = EMBED_TRUE;
    EdgeMeshV.build_response_args.entry = frame;
    EdgeMeshV.build_response_args.entry_len = fn;
    EdgeMeshV.build_response_args.out = resp;
    EdgeMeshV.build_response_args.cap = EMBED_SIZEOF(resp);
    EdgeMesh.build_response(edge_mesh_work);
    embed_word rn = EdgeMeshV.n;
    TEST_ASSERT_TRUE(rn > 0);
    EdgeMeshV.parse_response_args.buf = resp;
    EdgeMeshV.parse_response_args.len = rn;
    EdgeMeshV.parse_response_args.entry_off = EMBED_NULL;
    EdgeMeshV.parse_response_args.entry_len = EMBED_NULL;
    EdgeMesh.parse_response(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_PARSE_HIT, EdgeMeshV.parse);
}

void test_requester_begin_argument_guards()
{
    MockPeer m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    const embed_u8 req[1] = {'x'};
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = EMBED_NULL;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = EMBED_NULL;
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = EMBED_NULL;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 0;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = EMBED_NULL;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);

    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = PROTOCORE_EDGE_MESH_RESP_MAX - 1;
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, mf.st);
    TEST_ASSERT_EQUAL_INT(-1, mf.cid);
}

void test_requester_pump_guards()
{
    MockPeer m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    const embed_u8 req[1] = {'x'};
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_PENDING, mf.st);

    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = EMBED_NULL;
    EdgeMeshV.fetch_pump_args.now_ms = 1000;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, EdgeMeshV.status);

    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = &t;
    EdgeMeshV.fetch_pump_args.now_ms = 1000;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, EdgeMeshV.status);
    TEST_ASSERT_EQUAL_UINT(0, m.cursor);

    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 1;
    EdgeMeshV.fetch_begin_args.request = req;
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    mf.cid = -1;
    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = &t;
    EdgeMeshV.fetch_pump_args.now_ms = 1000;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, EdgeMeshV.status);
}

static embed_u8 g_flood[PROTOCORE_EDGE_MESH_RESP_MAX];

void test_requester_buffer_full_without_a_frame()
{

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_flood), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(g_flood)));
    g_flood[0] = PROTOCORE_EDGE_MESH_MAGIC0;
    g_flood[1] = PROTOCORE_EDGE_MESH_MAGIC1;
    g_flood[2] = PROTOCORE_EDGE_MESH_VERSION;
    g_flood[3] = 1;
    g_flood[4] = 0xFF;
    g_flood[5] = 0xFF;
    MockPeer m = {g_flood, EMBED_SIZEOF(g_flood), 0, 0, EMBED_FALSE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = &t;
    EdgeMeshV.fetch_pump_args.now_ms = 1000;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, EdgeMeshV.status);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(g_rbuf), mf.got);
}

void test_requester_pump_skips_the_read_when_the_buffer_is_already_full()
{

    static embed_u8 hdr[6] = {'E', 'M', PROTOCORE_EDGE_MESH_VERSION, 1, 0xFF, 0xFF};
    MockPeer m = {hdr, EMBED_SIZEOF(hdr), 0, 0, EMBED_FALSE, 7, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_PENDING, mf.st);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_rbuf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_rbuf)));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_rbuf), .src = (hdr), .bytes = (EMBED_SIZEOF(hdr)));
    mf.got = mf.cap;
    m.reads = 0;
    EdgeMeshV.fetch_pump_args.m = &mf;
    EdgeMeshV.fetch_pump_args.t = &t;
    EdgeMeshV.fetch_pump_args.now_ms = 1000;
    EdgeMesh.fetch_pump(edge_mesh_work);
    TEST_ASSERT_EQUAL(EDGE_MESH_STATUS_FAILED, EdgeMeshV.status);
    TEST_ASSERT_EQUAL_INT(0, m.reads);
    TEST_ASSERT_EQUAL_UINT(mf.cap, mf.got);
    TEST_ASSERT_EQUAL_UINT(0, m.cursor);
}

void test_requester_end_without_a_connection()
{
    MockPeer m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, -1, EMBED_TRUE};
    EdgeFetchTransport t = peer_transport(&m);
    EdgeMeshFetch mf;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL_INT(-1, mf.cid);
    EdgeMeshV.fetch_end_args.m = &mf;
    EdgeMeshV.fetch_end_args.t = &t;
    EdgeMesh.fetch_end(edge_mesh_work);
    TEST_ASSERT_EQUAL_INT(-1, mf.cid);

    m.open_ret = 7;
    EdgeMeshV.fetch_begin_args.m = &mf;
    EdgeMeshV.fetch_begin_args.t = &t;
    EdgeMeshV.fetch_begin_args.host = "peer";
    EdgeMeshV.fetch_begin_args.port = 7645;
    EdgeMeshV.fetch_begin_args.request = (const embed_u8 *)"x";
    EdgeMeshV.fetch_begin_args.req_len = 1;
    EdgeMeshV.fetch_begin_args.buf = g_rbuf;
    EdgeMeshV.fetch_begin_args.cap = EMBED_SIZEOF(g_rbuf);
    EdgeMeshV.fetch_begin_args.now_ms = 1000;
    EdgeMesh.fetch_begin(edge_mesh_work);
    TEST_ASSERT_EQUAL_INT(7, mf.cid);
    EdgeMeshV.fetch_end_args.m = &mf;
    EdgeMeshV.fetch_end_args.t = EMBED_NULL;
    EdgeMesh.fetch_end(edge_mesh_work);
    TEST_ASSERT_EQUAL_INT(-1, mf.cid);
}
