// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Same reason as test_quic_conn: this suite reads the engine's stream table. Thus it compiles
// h3_conn.c into itself and not widening h3_conn.h. The env's src list drops h3_conn.c.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/h3_conn/h3_conn.c"
#include "network_drivers/presentation/http/http3/h3_frame/h3_frame.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.c"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "shared/octets/octets.h"

#include <unity.h>

static embed_u8 qpack_work[16]; // the borrow an entry takes; Qpack never reads it

static embed_u8 h3_frame_work[16]; // the borrow an entry takes; H3Frame never reads it

static embed_u8 quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

void setUp()
{
}
void tearDown()
{
}

static char g_method[32], g_path[64], g_auth[64], g_agent[1500];
static embed_u8 g_body[64];
static embed_word g_body_len;
static embed_u64 g_sid;
static int g_requests;
static int g_fields;

// Keep the value of the field when its name is @p want.
static void keep_field(char *dst, embed_word cap, const char *want, const char *name, embed_word nlen,
                       const char *value, embed_word vlen)
{
    const embed_word want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = 32u);
    if (nlen == want_len && protocore_octets_eq(name, want, nlen))
    {
        TEST_ASSERT_LESS_THAN(cap, vlen);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = value, .bytes = vlen);
        dst[vlen] = '\0';
    }
}

static void on_field(void *, embed_u8 *, embed_u64 sid, const char *name, embed_word nlen, const char *value,
                     embed_word vlen)
{
    if (g_fields == 0)
    {
        g_method[0] = g_path[0] = g_auth[0] = g_agent[0] = '\0';
    }
    g_fields++;
    g_sid = sid;
    keep_field(g_method, EMBED_SIZEOF(g_method), ":method", name, nlen, value, vlen);
    keep_field(g_path, EMBED_SIZEOF(g_path), ":path", name, nlen, value, vlen);
    keep_field(g_auth, EMBED_SIZEOF(g_auth), ":authority", name, nlen, value, vlen);
    keep_field(g_agent, EMBED_SIZEOF(g_agent), "user-agent", name, nlen, value, vlen);
}

static void on_request(void *, embed_u8 *, embed_u64 sid, const embed_u8 *body, embed_word body_len)
{
    TEST_ASSERT_EQUAL_UINT64(g_sid, sid);
    g_body_len = body_len < EMBED_SIZEOF(g_body) ? body_len : EMBED_SIZEOF(g_body);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_body), .src = (body), .bytes = (g_body_len));
    g_requests++;
    g_fields = 0;
}

static embed_u8 g_qc_ctx[PROTOCORE_QUIC_CONN_CTX_BORROW];
static embed_u8 g_qc_b[PROTOCORE_QUIC_CONN_BORROW];
static embed_u8 g_qc2_ctx[PROTOCORE_QUIC_CONN_CTX_BORROW];
static embed_u8 g_qc2_b[PROTOCORE_QUIC_CONN_BORROW];
#define g_qc (*QUIC_CTX(g_qc_ctx))
#define g_qc2 (*QUIC_CTX(g_qc2_ctx))

static void minimal_qc(QuicConnCtx *qc)
{
    // The span belongs to the connection. Each stream gets its pointers into it again.
    embed_u8 *b = qc->b;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (qc), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*qc)));
    qc->b = b;
    quic_conn_slot_storage(qc);
    for (int i = 0; i < 3; i++)
    {
        qc->space[i].largest_acked = -1;
    }
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        qc->streams[i].id = 0xFFFFFFFFFFFFFFFFull;
    }
}

static void established_qc(QuicConnCtx *qc)
{
    minimal_qc(qc);
    qc->tls.ap_keys_ready = EMBED_TRUE;
}

static QuicStream *find_stream(QuicConnCtx *qc, embed_u64 id)
{
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (qc->streams[i].id == id)
        {
            return &qc->streams[i];
        }
    }
    return EMBED_NULL;
}

// Give bytes of a stream to the engine. The transport has the stream of a request before that. Thus an answer can go
// out on it.
static void stream_bytes(embed_u64 id, const embed_u8 *data, embed_word len, embed_bool fin)
{
    if ((id & 3u) == 0u)
    {
        (void)stream_get(&g_qc, id, EMBED_TRUE);
    }
    g_qc.cb.on_stream_data(g_qc.cb.app, g_qc_ctx, id, data, len, fin);
}

static embed_u8 g_h3_b[PROTOCORE_H3_CONN_BORROW];
#define g_h3 (*H3_CTX(g_h3_b))

static embed_u8 g_h3b_b[PROTOCORE_H3_CONN_BORROW];
#define g_h3b (*H3_CTX(g_h3b_b))

static H3Stream *find_h3(H3ConnCtx *h3, embed_u64 id)
{
    for (embed_word i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        if (h3->streams[i].role != H3_ROLE_FREE && h3->streams[i].id == id)
        {
            return &h3->streams[i];
        }
    }
    return EMBED_NULL;
}

static char e_status[8], e_ctype[32];
static embed_bool protocore_resp_emit(void *, const char *name, embed_word nlen, const char *value, embed_word vlen)
{
    if (nlen == 7 && ((int)protocore_octets_eq(name, ":status", 7)))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e_status), .src = (value), .bytes = (vlen));
        e_status[vlen] = '\0';
    }
    else if (nlen == 12 && ((int)protocore_octets_eq(name, "content-type", 12)))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e_ctype), .src = (value), .bytes = (vlen));
        e_ctype[vlen] = '\0';
    }
    return EMBED_TRUE;
}

// Send a whole response in two steps: the head, then the body.
static embed_bool answer(embed_u8 *h3, embed_u64 stream_id, const char *head, const void *body, embed_word len)
{
    H3ConnV.respond_args.stream_id = stream_id;
    H3ConnV.respond_args.head = head;
    H3ConnV.respond_args.head_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = head, .cap = 512u);
    H3ConnV.respond_args.end = (embed_bool)(len == 0u);
    H3Conn.respond_head(h3);
    if (!H3ConnV.ok || len == 0u)
    {
        return H3ConnV.ok;
    }
    H3ConnV.respond_args.data = (const embed_u8 *)body;
    H3ConnV.respond_args.data_len = len;
    H3ConnV.respond_args.end = EMBED_TRUE;
    H3Conn.respond_data(h3);
    return H3ConnV.ok;
}

void test_request_dispatch_and_response()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);
    TEST_ASSERT_NOT_NULL(g_qc.cb.on_stream_data);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/index.html", 11);
    bp += qpack_n;
    qpack_n =
        Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":authority", 10, "example.org", 11);
    bp += qpack_n;
    embed_u8 req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;

    stream_bytes(0, req, rp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("GET", g_method);
    TEST_ASSERT_EQUAL_STRING("/index.html", g_path);
    TEST_ASSERT_EQUAL_STRING("example.org", g_auth);
    TEST_ASSERT_EQUAL_UINT(0, g_body_len);

    (void)answer(g_h3_b, 0, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", (const embed_u8 *)"hello", 5);
    TEST_ASSERT_TRUE(H3ConnV.ok);
    QuicStream *st = find_stream(&g_qc, 0);
    TEST_ASSERT_NOT_NULL(st);

    embed_word off = 0;
    embed_bool saw_headers = EMBED_FALSE, saw_data = EMBED_FALSE;
    char scratch[128];
    e_status[0] = e_ctype[0] = '\0';
    while (off < st->tx_have)
    {
        H3FrameHeader fr;
        embed_bool h3_frame_ok = H3Frame.parse_header(h3_frame_work, st->tx + off, st->tx_have - off, &fr);
        TEST_ASSERT_TRUE(h3_frame_ok);
        const embed_u8 *fp = st->tx + off + fr.header_len;
        if (fr.type == H3_HEADERS)
        {
            Qpack.decode(qpack_work, fp, (embed_word)fr.length, scratch, EMBED_SIZEOF(scratch), protocore_resp_emit,
                         EMBED_NULL);
            saw_headers = EMBED_TRUE;
        }
        else if (fr.type == H3_DATA)
        {
            TEST_ASSERT_EQUAL_UINT(5, (embed_word)fr.length);
            TEST_ASSERT_EQUAL_UINT8_ARRAY("hello", fp, 5);
            saw_data = EMBED_TRUE;
        }
        off += fr.header_len + (embed_word)fr.length;
    }
    TEST_ASSERT_TRUE(saw_headers);
    TEST_ASSERT_TRUE(saw_data);
    TEST_ASSERT_EQUAL_STRING("200", e_status);
    TEST_ASSERT_EQUAL_STRING("text/plain", e_ctype);
}

void test_post_with_body()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "POST", 4);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/submit", 7);
    bp += qpack_n;
    embed_u8 req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;
    h3_frame_n = H3Frame.build_data(h3_frame_work, req + rp, EMBED_SIZEOF(req) - rp, (const embed_u8 *)"name=x", 6);
    rp += h3_frame_n;

    stream_bytes(4, req, rp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("POST", g_method);
    TEST_ASSERT_EQUAL_STRING("/submit", g_path);
    TEST_ASSERT_EQUAL_UINT(6, g_body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("name=x", g_body, 6);
}

void test_control_stream_settings_sent()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    g_qc.cb.on_handshake_done(g_qc.cb.app, g_qc_ctx);
    QuicStream *ctrl = find_stream(&g_qc, 3);
    TEST_ASSERT_NOT_NULL(ctrl);

    embed_u64 type = 0;
    embed_word c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, ctrl->tx, ctrl->tx_have, &type, &c);
    TEST_ASSERT_TRUE(quic_varint_ok);
    TEST_ASSERT_EQUAL_UINT64(0x00, type);
    H3FrameHeader fr;
    embed_bool h3_frame_ok = H3Frame.parse_header(h3_frame_work, ctrl->tx + c, ctrl->tx_have - c, &fr);
    TEST_ASSERT_TRUE(h3_frame_ok);
    TEST_ASSERT_EQUAL_UINT64(H3_SETTINGS, fr.type);

    TEST_ASSERT_NOT_NULL(find_stream(&g_qc, 7));
    TEST_ASSERT_NOT_NULL(find_stream(&g_qc, 11));
}

void test_client_control_stream_settings()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 s[64];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, s, EMBED_SIZEOF(s), 0x00);
    embed_word sp = quic_varint_n;
    const embed_u64 ids[] = {H3_SETTINGS_MAX_FIELD_SECTION_SIZE};
    const embed_u64 vals[] = {12345};
    embed_word h3_frame_n = H3Frame.build_settings(h3_frame_work, s + sp, EMBED_SIZEOF(s) - sp, ids, vals, 1);
    sp += h3_frame_n;
    stream_bytes(2, s, sp, EMBED_FALSE);

    H3Stream *st = find_h3(&g_h3, 2);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_CONTROL, st->role);
    TEST_ASSERT_EQUAL_UINT64(12345, g_h3.peer_settings.max_field_section_size);
}

void test_client_uni_stream_types()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 t;
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, &t, 1, 0x02);
    embed_word n = quic_varint_n;
    stream_bytes(6, &t, n, EMBED_FALSE);
    quic_varint_n = QuicVarint.encode(quic_varint_work, &t, 1, 0x03);
    n = quic_varint_n;
    stream_bytes(10, &t, n, EMBED_FALSE);
    quic_varint_n = QuicVarint.encode(quic_varint_work, &t, 1, 0x1f);
    n = quic_varint_n;
    stream_bytes(14, &t, n, EMBED_FALSE);

    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_QPACK_ENC, find_h3(&g_h3, 6)->role);
    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_QPACK_DEC, find_h3(&g_h3, 10)->role);
    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_OTHER_UNI, find_h3(&g_h3, 14)->role);
}

void test_handshake_done_idempotent()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    g_qc.cb.on_handshake_done(g_qc.cb.app, g_qc_ctx);
    QuicStream *ctrl = find_stream(&g_qc, 3);
    TEST_ASSERT_NOT_NULL(ctrl);
    embed_word first = ctrl->tx_have;
    g_qc.cb.on_handshake_done(g_qc.cb.app, g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(first, ctrl->tx_have);
}

void test_malformed_request_frame()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 hdr[8];
    embed_word h3_frame_n = H3Frame.write_header(h3_frame_work, hdr, EMBED_SIZEOF(hdr), H3_HEADERS, 9999);
    embed_word hp = h3_frame_n;
    stream_bytes(0, hdr, hp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, g_requests);

    embed_u8 junk[1] = {0xC0};
    stream_bytes(4, junk, EMBED_SIZEOF(junk), EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, g_requests);
}

void test_respond_body_too_large()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);
    static embed_u8 big[PROTOCORE_H3_STREAM_BUF + 200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(big)));
    (void)answer(g_h3_b, 0, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", big, EMBED_SIZEOF(big));
    TEST_ASSERT_FALSE(H3ConnV.ok);
}

void test_stream_pool_full()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 b = 0x00;
    for (embed_u64 i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        stream_bytes(i * 4, &b, 1, EMBED_FALSE);
    }

    embed_u8 block[64];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/x", 2);
    bp += qpack_n;
    embed_u8 req[128];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;
    stream_bytes((embed_u64)PROTOCORE_H3_MAX_STREAMS * 4, req, rp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, g_requests);
}

void test_uni_stream_partial_type()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 b0 = 0x40;
    stream_bytes(2, &b0, 1, EMBED_FALSE);
    TEST_ASSERT_FALSE(find_h3(&g_h3, 2)->type_read);
    embed_u8 b1 = 0x00;
    stream_bytes(2, &b1, 1, EMBED_FALSE);
    TEST_ASSERT_TRUE(find_h3(&g_h3, 2)->type_read);
    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_CONTROL, find_h3(&g_h3, 2)->role);
}

void test_a_field_is_whole()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    const char *m = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, m, 26);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/", 1);
    bp += qpack_n;
    embed_u8 req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;
    stream_bytes(0, req, rp, EMBED_TRUE);

    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("ABCDEFGHIJKLMNOPQRSTUVWXYZ", g_method);
}

void test_h3_pseudo_header_name_variants()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 block[256];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":scheme", 7, "https", 5);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, "hello", 5, "world", 5);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, "user-agent", 10, "curl", 4);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, "abc", 3, "z", 1);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/ok", 3);
    bp += qpack_n;
    embed_u8 req[512];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;

    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_auth), .src = ("unset"), .cap = MMGR_CARCER_MAX);
    stream_bytes(0, req, rp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("GET", g_method);
    TEST_ASSERT_EQUAL_STRING("/ok", g_path);
    TEST_ASSERT_EQUAL_STRING("", g_auth);
}

void test_h3_request_unknown_frame_and_empty_data()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "POST", 4);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/u", 2);
    bp += qpack_n;

    embed_u8 req[512];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;
    h3_frame_n = H3Frame.build_data(h3_frame_work, req + rp, EMBED_SIZEOF(req) - rp, EMBED_NULL, 0);
    rp += h3_frame_n;
    h3_frame_n = H3Frame.build_data(h3_frame_work, req + rp, EMBED_SIZEOF(req) - rp, (const embed_u8 *)"body", 4);
    rp += h3_frame_n;

    stream_bytes(0, req, rp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("POST", g_method);
    TEST_ASSERT_EQUAL_UINT(4, g_body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("body", g_body, 4);
}

void test_h3_control_only_frames_on_a_request_stream()
{
    static const embed_u64 only_control[] = {H3_SETTINGS, H3_GOAWAY, H3_MAX_PUSH_ID, H3_CANCEL_PUSH};
    for (embed_word i = 0; i < EMBED_SIZEOF(only_control) / EMBED_SIZEOF(only_control[0]); i++)
    {
        g_requests = 0;
        g_qc.b = g_qc_b;
        established_qc(&g_qc);
        H3ConnV.bind.qc = g_qc_ctx;
        H3ConnV.app_args.on_field = on_field;
        H3ConnV.app_args.on_request = on_request;
        H3ConnV.app_args.app = EMBED_NULL;
        H3Conn.init(g_h3_b);

        embed_u8 block[128];
        embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
        embed_word bp = qpack_n;
        qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
        bp += qpack_n;
        qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/", 1);
        bp += qpack_n;

        embed_u8 req[512];
        embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
        embed_word rp = h3_frame_n;
        h3_frame_n = H3Frame.write_header(h3_frame_work, req + rp, EMBED_SIZEOF(req) - rp, only_control[i], 0);
        rp += h3_frame_n;

        stream_bytes(0, req, rp, EMBED_TRUE);
        TEST_ASSERT_EQUAL_INT(0, g_requests);
        TEST_ASSERT_TRUE(g_qc.close_queued);
        TEST_ASSERT_TRUE(g_qc.close_is_app);
        TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
    }
}

void test_h3_error_before_app_keys_closes_the_connection()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 req[128];
    embed_word h3_frame_n = H3Frame.build_data(h3_frame_work, req, EMBED_SIZEOF(req), (const embed_u8 *)"body", 4);
    embed_word rp = h3_frame_n;
    stream_bytes(0, req, rp, EMBED_TRUE);

    // The connection gives the code of the application in a 1-RTT packet alone (RFC 9000 sec 10.2.3).
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_TRUE(g_qc.close_is_app);
    TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
}

void test_h3_data_before_headers()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    established_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 req[128];
    embed_word h3_frame_n = H3Frame.build_data(h3_frame_work, req, EMBED_SIZEOF(req), (const embed_u8 *)"body", 4);
    embed_word rp = h3_frame_n;
    stream_bytes(0, req, rp, EMBED_TRUE);

    TEST_ASSERT_EQUAL_INT(0, g_requests);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_TRUE(g_qc.close_is_app);
    TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
}

void test_h3_second_control_stream()
{
    g_qc.b = g_qc_b;
    established_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 s1[64];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, s1, EMBED_SIZEOF(s1), 0x00);
    embed_word p1 = quic_varint_n;
    embed_word h3_frame_n =
        H3Frame.build_settings(h3_frame_work, s1 + p1, EMBED_SIZEOF(s1) - p1, EMBED_NULL, EMBED_NULL, 0);
    p1 += h3_frame_n;
    stream_bytes(2, s1, p1, EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);

    embed_u8 s2[64];
    quic_varint_n = QuicVarint.encode(quic_varint_work, s2, EMBED_SIZEOF(s2), 0x00);
    embed_word p2 = quic_varint_n;
    stream_bytes(6, s2, p2, EMBED_FALSE);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_TRUE(g_qc.close_is_app);
    TEST_ASSERT_EQUAL_UINT64(H3_STREAM_CREATION_ERROR, g_qc.close_error);
}

void test_h3_second_settings_frame()
{
    g_qc.b = g_qc_b;
    established_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 s[128];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, s, EMBED_SIZEOF(s), 0x00);
    embed_word p = quic_varint_n;
    embed_word h3_frame_n =
        H3Frame.build_settings(h3_frame_work, s + p, EMBED_SIZEOF(s) - p, EMBED_NULL, EMBED_NULL, 0);
    p += h3_frame_n;
    stream_bytes(2, s, p, EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);

    embed_u8 s2[128];
    h3_frame_n = H3Frame.build_settings(h3_frame_work, s2, EMBED_SIZEOF(s2), EMBED_NULL, EMBED_NULL, 0);
    embed_word p2 = h3_frame_n;
    stream_bytes(2, s2, p2, EMBED_FALSE);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_TRUE(g_qc.close_is_app);
    TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
}

void test_h3_no_request_callback()
{
    g_requests = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_request = EMBED_NULL;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/x", 2);
    bp += qpack_n;
    embed_u8 req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, req, EMBED_SIZEOF(req), block, bp);
    embed_word rp = h3_frame_n;

    stream_bytes(0, req, rp, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, g_requests);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// An engine with the 1-RTT keys, and no request yet.
static void fresh_h3(void)
{
    g_requests = 0;
    g_fields = 0;
    g_qc.b = g_qc_b;
    established_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);
}

// A new connection whose control stream has its type and its SETTINGS.
static void control_begun(void)
{
    embed_u8 s[64];
    fresh_h3();
    embed_word n = QuicVarint.encode(quic_varint_work, s, EMBED_SIZEOF(s), 0x00);
    n += H3Frame.build_settings(h3_frame_work, s + n, EMBED_SIZEOF(s) - n, EMBED_NULL, EMBED_NULL, 0);
    stream_bytes(2, s, n, EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// One frame on the control stream, with @p id as its payload in one octet, or with no payload where @p id is -1.
static void control_frame(embed_u64 type, int id)
{
    embed_u8 s[16];
    const embed_word payload = id < 0 ? 0u : 1u;
    embed_word n = H3Frame.write_header(h3_frame_work, s, EMBED_SIZEOF(s), type, payload);
    s[n] = (embed_u8)(id < 0 ? 0 : id);
    stream_bytes(2, s, n + payload, EMBED_FALSE);
}

// RFC 9114 sec 7.2.1, sec 7.2.2, sec 7.2.5 and sec 7.2.8: DATA, HEADERS, PUSH_PROMISE and the frame types of HTTP/2 on
// the control stream are connection errors of type H3_FRAME_UNEXPECTED.
void test_a_frame_of_a_request_on_the_control_stream_closes_the_connection(void)
{
    static const embed_u64 TYPES[] = {0x00u, 0x01u, 0x05u, 0x02u, 0x06u, 0x08u, 0x09u};
    for (embed_word i = 0; i < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); i++)
    {
        control_begun();
        control_frame(TYPES[i], 0);
        TEST_ASSERT_TRUE(g_qc.close_queued);
        TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
    }
    control_begun();
    control_frame(0x21u, 0); // sec 7.2.8: a reserved type has no effect
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// RFC 9114 sec 7.2.7 and sec 5.2: MAX_PUSH_ID cannot go down, and the push ID of GOAWAY cannot go up. Sec 7.2.3: this
// server promised no push, thus a CANCEL_PUSH names a push that is not there.
void test_a_push_id_that_the_rules_do_not_permit_closes_the_connection(void)
{
    control_begun();
    control_frame(0x0Du, 4);
    control_frame(0x0Du, 4);
    control_frame(0x0Du, 9);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    control_frame(0x0Du, 8);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_ID_ERROR, g_qc.close_error);

    control_begun();
    control_frame(0x07u, 7);
    control_frame(0x07u, 7);
    control_frame(0x07u, 3);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    control_frame(0x07u, 4);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_ID_ERROR, g_qc.close_error);

    control_begun();
    control_frame(0x03u, 0);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_ID_ERROR, g_qc.close_error);
}

// RFC 9114 sec 7.1: a payload with fewer or more octets than its fields is a connection error of type H3_FRAME_ERROR.
void test_a_push_id_with_another_length_closes_the_connection(void)
{
    static const embed_u8 LONG[] = {0x0Du, 0x02u, 0x01u, 0x01u};
    control_begun();
    control_frame(0x0Du, -1);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_FRAME_ERROR, g_qc.close_error);
    control_begun();
    stream_bytes(2, LONG, EMBED_SIZEOF(LONG), EMBED_FALSE);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_FRAME_ERROR, g_qc.close_error);
}

// RFC 9114 sec 6.2.2: a client cannot open a push stream. RFC 9204 sec 4.2: each QPACK stream comes one time.
void test_a_push_stream_and_a_second_qpack_stream_close_the_connection(void)
{
    static const embed_u8 PUSH[] = {0x01u, 0x00u};
    fresh_h3();
    stream_bytes(2, PUSH, EMBED_SIZEOF(PUSH), EMBED_FALSE);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_STREAM_CREATION_ERROR, g_qc.close_error);
    for (embed_u8 type = 0x02u; type <= 0x03u; type++)
    {
        fresh_h3();
        stream_bytes(2, &type, 1u, EMBED_FALSE);
        TEST_ASSERT_FALSE(g_qc.close_queued);
        stream_bytes(6, &type, 1u, EMBED_FALSE);
        TEST_ASSERT_TRUE(g_qc.close_queued);
        TEST_ASSERT_EQUAL_UINT64(H3_STREAM_CREATION_ERROR, g_qc.close_error);
    }
}

// RFC 9204 sec 4.3.1 and sec 4.4: the server has a dynamic table of 0 octets. Thus the encoder of the client can only
// set a capacity of 0, and its decoder can only cancel streams. A stream ID can end in a later delivery.
void test_a_qpack_instruction_that_needs_a_table_closes_the_connection(void)
{
    static const embed_u8 ZERO[] = {0x02u, 0x20u, 0x20u};
    static const embed_u8 CAPACITY[] = {0x02u, 0x20u, 0x21u};
    static const embed_u8 INSERT[] = {0x02u, 0xC0u, 0x00u};
    static const embed_u8 CANCEL[] = {0x03u, 0x44u, 0x7Fu, 0x80u};
    static const embed_u8 CANCEL_END[] = {0x01u, 0x40u};
    static const embed_u8 ACKNOWLEDGE[] = {0x03u, 0x84u};
    static const embed_u8 INCREMENT[] = {0x03u, 0x01u};
    fresh_h3();
    stream_bytes(2, ZERO, EMBED_SIZEOF(ZERO), EMBED_FALSE);
    stream_bytes(6, CANCEL, EMBED_SIZEOF(CANCEL), EMBED_FALSE);
    stream_bytes(6, CANCEL_END, EMBED_SIZEOF(CANCEL_END), EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    static const struct
    {
        const embed_u8 *octets;
        embed_word len;
        embed_u64 error;
    } BAD[] = {{CAPACITY, EMBED_SIZEOF(CAPACITY), PROTOCORE_QPACK_ERR_ENCODER},
               {INSERT, EMBED_SIZEOF(INSERT), PROTOCORE_QPACK_ERR_ENCODER},
               {ACKNOWLEDGE, EMBED_SIZEOF(ACKNOWLEDGE), PROTOCORE_QPACK_ERR_DECODER},
               {INCREMENT, EMBED_SIZEOF(INCREMENT), PROTOCORE_QPACK_ERR_DECODER}};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        fresh_h3();
        stream_bytes(2, BAD[i].octets, BAD[i].len, EMBED_FALSE);
        TEST_ASSERT_TRUE(g_qc.close_queued);
        TEST_ASSERT_EQUAL_UINT64(BAD[i].error, g_qc.close_error);
    }
}

// The HEADERS frame of a request with a user-agent of @p agent_len characters, at @p out.
static embed_word put_headers(embed_u8 *out, embed_word cap, embed_word agent_len)
{
    static char agent[1500];
    static embed_u8 block[1700];
    TEST_ASSERT_LESS_OR_EQUAL(EMBED_SIZEOF(agent), agent_len);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = agent, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(agent));
    embed_word at = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, ":method", 7, "GET", 3);
    at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, ":scheme", 7, "https", 5);
    at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, ":path", 5, "/x", 2);
    at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, "user-agent", 10, agent, agent_len);
    const embed_word n = H3Frame.build_headers(h3_frame_work, out, cap, block, at);
    TEST_ASSERT_GREATER_THAN(0, n);
    return n;
}

// The status of the answer on the stream, or an empty text when no answer went out.
static const char *status_on(embed_u64 stream_id)
{
    static char scratch[128];
    H3FrameHeader fr;
    e_status[0] = '\0';
    const QuicStream *const st = find_stream(&g_qc, stream_id);
    if (st != EMBED_NULL && H3Frame.parse_header(h3_frame_work, st->tx, st->tx_have, &fr))
    {
        Qpack.decode(qpack_work, st->tx + fr.header_len, (embed_word)fr.length, scratch, EMBED_SIZEOF(scratch),
                     protocore_resp_emit, EMBED_NULL);
    }
    return e_status;
}

static void deliver(embed_u64 stream_id, const embed_u8 *data, embed_word len, embed_bool fin)
{
    stream_bytes(stream_id, data, len, fin);
}

// RFC 9110 sec 10.1.1 and RFC 9114 sec 4.1: a client that waits gets one 100 (Continue) when its header section is
// whole. The request then goes to the application, and the stream still takes the final response.
void test_a_client_that_waits_gets_a_continue(void)
{
    static const char *const EXPECT[] = {"100-continue", "other"};
    static embed_u8 block[256];
    static embed_u8 bytes[300];
    for (embed_word i = 0u; i < 2u; i++)
    {
        fresh_h3();
        embed_word at = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
        at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, ":method", 7, "PUT", 3);
        at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, ":scheme", 7, "https", 5);
        at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, ":path", 5, "/x", 2);
        at += Qpack.encode_header(qpack_work, block + at, EMBED_SIZEOF(block) - at, "expect", 6, EXPECT[i],
                                  EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = EXPECT[i], .cap = 16u));
        const embed_word n = H3Frame.build_headers(h3_frame_work, bytes, EMBED_SIZEOF(bytes), block, at);
        deliver(0, bytes, n - 1u, EMBED_FALSE);
        TEST_ASSERT_EQUAL_STRING("", status_on(0)); // the section is not whole
        deliver(0, bytes + n - 1u, 1u, EMBED_FALSE);
        TEST_ASSERT_EQUAL_STRING(i == 0u ? "100" : "", status_on(0));
        TEST_ASSERT_EQUAL_INT(0, g_requests);

        const embed_word before = find_stream(&g_qc, 0)->tx_have;
        const embed_word body =
            H3Frame.build_data(h3_frame_work, bytes, EMBED_SIZEOF(bytes), (const embed_u8 *)"abc", 3u);
        deliver(0, bytes, body, EMBED_FALSE);
        TEST_ASSERT_EQUAL_UINT(before, find_stream(&g_qc, 0)->tx_have);
        deliver(0, EMBED_NULL, 0u, EMBED_TRUE);
        TEST_ASSERT_EQUAL_INT(1, g_requests);
        TEST_ASSERT_EQUAL_UINT(3u, g_body_len);
        TEST_ASSERT_TRUE(answer(g_h3_b, 0, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", "ok", 2u));
        TEST_ASSERT_GREATER_THAN(before, find_stream(&g_qc, 0)->tx_have);
        TEST_ASSERT_FALSE(g_qc.close_queued);
    }
}

// RFC 9110 sec 15.5.14 and RFC 6585 sec 5: a request past the stream buffer gets one answer, a 413 for its body or a
// 431 for its fields. The application does not get a part of it.
void test_a_request_past_the_buffer_is_refused()
{
    static embed_u8 bytes[PROTOCORE_H3_STREAM_BUF];
    fresh_h3();
    embed_word at = put_headers(bytes, EMBED_SIZEOF(bytes), 4u);
    at += H3Frame.write_header(h3_frame_work, bytes + at, EMBED_SIZEOF(bytes) - at, H3_DATA, PROTOCORE_H3_STREAM_BUF);
    deliver(0, bytes, at, EMBED_FALSE);
    TEST_ASSERT_EQUAL_STRING("", status_on(0));
    deliver(0, bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
    TEST_ASSERT_EQUAL_STRING("413", status_on(0));
    // The client can stop its side, because the answer is there (RFC 9114 sec 4.1).
    TEST_ASSERT_TRUE(find_stream(&g_qc, 0)->stop);
    TEST_ASSERT_EQUAL_UINT64(H3_NO_ERROR, find_stream(&g_qc, 0)->stop_error);
    const embed_word sent = find_stream(&g_qc, 0)->tx_have;
    deliver(0, bytes, EMBED_SIZEOF(bytes), EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(sent, find_stream(&g_qc, 0)->tx_have);

    at = H3Frame.write_header(h3_frame_work, bytes, EMBED_SIZEOF(bytes), H3_HEADERS, PROTOCORE_H3_STREAM_BUF);
    deliver(4, bytes, at, EMBED_FALSE);
    deliver(4, bytes, EMBED_SIZEOF(bytes), EMBED_TRUE);
    TEST_ASSERT_EQUAL_STRING("431", status_on(4));
    // The first frame has no complete header, or another type than HEADERS.
    static const embed_u8 NOT_HEADERS[] = {0x21, 0x00};
    deliver(8, NOT_HEADERS, EMBED_SIZEOF(NOT_HEADERS), EMBED_FALSE);
    deliver(8, bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
    TEST_ASSERT_EQUAL_STRING("431", status_on(8));
    TEST_ASSERT_EQUAL_INT(0, g_requests);
    TEST_ASSERT_EQUAL_INT(0, g_fields);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// The end of a stream frees its entry. A second stream in the same entry has none of the state of the first one.
void test_the_end_of_a_stream_frees_its_entry(void)
{
    static embed_u8 bytes[64];
    fresh_h3();
    H3ConnCtx *const h3 = (H3ConnCtx *)g_h3_b;
    const embed_word at = put_headers(bytes, EMBED_SIZEOF(bytes), 1u);
    for (embed_u64 id = 0; id < 4u * 4u * PROTOCORE_H3_MAX_STREAMS; id += 4u)
    {
        deliver(id, bytes, at, EMBED_FALSE);
        TEST_ASSERT_NOT_NULL(protocore_h3_stream_get(h3, id, EMBED_FALSE));
        g_qc.cb.on_stream_closed(g_qc.cb.app, g_qc_ctx, id);
        TEST_ASSERT_NULL(protocore_h3_stream_get(h3, id, EMBED_FALSE));
    }
    g_qc.cb.on_stream_closed(g_qc.cb.app, g_qc_ctx, 0); // no entry has this id
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// RFC 9114 sec 6.2.1 and RFC 9204 sec 4.2: a client that ends one of these streams breaks the connection. A stream of
// an unknown type can end.
void test_the_end_of_a_critical_stream_closes_the_connection(void)
{
    static const embed_u8 KINDS[4] = {0x00, 0x02, 0x03, 0x21};
    for (embed_word i = 0; i < 4u; i++)
    {
        fresh_h3();
        deliver(2, &KINDS[i], 1, EMBED_FALSE);
        TEST_ASSERT_FALSE(g_qc.close_queued);
        g_qc.cb.on_stream_closed(g_qc.cb.app, g_qc_ctx, 2);
        TEST_ASSERT_EQUAL(i < 3u, g_qc.close_queued);
        if (i < 3u)
        {
            TEST_ASSERT_EQUAL_UINT64(H3_CLOSED_CRITICAL_STREAM, g_qc.close_error);
        }
    }
}

// RFC 9114 sec 6.2.1: the client asks for the end of a control stream of the server.
void test_the_end_of_a_control_stream_of_the_server_closes_the_connection(void)
{
    fresh_h3();
    g_qc.cb.on_stream_closed(g_qc.cb.app, g_qc_ctx, 3);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(H3_CLOSED_CRITICAL_STREAM, g_qc.close_error);
}

// A cookie or a user-agent that fills most of the buffer goes to the application whole.
void test_the_longest_field_is_whole()
{
    static embed_u8 bytes[PROTOCORE_H3_STREAM_BUF];
    fresh_h3();
    deliver(0, bytes, put_headers(bytes, EMBED_SIZEOF(bytes), 1499u), EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_UINT(1499u,
                           EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = g_agent, .cap = EMBED_SIZEOF(g_agent)));
    TEST_ASSERT_EQUAL_STRING("GET", g_method);
}

// A request with the body "body" and a trailer section. A true @p pseudo puts a :path into the trailers.
static embed_word put_trailers(embed_u8 *out, embed_word cap, embed_bool pseudo)
{
    embed_u8 block[64];
    embed_word section = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    section +=
        Qpack.encode_header(qpack_work, block + section, EMBED_SIZEOF(block) - section, "user-agent", 10, "late", 4);
    if (pseudo)
    {
        section +=
            Qpack.encode_header(qpack_work, block + section, EMBED_SIZEOF(block) - section, ":path", 5, "/other", 6);
    }
    embed_word at = put_headers(out, cap, 4u);
    at += H3Frame.build_data(h3_frame_work, out + at, cap - at, (const embed_u8 *)"body", 4);
    return at + H3Frame.build_headers(h3_frame_work, out + at, cap - at, block, section);
}

// RFC 9114 sec 4.1: a second HEADERS frame has the trailers, and it ends the request. Its fields do not change the
// request. A pseudo-header in it makes the request malformed. No DATA and no HEADERS can come after it.
void test_the_trailers_end_a_request()
{
    static embed_u8 bytes[PROTOCORE_H3_STREAM_BUF];
    fresh_h3();
    deliver(0, bytes, put_trailers(bytes, EMBED_SIZEOF(bytes), EMBED_FALSE), EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("aaaa", g_agent);
    TEST_ASSERT_EQUAL_UINT(4, g_body_len);

    deliver(4, bytes, put_trailers(bytes, EMBED_SIZEOF(bytes), EMBED_TRUE), EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    TEST_ASSERT_EQUAL_STRING("400", status_on(4));
    TEST_ASSERT_FALSE(g_qc.close_queued);

    static const embed_u64 LATE[] = {H3_DATA, H3_HEADERS};
    for (embed_word k = 0u; k < EMBED_SIZEOF(LATE) / EMBED_SIZEOF(LATE[0]); k++)
    {
        fresh_h3();
        embed_word at = put_trailers(bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
        at += H3Frame.write_header(h3_frame_work, bytes + at, EMBED_SIZEOF(bytes) - at, LATE[k], 0);
        deliver(0, bytes, at, EMBED_TRUE);
        TEST_ASSERT_EQUAL_INT(0, g_requests);
        TEST_ASSERT_TRUE(g_qc.close_queued);
        TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
    }
}

// Sec 7.2.5 and 7.2.8: a client sends no PUSH_PROMISE, and no frame with a type that HTTP/2 used.
void test_a_reserved_frame_closes_the_connection()
{
    static const embed_u64 TYPES[] = {H3_PUSH_PROMISE, 0x02, 0x06, 0x08, 0x09};
    for (embed_word k = 0u; k < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); k++)
    {
        embed_u8 bytes[8];
        fresh_h3();
        deliver(0, bytes, H3Frame.write_header(h3_frame_work, bytes, EMBED_SIZEOF(bytes), TYPES[k], 0), EMBED_TRUE);
        TEST_ASSERT_TRUE(g_qc.close_queued);
        TEST_ASSERT_EQUAL_UINT64(H3_FRAME_UNEXPECTED, g_qc.close_error);
    }
}

// RFC 9204 sec 2.2: a field section that does not decode closes the connection, in the header and in the trailers.
// RFC 9114 sec 7.1: a stream that ends in a frame closes it also. A stream with no HEADERS frame gets a 400.
void test_a_request_that_does_not_decode()
{
    static embed_u8 bytes[PROTOCORE_H3_STREAM_BUF];
    static const embed_u8 BAD[] = {0x05, 0x00}; // a Required Insert Count, and the table has no capacity
    fresh_h3();
    deliver(0, bytes, H3Frame.build_headers(h3_frame_work, bytes, EMBED_SIZEOF(bytes), BAD, EMBED_SIZEOF(BAD)),
            EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT64(PROTOCORE_QPACK_ERR_DECODE, g_qc.close_error);

    fresh_h3();
    embed_word at = put_headers(bytes, EMBED_SIZEOF(bytes), 4u);
    at += H3Frame.build_headers(h3_frame_work, bytes + at, EMBED_SIZEOF(bytes) - at, BAD, EMBED_SIZEOF(BAD));
    deliver(0, bytes, at, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT64(PROTOCORE_QPACK_ERR_DECODE, g_qc.close_error);
    TEST_ASSERT_EQUAL_INT(0, g_requests);

    fresh_h3();
    deliver(0, bytes, put_headers(bytes, EMBED_SIZEOF(bytes), 4u) - 1u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT64(H3_FRAME_ERROR, g_qc.close_error);

    fresh_h3();
    deliver(0, bytes, 0u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_STRING("400", status_on(0));
    TEST_ASSERT_EQUAL_INT(0, g_requests);
}

// A frame on the control stream that is longer than the buffer closes the connection. A stream of another type has no
// bound, because this server reads nothing from it.
void test_a_control_frame_past_the_buffer()
{
    static embed_u8 bytes[PROTOCORE_H3_STREAM_BUF];
    fresh_h3();
    bytes[0] = 0x00;
    embed_word at = 1u + H3Frame.write_header(h3_frame_work, bytes + 1, EMBED_SIZEOF(bytes) - 1u, H3_SETTINGS, 4096);
    deliver(2, bytes, at, EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    deliver(2, bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT64(H3_EXCESSIVE_LOAD, g_qc.close_error);

    fresh_h3();
    bytes[0] = 0x21;
    deliver(6, bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
    deliver(6, bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    // One octet of a type of two octets, and then a full buffer.
    bytes[0] = 0x40;
    deliver(10, bytes, 1u, EMBED_FALSE);
    deliver(10, bytes, EMBED_SIZEOF(bytes), EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

void test_h3_control_stream_frame_guards()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);
    H3Settings defaults;
    H3Frame.settings_defaults(h3_frame_work, &defaults);

    embed_u8 s[64];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, s, EMBED_SIZEOF(s), 0x00);
    embed_word sp = quic_varint_n;
    s[sp++] = 0xC0;
    stream_bytes(2, s, sp, EMBED_FALSE);
    H3Stream *st = find_h3(&g_h3, 2);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_CONTROL, st->role);
    TEST_ASSERT_EQUAL_UINT64(defaults.max_field_section_size, g_h3.peer_settings.max_field_section_size);

    g_qc2.b = g_qc2_b;
    minimal_qc(&g_qc2);
    H3ConnV.bind.qc = g_qc2_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3b_b);
    embed_u8 s2[64];
    quic_varint_n = QuicVarint.encode(quic_varint_work, s2, EMBED_SIZEOF(s2), 0x00);
    embed_word sp2 = quic_varint_n;
    embed_word h3_frame_n = H3Frame.write_header(h3_frame_work, s2 + sp2, EMBED_SIZEOF(s2) - sp2, H3_SETTINGS, 40);
    sp2 += h3_frame_n;
    g_qc2.cb.on_stream_data(g_qc2.cb.app, g_qc2_ctx, 2, s2, sp2, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT64(defaults.max_field_section_size, g_h3b.peer_settings.max_field_section_size);

    g_qc2.b = g_qc2_b;
    established_qc(&g_qc2);
    H3ConnV.bind.qc = g_qc2_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3b_b);
    embed_u8 s3[64];
    quic_varint_n = QuicVarint.encode(quic_varint_work, s3, EMBED_SIZEOF(s3), 0x00);
    embed_word sp3 = quic_varint_n;
    h3_frame_n = H3Frame.write_header(h3_frame_work, s3 + sp3, EMBED_SIZEOF(s3) - sp3, 0x07, 1);
    sp3 += h3_frame_n;
    s3[sp3++] = 0x00;
    g_qc2.cb.on_stream_data(g_qc2.cb.app, g_qc2_ctx, 2, s3, sp3, EMBED_FALSE);
    TEST_ASSERT_TRUE(g_qc2.close_queued);
    TEST_ASSERT_TRUE(g_qc2.close_is_app);
    TEST_ASSERT_EQUAL_UINT64(H3_MISSING_SETTINGS, g_qc2.close_error);

    g_qc2.b = g_qc2_b;
    minimal_qc(&g_qc2);
    H3ConnV.bind.qc = g_qc2_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3b_b);
    embed_u8 s4[64];
    quic_varint_n = QuicVarint.encode(quic_varint_work, s4, EMBED_SIZEOF(s4), 0x00);
    embed_word sp4 = quic_varint_n;
    h3_frame_n = H3Frame.build_settings(h3_frame_work, s4 + sp4, EMBED_SIZEOF(s4) - sp4, EMBED_NULL, EMBED_NULL, 0);
    sp4 += h3_frame_n;
    h3_frame_n = H3Frame.write_header(h3_frame_work, s4 + sp4, EMBED_SIZEOF(s4) - sp4, 0x07, 1);
    sp4 += h3_frame_n;
    s4[sp4++] = 0x00;
    g_qc2.cb.on_stream_data(g_qc2.cb.app, g_qc2_ctx, 2, s4, sp4, EMBED_FALSE);
    TEST_ASSERT_FALSE(g_qc2.close_queued);
    H3Stream *sc = find_h3(&g_h3b, 2);
    TEST_ASSERT_NOT_NULL(sc);
    TEST_ASSERT_EQUAL_UINT(0, sc->buf_len);
}

void test_h3_uni_stream_empty_and_repeat_delivery()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    embed_u8 none = 0;
    stream_bytes(2, &none, 0, EMBED_FALSE);
    H3Stream *st = find_h3(&g_h3, 2);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_FALSE(st->type_read);
    TEST_ASSERT_EQUAL_UINT(0, st->buf_len);

    embed_u8 t[16];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, t, EMBED_SIZEOF(t), 0x00);
    embed_word tn = quic_varint_n;
    stream_bytes(2, t, tn, EMBED_FALSE);
    TEST_ASSERT_TRUE(st->type_read);
    TEST_ASSERT_EQUAL_UINT8(H3_ROLE_CONTROL, st->role);

    embed_u8 s[64];
    const embed_u64 ids[] = {H3_SETTINGS_MAX_FIELD_SECTION_SIZE};
    const embed_u64 vals[] = {4321};
    embed_word h3_frame_n = H3Frame.build_settings(h3_frame_work, s, EMBED_SIZEOF(s), ids, vals, 1);
    embed_word sp = h3_frame_n;
    stream_bytes(2, s, sp, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT64(4321, g_h3.peer_settings.max_field_section_size);
}

void test_h3_respond_no_content_type_empty_body()
{
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);

    (void)stream_get(&g_qc, 0, EMBED_TRUE); // the stream of a request
    (void)answer(g_h3_b, 0, "HTTP/1.1 204 No Content\r\n\r\n", EMBED_NULL, 0);
    TEST_ASSERT_TRUE(H3ConnV.ok);
    QuicStream *st = find_stream(&g_qc, 0);
    TEST_ASSERT_NOT_NULL(st);

    embed_word off = 0;
    int frames = 0;
    char scratch[128];
    e_status[0] = e_ctype[0] = '\0';
    while (off < st->tx_have)
    {
        H3FrameHeader fr;
        embed_bool h3_frame_ok = H3Frame.parse_header(h3_frame_work, st->tx + off, st->tx_have - off, &fr);
        TEST_ASSERT_TRUE(h3_frame_ok);
        TEST_ASSERT_EQUAL_UINT64(H3_HEADERS, fr.type);
        Qpack.decode(qpack_work, st->tx + off + fr.header_len, (embed_word)fr.length, scratch, EMBED_SIZEOF(scratch),
                     protocore_resp_emit, EMBED_NULL);
        off += fr.header_len + (embed_word)fr.length;
        frames++;
    }
    TEST_ASSERT_EQUAL_INT(1, frames);
    TEST_ASSERT_EQUAL_STRING("204", e_status);
    TEST_ASSERT_EQUAL_STRING("", e_ctype);
}

static embed_bool g_ready;
static embed_bool app_ready(void *app)
{
    (void)app;
    return g_ready;
}

// A connection whose application takes requests only while g_ready is TRUE.
static void ready_conn(void)
{
    g_requests = 0;
    g_fields = 0;
    g_qc.b = g_qc_b;
    minimal_qc(&g_qc);
    H3ConnV.bind.qc = g_qc_ctx;
    H3ConnV.app_args.on_field = on_field;
    H3ConnV.app_args.on_request = on_request;
    H3ConnV.app_args.ready = app_ready;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(g_h3_b);
    H3ConnV.app_args.ready = EMBED_NULL;
}

// Give the engine a whole GET request for @p path on @p stream_id.
static void request_add(embed_u64 stream_id, const char *path)
{
    const char *const names[4] = {":method", ":scheme", ":authority", ":path"};
    const char *const values[4] = {"GET", "https", "h3.test", path};
    embed_u8 block[256];
    embed_u8 frame[300];
    embed_word used = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    for (embed_word i = 0u; i < 4u; i++)
    {
        used += Qpack.encode_header(qpack_work, block + used, EMBED_SIZEOF(block) - used, names[i],
                                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = names[i], .cap = 32u), values[i],
                                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = values[i], .cap = 64u));
    }
    const embed_word len = H3Frame.build_headers(h3_frame_work, frame, EMBED_SIZEOF(frame), block, used);
    stream_bytes(stream_id, frame, len, EMBED_TRUE);
}

// Requests that come while an answer goes out stay in their streams, and each one has its turn.
void test_h3_a_request_stays_until_the_application_is_ready(void)
{
    ready_conn();
    g_ready = EMBED_FALSE;
    request_add(0, "/first");
    request_add(4, "/second");
    TEST_ASSERT_EQUAL_INT(0, g_requests);
    H3Conn.resume(g_h3_b);
    TEST_ASSERT_TRUE(H3ConnV.ok);
    TEST_ASSERT_EQUAL_INT(0, g_requests);
    g_ready = EMBED_TRUE;
    H3Conn.resume(g_h3_b);
    TEST_ASSERT_EQUAL_INT(2, g_requests);
    TEST_ASSERT_EQUAL_STRING("/second", g_path);
    H3Conn.resume(g_h3_b);
    TEST_ASSERT_EQUAL_INT(2, g_requests);
}

static embed_word h3_room(embed_u64 stream_id)
{
    H3ConnV.respond_args.stream_id = stream_id;
    H3Conn.respond_room(g_h3_b);
    TEST_ASSERT_TRUE(H3ConnV.ok);
    return H3ConnV.n;
}

static embed_bool h3_data(embed_u64 stream_id, const embed_u8 *data, embed_word len, embed_bool end)
{
    H3ConnV.respond_args.stream_id = stream_id;
    H3ConnV.respond_args.data = data;
    H3ConnV.respond_args.data_len = len;
    H3ConnV.respond_args.end = end;
    H3Conn.respond_data(g_h3_b);
    return H3ConnV.ok;
}

// The room of a body has the longest frame headers in it. Thus a part of that length goes out whole, and one more byte
// does not. A short header leaves some bytes of the buffer free.
void test_h3_the_room_bounds_a_part_of_the_body(void)
{
    static embed_u8 body[PROTOCORE_QUIC_STREAM_TX + 1u];
    ready_conn();
    g_ready = EMBED_TRUE;
    request_add(0, "/a");
    const embed_word room = h3_room(0);
    TEST_ASSERT_TRUE(room > 0u && room < PROTOCORE_QUIC_STREAM_TX);
    QuicStream *const st = find_stream(&g_qc, 0);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_FALSE(h3_data(0, body, room + 1u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT(0, st->tx_have);
    TEST_ASSERT_TRUE(h3_data(0, EMBED_NULL, 0u, EMBED_FALSE)); // no byte and no end: no frame
    TEST_ASSERT_EQUAL_UINT(0, st->tx_have);
    TEST_ASSERT_TRUE(h3_data(0, body, room, EMBED_FALSE));
    TEST_ASSERT_TRUE(st->tx_have > room);
    TEST_ASSERT_FALSE(st->tx_fin);
    TEST_ASSERT_LESS_THAN_size_t(2u * H3_FRAME_ADDS, h3_room(0));
    // The end alone needs no room.
    TEST_ASSERT_TRUE(h3_data(0, EMBED_NULL, 0u, EMBED_TRUE));
    TEST_ASSERT_TRUE(st->tx_fin);
    H3Conn.respond_room(g_h3_b);
    TEST_ASSERT_FALSE(H3ConnV.ok);
    TEST_ASSERT_FALSE(h3_data(0, EMBED_NULL, 0u, EMBED_TRUE));
}

// Each field of the head goes out in lower case, with no field of an HTTP/1.1 connection (RFC 9114 sec 4.2).
void test_rfc9114_s4_2_the_fields_of_the_head_go_out(void)
{
    static const char HEAD[] = "HTTP/1.1 302 Found\r\nLocation: /b\r\nConnection: close\r\nSet-Cookie: a=1\r\n\r\n";
    ready_conn();
    g_ready = EMBED_TRUE;
    request_add(0, "/a");
    TEST_ASSERT_TRUE(answer(g_h3_b, 0, HEAD, EMBED_NULL, 0u));
    const QuicStream *const st = find_stream(&g_qc, 0);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_TRUE(st->tx_fin);
    embed_u8 want[128];
    embed_word used = Qpack.encode_prefix(qpack_work, want, EMBED_SIZEOF(want));
    used += Qpack.encode_header(qpack_work, want + used, EMBED_SIZEOF(want) - used, ":status", 7u, "302", 3u);
    used += Qpack.encode_header(qpack_work, want + used, EMBED_SIZEOF(want) - used, "location", 8u, "/b", 2u);
    used += Qpack.encode_header(qpack_work, want + used, EMBED_SIZEOF(want) - used, "set-cookie", 10u, "a=1", 3u);
    embed_u8 frame[160];
    const embed_word len = H3Frame.build_headers(h3_frame_work, frame, EMBED_SIZEOF(frame), want, used);
    TEST_ASSERT_EQUAL_UINT(len, st->tx_have);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(frame, st->tx, len);
}

// A head that is not whole, one that is too large, and one for a stream with no entry send nothing.
void test_h3_a_head_that_cannot_go_out(void)
{
    static const char LINE[] = "HTTP/1.1 200 OK\r\nx-large: ";
    static char large[PROTOCORE_H3_QPACK_BLOCK * 2u];
    ready_conn();
    g_ready = EMBED_TRUE;
    request_add(0, "/a");
    TEST_ASSERT_FALSE(answer(g_h3_b, 0, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", EMBED_NULL, 0u));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = large, .val = (embed_u8)'&', .bytes = EMBED_SIZEOF(large) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = large, .src = LINE, .bytes = EMBED_SIZEOF(LINE) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = large + EMBED_SIZEOF(large) - 5u, .src = "\r\n\r\n", .bytes = 4u);
    H3ConnV.respond_args.stream_id = 0;
    H3ConnV.respond_args.head = large;
    H3ConnV.respond_args.head_len = EMBED_SIZEOF(large) - 1u;
    H3ConnV.respond_args.end = EMBED_TRUE;
    H3Conn.respond_head(g_h3_b);
    TEST_ASSERT_FALSE(H3ConnV.ok);
    TEST_ASSERT_EQUAL_UINT(0, find_stream(&g_qc, 0)->tx_have);
    TEST_ASSERT_FALSE(answer(g_h3_b, 400, "HTTP/1.1 200 OK\r\n\r\n", EMBED_NULL, 0u));
}

// RFC 9114 sec 8.1: an answer that cannot go on ends its stream with a code.
void test_h3_an_answer_can_reset_its_stream(void)
{
    ready_conn();
    g_ready = EMBED_TRUE;
    request_add(0, "/a");
    H3ConnV.respond_args.stream_id = 0;
    H3ConnV.respond_args.error = H3_VERSION_FALLBACK;
    H3Conn.respond_reset(g_h3_b);
    TEST_ASSERT_TRUE(H3ConnV.ok);
    TEST_ASSERT_TRUE(find_stream(&g_qc, 0)->tx_reset);
    H3ConnV.respond_args.stream_id = 400;
    H3Conn.respond_reset(g_h3_b);
    TEST_ASSERT_FALSE(H3ConnV.ok);
}

// Each step gives FALSE for a connection with no span.
void test_h3_a_connection_that_is_gone_takes_no_step(void)
{
    H3Conn.resume(EMBED_NULL);
    TEST_ASSERT_FALSE(H3ConnV.ok);
    H3Conn.respond_head(EMBED_NULL);
    TEST_ASSERT_FALSE(H3ConnV.ok);
    H3Conn.respond_room(EMBED_NULL);
    TEST_ASSERT_FALSE(H3ConnV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, H3ConnV.n);
    H3Conn.respond_data(EMBED_NULL);
    TEST_ASSERT_FALSE(H3ConnV.ok);
    H3Conn.respond_reset(EMBED_NULL);
    TEST_ASSERT_FALSE(H3ConnV.ok);
}
