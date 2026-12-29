// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/h2_conn/h2_conn.c"
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h"
#include "network_drivers/presentation/http/http2/hpack/hpack.c"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

#define HDR_MAX 64
#define HDR_LEN 96
#define SID_MAX 16
#define OUT_MAX 8192
#define BODY_MAX 1024
#define IN_MAX (H2_FRAME_HEADER_LEN + PROTOCORE_H2_HDR_BLOCK + 64)

typedef struct
{
    char name[HDR_LEN];
    embed_word name_len;
    char value[HDR_LEN];
    embed_word value_len;
} Field;

typedef struct
{
    Field f[HDR_MAX];
    embed_word n;
} FieldList;

static void field_add(FieldList *l, const char *n, embed_word nl, const char *v, embed_word vl)
{
    if (l->n >= HDR_MAX)
    {
        return;
    }
    embed_word nc = nl < HDR_LEN ? nl : HDR_LEN - 1;
    embed_word vc = vl < HDR_LEN ? vl : HDR_LEN - 1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (l->f[l->n].name), .src = (n), .bytes = (nc));
    l->f[l->n].name[nc] = 0;
    l->f[l->n].name_len = nl;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (l->f[l->n].value), .src = (v), .bytes = (vc));
    l->f[l->n].value[vc] = 0;
    l->f[l->n].value_len = vl;
    l->n++;
}

typedef struct
{
    embed_u8 out[OUT_MAX];
    embed_word out_len;
    FieldList req_headers;
    embed_u32 headers_end[SID_MAX];
    embed_word headers_end_n;
    embed_bool last_end_stream;
    embed_bool hend_malformed;
    char body[BODY_MAX];
    embed_word body_len;
    embed_bool data_end;
    embed_word data_calls;
    embed_u32 reset_sid;
    embed_word resets;
} Cap;

static void cap_write(void *io, const embed_u8 *d, embed_word n)
{
    Cap *c = (Cap *)io;
    if (c->out_len + n <= OUT_MAX)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (c->out + c->out_len), .src = (d), .bytes = (n));
        c->out_len += n;
    }
}
static void cap_hdr(void *app, embed_u32 sid, const char *n, embed_word nl, const char *v, embed_word vl)
{
    (void)sid;
    field_add(&((Cap *)app)->req_headers, n, nl, v, vl);
}
static embed_bool cap_hend(void *app, embed_u32 sid, embed_bool es)
{
    Cap *c = (Cap *)app;
    if (c->headers_end_n < SID_MAX)
    {
        c->headers_end[c->headers_end_n++] = sid;
    }
    c->last_end_stream = es;
    return !c->hend_malformed;
}
static void cap_data(void *app, embed_u32 sid, const embed_u8 *d, embed_word n, embed_bool es)
{
    (void)sid;
    Cap *c = (Cap *)app;
    if (c->body_len + n < BODY_MAX)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (c->body + c->body_len), .src = (d), .bytes = (n));
        c->body_len += n;
        c->body[c->body_len] = 0;
    }
    c->data_end = es;
    c->data_calls++;
}
static void cap_reset(void *app, embed_u32 sid)
{
    Cap *c = (Cap *)app;
    c->reset_sid = sid;
    c->resets++;
}

static embed_u8 g_conn[PROTOCORE_H2_CONN_BORROW];

static H2Callbacks mk_cb(Cap *c)
{
    H2Callbacks cb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cb)));
    cb.write = cap_write;
    cb.on_header = cap_hdr;
    cb.on_headers_end = cap_hend;
    cb.on_data = cap_data;
    cb.on_stream_reset = cap_reset;
    cb.io = c;
    cb.app = c;
    return cb;
}

static int count_frames(const embed_u8 *b, embed_word bn, embed_u8 type, int *ack_out)
{
    int n = 0, ack = 0;
    embed_word i = 0;
    while (i + 9 <= bn)
    {
        H2FrameHeader h;
        (H2FrameV.parse_args.buf = &b[i], H2FrameV.parse_args.len = 9, H2Frame.parse_header(EMBED_NULL),
         *(&h) = H2FrameV.header, H2FrameV.ok);
        if (h.type == type)
        {
            n++;
            if (h.flags & H2_FLAG_ACK)
            {
                ack++;
            }
        }
        i += 9 + h.length;
    }
    if (ack_out)
    {
        *ack_out = ack;
    }
    return n;
}

static embed_word build_request(embed_u8 *block, embed_word cap)
{
    embed_word bo = 0;
    bo += (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = cap - bo, HpackV.encode_args.name = ":method",
           HpackV.encode_args.name_len = 7, HpackV.encode_args.value = "GET", HpackV.encode_args.value_len = 3,
           Hpack.encode_header(EMBED_NULL), HpackV.n);
    bo += (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = cap - bo, HpackV.encode_args.name = ":scheme",
           HpackV.encode_args.name_len = 7, HpackV.encode_args.value = "https", HpackV.encode_args.value_len = 5,
           Hpack.encode_header(EMBED_NULL), HpackV.n);
    bo += (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = cap - bo, HpackV.encode_args.name = ":path",
           HpackV.encode_args.name_len = 5, HpackV.encode_args.value = "/", HpackV.encode_args.value_len = 1,
           Hpack.encode_header(EMBED_NULL), HpackV.n);
    bo +=
        (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = cap - bo, HpackV.encode_args.name = ":authority",
         HpackV.encode_args.name_len = 10, HpackV.encode_args.value = "example.com", HpackV.encode_args.value_len = 11,
         Hpack.encode_header(EMBED_NULL), HpackV.n);
    return bo;
}

static embed_u8 g_in[IN_MAX];
static embed_word g_in_len;
static void in_reset(void)
{
    g_in_len = 0;
}
static void in_add(const void *p, embed_word n)
{
    TEST_ASSERT_TRUE(g_in_len + n <= IN_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_in + g_in_len), .src = (p), .bytes = (n));
    g_in_len += n;
}

static void in_preface(void)
{
    embed_u8 sf[9];
    in_reset();
    in_add(H2_PREFACE, H2_PREFACE_LEN);
    in_add(sf, (H2FrameV.build_settings_args.buf = sf, H2FrameV.build_settings_args.cap = EMBED_SIZEOF(sf),
                H2FrameV.build_settings_args.ids = EMBED_NULL, H2FrameV.build_settings_args.vals = EMBED_NULL,
                H2FrameV.build_settings_args.n = 0, H2Frame.build_settings(EMBED_NULL), H2FrameV.n));
}

void test_init_and_request(void)
{
    static Cap cap;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cap), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cap)));
    H2Callbacks cb = mk_cb(&cap);
    (H2ConnV.init_args.cb = &cb, H2Conn.init(g_conn));
    int acks = 0;
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_SETTINGS, &acks));
    TEST_ASSERT_EQUAL_INT(0, acks);

    in_preface();
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    in_add(hf, (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                H2Frame.build_headers(EMBED_NULL), H2FrameV.n));

    cap.out_len = 0;
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = g_in, H2ConnV.recv_args.len = g_in_len, H2Conn.recv(g_conn), H2ConnV.ok));

    TEST_ASSERT_EQUAL_INT(4, (int)cap.req_headers.n);
    TEST_ASSERT_EQUAL_STRING(":method", cap.req_headers.f[0].name);
    TEST_ASSERT_EQUAL_STRING("GET", cap.req_headers.f[0].value);
    TEST_ASSERT_EQUAL_STRING(":path", cap.req_headers.f[2].name);
    TEST_ASSERT_EQUAL_STRING("/", cap.req_headers.f[2].value);
    TEST_ASSERT_EQUAL_STRING(":authority", cap.req_headers.f[3].name);
    TEST_ASSERT_EQUAL_STRING("example.com", cap.req_headers.f[3].value);
    TEST_ASSERT_EQUAL_INT(1, (int)cap.headers_end_n);
    TEST_ASSERT_EQUAL_UINT32(1, cap.headers_end[0]);
    TEST_ASSERT_TRUE(cap.last_end_stream);

    int acks2 = 0;
    count_frames(cap.out, cap.out_len, H2_SETTINGS, &acks2);
    TEST_ASSERT_EQUAL_INT(1, acks2);
}

#define HEAD_PLAIN "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
#define HEAD_TYPE "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"

static embed_bool respond_head(embed_u32 stream_id, const char *head, embed_bool end)
{
    H2ConnV.respond_args.stream_id = stream_id;
    H2ConnV.respond_args.head = head;
    H2ConnV.respond_args.head_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = head, .cap = MMGR_CARCER_MAX);
    H2ConnV.respond_args.end = end;
    H2Conn.respond_head(g_conn);
    return H2ConnV.ok;
}

static embed_bool respond_data(embed_u32 stream_id, const void *data, embed_word len, embed_bool end)
{
    H2ConnV.respond_args.stream_id = stream_id;
    H2ConnV.respond_args.data = (const embed_u8 *)data;
    H2ConnV.respond_args.data_len = len;
    H2ConnV.respond_args.end = end;
    H2Conn.respond_data(g_conn);
    return H2ConnV.ok;
}

// A whole response with a body, in two steps.
static embed_bool respond(embed_u32 stream_id, const char *head, const char *body, embed_word len)
{
    return respond_head(stream_id, head, EMBED_FALSE) && respond_data(stream_id, body, len, EMBED_TRUE);
}

static embed_bool rh_emit(void *ctx, const char *n, embed_word nl, const char *v, embed_word vl)
{
    field_add((FieldList *)ctx, n, nl, v, vl);
    return EMBED_TRUE;
}

void test_respond_roundtrip(void)
{
    static Cap cap;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cap), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cap)));
    H2Callbacks cb = mk_cb(&cap);
    (H2ConnV.init_args.cb = &cb, H2Conn.init(g_conn));
    in_preface();
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    in_add(hf, (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                H2Frame.build_headers(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = g_in, H2ConnV.recv_args.len = g_in_len, H2Conn.recv(g_conn), H2ConnV.ok));

    cap.out_len = 0;
    TEST_ASSERT_TRUE(respond(1, HEAD_TYPE, "hi", 2));

    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_HEADERS, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_DATA, EMBED_NULL));

    embed_u8 dt[PROTOCORE_HPACK_BORROW];
    (HpackV.init_args.max_bytes = 4096, Hpack.dyn_init(dt));
    static FieldList rh;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&rh), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(rh)));
    char data[BODY_MAX];
    embed_word data_len = 0;
    data[0] = 0;
    embed_bool data_end = EMBED_FALSE;
    embed_word i = 0;
    while (i + 9 <= cap.out_len)
    {
        H2FrameHeader h;
        (H2FrameV.parse_args.buf = &cap.out[i], H2FrameV.parse_args.len = 9, H2Frame.parse_header(EMBED_NULL),
         *(&h) = H2FrameV.header, H2FrameV.ok);
        const embed_u8 *pl = &cap.out[i + 9];
        if (h.type == H2_HEADERS && h.stream_id == 1)
        {
            char scratch[256];
            (HpackV.decode_args.block = pl, HpackV.decode_args.len = h.length, HpackV.decode_args.scratch = scratch,
             HpackV.decode_args.scratch_cap = EMBED_SIZEOF(scratch), HpackV.decode_args.emit = rh_emit,
             HpackV.decode_args.ctx = &rh, Hpack.decode(dt), HpackV.ok);
        }
        else if (h.type == H2_DATA && h.stream_id == 1)
        {
            TEST_ASSERT_TRUE(data_len + h.length < BODY_MAX);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (data + data_len), .src = (pl), .bytes = (h.length));
            data_len += h.length;
            data[data_len] = 0;
            data_end = (h.flags & H2_FLAG_END_STREAM) != 0;
        }
        i += 9 + h.length;
    }
    TEST_ASSERT_EQUAL_INT(3, (int)rh.n);
    TEST_ASSERT_EQUAL_STRING(":status", rh.f[0].name);
    TEST_ASSERT_EQUAL_STRING("200", rh.f[0].value);
    TEST_ASSERT_EQUAL_STRING("content-type", rh.f[1].name);
    TEST_ASSERT_EQUAL_STRING("text/plain", rh.f[1].value);
    TEST_ASSERT_EQUAL_STRING("content-length", rh.f[2].name);
    TEST_ASSERT_EQUAL_STRING("2", rh.f[2].value);
    TEST_ASSERT_EQUAL_STRING("hi", data);
    TEST_ASSERT_TRUE(data_end);
}

void test_ping_and_split_recv(void)
{
    static Cap cap;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cap), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cap)));
    H2Callbacks cb = mk_cb(&cap);
    (H2ConnV.init_args.cb = &cb, H2Conn.init(g_conn));

    in_preface();
    const embed_u8 op[8] = {9, 8, 7, 6, 5, 4, 3, 2};
    embed_u8 ping[9 + 8];
    H2FrameV.write_args.buf = ping;
    H2FrameV.write_args.cap = EMBED_SIZEOF(ping);
    H2FrameV.write_args.length = 8;
    H2FrameV.write_args.type = H2_PING;
    H2FrameV.write_args.flags = 0;
    H2FrameV.write_args.stream_id = 0;
    H2Frame.write_header(EMBED_NULL);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (ping + 9), .src = (op), .bytes = (8));
    in_add(ping, EMBED_SIZEOF(ping));

    cap.out_len = 0;
    for (embed_word k = 0; k < g_in_len; k++)
    {
        TEST_ASSERT_TRUE(
            (H2ConnV.recv_args.data = &g_in[k], H2ConnV.recv_args.len = 1, H2Conn.recv(g_conn), H2ConnV.ok));
    }

    int acks = 0;
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_PING, &acks));
    TEST_ASSERT_EQUAL_INT(1, acks);

    embed_word i = 0;
    embed_bool found = EMBED_FALSE;
    while (i + 9 <= cap.out_len)
    {
        H2FrameHeader h;
        (H2FrameV.parse_args.buf = &cap.out[i], H2FrameV.parse_args.len = 9, H2Frame.parse_header(EMBED_NULL),
         *(&h) = H2FrameV.header, H2FrameV.ok);
        if (h.type == H2_PING && (h.flags & H2_FLAG_ACK))
        {
            TEST_ASSERT_EQUAL_MEMORY(op, &cap.out[i + 9], 8);
            found = EMBED_TRUE;
        }
        i += 9 + h.length;
    }
    TEST_ASSERT_TRUE(found);
}

void test_bad_preface(void)
{
    static Cap cap;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cap), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cap)));
    H2Callbacks cb = mk_cb(&cap);
    (H2ConnV.init_args.cb = &cb, H2Conn.init(g_conn));
    const embed_u8 junk[] = {'G', 'E', 'T', ' ', '/', ' ', 'H'};
    TEST_ASSERT_FALSE(
        (H2ConnV.recv_args.data = junk, H2ConnV.recv_args.len = EMBED_SIZEOF(junk), H2Conn.recv(g_conn), H2ConnV.ok));
    TEST_ASSERT_EQUAL_HEX32(H2_PROTOCOL_ERROR, H2ConnV.error);
}

static void establish(embed_u8 *c, Cap *cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cap), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*cap)));
    H2Callbacks cb = mk_cb(cap);
    (H2ConnV.init_args.cb = &cb, H2Conn.init(c));
    in_preface();
    TEST_ASSERT_TRUE((H2ConnV.recv_args.data = g_in, H2ConnV.recv_args.len = g_in_len, H2Conn.recv(c), H2ConnV.ok));
    cap->out_len = 0;
}

static embed_u8 g_frame[IN_MAX];
static embed_bool feed_frame(embed_u8 *c, embed_u8 type, embed_u8 flags, embed_u32 sid, const embed_u8 *pl,
                             embed_word pn)
{
    TEST_ASSERT_TRUE(9 + pn <= IN_MAX);
    H2FrameV.write_args.buf = g_frame;
    H2FrameV.write_args.cap = 9;
    H2FrameV.write_args.length = (embed_u32)pn;
    H2FrameV.write_args.type = type;
    H2FrameV.write_args.flags = flags;
    H2FrameV.write_args.stream_id = sid;
    H2Frame.write_header(EMBED_NULL);
    if (pn)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_frame + 9), .src = (pl), .bytes = (pn));
    }
    return (H2ConnV.recv_args.data = g_frame, H2ConnV.recv_args.len = 9 + pn, H2Conn.recv(c), H2ConnV.ok);
}

static void open_stream(embed_u8 *c, embed_u32 id)
{
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    TEST_ASSERT_TRUE((H2ConnV.recv_args.data = hf,
                      H2ConnV.recv_args.len =
                          (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                           H2FrameV.headers_args.stream_id = id, H2FrameV.headers_args.block = block,
                           H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_FALSE,
                           H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
                      H2Conn.recv(c), H2ConnV.ok));
}

static embed_u8 g_pl[IN_MAX];

void test_h2_headers_padded_priority(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_word n = 0;
    g_pl[n++] = 3;
    for (int i = 0; i < 5; i++)
    {
        g_pl[n++] = 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_pl + n), .src = (block), .bytes = (blen));
    n += blen;
    for (int i = 0; i < 3; i++)
    {
        g_pl[n++] = 0;
    }
    embed_u8 flags = H2_FLAG_PADDED | H2_FLAG_PRIORITY | H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, flags, 1, g_pl, n));
    TEST_ASSERT_EQUAL_INT(4, (int)cap.req_headers.n);
    TEST_ASSERT_TRUE(cap.last_end_stream);
}

void test_h2_headers_pad_overflow(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 pl[4] = {200, 1, 2, 3};
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_HEADERS, H2_FLAG_PADDED | H2_FLAG_END_HEADERS, 1, pl, EMBED_SIZEOF(pl)));
}

void test_h2_stream_id_must_increase(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 3, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));
    TEST_ASSERT_FALSE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));
}

// RFC 7541 sec C.3.1: the first request of the C.3 example. Its :authority literal adds a 57-octet entry to the dynamic
// table.
static const embed_u8 RFC7541_C31[20] = {0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
                                         0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d};

void test_h2_headers_rfc7541_c31_block(void)
{
    static Cap cap;
    establish(g_conn, &cap);

    embed_u8 hf[64];
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len =
             (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
              H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = RFC7541_C31,
              H2FrameV.headers_args.block_len = EMBED_SIZEOF(RFC7541_C31),
              H2FrameV.headers_args.end_stream = EMBED_TRUE, H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));

    TEST_ASSERT_EQUAL_INT(4, (int)cap.req_headers.n);
    TEST_ASSERT_EQUAL_STRING(":method", cap.req_headers.f[0].name);
    TEST_ASSERT_EQUAL_STRING("GET", cap.req_headers.f[0].value);
    TEST_ASSERT_EQUAL_STRING(":scheme", cap.req_headers.f[1].name);
    TEST_ASSERT_EQUAL_STRING("http", cap.req_headers.f[1].value);
    TEST_ASSERT_EQUAL_STRING(":path", cap.req_headers.f[2].name);
    TEST_ASSERT_EQUAL_STRING("/", cap.req_headers.f[2].value);
    TEST_ASSERT_EQUAL_STRING(":authority", cap.req_headers.f[3].name);
    TEST_ASSERT_EQUAL_STRING("www.example.com", cap.req_headers.f[3].value);
    TEST_ASSERT_EQUAL_UINT32(57, HPACK_CTX(H2_CONN_CTX(g_conn)->hdec)->used);
}

void test_h2_trailers_on_open_stream(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    embed_word headers_after_request = cap.req_headers.n;
    embed_word ends_after_request = cap.headers_end_n;

    embed_u8 block[128];
    embed_word blen =
        (HpackV.encode_args.out = block, HpackV.encode_args.cap = EMBED_SIZEOF(block),
         HpackV.encode_args.name = "x-checksum", HpackV.encode_args.name_len = 10, HpackV.encode_args.value = "abcd",
         HpackV.encode_args.value_len = 4, Hpack.encode_header(EMBED_NULL), HpackV.n);
    embed_u8 hf[160];
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));

    TEST_ASSERT_EQUAL_INT(0, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)headers_after_request, (embed_u32)cap.req_headers.n);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)ends_after_request, (embed_u32)cap.headers_end_n);
    // The trailer section ends the body. The application gets that end as an empty DATA call with END_STREAM.
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)cap.data_calls);
    TEST_ASSERT_TRUE(cap.data_end);
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)cap.body_len);
}

// The application gets each reset of a stream. It gets one that the peer sends (RFC 9113 sec 6.4), and one that the
// engine sends for a stream error (sec 5.4.2).
void test_h2_each_stream_reset_reaches_the_application(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    const embed_u8 err[4] = {0, 0, 0, 8};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_RST_STREAM, 0, 1, err, 4));
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)cap.resets);
    TEST_ASSERT_EQUAL_UINT32(1u, cap.reset_sid);

    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    const embed_u8 prio[4] = {0};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0, 1, prio, 4)); // a wrong length is a stream error
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)cap.resets);
    TEST_ASSERT_EQUAL_UINT32(1u, cap.reset_sid);
}

void test_h2_trailers_without_end_stream_reset_the_stream(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);

    embed_u8 block[128];
    embed_word blen =
        (HpackV.encode_args.out = block, HpackV.encode_args.cap = EMBED_SIZEOF(block),
         HpackV.encode_args.name = "x-checksum", HpackV.encode_args.name_len = 10, HpackV.encode_args.value = "abcd",
         HpackV.encode_args.value_len = 4, Hpack.encode_header(EMBED_NULL), HpackV.n);
    embed_u8 hf[160];
    TEST_ASSERT_TRUE((H2ConnV.recv_args.data = hf,
                      H2ConnV.recv_args.len =
                          (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                           H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                           H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_FALSE,
                           H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
                      H2Conn.recv(g_conn), H2ConnV.ok));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
}

void test_h2_trailers_reject_pseudo_headers(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);

    embed_u8 block[128];
    embed_word blen =
        (HpackV.encode_args.out = block, HpackV.encode_args.cap = EMBED_SIZEOF(block),
         HpackV.encode_args.name = ":method", HpackV.encode_args.name_len = 7, HpackV.encode_args.value = "POST",
         HpackV.encode_args.value_len = 4, Hpack.encode_header(EMBED_NULL), HpackV.n);
    embed_u8 hf[160];
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
}

void test_h2_headers_bad_stream_id(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    TEST_ASSERT_FALSE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 2, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));
}

// The stream and the error code of the last RST_STREAM in the output of the engine.
static void last_rst(const Cap *cap, embed_u32 *stream_id, embed_u32 *error)
{
    *stream_id = 0u;
    *error = 0u;
    embed_word at = 0u;
    while (at + 9u <= cap->out_len)
    {
        H2FrameV.parse_args.buf = &cap->out[at];
        H2FrameV.parse_args.len = 9u;
        H2Frame.parse_header(EMBED_NULL);
        const H2FrameHeader h = H2FrameV.header;
        if (h.type == H2_RST_STREAM && h.length == 4u && at + 13u <= cap->out_len)
        {
            const embed_u8 *const code = &cap->out[at + 9u];
            *stream_id = h.stream_id;
            *error = ((embed_u32)code[0] << 24) | ((embed_u32)code[1] << 16) | ((embed_u32)code[2] << 8) | code[3];
        }
        at += 9u + h.length;
    }
}

// The stream that comes after a full table, and the octets of the HPACK dynamic table.
#define H2_FIRST_REFUSED_STREAM (1u + 2u * (embed_u32)PROTOCORE_H2_MAX_STREAMS)
static embed_u32 hpack_used(void)
{
    return (embed_u32)HPACK_CTX(H2_CONN_CTX(g_conn)->hdec)->used;
}

// Opens streams 1, 3, 5 and on, up to PROTOCORE_H2_MAX_STREAMS of them, and clears the captured state.
static void fill_stream_table(Cap *cap)
{
    establish(g_conn, cap);
    for (embed_u32 i = 0u; i < (embed_u32)PROTOCORE_H2_MAX_STREAMS; i++)
    {
        open_stream(g_conn, 1u + 2u * i);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = cap, .val = 0u, .bytes = EMBED_SIZEOF(*cap));
}

// RFC 9113 sec 5.1.2: a stream past the advertised limit gets RST_STREAM with REFUSED_STREAM on its own id. Sec 4.3:
// its header block still goes through the HPACK decoder, because the block changes the dynamic table. The block
// reaches no callback of the application.
void test_h2_stream_table_full_refuses_the_stream(void)
{
    static Cap cap;
    fill_stream_table(&cap);
    const embed_u32 used = hpack_used();
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, H2_FLAG_END_HEADERS, H2_FIRST_REFUSED_STREAM, RFC7541_C31,
                                EMBED_SIZEOF(RFC7541_C31)));

    embed_u32 stream_id = 0u;
    embed_u32 error = 0u;
    last_rst(&cap, &stream_id, &error);
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(H2_FIRST_REFUSED_STREAM, stream_id);
    TEST_ASSERT_EQUAL_UINT32(H2_REFUSED_STREAM, error);
    TEST_ASSERT_EQUAL_UINT32(used + 57u, hpack_used());
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)cap.req_headers.n);
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)cap.headers_end_n);
}

// A refused HEADERS without END_HEADERS opens its block. The CONTINUATION that ends it is no connection error.
void test_h2_refused_stream_block_spans_a_continuation(void)
{
    static Cap cap;
    fill_stream_table(&cap);
    const embed_u32 used = hpack_used();
    const embed_word half = EMBED_SIZEOF(RFC7541_C31) / 2u;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0u, H2_FIRST_REFUSED_STREAM, RFC7541_C31, half));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, H2_FIRST_REFUSED_STREAM,
                                RFC7541_C31 + half, EMBED_SIZEOF(RFC7541_C31) - half));

    embed_u32 stream_id = 0u;
    embed_u32 error = 0u;
    last_rst(&cap, &stream_id, &error);
    TEST_ASSERT_EQUAL_UINT32(H2_FIRST_REFUSED_STREAM, stream_id);
    TEST_ASSERT_EQUAL_UINT32(H2_REFUSED_STREAM, error);
    TEST_ASSERT_EQUAL_UINT32(used + 57u, hpack_used());
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)cap.req_headers.n);
}

// Each RST_STREAM from the engine frees the entry of its stream. A bad PRIORITY on each open stream does not fill the
// table, and the next stream opens.
void test_h2_each_stream_error_frees_its_entry(void)
{
    static Cap cap;
    fill_stream_table(&cap);
    const embed_u8 prio[4] = {0};
    for (embed_u32 i = 0u; i < (embed_u32)PROTOCORE_H2_MAX_STREAMS; i++)
    {
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0u, 1u + 2u * i, prio, 4u));
    }
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_H2_MAX_STREAMS, (embed_u32)cap.resets);
    cap.out_len = 0u;
    open_stream(g_conn, H2_FIRST_REFUSED_STREAM);
    TEST_ASSERT_EQUAL_INT(0, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)cap.headers_end_n);
}

// RFC 9113 sec 5.1: after a RST_STREAM from the engine, the peer can send DATA that it cannot take back. The engine
// ignores it, and gives its octets back to the connection window (sec 6.9). The connection stays up.
void test_h2_data_on_a_reset_stream_is_ignored(void)
{
    static Cap cap;
    fill_stream_table(&cap);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, H2_FLAG_END_HEADERS, H2_FIRST_REFUSED_STREAM, RFC7541_C31,
                                EMBED_SIZEOF(RFC7541_C31)));
    cap.out_len = 0u;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0u, H2_FIRST_REFUSED_STREAM, (const embed_u8 *)"hello", 5u));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_WINDOW_UPDATE, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(0, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)cap.data_calls);

    // The same holds for a stream that a stream error reset.
    establish(g_conn, &cap);
    open_stream(g_conn, 1u);
    const embed_u8 prio[4] = {0};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0u, 1u, prio, 4u));
    cap.out_len = 0u;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1u, (const embed_u8 *)"hello", 5u));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_WINDOW_UPDATE, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)cap.data_calls);
}

void test_h2_continuation(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_word half = blen / 2;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0, 1, block, half));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, 1, block + half, blen - half));
    TEST_ASSERT_EQUAL_INT(4, (int)cap.req_headers.n);
}

void test_h2_continuation_guards(void)
{
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    {
        static Cap cap;
        establish(g_conn, &cap);
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0, 1, block, blen / 2));
        embed_u8 x[4] = {0};
        TEST_ASSERT_FALSE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, 3, x, 4));
    }
    {
        static Cap cap;
        establish(g_conn, &cap);
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0, 1, block, blen / 2));
        embed_u8 d[1] = {0};
        TEST_ASSERT_FALSE(feed_frame(g_conn, H2_DATA, 0, 1, d, 1));
    }
}

void test_h2_data(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    const embed_u8 body[5] = {'h', 'e', 'l', 'l', 'o'};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1, body, 5));
    TEST_ASSERT_EQUAL_STRING("hello", cap.body);
    TEST_ASSERT_TRUE(cap.data_end);
    TEST_ASSERT_EQUAL_INT(2, count_frames(cap.out, cap.out_len, H2_WINDOW_UPDATE, EMBED_NULL));

    open_stream(g_conn, 3);
    const embed_u8 padded[5] = {2, 'x', 'y', 0, 0};
    cap.body_len = 0;
    cap.body[0] = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_PADDED, 3, padded, EMBED_SIZEOF(padded)));
    TEST_ASSERT_EQUAL_STRING("xy", cap.body);

    static Cap cap2;
    embed_u8 c2[PROTOCORE_H2_CONN_BORROW];
    establish(c2, &cap2);
    const embed_u8 d[1] = {0};
    TEST_ASSERT_FALSE(feed_frame(c2, H2_DATA, 0, 0, d, 1));
    embed_u8 bad[2] = {5, 1};
    TEST_ASSERT_FALSE(feed_frame(c2, H2_DATA, H2_FLAG_PADDED, 1, bad, 2));
}

void test_h2_window_update(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    const embed_u8 inc[4] = {0, 0, 0, 100};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 0, inc, 4));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 1, inc, 4));
    const embed_u8 bad[3] = {0, 0, 1};
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 0, bad, 3));
}

void test_h2_rst_priority_push(void)
{
    {
        static Cap cap;
        establish(g_conn, &cap);
        open_stream(g_conn, 1);
        const embed_u8 err[4] = {0, 0, 0, 8};
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_RST_STREAM, 0, 1, err, 4));
        const embed_u8 prio[5] = {0, 0, 0, 0, 0};
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0, 3, prio, 5));
    }
    {
        static Cap cap;
        establish(g_conn, &cap);
        const embed_u8 pp[4] = {0, 0, 0, 0};
        TEST_ASSERT_FALSE(feed_frame(g_conn, H2_PUSH_PROMISE, H2_FLAG_END_HEADERS, 1, pp, 4));
    }
}

void test_h2_settings_ack_and_bad(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_SETTINGS, H2_FLAG_ACK, 0, EMBED_NULL, 0));
    const embed_u8 bad[3] = {0, 0, 0};
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_SETTINGS, 0, 0, bad, 3));
}

void test_h2_ping_bad(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    const embed_u8 p8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PING, H2_FLAG_ACK, 0, p8, 8));
    const embed_u8 p4[4] = {0, 0, 0, 0};
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_PING, 0, 0, p4, 4));
}

void test_h2_frame_too_big(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 hh[9];
    (H2FrameV.write_args.buf = hh, H2FrameV.write_args.cap = EMBED_SIZEOF(hh),
     H2FrameV.write_args.length = PROTOCORE_H2_MAX_FRAME + 1, H2FrameV.write_args.type = H2_DATA,
     H2FrameV.write_args.flags = 0, H2FrameV.write_args.stream_id = 1, H2Frame.write_header(EMBED_NULL), H2FrameV.n);
    TEST_ASSERT_FALSE((H2ConnV.recv_args.data = hh, H2ConnV.recv_args.len = 9, H2Conn.recv(g_conn), H2ConnV.ok));
}

void test_h2_respond_paths_and_goaway(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    TEST_ASSERT_FALSE(respond(99, HEAD_TYPE, "x", 1));

    open_stream(g_conn, 1);
    cap.out_len = 0;
    TEST_ASSERT_TRUE(respond(1, HEAD_PLAIN, "0123456789", 10));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_DATA, EMBED_NULL));

    cap.out_len = 0;
    (H2ConnV.goaway_args.error = 0, H2Conn.goaway(g_conn));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_GOAWAY, EMBED_NULL));
}

static embed_bool fresh_feed(embed_u8 type, embed_u8 flags, embed_u32 sid, const embed_u8 *pl, embed_word pn)
{
    static Cap cap;
    establish(g_conn, &cap);
    return feed_frame(g_conn, type, flags, sid, pl, pn);
}

void test_h2_more_guards(void)
{
    TEST_ASSERT_FALSE(fresh_feed(H2_HEADERS, H2_FLAG_PADDED | H2_FLAG_END_HEADERS, 1, EMBED_NULL, 0));
    embed_u8 p3[3] = {0, 0, 0};
    TEST_ASSERT_FALSE(fresh_feed(H2_HEADERS, H2_FLAG_PRIORITY | H2_FLAG_END_HEADERS, 1, p3, 3));
    embed_u8 bad_hpack[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    TEST_ASSERT_FALSE(fresh_feed(H2_HEADERS, H2_FLAG_END_HEADERS, 1, bad_hpack, 4));
    static embed_u8 huge[PROTOCORE_H2_HDR_BLOCK + 16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (huge), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(huge)));
    TEST_ASSERT_FALSE(fresh_feed(H2_HEADERS, 0, 1, huge, EMBED_SIZEOF(huge)));
    TEST_ASSERT_FALSE(fresh_feed(H2_DATA, H2_FLAG_PADDED, 1, EMBED_NULL, 0));
    embed_u8 dpad[2] = {5, 1};
    TEST_ASSERT_FALSE(fresh_feed(H2_DATA, H2_FLAG_PADDED, 1, dpad, 2));
    embed_u8 x[1] = {0};
    TEST_ASSERT_TRUE(fresh_feed(0x2A, 0, 1, x, 1));
}

void test_h2_continuation_more(void)
{
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    {
        static Cap cap;
        establish(g_conn, &cap);
        embed_word t = blen / 3;
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0, 1, block, t));
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_CONTINUATION, 0, 1, block + t, t));
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, 1, block + 2 * t, blen - 2 * t));
        TEST_ASSERT_EQUAL_INT(4, (int)cap.req_headers.n);
    }
    {
        static Cap cap;
        establish(g_conn, &cap);
        static embed_u8 frag[PROTOCORE_H2_HDR_BLOCK - 8];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (frag), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(frag)));
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0, 1, frag, EMBED_SIZEOF(frag)));
        embed_u8 more[64];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (more), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(more)));
        TEST_ASSERT_FALSE(feed_frame(g_conn, H2_CONTINUATION, 0, 1, more, EMBED_SIZEOF(more)));
    }
}

void test_h2_respond_content_type_too_big(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    static const char LINE[] = "HTTP/1.1 200 OK\r\nx-large: ";
    static char big_ct[2u * PROTOCORE_H2_HDR_BLOCK];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big_ct, .val = (embed_u8)'&', .bytes = EMBED_SIZEOF(big_ct) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = big_ct, .src = LINE, .bytes = EMBED_SIZEOF(LINE) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = big_ct + EMBED_SIZEOF(big_ct) - 5u, .src = "\r\n\r\n", .bytes = 4u);
    big_ct[EMBED_SIZEOF(big_ct) - 1u] = '\0';
    TEST_ASSERT_FALSE(respond(1, big_ct, "x", 1));
}

void test_h2_null_callbacks(void)
{
    H2Callbacks cb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cb)));
    (H2ConnV.init_args.cb = &cb, H2Conn.init(g_conn));

    in_preface();
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    in_add(hf, (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_FALSE,
                H2Frame.build_headers(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = g_in, H2ConnV.recv_args.len = g_in_len, H2Conn.recv(g_conn), H2ConnV.ok));

    TEST_ASSERT_EQUAL_UINT32(1, H2_CONN_CTX(g_conn)->last_peer_stream);

    const embed_u8 body[3] = {'a', 'b', 'c'};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1, body, 3));
    // The end of a body in a trailer section, and a reset, have no callback either.
    open_stream(g_conn, 3u);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 3u, EMBED_NULL, 0u));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_RST_STREAM, 0u, 3u, (const embed_u8 *)"\0\0\0\x08", 4u));
}

void test_h2_headers_stream_zero(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    TEST_ASSERT_FALSE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 0, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));
}

void test_h2_continuation_without_headers(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 x[4] = {0};
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, 1, x, 4));
}

void test_h2_idle_stream_frames_are_connection_errors(void)
{
    const embed_u8 err[4] = {0, 0, 0, 8};
    const embed_u8 inc[4] = {0, 0, 0, 100};

    TEST_ASSERT_FALSE(fresh_feed(H2_RST_STREAM, 0, 0, err, 4));
    TEST_ASSERT_FALSE(fresh_feed(H2_RST_STREAM, 0, 7, err, 4));
    TEST_ASSERT_FALSE(fresh_feed(H2_WINDOW_UPDATE, 0, 9, inc, 4));
}

void test_h2_window_update_on_a_closed_stream_is_ignored(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    const embed_u8 err[4] = {0, 0, 0, 8};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_RST_STREAM, 0, 1, err, 4));

    embed_i32 before = H2_CONN_CTX(g_conn)->conn_send_window;
    const embed_u8 inc[4] = {0, 0, 0, 100};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 1, inc, 4));
    TEST_ASSERT_EQUAL_INT32(before, H2_CONN_CTX(g_conn)->conn_send_window);
}

void test_h2_frame_size_and_stream_id_rules(void)
{
    static Cap cap;
    const embed_u8 pad[16] = {0};

    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_RST_STREAM, 0, 1, pad, 3));

    TEST_ASSERT_FALSE(fresh_feed(H2_PRIORITY, 0, 0, pad, 5));
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0, 1, pad, 4));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0, 1, pad, 5));

    TEST_ASSERT_FALSE(fresh_feed(H2_GOAWAY, 0, 0, pad, 7));
    TEST_ASSERT_FALSE(fresh_feed(H2_GOAWAY, 0, 1, pad, 8));
    TEST_ASSERT_TRUE(fresh_feed(H2_GOAWAY, 0, 0, pad, 8));

    TEST_ASSERT_FALSE(fresh_feed(H2_SETTINGS, 0, 1, pad, 0));
    TEST_ASSERT_FALSE(fresh_feed(H2_PING, 0, 1, pad, 8));
}

static void open_stream_with_content_length(embed_u8 *c, embed_u32 id, const char *cl)
{
    embed_u8 block[192];
    embed_word bo = build_request(block, EMBED_SIZEOF(block));
    bo += (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = EMBED_SIZEOF(block) - bo,
           HpackV.encode_args.name = "content-length", HpackV.encode_args.name_len = 14, HpackV.encode_args.value = cl,
           HpackV.encode_args.value_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cl), .cap = MMGR_CARCER_MAX),
           Hpack.encode_header(EMBED_NULL), HpackV.n);
    embed_u8 hf[224];
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = id, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = bo, H2FrameV.headers_args.end_stream = EMBED_FALSE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(c), H2ConnV.ok));
}

void test_h2_content_length_must_match_the_data(void)
{
    static Cap cap;

    establish(g_conn, &cap);
    open_stream_with_content_length(g_conn, 1, "5");
    cap.out_len = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1, (const embed_u8 *)"hello", 5));
    TEST_ASSERT_EQUAL_INT(0, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("hello", cap.body);

    establish(g_conn, &cap);
    open_stream_with_content_length(g_conn, 1, "10");
    cap.out_len = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1, (const embed_u8 *)"hello", 5));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)cap.body_len);

    establish(g_conn, &cap);
    open_stream_with_content_length(g_conn, 1, "2");
    cap.out_len = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0, 1, (const embed_u8 *)"hello", 5));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)cap.body_len);

    establish(g_conn, &cap);
    cap.out_len = 0;
    embed_u8 block[192];
    embed_word bo = build_request(block, EMBED_SIZEOF(block));
    bo += (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = EMBED_SIZEOF(block) - bo,
           HpackV.encode_args.name = "content-length", HpackV.encode_args.name_len = 14, HpackV.encode_args.value = "4",
           HpackV.encode_args.value_len = 1, Hpack.encode_header(EMBED_NULL), HpackV.n);
    embed_u8 hf[224];
    TEST_ASSERT_TRUE(
        (H2ConnV.recv_args.data = hf,
         H2ConnV.recv_args.len = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                                  H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                                  H2FrameV.headers_args.block_len = bo, H2FrameV.headers_args.end_stream = EMBED_TRUE,
                                  H2Frame.build_headers(EMBED_NULL), H2FrameV.n),
         H2Conn.recv(g_conn), H2ConnV.ok));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));

    establish(g_conn, &cap);
    open_stream_with_content_length(g_conn, 1, "5, 5");
    cap.out_len = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1, (const embed_u8 *)"hello", 5));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)cap.body_len);
}

void test_h2_continuation_flood_is_bounded(void)
{
    static Cap cap;
    establish(g_conn, &cap);

    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_u8 hf[160];
    embed_word hn = (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                     H2FrameV.headers_args.stream_id = 1, H2FrameV.headers_args.block = block,
                     H2FrameV.headers_args.block_len = blen, H2FrameV.headers_args.end_stream = EMBED_FALSE,
                     H2Frame.build_headers(EMBED_NULL), H2FrameV.n);
    hf[4] &= (embed_u8)~H2_FLAG_END_HEADERS;
    TEST_ASSERT_TRUE((H2ConnV.recv_args.data = hf, H2ConnV.recv_args.len = hn, H2Conn.recv(g_conn), H2ConnV.ok));

    embed_bool refused = EMBED_FALSE;
    for (int i = 0; i < PROTOCORE_H2_MAX_CONTINUATION + 4; i++)
    {
        if (!feed_frame(g_conn, H2_CONTINUATION, 0, 1, EMBED_NULL, 0))
        {
            refused = EMBED_TRUE;
            break;
        }
    }
    TEST_ASSERT_TRUE(refused);
}

void test_h2_data_empty_and_unknown_stream(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0, 1, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_INT(0, count_frames(cap.out, cap.out_len, H2_WINDOW_UPDATE, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("", cap.body);

    const embed_u8 d[2] = {'o', 'k'};
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 5, d, 2));
    TEST_ASSERT_EQUAL_STRING("", cap.body);
    TEST_ASSERT_FALSE(cap.data_end);
}

void test_h2_window_update_zero_and_overflow(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);

    cap.out_len = 0;
    const embed_u8 zero[4] = {0, 0, 0, 0};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 1, zero, 4));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));

    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 0, zero, 4));

    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    const embed_u8 big[4] = {0x7F, 0xFF, 0xFF, 0xFF};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 1, big, 4));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));

    establish(g_conn, &cap);
    const embed_i32 before = H2_CONN_CTX(g_conn)->conn_send_window;
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 0, big, 4));
    TEST_ASSERT_EQUAL_INT32(before, H2_CONN_CTX(g_conn)->conn_send_window);
}

void test_h2_data_after_end_stream_resets_the_stream(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);

    const embed_u8 first[2] = {'h', 'i'};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1, first, 2));
    TEST_ASSERT_EQUAL_STRING("hi", cap.body);

    cap.out_len = 0;
    cap.body[0] = '\0';
    const embed_u8 late[3] = {'b', 'a', 'd'};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0, 1, late, 3));
    TEST_ASSERT_EQUAL_STRING("", cap.body);
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
}

void test_h2_continuation_after_stream_freed(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    embed_u8 block[128];
    embed_word blen = build_request(block, EMBED_SIZEOF(block));
    embed_word half = blen / 2;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0, 1, block, half));
    TEST_ASSERT_TRUE(respond(1, HEAD_PLAIN, "x", 1));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, 1, block + half, blen - half));
    TEST_ASSERT_EQUAL_INT(4, (int)cap.req_headers.n);
}

// A head that is not whole sends no frame, and the stream can still get a good one.
void test_h2_a_malformed_head_sends_nothing(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    TEST_ASSERT_FALSE(respond_head(1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", EMBED_TRUE));
    TEST_ASSERT_FALSE(respond_head(1, "HTTP/1.1 200 OK\r\nno field\r\n\r\n", EMBED_TRUE));
    TEST_ASSERT_EQUAL_size_t(0u, cap.out_len);
    TEST_ASSERT_TRUE(respond(1, HEAD_TYPE, "hi", 2));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_HEADERS, EMBED_NULL));
}

// Give the fields of the first HEADERS frame in the capture.
static void response_fields(const Cap *cap, FieldList *fields)
{
    static embed_u8 table[PROTOCORE_HPACK_BORROW];
    static char scratch[PROTOCORE_H2_HDR_BLOCK];
    H2FrameV.parse_args.buf = cap->out;
    H2FrameV.parse_args.len = cap->out_len;
    H2Frame.parse_header(EMBED_NULL);
    TEST_ASSERT_TRUE(H2FrameV.ok);
    TEST_ASSERT_EQUAL_UINT8(H2_HEADERS, H2FrameV.header.type);
    fields->n = 0u;
    HpackV.init_args.max_bytes = 4096;
    Hpack.dyn_init(table);
    HpackV.decode_args.block = cap->out + H2_FRAME_HEADER_LEN;
    HpackV.decode_args.len = H2FrameV.header.length;
    HpackV.decode_args.scratch = scratch;
    HpackV.decode_args.scratch_cap = EMBED_SIZEOF(scratch);
    HpackV.decode_args.emit = rh_emit;
    HpackV.decode_args.ctx = fields;
    Hpack.decode(table);
    TEST_ASSERT_TRUE(HpackV.ok);
}

// RFC 9113 sec 8.2.1: each name is in lower case. Sec 8.2.2: the fields of an HTTP/1.1 connection do not go out. Each
// other field of the head does, in its order.
void test_rfc9113_s8_2_the_fields_of_the_head_go_out(void)
{
    static Cap cap;
    static FieldList fields;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    TEST_ASSERT_TRUE(respond_head(1,
                                  "HTTP/1.1 302 Found\r\nLocation: /a\r\nConnection: keep-alive\r\n"
                                  "Keep-Alive: timeout=5\r\nTransfer-Encoding: chunked\r\n"
                                  "Set-Cookie:  a=1 \r\nX-Empty:\r\n\r\n",
                                  EMBED_TRUE));
    response_fields(&cap, &fields);
    TEST_ASSERT_EQUAL_size_t(4u, fields.n);
    TEST_ASSERT_EQUAL_STRING(":status", fields.f[0].name);
    TEST_ASSERT_EQUAL_STRING("302", fields.f[0].value);
    TEST_ASSERT_EQUAL_STRING("location", fields.f[1].name);
    TEST_ASSERT_EQUAL_STRING("/a", fields.f[1].value);
    TEST_ASSERT_EQUAL_STRING("set-cookie", fields.f[2].name);
    TEST_ASSERT_EQUAL_STRING("a=1", fields.f[2].value);
    TEST_ASSERT_EQUAL_STRING("x-empty", fields.f[3].name);
    TEST_ASSERT_EQUAL_STRING("", fields.f[3].value);
    TEST_ASSERT_BITS_HIGH(H2_FLAG_END_STREAM, cap.out[4]);
}

static embed_word respond_room(embed_u32 stream_id)
{
    H2ConnV.respond_args.stream_id = stream_id;
    H2Conn.respond_room(g_conn);
    TEST_ASSERT_TRUE(H2ConnV.ok);
    return H2ConnV.n;
}

// RFC 9113 sec 6.9.1: a sender does not send more than the window of the stream and the window of the connection have.
void test_rfc9113_s6_9_the_windows_bound_the_data(void)
{
    static const embed_u8 DATA[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    TEST_ASSERT_TRUE(respond_head(1, HEAD_PLAIN, EMBED_FALSE));
    H2_CONN_CTX(g_conn)->streams[0].send_window = 5;
    TEST_ASSERT_EQUAL_size_t(5u, respond_room(1));
    cap.out_len = 0;
    TEST_ASSERT_FALSE(respond_data(1, DATA, 6u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_size_t(0u, cap.out_len);
    TEST_ASSERT_TRUE(respond_data(1, DATA, 5u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_size_t(0u, respond_room(1));
    TEST_ASSERT_TRUE(respond_data(1, EMBED_NULL, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_DATA, EMBED_NULL));

    // The peer opens the window of the stream. The connection then has fewer octets.
    static const embed_u8 INCREMENT[4] = {0x00, 0x00, 0x00, 0x64};
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 1, INCREMENT, 4));
    H2_CONN_CTX(g_conn)->conn_send_window = 3;
    TEST_ASSERT_EQUAL_size_t(3u, respond_room(1));
    H2_CONN_CTX(g_conn)->streams[0].send_window = -7; // sec 6.9.2: a SETTINGS frame can do that
    TEST_ASSERT_EQUAL_size_t(0u, respond_room(1));

    // The end needs no window. After it the stream has no entry.
    cap.out_len = 0;
    TEST_ASSERT_TRUE(respond_data(1, EMBED_NULL, 0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_size_t(H2_FRAME_HEADER_LEN, cap.out_len);
    TEST_ASSERT_BITS_HIGH(H2_FLAG_END_STREAM, cap.out[4]);
    H2Conn.respond_room(g_conn);
    TEST_ASSERT_FALSE(H2ConnV.ok);
    TEST_ASSERT_FALSE(respond_data(1, EMBED_NULL, 0u, EMBED_TRUE));
}

// RFC 9113 sec 6.9.2: SETTINGS_INITIAL_WINDOW_SIZE moves the window of each open stream by the difference, and it can
// go below zero. A window above 2^31-1 is a connection error.
void test_rfc9113_s6_9_2_settings_move_the_open_windows(void)
{
    static const embed_u8 SMALL[6] = {0x00, 0x04, 0x00, 0x00, 0x00, 0x05};
    static const embed_u8 LARGEST[6] = {0x00, 0x04, 0x7F, 0xFF, 0xFF, 0xFF};
    static const embed_u8 ONE[4] = {0x00, 0x00, 0x00, 0x01};
    static const embed_u8 DATA[8] = {0};
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    TEST_ASSERT_TRUE(respond_data(1, DATA, EMBED_SIZEOF(DATA), EMBED_FALSE));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_SETTINGS, 0, 0, SMALL, EMBED_SIZEOF(SMALL)));
    TEST_ASSERT_EQUAL_INT32(-3, H2_CONN_CTX(g_conn)->streams[0].send_window);
    TEST_ASSERT_EQUAL_size_t(0u, respond_room(1));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_SETTINGS, 0, 0, LARGEST, EMBED_SIZEOF(LARGEST)));
    TEST_ASSERT_EQUAL_INT32(2147483647 - 8, H2_CONN_CTX(g_conn)->streams[0].send_window);
    // The client gives nine octets more in window updates. The window then has its bound, and one more octet.
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_SETTINGS, 0, 0, SMALL, EMBED_SIZEOF(SMALL)));
    for (int count = 0; count < 9; count++)
    {
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_WINDOW_UPDATE, 0, 1, ONE, EMBED_SIZEOF(ONE)));
    }
    TEST_ASSERT_FALSE(feed_frame(g_conn, H2_SETTINGS, 0, 0, LARGEST, EMBED_SIZEOF(LARGEST)));
}

// A large body goes out in frames of one region each, and only the last one has END_STREAM.
void test_h2_a_large_body_goes_out_in_more_frames(void)
{
    static embed_u8 body[PROTOCORE_H2_HDR_BLOCK + 100u];
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    TEST_ASSERT_TRUE(respond_data(1, body, EMBED_SIZEOF(body), EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(2, count_frames(cap.out, cap.out_len, H2_DATA, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT8(0u, cap.out[4]);
    TEST_ASSERT_BITS_HIGH(H2_FLAG_END_STREAM, cap.out[PROTOCORE_H2_HDR_BLOCK + 4u]);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(body) + 2u * H2_FRAME_HEADER_LEN, cap.out_len);
}

// A response that cannot go on ends its stream with a code, and the application learns of the reset.
void test_h2_a_response_can_reset_its_stream(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1);
    cap.out_len = 0;
    H2ConnV.respond_args.stream_id = 1;
    H2ConnV.respond_args.error = H2_HTTP_1_1_REQUIRED;
    H2Conn.respond_reset(g_conn);
    TEST_ASSERT_TRUE(H2ConnV.ok);
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT8(H2_HTTP_1_1_REQUIRED, cap.out[H2_FRAME_HEADER_LEN + 3u]);
    TEST_ASSERT_EQUAL_UINT32(1u, cap.reset_sid);
    H2Conn.respond_reset(g_conn);
    TEST_ASSERT_FALSE(H2ConnV.ok);
}

// One frame that ends the connection, and the code of its GOAWAY. Stream 1 is open.
typedef struct
{
    const char *what;
    embed_u8 type;
    embed_u8 flags;
    embed_u32 stream_id;
    embed_u8 octets[8];
    embed_word length;
    embed_u32 code;
} BadFrame;

// RFC 9113 sec 3.4, 4.2, 4.3, 5.1, 5.1.1, 5.5, and 6.1 to 6.10: each connection error has its code.
//
// RFC 9113 sec 6.1: "If a DATA frame is received whose Stream Identifier field is 0x00, the recipient MUST respond with
// a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 5.1, idle: "Receiving any frame other than HEADERS or PRIORITY on a stream in this state MUST be treated
// as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.1: "If the length of the padding is the length of the frame payload or greater, the recipient MUST
// treat this as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.2: "If a HEADERS frame is received whose Stream Identifier field is 0x00, the recipient MUST respond
// with a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 5.1.1: "An endpoint that receives an unexpected stream identifier MUST respond with a connection error
// (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 4.3: "A decoding error in a field block MUST be treated as a connection error (Section 5.4.1) of type
// COMPRESSION_ERROR."
//
// RFC 9113 sec 4.2: "An endpoint MUST send an error code of FRAME_SIZE_ERROR if a frame exceeds the size defined in
// SETTINGS_MAX_FRAME_SIZE, exceeds any limit defined for the frame type, or is too small to contain mandatory frame
// data."
//
// RFC 9113 sec 6.3: "If a PRIORITY frame is received with a stream identifier of 0x00, the recipient MUST respond with
// a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.4: "If a RST_STREAM frame is received with a stream identifier of 0x00, the recipient MUST treat this
// as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.4: "If a RST_STREAM frame identifying an idle stream is received, the recipient MUST treat this as a
// connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.4: "A RST_STREAM frame with a length other than 4 octets MUST be treated as a connection error
// (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.5: "Receipt of a SETTINGS frame with the ACK flag set and a length field value other than 0 MUST be
// treated as a connection error (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.5: "If an endpoint receives a SETTINGS frame whose Stream Identifier field is anything other than
// 0x00, the endpoint MUST respond with a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.5: "A SETTINGS frame with a length other than a multiple of 6 octets MUST be treated as a connection
// error (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.5.2, SETTINGS_ENABLE_PUSH: "Any value other than 0 or 1 MUST be treated as a connection error
// (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.5.2, SETTINGS_INITIAL_WINDOW_SIZE: "Values above the maximum flow-control window size of 2^31-1 MUST
// be treated as a connection error (Section 5.4.1) of type FLOW_CONTROL_ERROR."
//
// RFC 9113 sec 6.5.2, SETTINGS_MAX_FRAME_SIZE: "Values outside this range MUST be treated as a connection error
// (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.7: "If a PING frame is received with a Stream Identifier field value other than 0x00, the recipient
// MUST respond with a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.7: "Receipt of a PING frame with a length field value other than 8 MUST be treated as a connection
// error (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.8: "An endpoint MUST treat a GOAWAY frame with a stream identifier other than 0x00 as a connection
// error (Section 5.4.1) of type PROTOCOL_ERROR."
void test_h2_each_connection_error_has_its_code(void)
{
    static const BadFrame FRAMES[] = {
        {"DATA on stream 0", H2_DATA, 0, 0, {0}, 1, H2_PROTOCOL_ERROR},
        {"DATA on an idle stream", H2_DATA, 0, 3, {0}, 1, H2_PROTOCOL_ERROR},
        {"DATA on a stream of the server", H2_DATA, 0, 2, {0}, 1, H2_PROTOCOL_ERROR},
        {"DATA with no pad length", H2_DATA, H2_FLAG_PADDED, 1, {0}, 0, H2_FRAME_SIZE_ERROR},
        {"DATA of padding alone", H2_DATA, H2_FLAG_PADDED, 1, {2, 0}, 2, H2_PROTOCOL_ERROR},
        {"HEADERS on stream 0", H2_HEADERS, H2_FLAG_END_HEADERS, 0, {0x82}, 1, H2_PROTOCOL_ERROR},
        {"HEADERS on a stream of the server", H2_HEADERS, H2_FLAG_END_HEADERS, 4, {0x82}, 1, H2_PROTOCOL_ERROR},
        {"HEADERS with no pad length", H2_HEADERS, H2_FLAG_PADDED, 3, {0}, 0, H2_FRAME_SIZE_ERROR},
        {"HEADERS with a short priority", H2_HEADERS, H2_FLAG_PRIORITY, 3, {0}, 4, H2_FRAME_SIZE_ERROR},
        {"HEADERS of padding alone", H2_HEADERS, H2_FLAG_PADDED, 3, {4, 0, 0}, 3, H2_PROTOCOL_ERROR},
        {"HEADERS with a bad block", H2_HEADERS, H2_FLAG_END_HEADERS, 3, {0x80}, 1, H2_COMPRESSION_ERROR},
        {"PRIORITY on stream 0", H2_PRIORITY, 0, 0, {0}, 5, H2_PROTOCOL_ERROR},
        {"a short PRIORITY on an idle stream", H2_PRIORITY, 0, 9, {0}, 4, H2_FRAME_SIZE_ERROR},
        {"RST_STREAM on stream 0", H2_RST_STREAM, 0, 0, {0}, 4, H2_PROTOCOL_ERROR},
        {"RST_STREAM on an idle stream", H2_RST_STREAM, 0, 3, {0}, 4, H2_PROTOCOL_ERROR},
        {"a short RST_STREAM", H2_RST_STREAM, 0, 1, {0}, 3, H2_FRAME_SIZE_ERROR},
        {"SETTINGS on a stream", H2_SETTINGS, 0, 1, {0}, 0, H2_PROTOCOL_ERROR},
        {"an ACK with octets", H2_SETTINGS, H2_FLAG_ACK, 0, {0}, 6, H2_FRAME_SIZE_ERROR},
        {"SETTINGS that end early", H2_SETTINGS, 0, 0, {0}, 5, H2_FRAME_SIZE_ERROR},
        {"ENABLE_PUSH 2", H2_SETTINGS, 0, 0, {0, 2, 0, 0, 0, 2}, 6, H2_PROTOCOL_ERROR},
        {"a window of 2^31", H2_SETTINGS, 0, 0, {0, 4, 0x80, 0, 0, 0}, 6, H2_FLOW_CONTROL_ERROR},
        {"a frame size of 1", H2_SETTINGS, 0, 0, {0, 5, 0, 0, 0, 1}, 6, H2_PROTOCOL_ERROR},
        {"PUSH_PROMISE", H2_PUSH_PROMISE, H2_FLAG_END_HEADERS, 1, {0}, 4, H2_PROTOCOL_ERROR},
        {"PING on a stream", H2_PING, 0, 1, {0}, 8, H2_PROTOCOL_ERROR},
        {"a short PING", H2_PING, 0, 0, {0}, 7, H2_FRAME_SIZE_ERROR},
        {"a short PING with an ACK", H2_PING, H2_FLAG_ACK, 0, {0}, 7, H2_FRAME_SIZE_ERROR},
        {"GOAWAY on a stream", H2_GOAWAY, 0, 1, {0}, 8, H2_PROTOCOL_ERROR},
        {"a short GOAWAY", H2_GOAWAY, 0, 0, {0}, 7, H2_FRAME_SIZE_ERROR},
        {"a short WINDOW_UPDATE", H2_WINDOW_UPDATE, 0, 0, {0}, 3, H2_FRAME_SIZE_ERROR},
        {"a WINDOW_UPDATE of zero", H2_WINDOW_UPDATE, 0, 0, {0}, 4, H2_PROTOCOL_ERROR},
        {"a window past 2^31-1", H2_WINDOW_UPDATE, 0, 0, {0x7F, 0xFF, 0xFF, 0xFF}, 4, H2_FLOW_CONTROL_ERROR},
        {"WINDOW_UPDATE on an idle stream", H2_WINDOW_UPDATE, 0, 3, {0, 0, 0, 1}, 4, H2_PROTOCOL_ERROR},
        {"CONTINUATION with no block", H2_CONTINUATION, H2_FLAG_END_HEADERS, 1, {0x82}, 1, H2_PROTOCOL_ERROR},
    };
    static Cap cap;
    for (embed_word at = 0u; at < EMBED_SIZEOF(FRAMES) / EMBED_SIZEOF(FRAMES[0]); at++)
    {
        const BadFrame *const bad = &FRAMES[at];
        establish(g_conn, &cap);
        open_stream(g_conn, 1);
        TEST_ASSERT_FALSE_MESSAGE(feed_frame(g_conn, bad->type, bad->flags, bad->stream_id, bad->octets, bad->length),
                                  bad->what);
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(bad->code, H2ConnV.error, bad->what);
    }
}

// RFC 9113 sec 3.4: the first frame of a client is a SETTINGS frame, and not an acknowledgement.
//
// RFC 9113 sec 3.4: "Clients and servers MUST treat an invalid connection preface as a connection error (Section 5.4.1)
// of type PROTOCOL_ERROR."
void test_h2_the_preface_ends_with_settings(void)
{
    static const embed_u8 PING[8] = {0};
    static Cap cap;
    for (unsigned at = 0u; at < 2u; at++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &cap, .val = 0u, .bytes = EMBED_SIZEOF(cap));
        H2Callbacks cb = mk_cb(&cap);
        H2ConnV.init_args.cb = &cb;
        H2Conn.init(g_conn);
        H2ConnV.recv_args.data = (const embed_u8 *)H2_PREFACE;
        H2ConnV.recv_args.len = H2_PREFACE_LEN;
        H2Conn.recv(g_conn);
        TEST_ASSERT_TRUE(H2ConnV.ok);
        TEST_ASSERT_FALSE(at == 0u ? feed_frame(g_conn, H2_PING, 0u, 0u, PING, 8u)
                                   : feed_frame(g_conn, H2_SETTINGS, H2_FLAG_ACK, 0u, EMBED_NULL, 0u));
        TEST_ASSERT_EQUAL_HEX32(H2_PROTOCOL_ERROR, H2ConnV.error);
    }
}

// Between a HEADERS frame and its END_HEADERS, only a CONTINUATION frame of that stream can come.
//
// RFC 9113 sec 6.2: "A receiver MUST treat the receipt of any other type of frame or a frame on a different stream as a
// connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 5.5: "However, extension frames that appear in the middle of a field block (Section 4.3) are not
// permitted; these MUST be treated as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 4.3: "A receiver MUST terminate the connection with a connection error (Section 5.4.1) of type
// COMPRESSION_ERROR if it does not decompress a field block."
void test_h2_a_field_block_is_one_sequence(void)
{
    static embed_u8 large[PROTOCORE_H2_HDR_BLOCK];
    static Cap cap;
    const embed_u8 part[1] = {0x82};
    for (unsigned at = 0u; at < 5u; at++)
    {
        establish(g_conn, &cap);
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0u, 1u, part, 1u));
        embed_bool goes_on = EMBED_TRUE;
        for (int count = 0; count <= PROTOCORE_H2_MAX_CONTINUATION && goes_on; count++)
        {
            goes_on = at == 0u   ? feed_frame(g_conn, 0x2Au, 0u, 1u, part, 1u)
                      : at == 1u ? feed_frame(g_conn, H2_CONTINUATION, 0u, 3u, part, 1u)
                      : at == 2u ? feed_frame(g_conn, H2_PRIORITY, 0u, 1u, large, 5u)
                      : at == 3u ? feed_frame(g_conn, H2_CONTINUATION, 0u, 1u, large, EMBED_SIZEOF(large))
                                 : feed_frame(g_conn, H2_CONTINUATION, 0u, 1u, EMBED_NULL, 0u);
        }
        TEST_ASSERT_FALSE(goes_on);
        TEST_ASSERT_EQUAL_HEX32(at < 3u ? H2_PROTOCOL_ERROR : H2_COMPRESSION_ERROR, H2ConnV.error);
    }
}

// A field block that no application gets still goes through the decoder, because the client uses its entries later.
// The first two cases are a trailer section with no END_STREAM
// and a request that ended. The other two are a stream with a RST_STREAM and one with a whole answer.
//
// RFC 9113 sec 5.1, half-closed (remote): "If an endpoint receives additional frames, other than WINDOW_UPDATE,
// PRIORITY, or RST_STREAM, for a stream that is in this state, it MUST respond with a stream error (Section 5.4.2) of
// type STREAM_CLOSED."
//
// RFC 9113 sec 5.1, closed: "An endpoint MUST minimally process and then discard any frames it receives in this state.
// This means updating header compression state for HEADERS and PUSH_PROMISE frames."
void test_h2_a_block_with_no_use_updates_the_table(void)
{
    static const embed_u32 RESET[4] = {H2_PROTOCOL_ERROR, H2_STREAM_CLOSED, H2_NO_ERROR, H2_NO_ERROR};
    static const embed_u8 SHORT_PRIORITY[4] = {0};
    static Cap cap;
    for (unsigned at = 0u; at < 4u; at++)
    {
        establish(g_conn, &cap);
        open_stream(g_conn, 1u);
        if (at == 1u)
        {
            TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1u, (const embed_u8 *)"x", 1u));
        }
        else if (at == 2u)
        {
            TEST_ASSERT_TRUE(feed_frame(g_conn, H2_PRIORITY, 0u, 1u, SHORT_PRIORITY, 4u)); // the engine resets it
        }
        else if (at == 3u)
        {
            TEST_ASSERT_TRUE(respond(1u, HEAD_PLAIN, "x", 1u));
        }
        const embed_u32 used = hpack_used();
        const embed_word fields = cap.req_headers.n;
        cap.out_len = 0u;
        const embed_u8 flags = (embed_u8)(H2_FLAG_END_HEADERS | (at == 0u ? 0 : H2_FLAG_END_STREAM));
        TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, flags, 1u, RFC7541_C31, EMBED_SIZEOF(RFC7541_C31)));
        embed_u32 stream_id = 0u;
        embed_u32 error = 0u;
        last_rst(&cap, &stream_id, &error);
        TEST_ASSERT_EQUAL_UINT32(used + 57u, hpack_used());
        TEST_ASSERT_EQUAL_UINT(fields, cap.req_headers.n);
        TEST_ASSERT_EQUAL_HEX32(RESET[at], error);
        TEST_ASSERT_EQUAL_INT(RESET[at] == H2_NO_ERROR ? 0 : 1,
                              count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
        open_stream(g_conn, 3u); // the connection goes on
    }
}

// RFC 9113 sec 6.9: each DATA octet counts against the connection window, also when the engine rejects the frame. Thus
// the engine gives each one back.
void test_h2_rejected_data_returns_to_the_connection_window(void)
{
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1u);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1u, (const embed_u8 *)"x", 1u));
    cap.out_len = 0u;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0u, 1u, (const embed_u8 *)"late", 4u));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_WINDOW_UPDATE, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));

    establish(g_conn, &cap);
    open_stream_with_content_length(g_conn, 1u, "2");
    cap.out_len = 0u;
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0u, 1u, (const embed_u8 *)"long", 4u));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_WINDOW_UPDATE, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(1, count_frames(cap.out, cap.out_len, H2_RST_STREAM, EMBED_NULL));
}

// RFC 9113 sec 6.8: the streams that are open when a GOAWAY arrives go on to their ends. After its own GOAWAY, this end
// ignores each octet.
void test_h2_the_streams_go_on_behind_a_goaway_of_the_client(void)
{
    static const embed_u8 GOAWAY[8] = {0};
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1u);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_GOAWAY, 0u, 0u, GOAWAY, 8u));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, H2_FLAG_END_STREAM, 1u, (const embed_u8 *)"hello", 5u));
    TEST_ASSERT_EQUAL_STRING("hello", cap.body);
    TEST_ASSERT_TRUE(respond(1u, HEAD_PLAIN, "x", 1u));

    H2ConnV.goaway_args.error = H2_NO_ERROR;
    H2Conn.goaway(g_conn);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_DATA, 0u, 0u, GOAWAY, 1u));
}

// The settings that this end only records, and the fields that no rule of the engine reads.
void test_h2_settings_and_fields_with_no_effect(void)
{
    static const embed_u8 LIST_SIZE[6] = {0, H2_SETTINGS_MAX_HEADER_LIST_SIZE, 0, 0, 0x20, 0};
    // Literal fields with a new name (RFC 7541 sec 6.2.2): `accept-charset` has 14 octets.
    static const embed_u8 FIELD[18] = {0x00, 14,  'a', 'c', 'c', 'e', 'p', 't', '-',
                                       'c',  'h', 'a', 'r', 's', 'e', 't', 1,   'x'};
    static const embed_u8 EMPTY_NAME[3] = {0x00, 0x00, 0x00};
    static Cap cap;
    establish(g_conn, &cap);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_SETTINGS, 0u, 0u, LIST_SIZE, EMBED_SIZEOF(LIST_SIZE)));
    TEST_ASSERT_EQUAL_UINT32(0x2000u, H2_CONN_CTX(g_conn)->peer.max_header_list_size);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, H2_FLAG_END_HEADERS, 1u, FIELD, EMBED_SIZEOF(FIELD)));
    TEST_ASSERT_EQUAL_STRING("accept-charset", cap.req_headers.f[0].name);
    TEST_ASSERT_FALSE(find_stream(g_conn, 1u)->has_content_length);
    // A trailer section with an empty name has no pseudo-header field, and it ends the body.
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1u, EMPTY_NAME,
                                EMBED_SIZEOF(EMPTY_NAME)));
    TEST_ASSERT_TRUE(cap.data_end);
}

// The client resets a stream that this end already left: the application gets the reset, and the connection goes on.
// An answer that ends in the middle of a field block leaves no stream for the length in that block. Stream 0 takes no
// answer.
void test_h2_frames_behind_the_end_of_a_stream(void)
{
    static const embed_u8 CODE[4] = {0, 0, 0, H2_CANCEL};
    embed_u8 block[8];
    static Cap cap;
    establish(g_conn, &cap);
    TEST_ASSERT_FALSE(respond(0u, HEAD_PLAIN, "x", 1u));
    open_stream(g_conn, 1u);
    TEST_ASSERT_TRUE(respond(1u, HEAD_PLAIN, "x", 1u));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_RST_STREAM, 0u, 1u, CODE, 4u));
    TEST_ASSERT_EQUAL_UINT(1u, cap.resets);

    HpackV.encode_args.out = block;
    HpackV.encode_args.cap = EMBED_SIZEOF(block);
    HpackV.encode_args.name = "content-length";
    HpackV.encode_args.name_len = 14u;
    HpackV.encode_args.value = "9";
    HpackV.encode_args.value_len = 1u;
    Hpack.encode_header(EMBED_NULL);
    const embed_word length = HpackV.n;
    TEST_ASSERT_TRUE(length > 0u);
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_HEADERS, 0u, 3u, EMBED_NULL, 0u));
    TEST_ASSERT_TRUE(respond(3u, HEAD_PLAIN, "x", 1u));
    TEST_ASSERT_TRUE(feed_frame(g_conn, H2_CONTINUATION, H2_FLAG_END_HEADERS, 3u, block, length));
    TEST_ASSERT_NULL(find_stream(g_conn, 3u));
}

// The fields of a head that do not fit one frame send nothing, and the stream can still get another answer.
void test_h2_a_head_larger_than_a_frame_sends_nothing(void)
{
    static const char LINE[] = "HTTP/1.1 200 OK\r\nx-large: ";
    static char head[2u * PROTOCORE_H2_HDR_BLOCK];
    static Cap cap;
    establish(g_conn, &cap);
    open_stream(g_conn, 1u);
    cap.out_len = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = head, .val = (embed_u8)'&', .bytes = EMBED_SIZEOF(head));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = head, .src = LINE, .bytes = EMBED_SIZEOF(LINE) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = head + EMBED_SIZEOF(head) - 4u, .src = "\r\n\r\n", .bytes = 4u);
    H2ConnV.respond_args.stream_id = 1u;
    H2ConnV.respond_args.head = head;
    H2ConnV.respond_args.head_len = EMBED_SIZEOF(head);
    H2ConnV.respond_args.end = EMBED_TRUE;
    H2Conn.respond_head(g_conn);
    TEST_ASSERT_FALSE(H2ConnV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, cap.out_len);
    TEST_ASSERT_TRUE(respond(1u, HEAD_PLAIN, "x", 1u));
}
