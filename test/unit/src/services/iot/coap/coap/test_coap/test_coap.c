// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/udp/server/server.h"
#include "network_drivers/transport/udp/udp.h"
#include "numeros_scribo/numeros_scribo.h"
#include "server/clock/clock.h"
#include "services/iot/coap/coap/coap.h"

#include <unity.h>

static void inject(embed_u16 port, const char *src_ip, embed_u16 src_port, const embed_u8 *data, embed_word len)
{
    protocore_net_host_udp_deliver(port, src_ip, src_port, (void *)(embed_address)data, (embed_u16)len);
    UdpListener.poll(protocore_udp_listener_span());
}

static embed_word sent_len(void)
{
    embed_word n = protocore_net_host_udp_count();
    return n ? protocore_net_host_udp_at(n - 1)->len : 0;
}

static const embed_u8 *sent_bytes(void)
{
    embed_word n = protocore_net_host_udp_count();
    return n ? protocore_net_host_udp_at(n - 1)->data : EMBED_NULL;
}

static void reset_udp(void)
{
    UdpListenerV.port = 5683;
    UdpListener.close(protocore_udp_listener_span());
    (void)UdpListenerV.ok;
    protocore_net_host_udp_reset();
}

static CoapMethod g_method;
static char g_path[128];
static char g_query[128];
static CoapContentFormat g_cf;
static embed_u8 g_payload[128];
static embed_word g_payload_len;
static embed_bool g_called;

static void record(const CoapRequest *req)
{
    g_called = EMBED_TRUE;
    g_method = req->method;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_path), .src = (req->path), .cap = (EMBED_SIZEOF(g_path)));
    g_path[EMBED_SIZEOF(g_path) - 1] = '\0';
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_query), .src = (req->query), .cap = (EMBED_SIZEOF(g_query)));
    g_query[EMBED_SIZEOF(g_query) - 1] = '\0';
    g_cf = req->content_format;
    g_payload_len = req->payload_len < EMBED_SIZEOF(g_payload) ? req->payload_len : EMBED_SIZEOF(g_payload);
    if (g_payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_payload), .src = (req->payload), .bytes = (g_payload_len));
    }
}

static void h_resource(const CoapRequest *req, CoapResponse *resp)
{
    record(req);
    switch (req->method)
    {
    case COAP_GET:
        resp->code = (embed_u8)COAP_RSP_CONTENT;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp->payload), .src = ("hi"), .bytes = (2));
        resp->payload_len = 2;
        resp->content_format = COAP_CF_TEXT;
        break;
    case COAP_POST:
        resp->code = (embed_u8)COAP_RSP_CREATED;
        resp->payload_len = 0;
        break;
    case COAP_PUT:
        resp->code = (embed_u8)COAP_RSP_CHANGED;
        resp->payload_len = 0;
        break;
    case COAP_DELETE:
        resp->code = (embed_u8)COAP_RSP_DELETED;
        resp->payload_len = 0;
        break;
    }
}

static const embed_word BIG_LEN = 150;
static embed_u8 big_expected(embed_word i)
{
    return (embed_u8)('A' + (int)(i % 26));
}
static void h_big(const CoapRequest *req, CoapResponse *resp)
{
    record(req);
    resp->code = (embed_u8)COAP_RSP_CONTENT;
    resp->content_format = COAP_CF_TEXT;
    resp->payload_len = BIG_LEN;
    for (embed_word i = 0; i < BIG_LEN; i++)
    {
        resp->payload[i] = big_expected(i);
    }
}

void setUp()
{
    g_called = EMBED_FALSE;
    g_method = (CoapMethod)0;
    g_path[0] = '\0';
    g_query[0] = '\0';
    g_cf = COAP_CF_NONE;
    g_payload_len = 0;

    Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/temp";
    CoapV.resource.methods = COAP_ALLOW_GET | COAP_ALLOW_POST | COAP_ALLOW_PUT | COAP_ALLOW_DELETE;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/ro";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/a/b";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/longresourcename12345";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/big";
    CoapV.resource.methods = COAP_ALLOW_GET | COAP_ALLOW_POST | COAP_ALLOW_PUT;
    CoapV.resource.handler = h_big;
    Coap.add_resource(protocore_coap_span());
}

void tearDown()
{
}

typedef struct
{
    embed_u8 *buf;
    embed_word len;
    embed_u32 last_opt;
} CoapEnc;

static void enc_init(CoapEnc *e, embed_u8 *buf, embed_u8 type, embed_u8 code, const embed_u8 *token, embed_u8 tkl,
                     embed_u16 mid)
{
    e->buf = buf;
    e->len = 0;
    e->last_opt = 0;
    buf[e->len++] = (embed_u8)((1 << 6) | (type << 4) | tkl);
    buf[e->len++] = code;
    buf[e->len++] = (embed_u8)(mid >> 8);
    buf[e->len++] = (embed_u8)(mid & 0xFF);
    for (embed_u8 i = 0; i < tkl; i++)
    {
        buf[e->len++] = token[i];
    }
}

static void enc_nibble(embed_u8 *out_nib, embed_u8 *ext, int *next, embed_u32 v)
{
    if (v < 13)
    {
        *out_nib = (embed_u8)v;
        *next = 0;
    }
    else if (v < 269)
    {
        *out_nib = 13;
        ext[0] = (embed_u8)(v - 13);
        *next = 1;
    }
    else
    {
        *out_nib = 14;
        embed_u32 x = v - 269;
        ext[0] = (embed_u8)(x >> 8);
        ext[1] = (embed_u8)(x & 0xFF);
        *next = 2;
    }
}

static void enc_option(CoapEnc *e, embed_u32 num, const embed_u8 *val, embed_word vlen)
{
    embed_u32 delta = num - e->last_opt;
    e->last_opt = num;
    embed_u8 dn, ln, de[2], le[2];
    int nde, nle;
    enc_nibble(&dn, de, &nde, delta);
    enc_nibble(&ln, le, &nle, (embed_u32)vlen);
    e->buf[e->len++] = (embed_u8)((dn << 4) | ln);
    for (int i = 0; i < nde; i++)
    {
        e->buf[e->len++] = de[i];
    }
    for (int i = 0; i < nle; i++)
    {
        e->buf[e->len++] = le[i];
    }
    for (embed_word i = 0; i < vlen; i++)
    {
        e->buf[e->len++] = val[i];
    }
}

static void enc_payload(CoapEnc *e, const embed_u8 *pl, embed_word n)
{
    e->buf[e->len++] = 0xFF;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (e->buf + e->len), .src = (pl), .bytes = (n));
    e->len += n;
}

static embed_word build(embed_u8 *buf, embed_u8 type, embed_u8 code, const embed_u8 *token, embed_u8 tkl, embed_u16 mid,
                        const char *const *paths, int npaths, const char *const *queries, int nq, int req_cf,
                        const embed_u8 *payload, embed_word plen)
{
    CoapEnc e;
    enc_init(&e, buf, type, code, token, tkl, mid);
    for (int i = 0; i < npaths; i++)
    {
        enc_option(&e, 11, (const embed_u8 *)paths[i],
                   EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (paths[i]), .cap = MMGR_CARCER_MAX));
    }
    if (req_cf >= 0)
    {
        embed_u8 cfv[2];
        int n = 0;
        if (req_cf > 0xFF)
        {
            cfv[n++] = (embed_u8)(req_cf >> 8);
            cfv[n++] = (embed_u8)(req_cf & 0xFF);
        }
        else if (req_cf > 0)
        {
            cfv[n++] = (embed_u8)req_cf;
        }
        enc_option(&e, 12, cfv, (embed_word)n);
    }
    for (int i = 0; i < nq; i++)
    {
        enc_option(&e, 15, (const embed_u8 *)queries[i],
                   EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (queries[i]), .cap = MMGR_CARCER_MAX));
    }
    if (payload && plen)
    {
        enc_payload(&e, payload, plen);
    }
    return e.len;
}

typedef struct
{
    embed_u8 ver, type, tkl, code;
    embed_u16 mid;
    const embed_u8 *token;
    CoapContentFormat content_format;
    int observe;
    int block1;
    int block2;
    const embed_u8 *payload;
    embed_word payload_len;
} CoapDec;

#define BLK_NUM(v) ((embed_u32)(v) >> 4)
#define BLK_M(v) (((embed_u32)(v) >> 3) & 1)
#define BLK_SZX(v) ((embed_u32)(v) & 7)

static embed_bool dec(const embed_u8 *buf, embed_word len, CoapDec *d)
{
    if (len < 4)
    {
        return EMBED_FALSE;
    }
    d->ver = buf[0] >> 6;
    d->type = (buf[0] >> 4) & 0x03;
    d->tkl = buf[0] & 0x0F;
    d->code = buf[1];
    d->mid = (embed_u16)((buf[2] << 8) | buf[3]);
    d->token = buf + 4;
    d->content_format = COAP_CF_NONE;
    d->observe = -1;
    d->block1 = -1;
    d->block2 = -1;
    d->payload = EMBED_NULL;
    d->payload_len = 0;
    embed_word p = 4 + d->tkl;
    embed_u32 opt = 0;
    while (p < len)
    {
        if (buf[p] == 0xFF)
        {
            d->payload = buf + p + 1;
            d->payload_len = len - p - 1;
            break;
        }
        embed_u8 b = buf[p++];
        embed_u32 delta = b >> 4, l = b & 0x0F;
        if (delta == 13)
        {
            delta = buf[p++] + 13;
        }
        else if (delta == 14)
        {
            delta = ((buf[p] << 8) | buf[p + 1]) + 269;
            p += 2;
        }
        if (l == 13)
        {
            l = buf[p++] + 13;
        }
        else if (l == 14)
        {
            l = ((buf[p] << 8) | buf[p + 1]) + 269;
            p += 2;
        }
        opt += delta;
        if (opt == 12 || opt == 6 || opt == 23 || opt == 27)
        {
            embed_u32 v = 0;
            for (embed_u32 k = 0; k < l; k++)
            {
                v = (v << 8) | buf[p + k];
            }
            if (opt == 12)
            {
                d->content_format = (CoapContentFormat)v;
            }
            else if (opt == 6)
            {
                d->observe = (int)v;
            }
            else if (opt == 23)
            {
                d->block2 = (int)v;
            }
            else
            {
                d->block1 = (int)v;
            }
        }
        p += l;
    }
    return EMBED_TRUE;
}

static void enc_block(CoapEnc *e, embed_u32 optnum, embed_u32 num, embed_u8 m, embed_u8 szx)
{
    embed_u32 v = (num << 4) | ((embed_u32)(m & 1) << 3) | (szx & 7);
    embed_u8 vb[3];
    embed_u8 k = 0;
    if (v & 0xFF0000)
    {
        vb[k++] = (embed_u8)(v >> 16);
    }
    if (v & 0xFFFF00)
    {
        vb[k++] = (embed_u8)(v >> 8);
    }
    if (v)
    {
        vb[k++] = (embed_u8)v;
    }
    enc_option(e, optnum, vb, k);
}

void test_get_content()
{
    const char *paths[] = {"temp"};
    embed_u8 tok[] = {0xAA, 0xBB, 0xCC, 0xDD};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 4, 0x1234, paths, 1, EMBED_NULL, 0, -1,
                          EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_GREATER_THAN_UINT(0, n);

    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT(1, d.ver);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_TYPE_ACK, d.type);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_UINT(0x1234, d.mid);
    TEST_ASSERT_EQUAL_UINT(4, d.tkl);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(tok, d.token, 4);
    TEST_ASSERT_EQUAL_UINT((embed_u16)COAP_CF_TEXT, d.content_format);
    TEST_ASSERT_EQUAL_UINT(2, d.payload_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("hi", d.payload, 2);

    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_GET, g_method);
    TEST_ASSERT_EQUAL_STRING("/temp", g_path);
}

void test_not_found()
{
    const char *paths[] = {"missing"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0001, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_NOT_FOUND, d.code);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_TYPE_ACK, d.type);
    TEST_ASSERT_FALSE(g_called);
}

void test_method_not_allowed()
{
    const char *paths[] = {"ro"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_PUT, EMBED_NULL, 0, 0x0002, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, d.code);
    TEST_ASSERT_FALSE(g_called);
}

void test_non_request_type()
{
    const char *paths[] = {"temp"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_NON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0003, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_TYPE_NON, d.type);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
}

void test_put_with_payload()
{
    const char *paths[] = {"temp"};
    const embed_u8 body[] = {'2', '5'};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_PUT, EMBED_NULL, 0, 0x0004, paths, 1, EMBED_NULL,
                          0, (embed_u16)COAP_CF_TEXT, body, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CHANGED, d.code);

    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_PUT, g_method);
    TEST_ASSERT_EQUAL_UINT(2, g_payload_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(body, g_payload, 2);
    TEST_ASSERT_EQUAL_UINT((embed_u16)COAP_CF_TEXT, g_cf);
}

void test_multi_segment_path()
{
    const char *paths[] = {"a", "b"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0005, paths, 2, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_STRING("/a/b", g_path);
}

void test_uri_query()
{
    const char *paths[] = {"temp"};
    const char *queries[] = {"x=1", "y=2"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0006, paths, 1, queries, 2,
                          -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_STRING("x=1&y=2", g_query);
}

void test_empty_con_ping_rst()
{
    embed_u8 req[8], resp[16];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, 0, EMBED_NULL, 0, 0x4242);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_TYPE_RST, d.type);
    TEST_ASSERT_EQUAL_UINT(0, d.code);
    TEST_ASSERT_EQUAL_UINT(0x4242, d.mid);
    TEST_ASSERT_EQUAL_UINT(0, d.tkl);
}

void test_bad_version_rst()
{
    embed_u8 req[8] = {0};
    req[0] = (embed_u8)((2 << 6) | ((embed_u8)COAP_TYPE_CON << 4) | 0);
    req[1] = (embed_u8)COAP_GET;
    req[2] = 0x12;
    req[3] = 0x34;
    embed_u8 resp[16];
    CoapV.msg.req = req;
    CoapV.msg.req_len = 4;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_TYPE_RST, d.type);
    TEST_ASSERT_EQUAL_UINT(0x1234, d.mid);
}

void test_delete()
{
    const char *paths[] = {"temp"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_DELETE, EMBED_NULL, 0, 0x0007, paths, 1,
                          EMBED_NULL, 0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_DELETED, d.code);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_DELETE, g_method);
}

void test_token_8_bytes()
{
    const char *paths[] = {"temp"};
    embed_u8 tok[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 8, 0x0008, paths, 1, EMBED_NULL, 0, -1,
                          EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT(8, d.tkl);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(tok, d.token, 8);
}

void test_extended_option_length()
{
    const char *paths[] = {"longresourcename12345"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0009, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_STRING("/longresourcename12345", g_path);
}

void test_ack_ignored()
{
    embed_u8 req[8];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_ACK, (embed_u8)COAP_RSP_CONTENT, EMBED_NULL, 0, 0x00AA);
    embed_u8 resp[16];
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_EQUAL_UINT(0, n);
}

void test_root_path()
{
    embed_u8 req[16], resp[64];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x000B, EMBED_NULL, 0,
                          EMBED_NULL, 0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_STRING("/", g_path);
}

void test_unknown_method_not_allowed()
{
    const char *paths[] = {"temp"};
    embed_u8 req[128], resp[128];

    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, COAP_CODE(0, 5), EMBED_NULL, 0, 0x000C, paths, 1, EMBED_NULL, 0,
                          -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, d.code);
}

void test_unknown_critical_option_bad_option()
{
    embed_u8 resp[128];

    embed_u8 m[32];
    embed_word k = 0;
    m[k++] = 0x40;
    m[k++] = (embed_u8)COAP_GET;
    m[k++] = 0x00;
    m[k++] = 0x0C;
    m[k++] = (embed_u8)(0xB0 | 4);
    m[k++] = 't';
    m[k++] = 'e';
    m[k++] = 'm';
    m[k++] = 'p';
    m[k++] = (embed_u8)((10 << 4) | 1); // option 21, which is odd and has no definition
    m[k++] = 0x00;
    CoapV.msg.req = m;
    CoapV.msg.req_len = k;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_OPTION, d.code);
}

void test_observe_option_in_response()
{
    const char *paths[] = {"ro"};
    embed_u8 tok[] = {0x01, 0x02};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 2, 0x2222, paths, 1, EMBED_NULL, 0, -1,
                          EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    CoapV.observe.seq = 5;
    Coap.process_observe(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_GREATER_THAN_UINT(0, n);
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_TYPE_ACK, d.type);
    TEST_ASSERT_EQUAL_INT(5, d.observe);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)COAP_CF_TEXT, d.content_format);
    TEST_ASSERT_EQUAL_size_t(2, d.payload_len);
}

void test_response_option_overflows_buffer()
{
    const char *paths[] = {"ro"};
    embed_u8 tok[] = {0x01, 0x02};
    embed_u8 req[128], resp[8];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 2, 0x2222, paths, 1, EMBED_NULL, 0, -1,
                          EMBED_NULL, 0);

    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = 6;
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT16((embed_u16)COAP_CF_NONE, d.content_format);
}

void test_no_observe_option_when_seq_negative()
{
    const char *paths[] = {"ro"};
    embed_u8 req[128], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x2223, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    CoapV.observe.seq = -1;
    Coap.process_observe(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_INT(-1, d.observe);
}

void test_block2_explicit_paging()
{
    const embed_u8 expect_more[] = {1, 1, 0};
    const embed_word expect_len[] = {64, 64, BIG_LEN - 128};
    for (embed_u32 num = 0; num < 3; num++)
    {
        embed_u8 req[64], resp[256];
        CoapEnc e;
        enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, (embed_u16)(0x3000 + num));
        enc_option(&e, 11, (const embed_u8 *)"big", 3);
        enc_block(&e, 23, num, 0, 2);
        CoapV.msg.req = req;
        CoapV.msg.req_len = e.len;
        CoapV.msg.resp = resp;
        CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
        Coap.process(protocore_coap_span());
        embed_word n = CoapV.n;
        TEST_ASSERT_GREATER_THAN_UINT(0, n);

        CoapDec d;
        TEST_ASSERT_TRUE(dec(resp, n, &d));
        TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
        TEST_ASSERT_TRUE(d.block2 >= 0);
        TEST_ASSERT_EQUAL_UINT(num, BLK_NUM(d.block2));
        TEST_ASSERT_EQUAL_UINT(2, BLK_SZX(d.block2));
        TEST_ASSERT_EQUAL_UINT(expect_more[num], BLK_M(d.block2));
        TEST_ASSERT_EQUAL_size_t(expect_len[num], d.payload_len);
        for (embed_word i = 0; i < d.payload_len; i++)
        {
            TEST_ASSERT_EQUAL_UINT8(big_expected(num * 64 + i), d.payload[i]);
        }
    }
}

void test_block2_auto_when_large()
{
    embed_u8 req[64], resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x3100);
    enc_option(&e, 11, (const embed_u8 *)"big", 3);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_TRUE(d.block2 >= 0);
    TEST_ASSERT_EQUAL_UINT(0, BLK_NUM(d.block2));
    TEST_ASSERT_EQUAL_UINT(1, BLK_M(d.block2));
    TEST_ASSERT_EQUAL_UINT(2, BLK_SZX(d.block2));
    TEST_ASSERT_EQUAL_size_t(64, d.payload_len);
}

void test_block2_szx_clamped()
{
    embed_u8 req[64], resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x3200);
    enc_option(&e, 11, (const embed_u8 *)"big", 3);
    enc_block(&e, 23, 0, 0, 6);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT(2, BLK_SZX(d.block2));
    TEST_ASSERT_EQUAL_size_t(64, d.payload_len);
}

void test_block2_absent_for_small()
{
    const char *paths[] = {"temp"};
    embed_u8 req[64], resp[128];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x3300, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_INT(-1, d.block2);
    TEST_ASSERT_EQUAL_size_t(2, d.payload_len);
}

void test_block2_out_of_range()
{
    embed_u8 req[64], resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x3400);
    enc_option(&e, 11, (const embed_u8 *)"big", 3);
    enc_block(&e, 23, 10, 0, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, d.code);
}

void test_block2_reserved_szx()
{
    embed_u8 req[64], resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x3500);
    enc_option(&e, 11, (const embed_u8 *)"big", 3);
    enc_block(&e, 23, 0, 0, 7);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    // RFC 7959 sec 2.2: the value 7 for SZX has no size, and it leads to a 4.00 Bad Request.
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, d.code);
}

void test_block1_upload_two_blocks()
{
    embed_u8 chunk0[64], chunk1[20];
    for (int i = 0; i < 64; i++)
    {
        chunk0[i] = (embed_u8)i;
    }
    for (int i = 0; i < 20; i++)
    {
        chunk1[i] = (embed_u8)(100 + i);
    }

    embed_u8 req[128], resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3600);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 0, 1, 2);
    enc_payload(&e, chunk0, 64);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTINUE, d.code);
    TEST_ASSERT_TRUE(d.block1 >= 0);
    TEST_ASSERT_EQUAL_UINT(0, BLK_NUM(d.block1));
    TEST_ASSERT_EQUAL_UINT(1, BLK_M(d.block1));
    TEST_ASSERT_FALSE(g_called);

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3601);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 1, 0, 2);
    enc_payload(&e, chunk1, 20);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CREATED, d.code);
    TEST_ASSERT_TRUE(d.block1 >= 0);
    TEST_ASSERT_EQUAL_UINT(1, BLK_NUM(d.block1));
    TEST_ASSERT_EQUAL_UINT(0, BLK_M(d.block1));

    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_EQUAL_UINT(84, g_payload_len);
    for (int i = 0; i < 64; i++)
    {
        TEST_ASSERT_EQUAL_UINT8((embed_u8)i, g_payload[i]);
    }
    for (int i = 0; i < 20; i++)
    {
        TEST_ASSERT_EQUAL_UINT8((embed_u8)(100 + i), g_payload[64 + i]);
    }
}

void test_block1_out_of_order()
{
    embed_u8 chunk[64];
    for (int i = 0; i < 64; i++)
    {
        chunk[i] = (embed_u8)i;
    }
    embed_u8 req[128], resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3700);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 0, 1, 2);
    enc_payload(&e, chunk, 64);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3701);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 2, 0, 2);
    enc_payload(&e, chunk, 64);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_REQUEST_ENTITY_INCOMPLETE, d.code);
}

void test_block1_too_large()
{
    embed_u8 chunk[64];
    for (int i = 0; i < 64; i++)
    {
        chunk[i] = (embed_u8)i;
    }
    embed_u8 req[128], resp[256];
    CoapDec d;
    for (embed_u32 num = 0; num < 3; num++)
    {
        CoapEnc e;
        enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, (embed_u16)(0x3800 + num));
        enc_option(&e, 11, (const embed_u8 *)"temp", 4);
        enc_block(&e, 27, num, 1, 2);
        enc_payload(&e, chunk, 64);
        CoapV.msg.req = req;
        CoapV.msg.req_len = e.len;
        CoapV.msg.resp = resp;
        CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
        Coap.process(protocore_coap_span());
        embed_word n = CoapV.n;
        TEST_ASSERT_TRUE(dec(resp, n, &d));
        if (num < 2)
        {
            TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTINUE, d.code);
        }
        else
        {
            TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_REQUEST_ENTITY_TOO_LARGE, d.code);
        }
    }
    TEST_ASSERT_FALSE(g_called);
}

void test_well_known_core_discovery()
{
    const char *paths[] = {".well-known", "core"};
    embed_u8 req[160], resp[256];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0CDE, paths, 2, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_UINT((embed_u16)COAP_CF_LINK, d.content_format);
    TEST_ASSERT_FALSE(g_called);

    char body[512];
    TEST_ASSERT_TRUE(d.payload_len < EMBED_SIZEOF(body));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (body), .src = (d.payload), .bytes = (d.payload_len));
    body[d.payload_len] = '\0';
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("</temp>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("</ro>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("</a/b>"), .other_cap = MMGR_CARCER_MAX)));
}

void test_well_known_core_rejects_post()
{
    const char *paths[] = {".well-known", "core"};
    embed_u8 req[160], resp[256];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x0CDF, paths, 2,
                          EMBED_NULL, 0, -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, d.code);
}

static void h_overflow(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
    resp->content_format = COAP_CF_TEXT;
    resp->payload_len = resp->payload_cap + 1000;
}

void test_add_resource_limits()
{
    CoapV.resource.path = EMBED_NULL;
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
    CoapV.resource.path = "/x";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = EMBED_NULL;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
    int added = 0;
    CoapV.resource.path = "/fill";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    for (;;)
    {
        Coap.add_resource(protocore_coap_span());
        if (!CoapV.ok || ++added > 64)
        {
            break;
        }
    }
    TEST_ASSERT_LESS_THAN(64, added);
    CoapV.resource.path = "/nope";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_resource;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
}

void test_short_and_truncated_token()
{
    embed_u8 resp[64];
    embed_u8 too_short[3] = {0x40, (embed_u8)COAP_GET, 0x00};
    CoapV.msg.req = too_short;
    CoapV.msg.req_len = 3;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);

    embed_u8 bad_tkl[4] = {(embed_u8)((1 << 6) | ((embed_u8)COAP_TYPE_CON << 4) | 3), (embed_u8)COAP_GET, 0x12, 0x34};
    CoapV.msg.req = bad_tkl;
    CoapV.msg.req_len = 4;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_EQUAL_UINT(4, n);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_TYPE_RST, (resp[0] >> 4) & 0x03);
    TEST_ASSERT_EQUAL_UINT8(0, resp[1]);
}

void test_malformed_options_bad_request()
{
    embed_u8 resp[64];
    const embed_u8 hdr[4] = {0x40, (embed_u8)COAP_GET, 0xAB, 0xCD};

    typedef struct
    {
        const char *name;
        embed_u8 opt[4];
        embed_word olen;
    } Case;
    const Case cases[] = {
        {"delta15_reserved", {0xF5}, 1},
        {"olen15_reserved", {0x0F}, 1},
        {"delta13_truncated", {0xD0}, 1},
        {"delta14_truncated", {0xE0, 0x01}, 2},
        {"olen13_truncated", {0x0D}, 1},
        {"olen14_truncated", {0x0E, 0x01}, 2},
        {"value_truncated", {0x03, 0x61, 0x62}, 3},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        embed_u8 req[16];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (req), .src = (hdr), .bytes = (4));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (req + 4), .src = (cases[i].opt), .bytes = (cases[i].olen));
        CoapV.msg.req = req;
        CoapV.msg.req_len = 4 + cases[i].olen;
        CoapV.msg.resp = resp;
        CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
        Coap.process(protocore_coap_span());
        embed_word n = CoapV.n;
        TEST_ASSERT_TRUE(n > 0);
        TEST_ASSERT_EQUAL_UINT_MESSAGE((embed_u8)COAP_RSP_BAD_REQUEST, resp[1], cases[i].name);
    }
}

void test_extended_delta_and_length_ignored()
{
    embed_u8 req[400], resp[512], tok[1] = {0};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 1);
    enc_option(&e, 300, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, resp[1]);

    embed_u8 big[269];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(big)));
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 2);
    enc_option(&e, 60, big, EMBED_SIZEOF(big));
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    n = CoapV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, resp[1]);
}

void test_oversized_path_and_query()
{
    embed_u8 req[256], resp[128], tok[1] = {0};
    embed_u8 seg[80];
    CoapEnc e;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (seg), .val = (embed_u8)('p'), .bytes = (EMBED_SIZEOF(seg)));
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 1);
    enc_option(&e, 11, seg, EMBED_SIZEOF(seg));
    enc_option(&e, 11, seg, 1u); // the walk stops before this one
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, resp[1]);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (seg), .val = (embed_u8)('q'), .bytes = (EMBED_SIZEOF(seg)));
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 2);
    enc_option(&e, 15, seg, EMBED_SIZEOF(seg));
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, resp[1]);
}

void test_block_option_too_wide()
{
    embed_u8 req[64], resp[64], tok[1] = {0}, v4[4] = {0, 0, 0, 0};
    CoapEnc e;

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_PUT, tok, 0, 1);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_option(&e, 27, v4, 4);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, resp[1]);

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 2);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_option(&e, 23, v4, 4);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, resp[1]);
}

void test_block1_reserved_szx()
{
    embed_u8 req[64], resp[64], tok[1] = {0}, v[1] = {0x07};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, tok, 0, 1);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_option(&e, 27, v, 1);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
    // RFC 7959 sec 2.2: a reserved SZX of 7 "MUST lead to a 4.00 Bad Request response code upon
    // reception in a request".
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, resp[1]);
}

void test_block1_continue_no_space()
{
    embed_u8 req[64], resp[3], tok[1] = {0}, v[1] = {0x0A};
    embed_u8 pl[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pl), .val = (embed_u8)('z'), .bytes = (EMBED_SIZEOF(pl)));
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_PUT, tok, 0, 1);
    enc_option(&e, 11, (const embed_u8 *)"big", 3);
    enc_option(&e, 27, v, 1);
    enc_payload(&e, pl, EMBED_SIZEOF(pl));
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);
}

void test_response_payload_clamped()
{
    CoapV.resource.path = "/of";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_overflow;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.ok);
    embed_u8 req[32], resp[256], tok[1] = {0};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 1);
    enc_option(&e, 11, (const embed_u8 *)"of", 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, resp[1]);
}

void test_response_buffer_too_small()
{
    embed_u8 req[32], resp[3], tok[1] = {0};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 1);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);
}

static char g_longpaths[8][40];

void test_well_known_core_truncates()
{
    Coap.reset(protocore_coap_span());
    for (int i = 0; i < 8; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_longpaths[i]), .val = (embed_u8)('a' + i), .bytes = (34));
        g_longpaths[i][0] = '/';
        g_longpaths[i][34] = '\0';
        CoapV.resource.path = g_longpaths[i];
        CoapV.resource.methods = COAP_ALLOW_GET;
        CoapV.resource.handler = h_resource;
        Coap.add_resource(protocore_coap_span());
        TEST_ASSERT_TRUE(CoapV.ok);
    }
    embed_u8 req[64], resp[512], tok[1] = {0};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 1);
    enc_option(&e, 11, (const embed_u8 *)".well-known", 11);
    enc_option(&e, 11, (const embed_u8 *)"core", 4);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, resp[1]);
}

void test_observe_large_seq_encoding()
{
    embed_u8 req[32], resp[64], tok[2] = {0xAA, 0xBB};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 2, 1);
    enc_option(&e, 6, EMBED_NULL, 0);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    CoapV.observe.seq = 0x0102;
    Coap.process_observe(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    CoapV.observe.seq = 0x010203;
    Coap.process_observe(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.n > 0);
}

void test_response_option_capacity_stop()
{
    const char *paths[] = {"temp"};
    embed_u8 req[64];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x77, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    embed_u8 resp[64];
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = 5;
    CoapV.observe.seq = -1;
    Coap.process_observe(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(n >= 4 && n <= 5);
}

// Send a request of @p code for /temp with one option, and give the Code of the answer.
static embed_u8 code_with_option(embed_u8 code, embed_u32 number, const embed_u8 *value, embed_word len)
{
    static embed_u8 req[400];
    static embed_u8 resp[256];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, code, EMBED_NULL, 0, 0x0A01);
    if (number < 11u)
    {
        enc_option(&e, number, value, len);
    }
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    if (number > 11u)
    {
        enc_option(&e, number, value, len);
    }
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, CoapV.n, &d));
    return d.code;
}

// RFC 7252 sec 5.10.1: a client sends Uri-Host and Uri-Port when its URI has a name. They are critical, thus a server
// that does not know them refuses each such request. A length outside of the definition is a 4.02 (sec 5.4.3).
void test_rfc7252_the_host_and_the_port_of_a_request(void)
{
    static embed_u8 host[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = host, .val = 'h', .bytes = EMBED_SIZEOF(host));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CONTENT, code_with_option((embed_u8)COAP_GET, 3, host, 9u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CONTENT, code_with_option((embed_u8)COAP_GET, 3, host, 255u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_BAD_OPTION, code_with_option((embed_u8)COAP_GET, 3, host, 256u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_BAD_OPTION, code_with_option((embed_u8)COAP_GET, 3, host, 0u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CONTENT, code_with_option((embed_u8)COAP_GET, 7, host, 2u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_BAD_OPTION, code_with_option((embed_u8)COAP_GET, 7, host, 3u));
}

// RFC 7252 sec 5.10.2: a server that is no forward proxy answers Proxy-Uri and Proxy-Scheme with 5.05.
void test_rfc7252_a_request_for_a_proxy(void)
{
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_PROXYING_NOT_SUPPORTED,
                            code_with_option((embed_u8)COAP_GET, 35, (const embed_u8 *)"coap://h/", 9u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_PROXYING_NOT_SUPPORTED,
                            code_with_option((embed_u8)COAP_GET, 39, (const embed_u8 *)"coap", 4u));
}

// RFC 7252 sec 5.10.4: the client gets the format of its Accept, or a 4.06. The effect of a POST stands, and its answer
// has no body. A Content-Format of 3 octets is elective, and it has no effect.
void test_rfc7252_the_format_that_the_client_takes(void)
{
    static const embed_u8 JSON[3] = {(embed_u8)COAP_CF_JSON};
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CONTENT,
                            code_with_option((embed_u8)COAP_GET, 17, EMBED_NULL, 0u)); // text is 0
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_NOT_ACCEPTABLE, code_with_option((embed_u8)COAP_GET, 17, JSON, 1u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_BAD_OPTION, code_with_option((embed_u8)COAP_GET, 17, JSON, 3u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CREATED, code_with_option((embed_u8)COAP_POST, 17, JSON, 1u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CREATED, code_with_option((embed_u8)COAP_POST, 12, JSON, 3u));
    TEST_ASSERT_EQUAL_INT(COAP_CF_NONE, g_cf);
}

// RFC 7252 sec 5.2.3: a Non-confirmable answer is a message of the server, with a Message ID of the server. Sec 4.5: a
// repeated Non-confirmable request runs no handler, and it gets no second answer.
void test_a_non_confirmable_answer_has_its_own_message_id(void)
{
    const char *paths[] = {"temp"};
    embed_u8 req[64];
    embed_u16 mids[2];
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    for (embed_u16 k = 0u; k < 2u; k++)
    {
        const embed_word len = build(req, (embed_u8)COAP_TYPE_NON, (embed_u8)COAP_GET, EMBED_NULL, 0,
                                     (embed_u16)(0x0B01u + k), paths, 1, EMBED_NULL, 0, -1, EMBED_NULL, 0);
        protocore_net_host_udp_reset();
        inject(5683, "10.0.0.9", 5555, req, len);
        TEST_ASSERT_TRUE(sent_len() > 4u);
        mids[k] = (embed_u16)((sent_bytes()[2] << 8) | sent_bytes()[3]); // Explicit cast: two octets
        g_called = EMBED_FALSE;
        protocore_net_host_udp_reset();
        inject(5683, "10.0.0.9", 5555, req, len);
        TEST_ASSERT_FALSE(g_called);
        TEST_ASSERT_EQUAL_size_t(0u, sent_len());
    }
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(mids[0] + 1u), mids[1]);
}

// RFC 7252 sec 5.10.4: a 4.06 is for a body in another format. An error keeps its own code, and a body in the format of
// the Accept goes out.
void test_accept_leaves_errors_and_the_same_format_alone(void)
{
    static const embed_u8 LINK[1] = {(embed_u8)COAP_CF_LINK};
    static const char *const PATHS[2][2] = {{"none", EMBED_NULL}, {".well-known", "core"}};
    static const embed_u8 CODES[2] = {(embed_u8)COAP_RSP_NOT_FOUND, (embed_u8)COAP_RSP_CONTENT};
    embed_u8 req[64];
    embed_u8 resp[256];
    for (embed_word k = 0u; k < 2u; k++)
    {
        CoapEnc e;
        enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0A02);
        for (embed_word part = 0u; part < 2u && PATHS[k][part] != EMBED_NULL; part++)
        {
            enc_option(&e, 11, (const embed_u8 *)PATHS[k][part],
                       EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = PATHS[k][part], .cap = EMBED_SIZEOF(req)));
        }
        enc_option(&e, 17, LINK, EMBED_SIZEOF(LINK));
        CoapV.msg.req = req;
        CoapV.msg.req_len = e.len;
        CoapV.msg.resp = resp;
        CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
        Coap.process(protocore_coap_span());
        TEST_ASSERT_TRUE(CoapV.n >= 4u);
        TEST_ASSERT_EQUAL_UINT8(CODES[k], resp[1]);
    }
}

// A call with no request or no place for the answer gives no answer.
void test_process_with_an_absent_operand(void)
{
    static const embed_u8 PING[4] = {0x40, 0x00, 0x12, 0x34};
    embed_u8 resp[8];
    CoapV.msg.req = EMBED_NULL;
    CoapV.msg.req_len = EMBED_SIZEOF(PING);
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_size_t(0u, CoapV.n);
    CoapV.msg.req = PING;
    CoapV.msg.resp = EMBED_NULL;
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_size_t(0u, CoapV.n);
}

// RFC 7252 sec 4.2: an Acknowledgement is no request, and the server sends nothing for it.
void test_an_acknowledgement_gets_no_datagram(void)
{
    static const embed_u8 ACK[4] = {0x60, 0x00, 0x12, 0x34};
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.9", 5555, ACK, EMBED_SIZEOF(ACK));
    TEST_ASSERT_EQUAL_size_t(0u, sent_len());
}

// One block of an upload from client @p ip to @p path, over the plain port. Returns the Code of the answer.
static embed_u8 upload(const char *ip, embed_u16 port, embed_u8 code, const char *path, const char *query,
                       embed_u32 num, embed_u8 more, embed_u8 fill)
{
    static embed_u16 mid = 0x0C00u;
    embed_u8 req[160];
    embed_u8 chunk[64];
    CoapEnc e;
    mid++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = chunk, .val = fill, .bytes = EMBED_SIZEOF(chunk));
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, code, EMBED_NULL, 0, mid);
    enc_option(&e, 11, (const embed_u8 *)path,
               EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = MMGR_CARCER_MAX));
    enc_option(&e, 15, (const embed_u8 *)query,
               EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = query, .cap = MMGR_CARCER_MAX));
    enc_block(&e, 27, num, more, 2);
    enc_payload(&e, chunk, EMBED_SIZEOF(chunk));
    protocore_net_host_udp_reset();
    inject(5683, ip, port, req, e.len);
    CoapDec d;
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    return d.code;
}

// RFC 7959 sec 2.5: the blocks of one body come from one client, with one method, for one resource. A block of another
// transfer gets a 4.08, and it does not go into the body of the first one.
void test_rfc7959_each_client_uploads_its_own_body(void)
{
    const embed_u8 post = (embed_u8)COAP_POST;
    const embed_u8 next = (embed_u8)COAP_RSP_CONTINUE;
    const embed_u8 missing = (embed_u8)COAP_RSP_REQUEST_ENTITY_INCOMPLETE;
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT8(next, upload("10.0.0.9", 5000, post, "temp", "a", 0, 1, 'A'));
    TEST_ASSERT_EQUAL_UINT8(missing, upload("10.0.0.10", 5000, post, "temp", "a", 1, 0, 'B'));
    TEST_ASSERT_EQUAL_UINT8(missing, upload("10.0.0.9", 5001, post, "temp", "a", 1, 0, 'B'));
    TEST_ASSERT_EQUAL_UINT8(missing, upload("10.0.0.9", 5000, (embed_u8)COAP_PUT, "temp", "a", 1, 0, 'B'));
    TEST_ASSERT_EQUAL_UINT8(missing, upload("10.0.0.9", 5000, post, "big", "a", 1, 0, 'B'));
    TEST_ASSERT_EQUAL_UINT8(missing, upload("10.0.0.9", 5000, post, "temp", "b", 1, 0, 'B'));
    CoapV.exchange.secure = EMBED_TRUE; // the same address over DTLS
    TEST_ASSERT_EQUAL_UINT8(missing, upload("10.0.0.9", 5000, post, "temp", "a", 1, 0, 'B'));
    CoapV.exchange.secure = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_RSP_CREATED, upload("10.0.0.9", 5000, post, "temp", "a", 1, 0, 'A'));
    TEST_ASSERT_EQUAL_size_t(128u, g_payload_len);
    for (embed_word k = 0u; k < g_payload_len; k++)
    {
        TEST_ASSERT_EQUAL_UINT8('A', g_payload[k]);
    }
}

void test_coap_udp_handler_basic()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());

    const char *paths[] = {"temp"};
    embed_u8 req[64];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x9001, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.5", 5000, req, rl);
    TEST_ASSERT_TRUE(sent_len() > 0);

    embed_u8 ack[8];
    CoapEnc e;
    enc_init(&e, ack, 2, 0, EMBED_NULL, 0, 0x9001);
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.5", 5000, ack, e.len);
    TEST_ASSERT_EQUAL_UINT(0, sent_len());
}

void test_non_confirmable_malformed_is_silent()
{
    embed_u8 resp[32];

    embed_u8 bad_tkl_con[16] = {(embed_u8)((1 << 6) | ((embed_u8)COAP_TYPE_CON << 4) | 9), (embed_u8)COAP_GET, 0x01,
                                0x02};
    CoapV.msg.req = bad_tkl_con;
    CoapV.msg.req_len = EMBED_SIZEOF(bad_tkl_con);
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_EQUAL_UINT(4, n);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)COAP_TYPE_RST, (resp[0] >> 4) & 0x03);
    TEST_ASSERT_EQUAL_UINT8(0, resp[1]);

    embed_u8 bad_ver_non[4] = {(embed_u8)((2 << 6) | ((embed_u8)COAP_TYPE_NON << 4) | 0), (embed_u8)COAP_GET, 0x01,
                               0x03};
    CoapV.msg.req = bad_ver_non;
    CoapV.msg.req_len = 4;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);

    embed_u8 bad_tkl_non[4] = {(embed_u8)((1 << 6) | ((embed_u8)COAP_TYPE_NON << 4) | 9), (embed_u8)COAP_GET, 0x01,
                               0x04};
    CoapV.msg.req = bad_tkl_non;
    CoapV.msg.req_len = 4;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);

    embed_u8 short_tok_non[4] = {(embed_u8)((1 << 6) | ((embed_u8)COAP_TYPE_NON << 4) | 3), (embed_u8)COAP_GET, 0x01,
                                 0x05};
    CoapV.msg.req = short_tok_non;
    CoapV.msg.req_len = 4;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);

    embed_u8 empty_non[4] = {(embed_u8)((1 << 6) | ((embed_u8)COAP_TYPE_NON << 4) | 0), 0x00, 0x01, 0x06};
    CoapV.msg.req = empty_non;
    CoapV.msg.req_len = 4;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, CoapV.n);
}

void test_response_code_as_request_is_method_not_allowed()
{
    const char *paths[] = {"temp"};
    embed_u8 req[64], resp[64];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, COAP_CODE(2, 5), EMBED_NULL, 0, 0x0D01, paths, 1, EMBED_NULL, 0,
                          -1, EMBED_NULL, 0);
    CoapV.msg.req = req;
    CoapV.msg.req_len = rl;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, d.code);
    TEST_ASSERT_FALSE(g_called);
}

void test_block1_ignored_on_get()
{
    embed_u8 req[64], resp[128], tok[1] = {0};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 0x0D02);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 3, 1, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_INT(-1, d.block1);
    TEST_ASSERT_TRUE(g_called);
}

void test_block1_block_size_change_is_incomplete()
{
    embed_u8 chunk[64];
    for (int i = 0; i < 64; i++)
    {
        chunk[i] = (embed_u8)i;
    }
    embed_u8 req[128], resp[256];
    CoapDec d;
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3900);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 0, 1, 2);
    enc_payload(&e, chunk, 64);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTINUE, d.code);

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3901);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 2, 0, 1);
    enc_payload(&e, chunk, 32);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_REQUEST_ENTITY_INCOMPLETE, d.code);
    TEST_ASSERT_FALSE(g_called);
}

void test_block1_empty_intermediate_block()
{
    embed_u8 req[64], resp[128];
    CoapDec d;
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3A00);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 0, 1, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTINUE, d.code);
    TEST_ASSERT_FALSE(g_called);

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x3A01);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 27, 1, 0, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_REQUEST_ENTITY_INCOMPLETE, d.code);
}

static void h_error(const CoapRequest *req, CoapResponse *resp)
{
    record(req);
    resp->code = (embed_u8)COAP_RSP_BAD_REQUEST;
    resp->content_format = COAP_CF_NONE;
    resp->payload_len = 0;
}

// A body with no Content-Format.
static void h_bare(const CoapRequest *req, CoapResponse *resp)
{
    record(req);
    resp->code = (embed_u8)COAP_RSP_CONTENT;
    resp->payload[0] = 'b';
    resp->payload_len = 1;
}

// RFC 7252 sec 5.10.4: an error of the resource keeps its code, and a body with no format has none to compare.
void test_accept_on_an_error_and_on_a_body_with_no_format(void)
{
    static const embed_u8 JSON[1] = {(embed_u8)COAP_CF_JSON};
    static const char *const PATHS[2] = {"/err", "/bare"};
    static const CoapHandler HANDLERS[2] = {h_error, h_bare};
    static const embed_u8 CODES[2] = {(embed_u8)COAP_RSP_BAD_REQUEST, (embed_u8)COAP_RSP_CONTENT};
    embed_u8 req[64];
    embed_u8 resp[128];
    for (embed_word k = 0u; k < 2u; k++)
    {
        CoapV.resource.path = PATHS[k];
        CoapV.resource.methods = COAP_ALLOW_GET;
        CoapV.resource.handler = HANDLERS[k];
        Coap.add_resource(protocore_coap_span());
        TEST_ASSERT_TRUE(CoapV.ok);
        CoapEnc e;
        enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0D04);
        enc_option(&e, 11, (const embed_u8 *)PATHS[k] + 1,
                   EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = PATHS[k] + 1, .cap = EMBED_SIZEOF(req)));
        enc_option(&e, 17, JSON, EMBED_SIZEOF(JSON));
        CoapV.msg.req = req;
        CoapV.msg.req_len = e.len;
        CoapV.msg.resp = resp;
        CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
        Coap.process(protocore_coap_span());
        TEST_ASSERT_TRUE(CoapV.n >= 4u);
        TEST_ASSERT_EQUAL_UINT8(CODES[k], resp[1]);
    }
}

void test_error_response_carries_no_observe_or_block2()
{
    CoapV.resource.path = "/err";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_error;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.ok);
    embed_u8 req[64], resp[128], tok[2] = {0x11, 0x22};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 2, 0x0D03);
    enc_option(&e, 11, (const embed_u8 *)"err", 3);
    enc_block(&e, 23, 0, 0, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    CoapV.observe.seq = 9;
    Coap.process_observe(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, d.code);
    TEST_ASSERT_EQUAL_INT(-1, d.observe);
    TEST_ASSERT_EQUAL_INT(-1, d.block2);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(tok, d.token, 2);
}

static void h_exact_block(const CoapRequest *req, CoapResponse *resp)
{
    record(req);
    resp->code = (embed_u8)COAP_RSP_CONTENT;
    resp->content_format = COAP_CF_TEXT;
    resp->payload_len = 64;
    for (embed_word i = 0; i < 64; i++)
    {
        resp->payload[i] = (embed_u8)('a' + (int)(i % 26));
    }
}

void test_block2_offset_at_end_of_representation()
{
    CoapV.resource.path = "/exact";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_exact_block;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.ok);
    embed_u8 req[64], resp[256], tok[1] = {0};
    CoapDec d;
    CoapEnc e;

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 0x0D04);
    enc_option(&e, 11, (const embed_u8 *)"exact", 5);
    enc_block(&e, 23, 0, 0, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_UINT(0, BLK_M(d.block2));
    TEST_ASSERT_EQUAL_UINT(64, d.payload_len);

    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 0, 0x0D05);
    enc_option(&e, 11, (const embed_u8 *)"exact", 5);
    enc_block(&e, 23, 1, 0, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    n = CoapV.n;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_BAD_REQUEST, d.code);
}

void test_block2_on_empty_success_body()
{
    embed_u8 req[64], resp[128], tok[1] = {0};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, tok, 0, 0x0D06);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    enc_block(&e, 23, 0, 0, 2);
    CoapV.msg.req = req;
    CoapV.msg.req_len = e.len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = EMBED_SIZEOF(resp);
    Coap.process(protocore_coap_span());
    embed_word n = CoapV.n;
    CoapDec d;
    TEST_ASSERT_TRUE(dec(resp, n, &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CREATED, d.code);
    TEST_ASSERT_TRUE(d.block2 >= 0);
    TEST_ASSERT_EQUAL_UINT(0, BLK_NUM(d.block2));
    TEST_ASSERT_EQUAL_UINT(0, BLK_M(d.block2));
    TEST_ASSERT_EQUAL_UINT(0, d.payload_len);
}

#if PROTOCORE_ENABLE_COAP_OBSERVE

static embed_word build_observe_get(embed_u8 *buf, const char *path, int observe, const embed_u8 *token, embed_u8 tkl,
                                    embed_u16 mid)
{
    CoapEnc e;
    enc_init(&e, buf, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, token, tkl, mid);
    embed_u8 ov = (embed_u8)observe;
    enc_option(&e, 6, observe ? &ov : EMBED_NULL, observe ? 1 : 0);
    enc_option(&e, 11, (const embed_u8 *)path,
               EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX));
    return e.len;
}

static int observe_seq_of_last_reply()
{
    CoapDec d;
    if (!sent_len() || !dec(sent_bytes(), sent_len(), &d))
    {
        return -2;
    }
    return d.observe;
}

// The Message ID of the last datagram of the server.
static embed_u16 last_mid(void)
{
    const embed_u8 *const sent = sent_bytes();
    return (embed_u16)((sent[2] << 8) | sent[3]); // Explicit cast: two octets
}

static void server_open(void)
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
}

static void notify(const char *path)
{
    protocore_net_host_udp_reset();
    CoapV.observe.path = path;
    Coap.notify(protocore_coap_span());
}

static embed_bool g_gone; // the resource answers with 4.04

static void h_query(const CoapRequest *req, CoapResponse *resp)
{
    record(req);
    if (g_gone)
    {
        resp->code = (embed_u8)COAP_RSP_NOT_FOUND;
        return;
    }
    resp->content_format = req->accept == COAP_CF_JSON ? COAP_CF_JSON : COAP_CF_TEXT;
    resp->payload_len = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (char *)resp->payload, .src = req->query,
                                   .cap = resp->payload_cap);
}

static void query_resource(void)
{
    g_gone = EMBED_FALSE;
    CoapV.resource.path = "/q";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_query;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.ok);
}

// A GET of /q with Observe @p observe, the query @p query, and an Accept of JSON where @p json.
static embed_word observe_query(embed_u8 *buf, embed_u8 observe, const char *query, embed_bool json, embed_u16 mid)
{
    static const embed_u8 TOKEN[1] = {0x31};
    static const embed_u8 JSON[1] = {(embed_u8)COAP_CF_JSON};
    CoapEnc e;
    enc_init(&e, buf, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, TOKEN, 1, mid);
    enc_option(&e, 6, &observe, 1);
    enc_option(&e, 11, (const embed_u8 *)"q", 1);
    enc_option(&e, 15, (const embed_u8 *)query,
               EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = query, .cap = MMGR_CARCER_MAX));
    if (json)
    {
        enc_option(&e, 17, JSON, 1);
    }
    return e.len;
}

// RFC 7641 sec 1.2 and sec 4.2: a notification is an answer to the registered GET. Thus it has the representation of
// its query and its Accept. A second registration with the same token gives the newer ones.
void test_rfc7641_a_notification_has_the_query_of_its_client(void)
{
    embed_u8 req[64];
    CoapDec d;
    query_resource();
    server_open();
    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 0u, "unit=c", EMBED_TRUE, 0x0801));
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());
    notify("/q");
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_STRING("unit=c", g_query);
    TEST_ASSERT_EQUAL_INT(COAP_CF_JSON, d.content_format);
    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 0u, "unit=f", EMBED_FALSE, 0x0802));
    notify("/q");
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_STRING("unit=f", g_query);
    TEST_ASSERT_EQUAL_INT(COAP_CF_TEXT, d.content_format);
    TEST_ASSERT_EQUAL_INT(3, d.observe);
}

// RFC 7641 sec 4.2: a notification that is no 2.xx has no Observe option, and it is the last one. A GET that gets an
// error does not register, and it ends an earlier registration.
void test_rfc7641_an_error_ends_the_observation(void)
{
    embed_u8 req[64];
    CoapDec d;
    query_resource();
    server_open();
    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 0u, "a", EMBED_FALSE, 0x0811));
    g_gone = EMBED_TRUE;
    notify("/q");
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_NOT_FOUND, d.code);
    TEST_ASSERT_EQUAL_INT(-1, d.observe);
    g_gone = EMBED_FALSE;
    notify("/q");
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());

    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 0u, "a", EMBED_FALSE, 0x0812));
    g_gone = EMBED_TRUE;
    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 0u, "a", EMBED_FALSE, 0x0813));
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_INT(-1, d.observe);
    g_gone = EMBED_FALSE;
    notify("/q");
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
}

// RFC 7641 sec 2: an Observe value of another number than 0 and 1 has no effect, and one longer than 3 octets is no
// Observe option.
void test_rfc7641_an_observe_value_with_no_meaning(void)
{
    static const embed_u8 LONG[4] = {0};
    embed_u8 req[64];
    query_resource();
    server_open();
    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 0u, "a", EMBED_FALSE, 0x0821));
    inject(5683, "10.0.0.9", 40000, req, observe_query(req, 2u, "a", EMBED_FALSE, 0x0822));
    TEST_ASSERT_EQUAL_INT(-1, observe_seq_of_last_reply());
    notify("/q");
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());

    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x0823);
    enc_option(&e, 6, LONG, EMBED_SIZEOF(LONG));
    enc_option(&e, 11, (const embed_u8 *)"q", 1);
    inject(5683, "10.0.0.10", 40000, req, e.len);
    TEST_ASSERT_EQUAL_INT(-1, observe_seq_of_last_reply());
}

// RFC 7252 sec 4.4: two messages to one client never have the same Message ID in one exchange lifetime, also in one
// millisecond. A Reset ends the observation of the notification that it names, and no other one (RFC 7641 sec 3.6).
void test_each_notification_has_its_own_message_id(void)
{
    static const embed_u8 TOKENS[2] = {0x41, 0x42};
    embed_u8 req[64];
    embed_u8 rst[8];
    CoapEnc e;
    server_open();
    for (embed_u32 k = 0u; k < 2u; k++)
    {
        const embed_word len = build_observe_get(req, "temp", 0, &TOKENS[k], 1, (embed_u16)(0x0831u + k));
        inject(5683, "10.0.0.9", 40000, req, len);
    }
    // A Reset before the first notification names none of them
    enc_init(&e, rst, (embed_u8)COAP_TYPE_RST, 0, EMBED_NULL, 0, 0x0000);
    inject(5683, "10.0.0.9", 40000, rst, e.len);
    notify("/temp");
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
    const embed_u8 *const one = protocore_net_host_udp_at(0u)->data;
    const embed_u8 *const two = protocore_net_host_udp_at(1u)->data;
    TEST_ASSERT_TRUE(one[2] != two[2] || one[3] != two[3]);

    enc_init(&e, rst, (embed_u8)COAP_TYPE_RST, 0, EMBED_NULL, 0, last_mid());
    inject(5683, "10.0.0.9", 40000, rst, e.len);
    notify("/temp");
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    TEST_ASSERT_EQUAL_UINT8(TOKENS[0], sent_bytes()[4]);
}

void test_coap_observe_over_udp()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    const embed_u8 tok[2] = {0xAA, 0xBB};
    embed_u8 req[64];

    protocore_net_host_udp_reset();
    embed_word rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0001);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_TRUE(sent_len() > 0);

    rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0005);
    inject(5683, "10.0.0.9", 40000, req, rl);

    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_TRUE(sent_len() > 0);

    // The link is down, and the stack refuses the send.
    host_peer_link_set(EMBED_FALSE);
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    host_peer_link_set(EMBED_TRUE);
    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, sent_len());

    rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0002);
    inject(5683, "10.0.0.9", 40000, req, rl);
    rl = build_observe_get(req, "temp", 1, tok, EMBED_SIZEOF(tok), 0x0003);
    inject(5683, "10.0.0.9", 40000, req, rl);
    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, sent_len());

    rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0004);
    inject(5683, "10.0.0.9", 40000, req, rl);
    embed_u8 rst[8];
    CoapEnc re;
    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    enc_init(&re, rst, (embed_u8)COAP_TYPE_RST, 0, EMBED_NULL, 0, last_mid());
    inject(5683, "10.0.0.9", 40000, rst, re.len);
    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, sent_len());

    CoapV.observe.path = "/no-such-resource";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
    CoapV.observe.path = EMBED_NULL;
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
}

void test_coap_observe_registry_full()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    embed_u8 req[64];

    for (int i = 0; i < PROTOCORE_COAP_MAX_OBSERVERS + 2; i++)
    {
        embed_u8 tok[1] = {(embed_u8)i};
        embed_word rl = build_observe_get(req, "temp", 0, tok, 1, (embed_u16)(0x100 + i));
        protocore_net_host_udp_reset();
        inject(5683, "10.0.0.9", 40000, req, rl);
        TEST_ASSERT_TRUE(sent_len() > 0);
    }
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
}

void test_coap_observe_registry_key_fields()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    const embed_u8 tok[2] = {0xAA, 0xBB};
    embed_u8 req[64];

    protocore_net_host_udp_reset();
    embed_word rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0201);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());

    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0202);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(2, observe_seq_of_last_reply());

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "ro", 0, tok, EMBED_SIZEOF(tok), 0x0203);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0204);
    inject(5683, "10.0.0.9", 40001, req, rl);
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0205);
    inject(5683, "10.0.0.11", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());

    protocore_net_host_udp_reset();
    CoapV.observe.path = "/ro";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_TRUE(sent_len() > 0);
    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_TRUE(sent_len() > 0);
}

void test_coap_observe_zero_length_token()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    const embed_u8 tok[2] = {0xAA, 0xBB};
    embed_u8 req[64];

    embed_word rl = build_observe_get(req, "temp", 0, tok, EMBED_SIZEOF(tok), 0x0301);
    inject(5683, "10.0.0.9", 40000, req, rl);

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, EMBED_NULL, 0, 0x0302);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());

    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, EMBED_NULL, 0, 0x0303);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(2, observe_seq_of_last_reply());
}

void test_coap_observe_targeted_removal()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    const embed_u8 tok_a[2] = {0xAA, 0xBB};
    const embed_u8 tok_b[2] = {0xCC, 0xDD};
    embed_u8 req[64], rst[8];

    embed_word rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0401);
    inject(5683, "10.0.0.9", 40000, req, rl);
    rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0402);
    inject(5683, "10.0.0.20", 40000, req, rl);
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());

    rl = build_observe_get(req, "temp", 1, tok_b, 2, 0x0403);
    inject(5683, "10.0.0.9", 40000, req, rl);
    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0404);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(2, observe_seq_of_last_reply());

    CoapEnc re;
    enc_init(&re, rst, (embed_u8)COAP_TYPE_RST, 0, EMBED_NULL, 0, 0x0405);
    inject(5683, "10.0.0.9", 49999, rst, re.len);
    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0406);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(2, observe_seq_of_last_reply());

    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
    const embed_u8 *const first = protocore_net_host_udp_at(0u)->data; // the client 10.0.0.9 registered first
    enc_init(&re, rst, (embed_u8)COAP_TYPE_RST, 0, EMBED_NULL, 0, (embed_u16)((first[2] << 8) | first[3]));
    inject(5683, "10.0.0.21", 40000, rst, re.len); // another client cannot end the observation
    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0407);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(3, observe_seq_of_last_reply());
    inject(5683, "10.0.0.9", 40000, rst, re.len);
    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0408);
    inject(5683, "10.0.0.9", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(1, observe_seq_of_last_reply());

    protocore_net_host_udp_reset();
    rl = build_observe_get(req, "temp", 0, tok_a, 2, 0x0409);
    inject(5683, "10.0.0.20", 40000, req, rl);
    TEST_ASSERT_EQUAL_INT(3, observe_seq_of_last_reply());
}

void test_coap_notify_clamps_oversized_body()
{
    reset_udp();
    CoapV.resource.path = "/of";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_overflow;
    Coap.add_resource(protocore_coap_span());
    TEST_ASSERT_TRUE(CoapV.ok);
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    const embed_u8 tok[1] = {0x5A};
    embed_u8 req[64];
    embed_word rl = build_observe_get(req, "of", 0, tok, 1, 0x0501);
    inject(5683, "10.0.0.9", 40000, req, rl);

    protocore_net_host_udp_reset();
    CoapV.observe.path = "/of";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_TRUE(sent_len() > 0);
    CoapDec d;
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_COAP_MAX_PAYLOAD, d.payload_len);
}

void test_coap_observe_on_discovery_is_not_registered()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    embed_u8 req[64], tok[1] = {0x77};
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, tok, 1, 0x0601);
    enc_option(&e, 6, EMBED_NULL, 0);
    enc_option(&e, 11, (const embed_u8 *)".well-known", 11);
    enc_option(&e, 11, (const embed_u8 *)"core", 4);
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.9", 40000, req, e.len);
    TEST_ASSERT_TRUE(sent_len() > 0);
    CoapDec d;
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CONTENT, d.code);
    TEST_ASSERT_EQUAL_INT(-1, d.observe);
}

void test_coap_udp_edge_datagrams()
{
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());

    embed_u8 empty[1] = {0};
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.9", 40000, empty, 0);
    TEST_ASSERT_EQUAL_UINT(0, sent_len());

    embed_u8 req[64];
    CoapEnc e;
    enc_init(&e, req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_POST, EMBED_NULL, 0, 0x0701);
    enc_option(&e, 6, EMBED_NULL, 0);
    enc_option(&e, 11, (const embed_u8 *)"temp", 4);
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.9", 40000, req, e.len);
    TEST_ASSERT_TRUE(sent_len() > 0);
    CoapDec d;
    TEST_ASSERT_TRUE(dec(sent_bytes(), sent_len(), &d));
    TEST_ASSERT_EQUAL_UINT((embed_u8)COAP_RSP_CREATED, d.code);
    TEST_ASSERT_EQUAL_INT(-1, d.observe);

    protocore_net_host_udp_reset();
    CoapV.observe.path = "/temp";
    Coap.notify(protocore_coap_span());
    TEST_ASSERT_EQUAL_UINT(0, sent_len());
}
#endif

#if PROTOCORE_COAP_DEDUP_ENTRIES > 0

static embed_u32 g_now_ms = 0;
static embed_u32 mock_clock()
{
    return g_now_ms;
}

// Move the source, and take its new reading. The lifetime of an entry counts from Clock.ms, and only Clock.millis sets
// that member.
static void at_ms(embed_u32 now)
{
    g_now_ms = now;
    Clock.millis(Clock.internal);
}

void test_dedup_store_lookup_roundtrip()
{
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    at_ms(1000);
    Coap.reset(protocore_coap_span());
    const embed_u8 r[] = {0x62, 0x45, 0x12, 0x34, 0xAB, 0xCD};
    CoapV.exchange.src_ip = "192.168.1.10";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x1234;
    CoapV.exchange.resp = r;
    CoapV.exchange.resp_len = EMBED_SIZEOF(r);
    Coap.dedup_store(protocore_coap_span());
    const embed_u8 *c = EMBED_NULL;
    embed_word cl = 0;
    CoapV.exchange.src_ip = "192.168.1.10";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x1234;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_TRUE(CoapV.bytes != EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(r), cl);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r, c, cl);
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}

void test_dedup_full_address_keying()
{
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    at_ms(1000);
    Coap.reset(protocore_coap_span());
    const embed_u8 r[] = {1, 2, 3};
    CoapV.exchange.src_ip = "192.168.1.10";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x1234;
    CoapV.exchange.resp = r;
    CoapV.exchange.resp_len = EMBED_SIZEOF(r);
    Coap.dedup_store(protocore_coap_span());
    const embed_u8 *c = EMBED_NULL;
    embed_word cl = 0;
    CoapV.exchange.src_ip = "192.168.1.11";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x1234;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_FALSE(CoapV.bytes != EMBED_NULL);
    CoapV.exchange.src_ip = "192.168.1.10";
    CoapV.exchange.src_port = 5684;
    CoapV.exchange.mid = 0x1234;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_FALSE(CoapV.bytes != EMBED_NULL);
    CoapV.exchange.src_ip = "192.168.1.10";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x1235;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_FALSE(CoapV.bytes != EMBED_NULL);
    CoapV.exchange.src_ip = "192.168.1.10";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x1234;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_TRUE(CoapV.bytes != EMBED_NULL);
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}

void test_dedup_expiry()
{
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    at_ms(1000);
    Coap.reset(protocore_coap_span());
    const embed_u8 r[] = {1, 2, 3};
    CoapV.exchange.src_ip = "10.0.0.1";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x0001;
    CoapV.exchange.resp = r;
    CoapV.exchange.resp_len = EMBED_SIZEOF(r);
    Coap.dedup_store(protocore_coap_span());
    const embed_u8 *c = EMBED_NULL;
    embed_word cl = 0;
    at_ms(1000 + PROTOCORE_COAP_DEDUP_LIFETIME_MS - 1);
    CoapV.exchange.src_ip = "10.0.0.1";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x0001;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_TRUE(CoapV.bytes != EMBED_NULL);
    at_ms(1000 + PROTOCORE_COAP_DEDUP_LIFETIME_MS);
    CoapV.exchange.src_ip = "10.0.0.1";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x0001;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_FALSE(CoapV.bytes != EMBED_NULL);
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}

// Clients can use one Message ID, from two addresses or from two ports. Each gets its own entry, and an entry past its
// lifetime takes a new exchange.
void test_dedup_two_clients_with_one_message_id(void)
{
    static const char *const CLIENTS[3] = {"10.0.0.1", "10.0.0.2", "10.0.0.2"};
    static const embed_u16 PORTS[3] = {5683u, 5683u, 5684u};
    static const embed_u8 ANSWERS[3][2] = {{1, 1}, {2, 2}, {3, 3}};
    EMBED_STATIC_ASSERT(PROTOCORE_COAP_DEDUP_ENTRIES >= 3, "each client needs an entry");
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    at_ms(1000);
    Coap.reset(protocore_coap_span());
    for (embed_u32 round = 0u; round < 2u; round++)
    {
        for (embed_word k = 0u; k < 3u; k++)
        {
            CoapV.exchange.src_ip = CLIENTS[k];
            CoapV.exchange.src_port = PORTS[k];
            CoapV.exchange.mid = 0x0042;
            CoapV.exchange.resp = ANSWERS[k];
            CoapV.exchange.resp_len = EMBED_SIZEOF(ANSWERS[k]);
            Coap.dedup_store(protocore_coap_span());
            TEST_ASSERT_TRUE(CoapV.ok);
        }
        for (embed_word k = 0u; k < 3u; k++)
        {
            CoapV.exchange.src_ip = CLIENTS[k];
            CoapV.exchange.src_port = PORTS[k];
            Coap.dedup_lookup(protocore_coap_span());
            TEST_ASSERT_TRUE(CoapV.ok);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(ANSWERS[k], CoapV.bytes, EMBED_SIZEOF(ANSWERS[k]));
        }
        at_ms(1000 + PROTOCORE_COAP_DEDUP_LIFETIME_MS);
    }
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}

// With no client or no answer, the cache keeps nothing and gives nothing.
void test_dedup_with_an_absent_operand(void)
{
    static const embed_u8 ANSWER[2] = {1, 2};
    CoapV.exchange.src_ip = EMBED_NULL;
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x0043;
    CoapV.exchange.resp = ANSWER;
    CoapV.exchange.resp_len = EMBED_SIZEOF(ANSWER);
    Coap.dedup_store(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
    Coap.dedup_lookup(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
    CoapV.exchange.src_ip = "10.0.0.1";
    CoapV.exchange.resp = EMBED_NULL;
    Coap.dedup_store(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
    CoapV.exchange.resp = ANSWER;
    CoapV.exchange.resp_len = 0u;
    Coap.dedup_store(protocore_coap_span());
    TEST_ASSERT_FALSE(CoapV.ok);
}

void test_dedup_too_large_not_cached()
{
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    at_ms(1000);
    Coap.reset(protocore_coap_span());
    static embed_u8 big[PROTOCORE_COAP_DEDUP_RESP_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(big)));
    CoapV.exchange.src_ip = "10.0.0.2";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x0002;
    CoapV.exchange.resp = big;
    CoapV.exchange.resp_len = EMBED_SIZEOF(big);
    Coap.dedup_store(protocore_coap_span());
    const embed_u8 *c = EMBED_NULL;
    embed_word cl = 0;
    CoapV.exchange.src_ip = "10.0.0.2";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x0002;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_FALSE(CoapV.bytes != EMBED_NULL);
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}

void test_dedup_eviction_and_update()
{
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    Coap.reset(protocore_coap_span());
    const embed_u8 r[] = {9};
    for (int i = 0; i < PROTOCORE_COAP_DEDUP_ENTRIES; i++)
    {
        at_ms(1000 + (embed_u32)i);
        char ip[16];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(ip), .cap = (embed_word)(EMBED_SIZEOF(ip)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("10.0.1.") - 1u), "10.0.1."},
                                         MMGR_I64,
                                         MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        CoapV.exchange.src_ip = ip;
        CoapV.exchange.src_port = 5683;
        CoapV.exchange.mid = (embed_u16)(0x100 + i);
        CoapV.exchange.resp = r;
        CoapV.exchange.resp_len = EMBED_SIZEOF(r);
        Coap.dedup_store(protocore_coap_span());
    }
    at_ms(2000);
    CoapV.exchange.src_ip = "10.0.1.99";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x999;
    CoapV.exchange.resp = r;
    CoapV.exchange.resp_len = EMBED_SIZEOF(r);
    Coap.dedup_store(protocore_coap_span());
    const embed_u8 *c = EMBED_NULL;
    embed_word cl = 0;
    CoapV.exchange.src_ip = "10.0.1.0";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x100;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_FALSE(CoapV.bytes != EMBED_NULL);
    CoapV.exchange.src_ip = "10.0.1.99";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x999;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_TRUE(CoapV.bytes != EMBED_NULL);

    const embed_u8 r2[] = {7, 7, 7, 7};
    CoapV.exchange.src_ip = "10.0.1.99";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x999;
    CoapV.exchange.resp = r2;
    CoapV.exchange.resp_len = EMBED_SIZEOF(r2);
    Coap.dedup_store(protocore_coap_span());
    CoapV.exchange.src_ip = "10.0.1.99";
    CoapV.exchange.src_port = 5683;
    CoapV.exchange.mid = 0x999;
    Coap.dedup_lookup(protocore_coap_span());
    c = CoapV.bytes;
    cl = CoapV.n;
    TEST_ASSERT_TRUE(CoapV.bytes != EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(r2), cl);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r2, c, cl);
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}

void test_dedup_handler_replays_without_rerunning()
{
    Clock.src.fn = mock_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    at_ms(5000);
    reset_udp();
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());

    const char *paths[] = {"temp"};
    embed_u8 req[64];
    embed_word rl = build(req, (embed_u8)COAP_TYPE_CON, (embed_u8)COAP_GET, EMBED_NULL, 0, 0x4242, paths, 1, EMBED_NULL,
                          0, -1, EMBED_NULL, 0);

    g_called = EMBED_FALSE;
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.9", 5555, req, rl);
    TEST_ASSERT_TRUE(g_called);
    embed_word n1 = sent_len();
    TEST_ASSERT_TRUE(n1 > 0);
    embed_u8 saved[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (saved), .src = (sent_bytes()), .bytes = (n1));

    g_called = EMBED_FALSE;
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.9", 5555, req, rl);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_EQUAL_size_t(n1, sent_len());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(saved, sent_bytes(), n1);

    g_called = EMBED_FALSE;
    protocore_net_host_udp_reset();
    inject(5683, "10.0.0.10", 5555, req, rl);
    TEST_ASSERT_TRUE(g_called);

    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
}
#endif

int main()
{
    UNITY_BEGIN();
    RUN_TEST(test_response_option_capacity_stop);
    RUN_TEST(test_coap_udp_handler_basic);
#if PROTOCORE_ENABLE_COAP_OBSERVE
    RUN_TEST(test_coap_observe_over_udp);
    RUN_TEST(test_rfc7641_a_notification_has_the_query_of_its_client);
    RUN_TEST(test_rfc7641_an_error_ends_the_observation);
    RUN_TEST(test_rfc7641_an_observe_value_with_no_meaning);
    RUN_TEST(test_each_notification_has_its_own_message_id);
    RUN_TEST(test_coap_observe_registry_full);
    RUN_TEST(test_coap_observe_registry_key_fields);
    RUN_TEST(test_coap_observe_zero_length_token);
    RUN_TEST(test_coap_observe_targeted_removal);
    RUN_TEST(test_coap_notify_clamps_oversized_body);
    RUN_TEST(test_coap_observe_on_discovery_is_not_registered);
    RUN_TEST(test_coap_udp_edge_datagrams);
#endif
    RUN_TEST(test_rfc7252_the_host_and_the_port_of_a_request);
    RUN_TEST(test_rfc7252_a_request_for_a_proxy);
    RUN_TEST(test_rfc7252_the_format_that_the_client_takes);
    RUN_TEST(test_a_non_confirmable_answer_has_its_own_message_id);
    RUN_TEST(test_accept_leaves_errors_and_the_same_format_alone);
    RUN_TEST(test_process_with_an_absent_operand);
    RUN_TEST(test_an_acknowledgement_gets_no_datagram);
    RUN_TEST(test_rfc7959_each_client_uploads_its_own_body);
    RUN_TEST(test_non_confirmable_malformed_is_silent);
    RUN_TEST(test_response_code_as_request_is_method_not_allowed);
    RUN_TEST(test_block1_ignored_on_get);
    RUN_TEST(test_block1_block_size_change_is_incomplete);
    RUN_TEST(test_block1_empty_intermediate_block);
    RUN_TEST(test_accept_on_an_error_and_on_a_body_with_no_format);
    RUN_TEST(test_error_response_carries_no_observe_or_block2);
    RUN_TEST(test_block2_offset_at_end_of_representation);
    RUN_TEST(test_block2_on_empty_success_body);
    RUN_TEST(test_add_resource_limits);
    RUN_TEST(test_short_and_truncated_token);
    RUN_TEST(test_malformed_options_bad_request);
    RUN_TEST(test_extended_delta_and_length_ignored);
    RUN_TEST(test_oversized_path_and_query);
    RUN_TEST(test_block_option_too_wide);
    RUN_TEST(test_block1_reserved_szx);
    RUN_TEST(test_block1_continue_no_space);
    RUN_TEST(test_response_payload_clamped);
    RUN_TEST(test_response_buffer_too_small);
    RUN_TEST(test_well_known_core_truncates);
    RUN_TEST(test_observe_large_seq_encoding);
    RUN_TEST(test_block2_explicit_paging);
    RUN_TEST(test_block2_auto_when_large);
    RUN_TEST(test_block2_szx_clamped);
    RUN_TEST(test_block2_absent_for_small);
    RUN_TEST(test_block2_out_of_range);
    RUN_TEST(test_block2_reserved_szx);
    RUN_TEST(test_block1_upload_two_blocks);
    RUN_TEST(test_block1_out_of_order);
    RUN_TEST(test_block1_too_large);
    RUN_TEST(test_observe_option_in_response);
    RUN_TEST(test_response_option_overflows_buffer);
    RUN_TEST(test_no_observe_option_when_seq_negative);
    RUN_TEST(test_get_content);
    RUN_TEST(test_not_found);
    RUN_TEST(test_method_not_allowed);
    RUN_TEST(test_non_request_type);
    RUN_TEST(test_put_with_payload);
    RUN_TEST(test_multi_segment_path);
    RUN_TEST(test_uri_query);
    RUN_TEST(test_empty_con_ping_rst);
    RUN_TEST(test_bad_version_rst);
    RUN_TEST(test_delete);
    RUN_TEST(test_token_8_bytes);
    RUN_TEST(test_extended_option_length);
    RUN_TEST(test_ack_ignored);
    RUN_TEST(test_root_path);
    RUN_TEST(test_unknown_method_not_allowed);
    RUN_TEST(test_unknown_critical_option_bad_option);
    RUN_TEST(test_well_known_core_discovery);
    RUN_TEST(test_well_known_core_rejects_post);
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
    RUN_TEST(test_dedup_store_lookup_roundtrip);
    RUN_TEST(test_dedup_full_address_keying);
    RUN_TEST(test_dedup_expiry);
    RUN_TEST(test_dedup_two_clients_with_one_message_id);
    RUN_TEST(test_dedup_with_an_absent_operand);
    RUN_TEST(test_dedup_too_large_not_cached);
    RUN_TEST(test_dedup_eviction_and_update);
    RUN_TEST(test_dedup_handler_replays_without_rerunning);
#endif
    return UNITY_END();
}
