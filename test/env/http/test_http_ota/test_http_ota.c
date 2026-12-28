// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "numeros_scribo/numeros_scribo.h"
#include "shared/ip/ip.h"

#include <unity.h>

static embed_word g_total;
static int g_chunks;
static embed_u8 g_capture[8192];

static embed_bool begin_cb(HttpReq *req)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (req->method), .other = ("POST"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0 &&
           (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (req->path), .other = ("/update"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0;
}
static void data_cb(HttpReq *req, const embed_u8 *d, embed_word n)
{
    (void)req;
    if (g_total + n <= EMBED_SIZEOF(g_capture))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_capture + g_total), .src = (d), .bytes = (n));
    }
    g_total += n;
    g_chunks++;
}

static void feed(HttpReq *r, const char *s)
{
    for (embed_word i = 0; s[i]; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)s[i]);
    }
}

void setUp()
{
    g_total = 0;
    g_chunks = 0;
    HttpParser.set_stream_hooks(protocore_http_parser_span(), EMBED_NULL, EMBED_NULL, EMBED_NULL);
}
void tearDown()
{
}

void test_large_body_streams_to_completion()
{
    HttpParser.set_stream_hooks(protocore_http_parser_span(), begin_cb, data_cb, EMBED_NULL);
    HttpReq r = {0};
    r.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r);

    const embed_word N = 4096;
    char hdr[128];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
                     .spec =
                         (const mmgr_field[]){
                             {MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: ") - 1u),
                              "POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                             MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)N))}, .nvals = 1u));
    feed(&r, hdr);
    for (embed_word i = 0; i < N; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), &r, (embed_u8)('A' + (i % 26)));
    }

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, r.parse_state);
    TEST_ASSERT_TRUE(r.body_streaming);
    TEST_ASSERT_EQUAL_UINT(N, (unsigned)g_total);
    TEST_ASSERT_GREATER_THAN(1, g_chunks);
    for (embed_word i = 0; i < N; i++)
    {
        TEST_ASSERT_EQUAL_UINT8('A' + (i % 26), g_capture[i]);
    }
}

void test_partial_tail_chunk_is_flushed()
{
    HttpParser.set_stream_hooks(protocore_http_parser_span(), begin_cb, data_cb, EMBED_NULL);
    HttpReq r = {0};
    r.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r);

    const embed_word N = 300;
    char hdr[128];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
                     .spec =
                         (const mmgr_field[]){
                             {MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: ") - 1u),
                              "POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                             MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)N))}, .nvals = 1u));
    feed(&r, hdr);
    for (embed_word i = 0; i < N; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), &r, (embed_u8)('A' + (i % 26)));
    }

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, r.parse_state);
    TEST_ASSERT_EQUAL_UINT(N, (unsigned)g_total);
    TEST_ASSERT_EQUAL_INT(2, g_chunks);
}

void test_stream_begin_without_data_sink_tolerates_null()
{
    HttpParser.set_stream_hooks(protocore_http_parser_span(), begin_cb, EMBED_NULL, EMBED_NULL);
    HttpReq r = {0};
    r.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r);

    const embed_word N = 300;
    char hdr[128];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
                     .spec =
                         (const mmgr_field[]){
                             {MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: ") - 1u),
                              "POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                             MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VU64((embed_u64)((unsigned)N))}, .nvals = 1u));
    feed(&r, hdr);
    for (embed_word i = 0; i < N; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), &r, (embed_u8)('A' + (i % 26)));
    }

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, r.parse_state);
    TEST_ASSERT_TRUE(r.body_streaming);
    TEST_ASSERT_EQUAL_UINT(0, (unsigned)g_total);
}

// RFC 9112 sec 7.1: the sink gets the data of the chunks alone, with no size line, CRLF or trailer field in it.
void test_a_chunked_body_streams_to_the_sink(void)
{
    HttpParser.set_stream_hooks(protocore_http_parser_span(), begin_cb, data_cb, EMBED_NULL);
    HttpReq r = {0};
    HttpParser.reset(protocore_http_parser_span(), &r);
    feed(&r, "POST /update HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    embed_word sent = 0;
    for (int chunk = 0; chunk < 3; chunk++)
    {
        feed(&r, "5DC;n=1\r\n");
        for (embed_word i = 0; i < 0x5DCu; i++, sent++)
        {
            HttpParser.feed(protocore_http_parser_span(), &r, (embed_u8)('A' + (sent % 26)));
        }
        feed(&r, "\r\n");
    }
    feed(&r, "0\r\nDigest: x\r\n\r\n");

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, r.parse_state);
    TEST_ASSERT_TRUE(r.body_streaming);
    TEST_ASSERT_EQUAL_UINT(4500u, (unsigned)sent);
    TEST_ASSERT_EQUAL_UINT(4500u, (unsigned)g_total);
    TEST_ASSERT_EQUAL_UINT(4500u, (unsigned)r.content_length);
    for (embed_word i = 0; i < sent; i++)
    {
        TEST_ASSERT_EQUAL_UINT8('A' + (i % 26), g_capture[i]);
    }
}

// The length of a streamed body has the limit of a Content-Length, which is 999999999 octets.
void test_a_chunked_stream_has_a_limit(void)
{
    HttpParser.set_stream_hooks(protocore_http_parser_span(), begin_cb, data_cb, EMBED_NULL);
    static const char *const sizes[] = {"3B9ACA00\r\n", "1\r\nz\r\n3B9AC9FF\r\n"};
    for (int i = 0; i < 2; i++)
    {
        HttpReq r = {0};
        HttpParser.reset(protocore_http_parser_span(), &r);
        feed(&r, "POST /update HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
        feed(&r, sizes[i]);
        TEST_ASSERT_EQUAL(PARSE_ENTITY_TOO_LARGE, r.parse_state);
    }
    HttpReq r = {0};
    HttpParser.reset(protocore_http_parser_span(), &r);
    feed(&r, "POST /update HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3B9AC9FF\r\n");
    TEST_ASSERT_EQUAL(PARSE_CHUNK_DATA, r.parse_state);
}

void test_no_hooks_large_body_is_413()
{
    HttpReq r = {0};
    r.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r);
    feed(&r, "POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ENTITY_TOO_LARGE, r.parse_state);
}

void test_nonmatching_path_not_streamed()
{
    HttpParser.set_stream_hooks(protocore_http_parser_span(), begin_cb, data_cb, EMBED_NULL);
    HttpReq r = {0};
    r.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r);
    feed(&r, "POST /other HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ENTITY_TOO_LARGE, r.parse_state);
    TEST_ASSERT_EQUAL_UINT(0, (unsigned)g_total);
}

void test_xff_bracketed_ipv6_overflow()
{
    char req[128];
    int off = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF("GET / HTTP/1.1\r\nX-Forwarded-For: [") - 1u),
                                      "GET / HTTP/1.1\r\nX-Forwarded-For: ["},
                                     MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    for (int i = 0; i < PROTOCORE_IP_STR_MAX; i++)
    {
        req[off++] = 'f';
    }
    off += ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req + off), .cap = (embed_word)(EMBED_SIZEOF(req) - (embed_word)off),
        .spec =
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"}, MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    req[off] = '\0';

    HttpReq r = {0};
    r.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r);
    feed(&r, req);

    char ip[PROTOCORE_IP_STR_MAX];
    embed_bool http_parser_ok =
        HttpParser.forwarded_client(protocore_http_parser_span(), &r, ip, EMBED_SIZEOF(ip), EMBED_NULL);
    TEST_ASSERT_FALSE(http_parser_ok);

    HttpReq r2 = {0};
    r2.slot_id = 0;
    HttpParser.reset(protocore_http_parser_span(), &r2);
    feed(&r2, "GET / HTTP/1.1\r\nX-Forwarded-For: [2001:db8::1]\r\n\r\n");
    embed_bool http_parser_ok2 =
        HttpParser.forwarded_client(protocore_http_parser_span(), &r2, ip, EMBED_SIZEOF(ip), EMBED_NULL);
    TEST_ASSERT_TRUE(http_parser_ok2);
    TEST_ASSERT_EQUAL_STRING("2001:db8::1", ip);
}
