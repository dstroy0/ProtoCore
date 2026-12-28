// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "numeros_scribo/numeros_scribo.h"
#include <unity.h>

#if PROTOCORE_ENFORCE_HOST_HEADER != 1
#error "test_compliance must be built with PROTOCORE_ENFORCE_HOST_HEADER=1"
#endif

static void feed_request(embed_u8 slot, const char *raw)
{
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
    for (const char *s = raw; *s; s++)
    {
        HttpParser.feed(protocore_http_parser_span(), &http_pool[slot], (embed_u8)*s);
    }
}

void setUp()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        http_pool[i] = (HttpReq){0};
        http_pool[i].slot_id = (embed_u8)i;
        HttpParser.reset(protocore_http_parser_span(), &http_pool[i]);
    }
}

void tearDown()
{
}

void test_http11_missing_host_rejected()
{
    feed_request(0, "GET / HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_http11_with_host_ok()
{
    feed_request(0, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_http10_missing_host_ok()
{

    feed_request(0, "GET / HTTP/1.0\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_duplicate_host_rejected()
{
    feed_request(0, "GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_duplicate_host_rejected_http10()
{

    feed_request(0, "GET / HTTP/1.0\r\nHost: a.com\r\nHost: b.com\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_host_beyond_max_headers_still_counted()
{

    char req[2048];
    int n = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET / HTTP/1.1\r\n") - 1u),
                                      "GET / HTTP/1.1\r\n"},
                                     MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    for (int i = 0; i < MAX_HEADERS; i++)
    {
        n += ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req + n), .cap = (embed_word)(EMBED_SIZEOF(req) - (embed_word)n),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("X-Filler-") - 1u), "X-Filler-"},
                                         MMGR_I64,
                                         {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(": v\r\n") - 1u), ": v\r\n"},
                                         MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
    }
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req + n), .cap = (embed_word)(EMBED_SIZEOF(req) - (embed_word)n),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Host: example.com\r\n\r\n") - 1u),
                                      "Host: example.com\r\n\r\n"},
                                     MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    feed_request(0, req);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_duplicate_host_with_one_beyond_cap_rejected()
{

    char req[2048];
    int n = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET / HTTP/1.1\r\nHost: a.com\r\n") - 1u),
                                  "GET / HTTP/1.1\r\nHost: a.com\r\n"},
                                 MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    for (int i = 0; i < MAX_HEADERS; i++)
    {
        n += ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req + n), .cap = (embed_word)(EMBED_SIZEOF(req) - (embed_word)n),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("X-Filler-") - 1u), "X-Filler-"},
                                         MMGR_I64,
                                         {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(": v\r\n") - 1u), ": v\r\n"},
                                         MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
    }
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req + n), .cap = (embed_word)(EMBED_SIZEOF(req) - (embed_word)n),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Host: b.com\r\n\r\n") - 1u),
                                      "Host: b.com\r\n\r\n"},
                                     MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    feed_request(0, req);
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_content_length_non_digit_rejected()
{
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 12abc\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_content_length_empty_rejected()
{
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: \r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_content_length_conflicting_duplicate_rejected()
{
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nabc");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_content_length_matching_duplicate_ok()
{

    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(3, (int)http_pool[0].content_length);
}

void test_content_length_valid_body()
{
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(5, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL_MEMORY("hello", http_pool[0].body, 5);
}

void test_transfer_encoding_chunked_body()
{
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(5, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL_MEMORY("hello", http_pool[0].body, 5);
}

void test_transfer_encoding_with_content_length_rejected()
{

    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

// A name with another case is the same field. If not, its Content-Length passes and hides the second frame.
void test_transfer_encoding_name_has_no_case()
{
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_len);
    feed_request(0, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}
