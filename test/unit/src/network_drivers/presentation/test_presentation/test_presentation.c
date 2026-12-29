// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/presentation.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "numeros_scribo/numeros_scribo.h"
#include "rx_feed.h"
#include "server/core/proto_handler/proto_handler.h"
#if PROTOCORE_ENABLE_WEBSOCKET
#include "network_drivers/presentation/http/websocket/websocket.h"
#endif
#include "network_drivers/transport/tcp/tcp.h"
#include "server/clock/clock.h"
#include <unity.h>

// Move the virtual clock, and take the stamp of a pass. The function service_once() reads the source one time in each
// pass. Each module measures against that stamp. A case that drives a module directly does the work of the pass. Thus
// it takes the stamp too.
static void set_now_ms(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static void push(embed_u8 slot, const char *data)
{
    TcpConn *s = &conn_pool[slot];
    for (embed_word i = 0; data[i]; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)data[i]));
    }
}

// The received bytes that wait in the ring of connection @p slot.
static embed_word ring_bytes(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPool.available(protocore_conn_pool_span());
    return ConnPoolV.n;
}

void setUp()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
}

void tearDown()
{
}

void test_fn_reset_sets_parse_state_to_method()
{
    http_pool[0].parse_state = PARSE_COMPLETE;
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
}

void test_fn_reset_sets_slot_id()
{
    http_pool[2].slot_id = 99;
    HttpConnV.slot = 2;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(2, http_pool[2].slot_id);
}

void test_fn_reset_clears_method()
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (http_pool[0].method), .src = ("DELETE"), .bytes = (7));
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL('\0', http_pool[0].method[0]);
}

void test_fn_reset_clears_path_and_idx()
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (http_pool[0].path), .src = ("/data"), .bytes = (6));
    http_pool[0].path_idx = 5;
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL('\0', http_pool[0].path[0]);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].path_idx);
}

void test_fn_reset_clears_query_raw_and_params()
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (http_pool[0].query), .src = ("a=1&b=2"), .bytes = (8));
    http_pool[0].query_idx = 7;
    http_pool[0].query_count = 2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (http_pool[0].query_params[0].key), .src = ("a"), .bytes = (2));
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL('\0', http_pool[0].query[0]);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].query_idx);
    TEST_ASSERT_EQUAL(0, http_pool[0].query_count);
    TEST_ASSERT_EQUAL('\0', http_pool[0].query_params[0].key[0]);
}

void test_fn_reset_clears_all_header_slots()
{
    http_pool[0].header_count = 3;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (http_pool[0].headers[0].key), .src = ("Host"), .bytes = (5));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (http_pool[0].headers[2].val), .src = ("val"), .bytes = (4));
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(0, http_pool[0].header_count);
    TEST_ASSERT_EQUAL('\0', http_pool[0].headers[0].key[0]);
    TEST_ASSERT_EQUAL('\0', http_pool[0].headers[2].val[0]);
}

void test_fn_reset_clears_body_fields()
{
    http_pool[0].body[0] = 'X';
    http_pool[0].body_len = 1;
    http_pool[0].content_length = 5;
    http_pool[0].body_bytes_read = 5;
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL('\0', http_pool[0].body[0]);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].content_length);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_bytes_read);
}

void test_fn_reset_out_of_range_is_nop()
{
    HttpConnV.slot = MAX_CONNS;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 255;
    HttpConn.reset(protocore_http_conn_span());
    TEST_PASS();
}

void test_fn_reset_is_idempotent()
{
    push(0, "POST /x HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, http_pool[0].header_count);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_len);
}

void test_fn_get_header_null_when_no_headers()
{

    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "Host");
    TEST_ASSERT_NULL(http_parser_text);
}

void test_fn_get_header_finds_single_header()
{
    push(0, "GET / HTTP/1.1\r\nHost: esp32\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "Host");
    const char *v = http_parser_text;
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_STRING("esp32", v);
}

void test_fn_get_header_finds_first_of_many()
{
    push(0, "GET / HTTP/1.1\r\nA: first\r\nB: second\r\nC: third\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "A");
    TEST_ASSERT_EQUAL_STRING("first", http_parser_text);
}

void test_fn_get_header_finds_middle_of_many()
{
    push(0, "GET / HTTP/1.1\r\nA: one\r\nB: mid\r\nC: three\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "B");
    TEST_ASSERT_EQUAL_STRING("mid", http_parser_text);
}

void test_fn_get_header_finds_last_of_many()
{
    push(0, "GET / HTTP/1.1\r\nA: one\r\nB: two\r\nC: last\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "C");
    TEST_ASSERT_EQUAL_STRING("last", http_parser_text);
}

void test_fn_get_header_case_insensitive_lowercase()
{
    push(0, "GET / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "content-type");
    TEST_ASSERT_NOT_NULL(http_parser_text);
}

void test_fn_get_header_case_insensitive_uppercase()
{
    push(0, "GET / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "CONTENT-TYPE");
    TEST_ASSERT_NOT_NULL(http_parser_text);
}

void test_fn_get_header_returns_null_for_absent_key()
{
    push(0, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "Authorization");
    TEST_ASSERT_NULL(http_parser_text);
}

void test_fn_get_header_does_not_bleed_across_slots()
{
    push(0, "GET / HTTP/1.1\r\nHost: alpha\r\n\r\n");
    push(1, "GET / HTTP/1.1\r\nHost: beta\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 1;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "Host");
    TEST_ASSERT_EQUAL_STRING("alpha", http_parser_text);
    const char *http_parser_text2 = HttpParser.get_header(protocore_http_parser_span(), &http_pool[1], "Host");
    TEST_ASSERT_EQUAL_STRING("beta", http_parser_text2);
}

void test_fn_get_query_null_when_no_params()
{
    push(0, "GET /path HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "key");
    TEST_ASSERT_NULL(http_parser_text);
}

void test_fn_get_query_finds_single_param()
{
    push(0, "GET /s?foo=bar HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "foo");
    const char *v = http_parser_text;
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_STRING("bar", v);
}

void test_fn_get_query_finds_first_param()
{
    push(0, "GET /s?a=1&b=2&c=3 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "a");
    TEST_ASSERT_EQUAL_STRING("1", http_parser_text);
}

void test_fn_get_query_finds_middle_param()
{
    push(0, "GET /s?a=1&b=mid&c=3 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "b");
    TEST_ASSERT_EQUAL_STRING("mid", http_parser_text);
}

void test_fn_get_query_finds_last_param()
{
    push(0, "GET /s?a=1&b=2&c=end HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "c");
    TEST_ASSERT_EQUAL_STRING("end", http_parser_text);
}

void test_fn_get_query_returns_null_for_absent_key()
{
    push(0, "GET /s?a=1 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "z");
    TEST_ASSERT_NULL(http_parser_text);
}

void test_fn_get_query_empty_value()
{
    push(0, "GET /s?key= HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "key");
    const char *v = http_parser_text;
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_STRING("", v);
}

void test_fn_get_query_does_not_bleed_across_slots()
{
    push(0, "GET /s?x=slot0 HTTP/1.1\r\n\r\n");
    push(1, "GET /s?x=slot1 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 1;
    HttpConn.parse(protocore_http_conn_span());
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), &http_pool[0], "x");
    TEST_ASSERT_EQUAL_STRING("slot0", http_parser_text);
    const char *http_parser_text2 = HttpParser.get_query(protocore_http_parser_span(), &http_pool[1], "x");
    TEST_ASSERT_EQUAL_STRING("slot1", http_parser_text2);
}

void test_get_parses_complete()
{
    push(0, "GET /api/status HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
    TEST_ASSERT_EQUAL_STRING("/api/status", http_pool[0].path);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_post_body_stored()
{
    push(1, "POST /data HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
    HttpConnV.slot = 1;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[1].parse_state);
    TEST_ASSERT_EQUAL_STRING("hello", (const char *)http_pool[1].body);
    TEST_ASSERT_EQUAL(5, (int)http_pool[1].body_len);
}

void test_put_parses_complete()
{
    push(0, "PUT /res/1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_STRING("PUT", http_pool[0].method);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_delete_parses_complete()
{
    push(0, "DELETE /res/1 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_STRING("DELETE", http_pool[0].method);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_patch_parses_complete()
{
    push(0, "PATCH /res/1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_STRING("PATCH", http_pool[0].method);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_head_parses_complete()
{
    push(0, "HEAD /ping HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_STRING("HEAD", http_pool[0].method);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_query_single_param()
{
    push(0, "GET /s?key=val HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(1, http_pool[0].query_count);
    TEST_ASSERT_EQUAL_STRING("key", http_pool[0].query_params[0].key);
    TEST_ASSERT_EQUAL_STRING("val", http_pool[0].query_params[0].val);
}

void test_query_multiple_params()
{
    push(0, "GET /s?a=1&b=2&c=3 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(3, http_pool[0].query_count);
}

void test_body_null_terminated()
{
    push(0, "POST /t HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL('\0', http_pool[0].body[3]);
}

void test_body_over_buf_size_is_413()
{

    char req[RX_BUF_SIZE];
    int big = BODY_BUF_SIZE + 10;
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
                     .spec =
                         (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                               (embed_u16)(EMBED_SIZEOF("POST /big HTTP/1.1\r\nContent-Length: ") - 1u),
                                               "POST /big HTTP/1.1\r\nContent-Length: "},
                                              MMGR_I64,
                                              {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                              MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(big))}, .nvals = 1u));
    push(0, req);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_ENTITY_TOO_LARGE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_len);
}

void test_overflow_method_sets_501()
{
    push(3, "TOOLONGMETHODNAME /path HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 3;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_NOT_IMPLEMENTED, http_pool[3].parse_state);
}

void test_overflow_path_sets_414()
{
    char req[256] = "GET /";
    for (int i = 5; i < MAX_PATH_LEN + 10; i++)
    {
        req[i] = 'x';
    }
    req[MAX_PATH_LEN + 10] = '\0';
    EMBED_CALL(cellul.copy, CatenaFinitaCfg,
               .dst = (req) + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (req), .cap = EMBED_SIZEOF(req)),
               .src = (" HTTP/1.1\r\n\r\n"),
               .cap =
                   EMBED_SIZEOF(req) - EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (req), .cap = EMBED_SIZEOF(req)));
    push(0, req);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_URI_TOO_LONG, http_pool[0].parse_state);
}

void test_bad_lf_after_cr_sets_error()
{

    push(0, "GET / HTTP/1.1\rX\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void test_headers_beyond_max_are_dropped()
{
    push(0, "GET / HTTP/1.1\r\n"
            "H1: v1\r\nH2: v2\r\nH3: v3\r\nH4: v4\r\n"
            "H5: v5\r\nH6: v6\r\nH7: v7\r\nH8: v8\r\n"
            "H9: v9\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(MAX_HEADERS, http_pool[0].header_count);
}

void test_query_params_beyond_max_are_dropped()
{
    push(0, "GET /?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(MAX_QUERY_PARAMS, http_pool[0].query_count);
}

void test_incremental_two_pushes_completes()
{
    push(0, "GET /inc HTTP/1.1\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    push(0, "\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

// The parser copies the ring in pieces. A request longer than one piece parses whole in one call, and the next request
// of the same segment stays in the ring (RFC 9112 sec 9.3).
void test_request_longer_than_one_piece_leaves_the_next_request()
{
    static const char NEXT[] = "GET /next HTTP/1.1\r\n\r\n";
    push(0, "GET /long HTTP/1.1\r\n");
    for (embed_word sent = 0; sent <= PROTOCORE_HTTP_RX_CHUNK;
         sent += EMBED_SIZEOF("Cookie: 0123456789abcdef\r\n") - 1u)
    {
        push(0, "Cookie: 0123456789abcdef\r\n");
    }
    push(0, "\r\n");
    push(0, NEXT);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("/long", http_pool[0].path);
    TEST_ASSERT_EQUAL(EMBED_SIZEOF(NEXT) - 1u, ring_bytes(0));

    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(EMBED_SIZEOF(NEXT) - 1u, ring_bytes(0));

    HttpConn.reset(protocore_http_conn_span());
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("/next", http_pool[0].path);
    TEST_ASSERT_EQUAL(0, ring_bytes(0));
}

void test_body_starting_with_newline_stored()
{
    push(0, "POST /nl HTTP/1.1\r\nContent-Length: 5\r\n\r\n\nabcd");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(5, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL('\n', (char)http_pool[0].body[0]);
    TEST_ASSERT_EQUAL_STRING("\nabcd", (const char *)http_pool[0].body);
}

void test_put_body_stored()
{
    push(0, "PUT /r/1 HTTP/1.1\r\nContent-Length: 7\r\n\r\nupdated");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("PUT", http_pool[0].method);
    TEST_ASSERT_EQUAL(7, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL_STRING("updated", (const char *)http_pool[0].body);
}

void test_content_length_header_stored_in_headers_array()
{
    push(0, "POST /x HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(3, (int)http_pool[0].content_length);
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "Content-Length");
    const char *cl = http_parser_text;
    TEST_ASSERT_NOT_NULL(cl);
    TEST_ASSERT_EQUAL_STRING("3", cl);
}

void stress_parse_reset_100_cycles()
{
    for (int iter = 0; iter < 100; iter++)
    {
        push(0, "GET /test HTTP/1.1\r\nHost: x\r\n\r\n");
        HttpConnV.slot = 0;
        HttpConn.parse(protocore_http_conn_span());
        TEST_ASSERT_EQUAL_MESSAGE(PARSE_COMPLETE, http_pool[0].parse_state, "unexpected parse state mid-cycle");
        HttpConnV.slot = 0;
        HttpConn.reset(protocore_http_conn_span());
        TEST_ASSERT_EQUAL_MESSAGE(PARSE_METHOD, http_pool[0].parse_state, "state not reset");
        TEST_ASSERT_EQUAL_MESSAGE(0, http_pool[0].header_count, "headers not reset");
        TEST_ASSERT_EQUAL_MESSAGE('\0', http_pool[0].method[0], "method not reset");
    }
}

void stress_all_slots_parse_simultaneously()
{
    push(0, "GET /zero HTTP/1.1\r\n\r\n");
    push(1, "POST /one HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc");
    push(2, "PUT /two HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    push(3, "DELETE /three HTTP/1.1\r\n\r\n");

    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 1;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 2;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 3;
    HttpConn.parse(protocore_http_conn_span());

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
    TEST_ASSERT_EQUAL_STRING("/zero", http_pool[0].path);

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[1].parse_state);
    TEST_ASSERT_EQUAL_STRING("POST", http_pool[1].method);
    TEST_ASSERT_EQUAL_STRING("abc", (const char *)http_pool[1].body);

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[2].parse_state);
    TEST_ASSERT_EQUAL_STRING("PUT", http_pool[2].method);

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[3].parse_state);
    TEST_ASSERT_EQUAL_STRING("DELETE", http_pool[3].method);
    TEST_ASSERT_EQUAL_STRING("/three", http_pool[3].path);
}

void stress_method_at_max_7_chars_no_error()
{
    push(0, "OPTIONS /x HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL_STRING("OPTIONS", http_pool[0].method);
    TEST_ASSERT_NOT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
}

void stress_path_at_exact_limit_no_error()
{
    char req[MAX_PATH_LEN + 32];
    req[0] = 'G';
    req[1] = 'E';
    req[2] = 'T';
    req[3] = ' ';
    req[4] = '/';
    for (int i = 5; i < MAX_PATH_LEN - 1 + 4; i++)
    {
        req[i] = 'a';
    }

    int end = 4 + MAX_PATH_LEN - 1;
    req[end] = ' ';
    req[end + 1] = 'H';
    req[end + 2] = 'T';
    req[end + 3] = 'T';
    req[end + 4] = 'P';
    req[end + 5] = '/';
    req[end + 6] = '1';
    req[end + 7] = '.';
    req[end + 8] = '1';
    req[end + 9] = '\r';
    req[end + 10] = '\n';
    req[end + 11] = '\r';
    req[end + 12] = '\n';
    req[end + 13] = '\0';
    push(0, req);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_NOT_EQUAL(PARSE_ERROR, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(MAX_PATH_LEN - 1,
                      (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (http_pool[0].path), .cap = MMGR_CARCER_MAX));
}

void stress_body_exactly_buf_size_all_stored()
{
    char hdr[128];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
                     .spec =
                         (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                               (embed_u16)(EMBED_SIZEOF("POST /b HTTP/1.1\r\nContent-Length: ") - 1u),
                                               "POST /b HTTP/1.1\r\nContent-Length: "},
                                              MMGR_I64,
                                              {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                              MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(BODY_BUF_SIZE))}, .nvals = 1u));
    push(0, hdr);
    TcpConn *s = &conn_pool[0];
    for (int i = 0; i < BODY_BUF_SIZE; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)('A' + (i % 26))));
    }
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(BODY_BUF_SIZE, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL('\0', http_pool[0].body[BODY_BUF_SIZE]);

    TEST_ASSERT_EQUAL('A', http_pool[0].body[0]);
    TEST_ASSERT_EQUAL('Z', http_pool[0].body[25]);
    TEST_ASSERT_EQUAL('A', http_pool[0].body[26]);
}

void stress_exactly_max_headers_all_stored()
{
    push(0, "GET / HTTP/1.1\r\n"
            "H1: v1\r\nH2: v2\r\nH3: v3\r\nH4: v4\r\n"
            "H5: v5\r\nH6: v6\r\nH7: v7\r\nH8: v8\r\n"
            "\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(MAX_HEADERS, http_pool[0].header_count);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("H8", http_pool[0].headers[7].key);
    TEST_ASSERT_EQUAL_STRING("v8", http_pool[0].headers[7].val);
}

void stress_exactly_max_query_params_all_stored()
{
    push(0, "GET /?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8 HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(MAX_QUERY_PARAMS, http_pool[0].query_count);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("h", http_pool[0].query_params[MAX_QUERY_PARAMS - 1].key);
    TEST_ASSERT_EQUAL_STRING("8", http_pool[0].query_params[MAX_QUERY_PARAMS - 1].val);
}

void stress_incremental_byte_by_byte_no_error()
{
    const char *req = "GET /stream HTTP/1.1\r\nHost: test\r\n\r\n";
    TcpConn *s = &conn_pool[0];

    for (embed_word i = 0; req[i]; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)req[i]));
        HttpConnV.slot = 0;
        HttpConn.parse(protocore_http_conn_span());
        TEST_ASSERT_NOT_EQUAL_MESSAGE(PARSE_ERROR, http_pool[0].parse_state,
                                      "unexpected error during incremental parse");
    }
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void stress_sequential_requests_no_state_leak()
{
    for (int i = 0; i < 50; i++)
    {
        if (i % 2 == 0)
        {
            push(0, "GET /ping HTTP/1.1\r\n\r\n");
            HttpConnV.slot = 0;
            HttpConn.parse(protocore_http_conn_span());
            TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
            TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
            TEST_ASSERT_EQUAL(0, http_pool[0].header_count);
        }
        else
        {
            push(0, "POST /data HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi");
            HttpConnV.slot = 0;
            HttpConn.parse(protocore_http_conn_span());
            TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
            TEST_ASSERT_EQUAL_STRING("POST", http_pool[0].method);
            TEST_ASSERT_EQUAL_STRING("hi", (const char *)http_pool[0].body);
        }
        HttpConnV.slot = 0;
        HttpConn.reset(protocore_http_conn_span());
    }
}

// RFC 9112 sec 7.1: the CRLF after the trailer section ends a chunked body. The next request starts behind it.
void test_a_request_behind_a_chunked_body(void)
{
    push(0, "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nt: v\r\n\r\n"
            "GET /b HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("abc", (const char *)http_pool[0].body);

    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
    TEST_ASSERT_EQUAL_STRING("/b", http_pool[0].path);
    TEST_ASSERT_EQUAL_UINT(0u, http_pool[0].body_len);
}

void race_interleaved_producer_consumer_ring_buffer()
{
    TcpConn *s = &conn_pool[0];
    rx_reset(s);

    for (int i = 0; i < 100; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)i));
    }

    for (int i = 0; i < 50; i++)
    {
        TEST_ASSERT_EQUAL((embed_u8)i, rx_take(s));
    }

    for (int i = 100; i < 150; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)i));
    }

    for (int i = 50; i < 150; i++)
    {
        TEST_ASSERT_EQUAL((embed_u8)i, rx_take(s));
    }

    TEST_ASSERT_EQUAL(0u, rx_used(s));
}

void race_ring_buffer_full_prevents_write()
{
    TcpConn *s = &conn_pool[0];
    rx_reset(s);

    int written = 0;
    while (1)
    {
        if (rx_vacant(s) == 0u)
        {
            break;
        }
        rx_put(s, (embed_u8)((embed_u8)(written & 0xFF)));
        written++;
    }

    TEST_ASSERT_EQUAL(0u, rx_vacant(s));
    TEST_ASSERT_EQUAL(RX_BUF_SIZE - 1, written);
}

void race_aba_slot_reuse_fresh_timestamp()
{
    const embed_u32 T_OLD = 0;
    const embed_u32 T_DEAD = CONN_TIMEOUT_MS;
    const embed_u32 T_NEW = CONN_TIMEOUT_MS + 1;

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = EMBED_NULL;
    conn_pool[0].last_activity_ms = T_OLD;

    set_now_ms(T_DEAD);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    ConnPoolV.slot = 0; // the session ends the connection after the sweep
    ConnPool.end(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].last_activity_ms = T_NEW;

    set_now_ms(T_NEW);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void race_double_free_is_nop()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    set_now_ms(CONN_TIMEOUT_MS * 10);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void race_concurrent_slot_parse_isolation()
{

    push(0, "GET /a HTTP/1.1\r\n\r\n");

    push(1, "POST /b HTTP/1.1\r\n");

    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 1;
    HttpConn.parse(protocore_http_conn_span());

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[1].parse_state);
    TEST_ASSERT_NOT_EQUAL(PARSE_ERROR, http_pool[1].parse_state);

    push(1, "Content-Length: 0\r\n\r\n");
    HttpConnV.slot = 1;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[1].parse_state);
    TEST_ASSERT_EQUAL_STRING("POST", http_pool[1].method);
}

void race_reset_during_parse_header_val()
{
    push(0, "GET / HTTP/1.1\r\nContent-Type: appli");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_HEADER_VAL, http_pool[0].parse_state);

    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, http_pool[0].header_count);
    TEST_ASSERT_EQUAL('\0', http_pool[0].method[0]);
}

void race_reset_during_parse_query()
{
    push(0, "GET /s?key=val&partia");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_QUERY, http_pool[0].parse_state);

    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].query_idx);
    TEST_ASSERT_EQUAL(0, http_pool[0].query_count);
}

void race_reset_during_parse_body()
{
    push(0, "POST /x HTTP/1.1\r\nContent-Length: 10\r\n\r\nhalf");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_BODY, http_pool[0].parse_state);

    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_len);
    TEST_ASSERT_EQUAL(0, (int)http_pool[0].body_bytes_read);
    TEST_ASSERT_EQUAL('\0', http_pool[0].body[0]);
}

void race_parse_after_complete_is_nop()
{
    push(0, "GET / HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    push(0, "EXTRA");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
}

void test_fn_conn_open_out_of_range_is_nop()
{
    HttpConnV.slot = MAX_CONNS;
    HttpConn.conn_open(protocore_http_conn_span());
    HttpConnV.slot = 255;
    HttpConn.conn_open(protocore_http_conn_span());
    TEST_PASS();
}

void test_fn_parse_out_of_range_is_nop()
{
    HttpConnV.slot = MAX_CONNS;
    HttpConn.parse(protocore_http_conn_span());
    HttpConnV.slot = 255;
    HttpConn.parse(protocore_http_conn_span());
    TEST_PASS();
}

#if PROTOCORE_ENABLE_WEBSOCKET

void test_fn_parse_is_nop_on_ws_upgraded_slot()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
    push(0, "GET / HTTP/1.1\r\n\r\n");
    embed_word before = ring_bytes(0);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(before, ring_bytes(0));
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
}
#endif

static embed_u8 s_poll_seen_slot = 0xFF;
static void test_poll_fn(embed_u8 slot)
{
    s_poll_seen_slot = slot;
}

void test_fn_poll_trampoline_noop_before_install()
{
    s_poll_seen_slot = 0xFF;
    HttpConn.proto_handler(protocore_http_conn_span());
    HttpConnV.handler->on_poll(2);
    TEST_ASSERT_EQUAL(0xFF, s_poll_seen_slot);
}

void test_fn_poll_trampoline_calls_installed_fn()
{
    HttpConnV.poll = test_poll_fn;
    HttpConn.set_poll(protocore_http_conn_span());
    HttpConn.proto_handler(protocore_http_conn_span());
    HttpConnV.handler->on_poll(3);
    TEST_ASSERT_EQUAL(3, s_poll_seen_slot);
}

// A request that ended with an error takes no more octets. The octets stay in the ring until the answer closes the
// connection.
void test_a_refused_request_takes_no_more_octets(void)
{
    static const struct
    {
        const char *request;
        ParseState state;
    } REFUSED[] = {{"GET / HTTP/1.1\rX", PARSE_ERROR},
                   {"GET / HTTP/3.0\r\n\r\n", PARSE_BAD_VERSION},
                   {"TOOLONGMETHODNAME / HTTP/1.1\r\n\r\n", PARSE_NOT_IMPLEMENTED}};
    for (embed_word at = 0u; at < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); at++)
    {
        setUp();
        push(0, REFUSED[at].request);
        HttpConnV.slot = 0;
        HttpConn.parse(protocore_http_conn_span());
        TEST_ASSERT_EQUAL_INT((int)REFUSED[at].state, (int)http_pool[0].parse_state);
        const embed_word left = ring_bytes(0);
        push(0, "GET");
        HttpConnV.slot = 0;
        HttpConn.parse(protocore_http_conn_span());
        TEST_ASSERT_EQUAL_INT((int)REFUSED[at].state, (int)http_pool[0].parse_state);
        TEST_ASSERT_EQUAL_UINT(left + 3u, ring_bytes(0));
    }
}

int main()
{
    UNITY_BEGIN();

    RUN_TEST(test_fn_reset_sets_parse_state_to_method);
    RUN_TEST(test_fn_reset_sets_slot_id);
    RUN_TEST(test_a_refused_request_takes_no_more_octets);
    RUN_TEST(test_fn_reset_clears_method);
    RUN_TEST(test_fn_reset_clears_path_and_idx);
    RUN_TEST(test_fn_reset_clears_query_raw_and_params);
    RUN_TEST(test_fn_reset_clears_all_header_slots);
    RUN_TEST(test_fn_reset_clears_body_fields);
    RUN_TEST(test_fn_reset_out_of_range_is_nop);
    RUN_TEST(test_fn_reset_is_idempotent);

    RUN_TEST(test_fn_conn_open_out_of_range_is_nop);
    RUN_TEST(test_fn_parse_out_of_range_is_nop);
#if PROTOCORE_ENABLE_WEBSOCKET
    RUN_TEST(test_fn_parse_is_nop_on_ws_upgraded_slot);
#endif

    RUN_TEST(test_fn_poll_trampoline_noop_before_install);
    RUN_TEST(test_fn_poll_trampoline_calls_installed_fn);

    RUN_TEST(test_fn_get_header_null_when_no_headers);
    RUN_TEST(test_fn_get_header_finds_single_header);
    RUN_TEST(test_fn_get_header_finds_first_of_many);
    RUN_TEST(test_fn_get_header_finds_middle_of_many);
    RUN_TEST(test_fn_get_header_finds_last_of_many);
    RUN_TEST(test_fn_get_header_case_insensitive_lowercase);
    RUN_TEST(test_fn_get_header_case_insensitive_uppercase);
    RUN_TEST(test_fn_get_header_returns_null_for_absent_key);
    RUN_TEST(test_fn_get_header_does_not_bleed_across_slots);

    RUN_TEST(test_fn_get_query_null_when_no_params);
    RUN_TEST(test_fn_get_query_finds_single_param);
    RUN_TEST(test_fn_get_query_finds_first_param);
    RUN_TEST(test_fn_get_query_finds_middle_param);
    RUN_TEST(test_fn_get_query_finds_last_param);
    RUN_TEST(test_fn_get_query_returns_null_for_absent_key);
    RUN_TEST(test_fn_get_query_empty_value);
    RUN_TEST(test_fn_get_query_does_not_bleed_across_slots);

    RUN_TEST(test_get_parses_complete);
    RUN_TEST(test_post_body_stored);
    RUN_TEST(test_put_parses_complete);
    RUN_TEST(test_delete_parses_complete);
    RUN_TEST(test_patch_parses_complete);
    RUN_TEST(test_head_parses_complete);
    RUN_TEST(test_query_single_param);
    RUN_TEST(test_query_multiple_params);
    RUN_TEST(test_body_null_terminated);
    RUN_TEST(test_body_over_buf_size_is_413);
    RUN_TEST(test_overflow_method_sets_501);
    RUN_TEST(test_a_request_behind_a_chunked_body);
    RUN_TEST(test_overflow_path_sets_414);
    RUN_TEST(test_bad_lf_after_cr_sets_error);
    RUN_TEST(test_headers_beyond_max_are_dropped);
    RUN_TEST(test_query_params_beyond_max_are_dropped);
    RUN_TEST(test_incremental_two_pushes_completes);
    RUN_TEST(test_request_longer_than_one_piece_leaves_the_next_request);
    RUN_TEST(test_body_starting_with_newline_stored);
    RUN_TEST(test_put_body_stored);
    RUN_TEST(test_content_length_header_stored_in_headers_array);

    RUN_TEST(stress_parse_reset_100_cycles);
    RUN_TEST(stress_all_slots_parse_simultaneously);
    RUN_TEST(stress_method_at_max_7_chars_no_error);
    RUN_TEST(stress_path_at_exact_limit_no_error);
    RUN_TEST(stress_body_exactly_buf_size_all_stored);
    RUN_TEST(stress_exactly_max_headers_all_stored);
    RUN_TEST(stress_exactly_max_query_params_all_stored);
    RUN_TEST(stress_incremental_byte_by_byte_no_error);
    RUN_TEST(stress_sequential_requests_no_state_leak);

    RUN_TEST(race_interleaved_producer_consumer_ring_buffer);
    RUN_TEST(race_ring_buffer_full_prevents_write);
    RUN_TEST(race_aba_slot_reuse_fresh_timestamp);
    RUN_TEST(race_double_free_is_nop);
    RUN_TEST(race_concurrent_slot_parse_isolation);
    RUN_TEST(race_reset_during_parse_header_val);
    RUN_TEST(race_reset_during_parse_query);
    RUN_TEST(race_reset_during_parse_body);
    RUN_TEST(race_parse_after_complete_is_nop);

    return UNITY_END();
}
