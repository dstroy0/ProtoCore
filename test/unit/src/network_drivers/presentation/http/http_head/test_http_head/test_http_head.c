// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file test_http_head.c
 * @brief The fields of an HTTP/1.1 response head, as HTTP/2 and HTTP/3 send them.
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_head/http_head.h"
#include "unity.h"

void setUp(void)
{
}
void tearDown(void)
{
}

static HttpHeadCursor g_cursor;

static void head_set(const char *text)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_cursor, .val = 0u, .bytes = EMBED_SIZEOF(g_cursor));
    g_cursor.text = text;
    g_cursor.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 1024u);
}

static void expect_field(const char *name, const char *value)
{
    TEST_ASSERT_EQUAL_INT(HTTP_HEAD_FIELD, (int)protocore_http_head_next(&g_cursor));
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = 128u), g_cursor.name_len);
    TEST_ASSERT_EQUAL_STRING_LEN(name, g_cursor.name, g_cursor.name_len);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = 128u), g_cursor.value_len);
    TEST_ASSERT_EQUAL_STRING_LEN(value, g_cursor.value, g_cursor.value_len);
}

static void expect_malformed(const char *text)
{
    head_set(text);
    HttpHeadStep step = protocore_http_head_next(&g_cursor);
    while (step == HTTP_HEAD_FIELD)
    {
        step = protocore_http_head_next(&g_cursor);
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(HTTP_HEAD_MALFORMED, (int)step, text);
}

// RFC 9113 sec 8.3.2: the status is the pseudo-header, and it comes before each other field.
void test_rfc9113_s8_3_2_the_status_comes_first(void)
{
    head_set("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    expect_field(":status", "404");
    expect_field("content-length", "0");
    TEST_ASSERT_EQUAL_INT(HTTP_HEAD_END, (int)protocore_http_head_next(&g_cursor));
}

// RFC 9113 sec 8.2.1: a name has no letter in upper case. A value does not change.
void test_rfc9113_s8_2_1_a_name_is_in_lower_case(void)
{
    head_set("HTTP/1.1 200 OK\r\nX-Mixed-CASE: MiXed: 1\r\n\r\n");
    expect_field(":status", "200");
    expect_field("x-mixed-case", "MiXed: 1");
}

// RFC 9113 sec 8.2.2 and RFC 9114 sec 4.2: the fields of a connection do not go out. A name of the same length does.
void test_rfc9113_s8_2_2_the_fields_of_a_connection_are_absent(void)
{
    head_set("HTTP/1.1 200 OK\r\nConnection: close\r\nKeep-Alive: timeout=5\r\nProxy-Connection: close\r\n"
             "Transfer-Encoding: chunked\r\nUpgrade: h2c\r\nRetries: 1\r\nUPGRADE: a\r\n\r\n");
    expect_field(":status", "200");
    expect_field("retries", "1");
    TEST_ASSERT_EQUAL_INT(HTTP_HEAD_END, (int)protocore_http_head_next(&g_cursor));
}

// RFC 9110 sec 5.5: the space around a value is no part of it. The space in it is.
void test_rfc9110_s5_5_the_space_around_a_value_goes(void)
{
    head_set("HTTP/1.1 200 OK\r\nA: \t b c \t\r\nB:\r\nC: \t \r\nD:e\r\n\r\n");
    expect_field(":status", "200");
    expect_field("a", "b c");
    expect_field("b", "");
    expect_field("c", "");
    expect_field("d", "e");
    TEST_ASSERT_EQUAL_INT(HTTP_HEAD_END, (int)protocore_http_head_next(&g_cursor));
}

// The name has a bound. A name of that length is whole, and a longer one is malformed.
void test_a_name_has_a_bound(void)
{
    static char text[256];
    static const char STATUS[] = "HTTP/1.1 200 OK\r\n";
    const embed_word at = EMBED_SIZEOF(STATUS) - 1u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text, .val = 0u, .bytes = EMBED_SIZEOF(text));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text, .src = STATUS, .bytes = at);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text + at, .val = (embed_u8)'n', .bytes = PROTOCORE_HTTP_HEAD_NAME_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text + at + PROTOCORE_HTTP_HEAD_NAME_MAX, .src = ":v\r\n\r\n",
               .bytes = 6u);
    head_set(text);
    expect_field(":status", "200");
    TEST_ASSERT_EQUAL_INT(HTTP_HEAD_FIELD, (int)protocore_http_head_next(&g_cursor));
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_HTTP_HEAD_NAME_MAX, g_cursor.name_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text + at + PROTOCORE_HTTP_HEAD_NAME_MAX, .src = "n:v\r\n\r\n",
               .bytes = 7u);
    expect_malformed(text);
}

// A head that is not whole gives no end.
void test_a_malformed_head_is_refused(void)
{
    expect_malformed("");
    expect_malformed("HTTP/1.1 200 OK");
    expect_malformed("HTTP/1.1 20\r\n\r\n");
    expect_malformed("HTTP/1.1 200 OK\r\n");
    expect_malformed("HTTP/1.1 200 OK\r\nA: b\r\n");
    expect_malformed("HTTP/1.1 200 OK\r\nno field\r\n\r\n");
    expect_malformed("HTTP/1.1 200 OK\r\n: no name\r\n\r\n");
}
