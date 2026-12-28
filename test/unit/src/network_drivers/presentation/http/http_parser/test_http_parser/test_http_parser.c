// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the standalone HTTP/1.1 request parser
// (network_drivers/presentation/http/http_parser/http_parser.h).
//
// RFC 9112 sec 6.3 is the main section. The message-body length separates one request from the next on a persistent
// connection. Every request smuggle bug is a disagreement about it. test_rfc9112_6_3_body_framing walks its numbered
// rules:
//
// - rule 7: no Content-Length means no body.
//
// - rule 6: a valid Content-Length is the octet count.
//
// - rule 5: an invalid Content-Length, or one that contradicts itself, is unrecoverable.
//
// - rule 3: Transfer-Encoding beside Content-Length is an error.
//
// The rest of the file pins the sec 2.1 message grammar, the sec 3 request-line, and the sec 5 field-line rules. The
// frame decisions come from those rules.

#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "shared/ip/ip.h" // PROTOCORE_IP_STR_MAX for the recovered-client buffer

#include <unity.h>

void setUp(void)
{
    for (int i = 0; i < CONN_POOL_SLOTS; i++)
    {
        http_pool[i].slot_id = (embed_u8)i;
        HttpParser.reset(protocore_http_parser_span(), &http_pool[i]);
    }
}
void tearDown(void)
{
}

// Feed every octet of @p raw into connection 0, and give the request back.
static HttpReq *feed(const char *raw)
{
    HttpReq *r = &http_pool[0];
    HttpParser.reset(protocore_http_parser_span(), r);
    for (const char *p = raw; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    return r;
}

// RFC 9112 sec 2.1: `HTTP-message = start-line CRLF *( field-line CRLF ) CRLF [ message-body ]`. The shortest request
// that conforms is a request-line, no field lines, and the empty line.
void test_rfc9112_2_1_message_grammar(void)
{
    HttpReq *r = feed("GET / HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", r->method);
    TEST_ASSERT_EQUAL_STRING("/", r->path);
    TEST_ASSERT_EQUAL_INT(HTTP_11, r->version);
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)r->header_count);
    TEST_ASSERT_EQUAL_UINT(0u, r->body_len);

    // The message requires the empty line. A stop one CRLF short leaves the parser in the middle of the message.
    r = feed("GET / HTTP/1.1\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_HEADER_KEY, r->parse_state);
}

// RFC 9112 sec 6.3, the numbered rules for message body length, in the order they take precedence.
void test_rfc9112_6_3_body_framing(void)
{
    // Rule 7: for a request message where none of the rules above apply, the message body length is zero. No message
    // body is present.
    HttpReq *r = feed("GET /x HTTP/1.1\r\nHost: a\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(0u, r->content_length);
    TEST_ASSERT_EQUAL_UINT(0u, r->body_len);

    // Rule 6: "If a valid Content-Length header field is present without Transfer-Encoding, its
    // decimal value defines the expected message body length in octets."
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(5u, r->content_length);
    TEST_ASSERT_EQUAL_UINT(5u, r->body_len);
    TEST_ASSERT_EQUAL_STRING("hello", (const char *)r->body);

    // One octet short of the declared length is not a complete message.
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhell");
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, r->parse_state);

    // Rule 5: a message with no Transfer-Encoding and an invalid Content-Length header field has an invalid frame. The
    // recipient MUST treat it as an unrecoverable error. RFC 9110 sec 8.6: `Content-Length = 1*DIGIT`.
    r = feed("POST /x HTTP/1.1\r\nContent-Length: abc\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    r = feed("POST /x HTTP/1.1\r\nContent-Length: \r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 5x\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);

    // The exception in rule 5: the parser accepts repeated values only when all values in the list are the same. Two
    // that disagree are the unrecoverable error.
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(3u, r->content_length);
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);

    // A length of more than nine digits is an error before it converts. 2^32 + 1 and 2^64 + 1 must not wrap to a body
    // of one octet. If they did, the octets after it would parse as the next request.
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 4294967297\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 18446744073709551617\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 000000003\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(3u, r->content_length);

    // The scratch of the parser cuts a long value. The octets behind the cut can be another number. Thus the parser
    // refuses the value and does not read the part in front of the white space.
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 3                                                    ,9\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);

    // Rule 3: a message with both a Transfer-Encoding and a Content-Length header field is an error, in each order.
    r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    r = feed("POST /x HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    // Rule 4: a request where chunked is not the final coding gets 400. Field names are case-insensitive (RFC 9110
    // sec 5.1).
    r = feed("POST /x HTTP/1.1\r\ntransfer-encoding: gzip\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
}

// Feed every octet of @p raw behind the octets that the request already has.
static HttpReq *feed_more(HttpReq *r, const char *raw)
{
    for (const char *p = raw; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    return r;
}

// A request with a chunked body that starts with @p body.
static HttpReq *feed_chunked(const char *body)
{
    return feed_more(feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), body);
}

// The state after the header section of a request with the field lines @p fields.
static int state_of_fields(const char *version, const char *fields)
{
    HttpReq *r = feed_more(feed("POST /x HTTP/"), version);
    feed_more(r, "\r\nHost: a\r\n");
    feed_more(r, fields);
    return feed_more(r, "\r\n")->parse_state;
}

// RFC 9112 sec 7.1: "A recipient MUST be able to parse and decode the chunked transfer coding." RFC 9112 sec 6.1: "A
// recipient MUST be able to parse the chunked transfer coding (Section 7.1)".
//
// RFC 9112 sec 7.1.1: "A recipient MUST ignore unrecognized chunk extensions."
//
// RFC 9112 sec 7.1.2: "A recipient MUST NOT merge a received trailer field into the header section unless its
// corresponding header field definition explicitly permits".
void test_rfc9112_7_1_a_chunked_body(void)
{
    // The body of two chunks. The hex digits have both cases, and the data has a CRLF of its own.
    HttpReq *r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                      "5\r\nhello\r\nA\r\n, \r\nworld!\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(15u, r->body_len);
    TEST_ASSERT_EQUAL_UINT(15u, r->content_length);
    TEST_ASSERT_EQUAL_STRING("hello, \r\nworld!", (const char *)r->body);

    r = feed("POST /x HTTP/1.1\r\ntransfer-encoding: Chunked\r\n\r\n0000b\r\n0123456789a\r\n000\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("0123456789a", (const char *)r->body);

    // A body with no chunk but the last one is empty.
    r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(0u, r->body_len);

    // Sec 7.1.1: a recipient ignores the extensions that it does not know. A quoted value can have a ";".
    r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
             "3;a=b;c=\"d;e\"\r\nabc\r\n2 \t;f\r\nde\r\n0;g\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("abcde", (const char *)r->body);

    // Sec 7.1.2: a trailer field does not go into the header section.
    r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
             "1\r\nz\r\n0\r\nAuthorization: Basic eA==\r\nEmpty:\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("z", (const char *)r->body);
    TEST_ASSERT_NULL(HttpParser.get_header(protocore_http_parser_span(), r, "Authorization"));
    TEST_ASSERT_EQUAL_UINT(1u, (unsigned)r->header_count);
}

// RFC 9112 sec 7.1 gives the grammar of each line of the coding. A break of it is a framing error.
void test_rfc9112_7_1_a_broken_chunk_is_an_error(void)
{
    static const char *const broken[][2] = {
        {"\r\n", "no digit"},
        {"g\r\n", "not a hex digit"},
        {"-1\r\n", "a sign"},
        {"0x5\r\nhello\r\n0\r\n\r\n", "a prefix"},
        {"5\nhello", "lF with no CR"},
        {"5\rhello", "cR with no LF"},
        {"5 \r\nhello", "white space with no extension"},
        {"5 5\r\nhello", "a second size"},
        {"5;a\x01\r\nhello", "a control character in an extension"},
        {"5\r\nhelloX", "data past the size"},
        {"5\r\nhello\n", "no CR after the data"},
        {"5\r\nhello\rX", "no LF after the data"},
        {"0\r\n\rX", "no LF at the end"},
        {"0\r\n: x\r\n\r\n", "a trailer field with no name"},
        {"0\r\na b: x\r\n\r\n", "white space in the name of a trailer field"},
        {"0\r\na: x\x01\r\n\r\n", "a control character in the value of a trailer field"},
        {"0\r\na: x\rX", "no LF after a trailer field"},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(broken) / EMBED_SIZEOF(broken[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_ERROR, feed_chunked(broken[i][0])->parse_state, broken[i][1]);
    }
}

// RFC 9112 sec 7.1: "recipients MUST anticipate potentially large hexadecimal numerals and prevent parsing errors due
// to integer conversion overflows or precision loss due to integer representation."
void test_rfc9112_7_1_a_large_chunk_size_does_not_wrap(void)
{
    static const char *const sizes[] = {"100000001", "FFFFFFFF", "80000000", "10000000000000005", "3B9ACA00"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(sizes) / EMBED_SIZEOF(sizes[0]); i++)
    {
        HttpReq *large = feed_more(feed_chunked(sizes[i]), "\r\nhello");
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_ENTITY_TOO_LARGE, large->parse_state, sizes[i]);
    }

    // The chunks together must fit in the buffer. The parser fills the buffer, and one octet more is too large.
    HttpReq *r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
    for (unsigned n = 0; n < BODY_BUF_SIZE; n++)
    {
        for (const char *p = "1\r\nq\r\n"; *p; p++)
        {
            HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
        }
    }
    TEST_ASSERT_EQUAL_INT(PARSE_CHUNK_SIZE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(BODY_BUF_SIZE, r->body_len);
    for (const char *p = "1\r\n"; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_ENTITY_TOO_LARGE, r->parse_state);
}

// RFC 9110 sec 7.2: Host = uri-host [ ":" port ], and RFC 3986 sec 3.2.2 gives the forms of a host. RFC 9112 sec 3.2: a
// server sends 400 to a request with "a Host header field with an invalid field value." The target can name the host.
// Then the server ignores the Host field.
void test_rfc9112_3_2_the_value_of_a_host_field(void)
{
    static const struct
    {
        const char *value;
        embed_bool good;
    } CASES[] = {
        {"example.com", EMBED_TRUE},
        {"example.com:8080", EMBED_TRUE},
        {"example.com:", EMBED_TRUE},
        {"", EMBED_TRUE},
        {"192.0.2.2:80", EMBED_TRUE},
        {"[2001:db8::1]", EMBED_TRUE},
        {"[2001:db8::1]:443", EMBED_TRUE},
        {"[v1.a:b]", EMBED_TRUE},
        {"a%2Db%20c", EMBED_TRUE},
        {"a-very-long-name-of-a-host.in-a-long-domain.example.com:8080", EMBED_TRUE},
        {"a b", EMBED_FALSE},
        {"a/b", EMBED_FALSE},
        {"user@a", EMBED_FALSE},
        {"a:80x", EMBED_FALSE},
        {"a:80:81", EMBED_FALSE},
        {"a%2", EMBED_FALSE},
        {"a%zz", EMBED_FALSE},
        {"a%2z", EMBED_FALSE},
        {"[::1", EMBED_FALSE},
        {"[]", EMBED_FALSE},
        {"[::1]x", EMBED_FALSE},
        {"[::1/]", EMBED_FALSE},
        {"a\"b", EMBED_FALSE},
        {"a\xff", EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        HttpReq *r = feed_more(feed("GET / HTTP/1.1\r\nHost: "), CASES[i].value);
        TEST_ASSERT_EQUAL_INT_MESSAGE(CASES[i].good ? PARSE_COMPLETE : PARSE_ERROR,
                                      feed_more(r, "\r\n\r\n")->parse_state, CASES[i].value);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, feed("GET http://a.example/ HTTP/1.1\r\nHost: a b\r\n\r\n")->parse_state);
    TEST_ASSERT_EQUAL_STRING("a.example", http_pool[0].headers[0].val);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET http://a\"b/ HTTP/1.1\r\nHost: a\r\n\r\n")->parse_state);
}

// RFC 9112 sec 7.1.1: "A server ought to limit the total length of chunk extensions received in a request". The zeros
// in front of a size and the trailer section count too.
void test_rfc9112_7_1_1_the_dropped_octets_have_a_limit(void)
{
    static const char *const starts[] = {"0", "5;", "5 ", "0\r\na", "0\r\na:"};
    static const char more[] = {'0', 'x', ' ', 'x', 'x'};
    for (embed_word i = 0u; i < EMBED_SIZEOF(more); i++)
    {
        HttpReq *r = feed("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        for (const char *p = starts[i]; *p; p++)
        {
            HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
        }
        for (unsigned n = 0; n < PROTOCORE_HTTP_CHUNK_EXTRA_MAX - 8u; n++)
        {
            HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)more[i]);
        }
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(PARSE_ERROR, r->parse_state, starts[i]);
        for (unsigned n = 0; n < 32u; n++)
        {
            HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)more[i]);
        }
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_ERROR, r->parse_state, starts[i]);
    }
}

// RFC 9112 sec 6.1 and sec 6.3: the codings of a request, in one field or in more than one.
//
// RFC 9112 sec 6.3: when chunked is not final, "the server MUST respond with the 400 (Bad Request) status code and then
// close the connection."
//
// RFC 9112 sec 6.1: "A server that receives a request message with a transfer coding it does not understand SHOULD
// respond with 501 (Not Implemented)."
//
// RFC 9112 sec 6.1: an HTTP/1.0 message with this field is one that a server "MUST treat the message as if the framing
// is faulty".
//
// RFC 9112 sec 7.1, on parameters of chunked: "Their presence SHOULD be treated as an error."
void test_rfc9112_6_1_the_transfer_codings(void)
{
    TEST_ASSERT_EQUAL_INT(PARSE_CHUNK_SIZE, state_of_fields("1.1", "Transfer-Encoding: chunked\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_CHUNK_SIZE, state_of_fields("1.1", "Transfer-Encoding: , chunked ,\r\n"));

    // "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501
    // (Not Implemented)."
    TEST_ASSERT_EQUAL_INT(PARSE_NOT_IMPLEMENTED, state_of_fields("1.1", "Transfer-Encoding: gzip, chunked\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_NOT_IMPLEMENTED,
                          state_of_fields("1.1", "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n"));

    // Chunked is not the final coding, or it is there two times, or it has a parameter, or no coding is there.
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.1", "Transfer-Encoding: chunked, gzip\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.1", "Transfer-Encoding: chunked, chunked\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR,
                          state_of_fields("1.1", "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.1", "Transfer-Encoding: chunked;a=b\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.1", "Transfer-Encoding: chunked x\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.1", "Transfer-Encoding: xchunked\r\n"));
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.1", "Transfer-Encoding:\r\n"));

    // The cut of a long value must not hide the coding behind it.
    TEST_ASSERT_EQUAL_INT(
        PARSE_ERROR,
        state_of_fields("1.1", "Transfer-Encoding: chunked                                              , gzip\r\n"));

    // "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the
    // message as if the framing is faulty".
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, state_of_fields("1.0", "Transfer-Encoding: chunked\r\n"));
}

// RFC 9110 sec 10.1.1: the 100 (Continue) is due one time, after the header section and before the first octet of the
// content. An HTTP/1.0 request, a request with no content and another expectation get none.
void test_rfc9110_10_1_1_the_continue_is_due_once(void)
{
    static const struct
    {
        const char *raw;
        embed_bool due;
    } CASES[] = {
        {"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n", EMBED_TRUE},
        {"PUT /x HTTP/1.1\r\nexpect: a, 100-Continue\r\nTransfer-Encoding: chunked\r\n\r\n", EMBED_TRUE},
        {"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n", EMBED_FALSE},
        {"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\na", EMBED_FALSE},
        {"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n", EMBED_FALSE},
        {"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 999999\r\n\r\n", EMBED_FALSE},
        {"PUT /x HTTP/1.1\r\nExpect: 100-continues\r\nContent-Length: 3\r\n\r\n", EMBED_FALSE},
        {"PUT /x HTTP/1.1\r\nContent-Length: 3\r\n\r\n", EMBED_FALSE},
        {"PUT /x HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n", EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        HttpReq *r = feed(CASES[i].raw);
        TEST_ASSERT_EQUAL_INT_MESSAGE(CASES[i].due, protocore_http_continue_due(r), CASES[i].raw);
        TEST_ASSERT_FALSE_MESSAGE(protocore_http_continue_due(r), CASES[i].raw);
    }
}

// RFC 9112 sec 2.2: "a server that is expecting to receive and parse a request-line SHOULD ignore at least one empty
// line (CRLF)" in front of it.
void test_rfc9112_2_2_an_empty_line_before_the_request(void)
{
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, feed("\r\n\r\nGET / HTTP/1.1\r\n\r\n")->parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("\rGET / HTTP/1.1\r\n\r\n")->parse_state);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GE\r\nT / HTTP/1.1\r\n\r\n")->parse_state);
}

// RFC 9112 sec 3: "A server that receives a request-target longer than any URI it wishes to parse MUST respond with a
// 414 (URI Too Long) status code". The query is a part of the target.
//
// RFC 9112 sec 3: "A server that receives a method longer than any that it implements SHOULD respond with a 501 (Not
// Implemented) status code."
void test_rfc9112_3_a_long_target_and_a_long_method(void)
{
    for (embed_word extra = 0u; extra < 2u; extra++)
    {
        HttpReq *r = feed("GET /x?");
        for (embed_word i = 0u; i < MAX_QUERY_LEN - 1u + extra; i++)
        {
            feed_more(r, "q");
        }
        feed_more(r, " HTTP/1.1\r\n\r\n");
        TEST_ASSERT_EQUAL_INT(extra == 0u ? PARSE_COMPLETE : PARSE_URI_TOO_LONG, r->parse_state);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_NOT_IMPLEMENTED, feed("LONGERTHANEACHMETHOD / HTTP/1.1\r\n\r\n")->parse_state);
}

// RFC 9112 sec 3: "request-line = method SP request-target SP HTTP-version", and sec 3.1: "The
// request method is case-sensitive." sec 3.2.1: "origin-form = absolute-path [ '?' query ]".
void test_rfc9112_3_request_line(void)
{
    HttpReq *r = feed("DELETE /a/b/c HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("DELETE", r->method);
    TEST_ASSERT_EQUAL_STRING("/a/b/c", r->path);

    // The parser stores the method as sent: "get" is a different token from "GET".
    r = feed("get / HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("get", r->method);

    // sec 3.1: `method = token`. RFC 9110 sec 5.6.2 excludes the delimiters `(),/:;<=>?@[\]{}` and DQUOTE from tchar.
    // Thus a method with one of them is malformed.
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GE(T / HTTP/1.1\r\n\r\n")->parse_state);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("G/T / HTTP/1.1\r\n\r\n")->parse_state);

    // sec 3.2.1: everything after '?' is the query, and it is not part of the path.
    r = feed("GET /search?q=hello&n=2 HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("/search", r->path);
    TEST_ASSERT_EQUAL_STRING("q=hello&n=2", r->query);
    TEST_ASSERT_EQUAL_UINT(2u, (unsigned)r->query_count);
    const char *http_parser_text = HttpParser.get_query(protocore_http_parser_span(), r, "q");
    TEST_ASSERT_EQUAL_STRING("hello", http_parser_text);
    const char *http_parser_text2 = HttpParser.get_query(protocore_http_parser_span(), r, "n");
    TEST_ASSERT_EQUAL_STRING("2", http_parser_text2);
    const char *http_parser_text3 = HttpParser.get_query(protocore_http_parser_span(), r, "missing");
    TEST_ASSERT_NULL(http_parser_text3);

    // A key with no "=" carries an empty value; the key is still present.
    r = feed("GET /?flag&k=v HTTP/1.1\r\n\r\n");
    const char *http_parser_text4 = HttpParser.get_query(protocore_http_parser_span(), r, "flag");
    TEST_ASSERT_EQUAL_STRING("", http_parser_text4);
    const char *http_parser_text5 = HttpParser.get_query(protocore_http_parser_span(), r, "k");
    TEST_ASSERT_EQUAL_STRING("v", http_parser_text5);
}

// RFC 9112 sec 2.3: "HTTP-version = HTTP-name '/' DIGIT '.' DIGIT", "HTTP-name = %s'HTTP'". The %s
// prefix is ABNF's case-sensitive form, and the section states "HTTP-version is case-sensitive".
void test_rfc9112_2_3_version_is_case_sensitive(void)
{
    TEST_ASSERT_EQUAL_INT(HTTP_11, feed("GET / HTTP/1.1\r\n\r\n")->version);
    TEST_ASSERT_EQUAL_INT(HTTP_10, feed("GET / HTTP/1.0\r\n\r\n")->version);

    static const char *const BAD[] = {"http/1.1", "GARBAGE",  "",         "HTTP/1.", "HTTP/1.10",
                                      "HTTP/11",  "HTTP/1x1", "HTTP/x.1", "HTTP/1.x"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        HttpReq *r = feed_more(feed("GET / "), BAD[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_ERROR, feed_more(r, "\r\n\r\n")->parse_state, BAD[i]);
    }
}

// RFC 9110 sec 6.2: a recipient "SHOULD process the message as if it were in the highest minor version within that
// major version to which the recipient is conformant". RFC 9110 sec 15.6.6: another major version gets 505.
void test_rfc9110_6_2_the_version_of_a_request(void)
{
    HttpReq *r = feed("GET / HTTP/1.2\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_INT(HTTP_11, r->version);
    TEST_ASSERT_EQUAL_INT(PARSE_BAD_VERSION, feed("GET / HTTP/2.0\r\n\r\n")->parse_state);
    TEST_ASSERT_EQUAL_INT(PARSE_BAD_VERSION, feed("GET / HTTP/0.9\r\n\r\n")->parse_state);
}

// RFC 9112 sec 9.6: "A server that receives a 'close' connection option MUST initiate closure of the connection". The
// option can be in each Connection field, at each place of its list. A list that the scratch cuts closes too.
void test_rfc9112_9_6_the_options_of_each_connection_field(void)
{
    static const struct
    {
        const char *fields;
        embed_u8 options;
    } CASES[] = {
        {"", 0u},
        {"Connection: close\r\n", PROTOCORE_CONNECTION_CLOSE},
        {"Connection: keep-alive\r\nConnection: Close\r\n", PROTOCORE_CONNECTION_KEEP | PROTOCORE_CONNECTION_CLOSE},
        {"Connection: foo ,close\r\nconnection: Upgrade\r\n",
         PROTOCORE_CONNECTION_CLOSE | PROTOCORE_CONNECTION_UPGRADE},
        {"Connection: closed, xclose\r\n", 0u},
        {"Connection: a123456789, b123456789, c123456789, d123456789, close\r\n", PROTOCORE_CONNECTION_CLOSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        HttpReq *r = feed_more(feed("GET / HTTP/1.1\r\n"), CASES[i].fields);
        TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, feed_more(r, "\r\n")->parse_state);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CASES[i].options, r->connection_options, CASES[i].fields);
    }
}

// RFC 9112 sec 5: "field-line = field-name ':' OWS field-value OWS", and RFC 9110 sec 5.1: "Field
// names are case-insensitive."
void test_rfc9112_5_field_lines(void)
{
    HttpReq *r = feed("GET / HTTP/1.1\r\n"
                      "Host: example.com\r\n"
                      "X-Trace: abc123\r\n"
                      "Content-Type: text/plain\r\n"
                      "\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(3u, (unsigned)r->header_count);
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), r, "Host");
    TEST_ASSERT_EQUAL_STRING("example.com", http_parser_text);
    const char *http_parser_text2 = HttpParser.get_header(protocore_http_parser_span(), r, "HOST");
    TEST_ASSERT_EQUAL_STRING("example.com", http_parser_text2);
    const char *http_parser_text3 = HttpParser.get_header(protocore_http_parser_span(), r, "host");
    TEST_ASSERT_EQUAL_STRING("example.com", http_parser_text3);
    const char *http_parser_text4 = HttpParser.get_header(protocore_http_parser_span(), r, "x-trace");
    TEST_ASSERT_EQUAL_STRING("abc123", http_parser_text4);
    const char *http_parser_text5 = HttpParser.get_header(protocore_http_parser_span(), r, "X-Absent");
    TEST_ASSERT_NULL(http_parser_text5);

    // sec 5.1: a parser removes the OWS before the first non-whitespace octet of the field line value, and after the
    // last one. Thus both forms below carry the same field value.
    r = feed("GET / HTTP/1.1\r\nX-A:\tone\r\nX-B:   two   \r\nX-C:three\r\n\r\n");
    const char *http_parser_text6 = HttpParser.get_header(protocore_http_parser_span(), r, "X-A");
    TEST_ASSERT_EQUAL_STRING("one", http_parser_text6);
    const char *http_parser_text7 = HttpParser.get_header(protocore_http_parser_span(), r, "X-B");
    TEST_ASSERT_EQUAL_STRING("two", http_parser_text7);
    const char *http_parser_text8 = HttpParser.get_header(protocore_http_parser_span(), r, "X-C");
    TEST_ASSERT_EQUAL_STRING("three", http_parser_text8);

    // An empty field value is legal.
    r = feed("GET / HTTP/1.1\r\nX-Empty:\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    const char *http_parser_text9 = HttpParser.get_header(protocore_http_parser_span(), r, "X-Empty");
    TEST_ASSERT_EQUAL_STRING("", http_parser_text9);
}

// RFC 9112 sec 5.1: no whitespace can be between the field name and colon. A server MUST reject each request message
// with whitespace between a header field name and colon. It uses the response status code 400 (Bad Request).
void test_rfc9112_5_1_space_before_colon_is_rejected(void)
{
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET / HTTP/1.1\r\nHost : a\r\n\r\n")->parse_state);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET / HTTP/1.1\r\nHost\t: a\r\n\r\n")->parse_state);

    // RFC 9110 sec 5.6.2: a field name is a token. Thus a delimiter inside it is malformed too.
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET / HTTP/1.1\r\nHo(st: a\r\n\r\n")->parse_state);
}

// RFC 9112 sec 3.2: "A server MUST respond with a 400 (Bad Request) status code ... to any request
// message that contains more than one Host header field line".
// Feed a GET of @p target with three headers, and give the request back.
static HttpReq *feed_target(const char *target)
{
    static const char TAIL[] = " HTTP/1.1\r\nAccept: a\r\nHost: other\r\nX-Last: z\r\n\r\n";
    char raw[160];
    embed_word at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = raw, .src = "GET ", .cap = EMBED_SIZEOF(raw));
    at += EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = raw + at, .src = target, .cap = EMBED_SIZEOF(raw) - at);
    TEST_ASSERT_TRUE(at + EMBED_SIZEOF(TAIL) <= EMBED_SIZEOF(raw));
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = raw + at, .src = TAIL, .cap = EMBED_SIZEOF(raw) - at);
    return feed(raw);
}

// RFC 9112 sec 3.2.2: "the origin server MUST ignore the received Host header field (if any) and instead use the host
// information of the request-target." RFC 9112 sec 3.2.2: "A server MUST accept the absolute-form in requests".
//
// Sec 3.2.2: a server accepts the absolute-form. The host of the target replaces the value of the Host header.
void test_rfc9112_3_2_2_absolute_form(void)
{
    static const struct
    {
        const char *target;
        const char *host;
        const char *path;
        const char *query;
    } ROWS[] = {
        {"http://a.example/x/y?k=v", "a.example", "/x/y", "k=v"},
        {"HTTPS://a.example:8443/x", "a.example:8443", "/x", ""},
        {"http://a.example", "a.example", "/", ""}, // RFC 9110 sec 4.2.3: no path is "/"
        {"http://a.example?k=v", "a.example", "/", "k=v"},
        {"http://[::1]/x", "[::1]", "/x", ""},
        {"http://a.example/http://b/", "a.example", "/http://b/", ""},
        {"/http://b/", "other", "/http://b/", ""}, // the origin-form
        {"*", "other", "*", ""},
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        const HttpReq *const r = feed_target(ROWS[row].target);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_COMPLETE, r->parse_state, ROWS[row].target);
        TEST_ASSERT_EQUAL_STRING(ROWS[row].path, r->path);
        TEST_ASSERT_EQUAL_STRING(ROWS[row].query, r->query);
        TEST_ASSERT_EQUAL_UINT(3u, (unsigned)r->header_count);
        TEST_ASSERT_EQUAL_STRING(ROWS[row].host, HttpParser.get_header(protocore_http_parser_span(), r, "Host"));
        TEST_ASSERT_EQUAL_STRING("a", HttpParser.get_header(protocore_http_parser_span(), r, "Accept"));
        TEST_ASSERT_EQUAL_STRING("z", HttpParser.get_header(protocore_http_parser_span(), r, "X-Last"));
    }
}

// Sec 3.2: a target that has none of the forms is malformed. RFC 9110 sec 4.2.1 and 4.2.4: an authority has a host, and
// no user information.
void test_rfc9112_3_2_a_target_with_no_path_is_refused(void)
{
    static const char *const TARGETS[] = {
        "?x", "", "x", "ftp://h/x", "http:///x", "http://", "http://u@h/", "http://h\tx", "http:/h"};
    for (embed_word row = 0u; row < EMBED_SIZEOF(TARGETS) / EMBED_SIZEOF(TARGETS[0]); row++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_ERROR, feed_target(TARGETS[row])->parse_state, TARGETS[row]);
    }
}

void test_rfc9112_3_2_duplicate_host_is_rejected(void)
{
    HttpReq *r = feed("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(1u, (unsigned)r->host_count);

    r = feed("GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);

    // The count is name-case-insensitive. Thus a mixed-case second line is still a second Host.
    r = feed("GET / HTTP/1.1\r\nHost: a.example\r\nhOsT: b.example\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
}

// RFC 9112 sec 2.2: the line terminator for the start-line and fields is the sequence CRLF. The same section lets a
// recipient accept a bare LF (a MAY), and this parser declines that. A CR with no LF after it is malformed. A message
// with only LF terminators never completes.
void test_rfc9112_2_2_requires_crlf(void)
{
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET / HTTP/1.1\rX")->parse_state);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET / HTTP/1.1\r\nHost: a\r\n\rX")->parse_state);
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, feed("GET / HTTP/1.1\r\nHost: a\r\rX")->parse_state);

    // LF alone terminates nothing. Thus the message stays unfinished, and the parser does not accept it.
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, feed("GET / HTTP/1.1\nHost: a\n\n")->parse_state);
}

// RFC 9110 sec 15.5.15 (414 URI Too Long) and sec 15.5.14 (413 Content Too Large). The parser reports a request-target,
// or a declared content length, past the storage of this build as its own terminal state. It does not report it as a
// generic parse error. Thus the caller can answer with the right status code.
void test_capacity_limits_get_their_own_terminal_states(void)
{
    // MAX_PATH_LEN-1 path octets fit; one more is 414.
    char req[MAX_PATH_LEN + 64];
    embed_word i = 0;
    const char *head = "GET ";
    for (const char *p = head; *p; p++)
    {
        req[i++] = *p;
    }
    embed_word path_start = i;
    for (embed_word k = 0; k < MAX_PATH_LEN - 1; k++)
    {
        req[i++] = (k == 0) ? '/' : 'a';
    }
    const char *tail = " HTTP/1.1\r\n\r\n";
    for (const char *p = tail; *p; p++)
    {
        req[i++] = *p;
    }
    req[i] = '\0';
    HttpReq *r = feed(req);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(MAX_PATH_LEN - 1, r->path_idx);

    // Push one more octet into the path.
    for (embed_word k = i; k > path_start; k--)
    {
        req[k] = req[k - 1];
    }
    req[path_start] = '/';
    req[i + 1] = '\0';
    r = feed(req);
    TEST_ASSERT_EQUAL_INT(PARSE_URI_TOO_LONG, r->parse_state);

    // A Content-Length past BODY_BUF_SIZE is 413. The parser decides it at the blank line, before it reads a body
    // octet. BODY_BUF_SIZE is 256 here. Thus 257 is the first refused length.
    r = feed("POST / HTTP/1.1\r\nContent-Length: 257\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ENTITY_TOO_LARGE, r->parse_state);
    r = feed("POST / HTTP/1.1\r\nContent-Length: 256\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, r->parse_state);
}

// After a message reaches a terminal state, later octets belong to the next message, and must not move this one. If
// they do, a pipelined second request goes into the first.
void test_terminal_states_ignore_further_octets(void)
{
    HttpReq *r = feed("GET / HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    for (const char *p = "GET /second HTTP/1.1\r\n\r\n"; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("/", r->path);

    r = feed("GET / HTTP/1.1\r\nHost : a\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
    for (const char *p = "GET / HTTP/1.1\r\n\r\n"; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
}

// http_parser_reset returns a context to the start state, and clears every field that it collected. It keeps only the
// connection identity. A connection used again must not carry the method, path, headers, or body of the previous
// request into the next one.
void test_reset_clears_everything_but_the_slot(void)
{
    HttpReq *r = &http_pool[3];
    r->slot_id = 3;
    HttpParser.reset(protocore_http_parser_span(), r);
    for (const char *p = "POST /a?x=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);

    HttpParser.reset(protocore_http_parser_span(), r);
    TEST_ASSERT_EQUAL_INT(PARSE_METHOD, r->parse_state);
    TEST_ASSERT_EQUAL_UINT8(3u, r->slot_id);
    TEST_ASSERT_EQUAL_CHAR('\0', r->method[0]);
    TEST_ASSERT_EQUAL_CHAR('\0', r->path[0]);
    TEST_ASSERT_EQUAL_CHAR('\0', r->query[0]);
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)r->header_count);
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)r->query_count);
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)r->host_count);
    TEST_ASSERT_EQUAL_UINT(0u, r->content_length);
    TEST_ASSERT_EQUAL_UINT(0u, r->body_len);
    TEST_ASSERT_EQUAL_INT(HTTP_UNKNOWN, r->version);
}

// The same message fed one octet at a time, and in one run, is the same message. The parser keeps no state outside the
// context. Thus the parser cannot see a segment boundary, at each position.
void test_segmentation_does_not_change_the_parse(void)
{
    static const char REQ[] = "POST /api/v1?a=1 HTTP/1.1\r\n"
                              "Host: h.example\r\n"
                              "Content-Type: text/plain\r\n"
                              "Content-Length: 11\r\n"
                              "\r\n"
                              "hello world";
    HttpReq *whole = feed(REQ);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, whole->parse_state);

    // Same octets, but the test inspects the second context after every single feed call.
    HttpReq *bit = &http_pool[1];
    HttpParser.reset(protocore_http_parser_span(), bit);
    for (embed_word i = 0; REQ[i]; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), bit, (embed_u8)REQ[i]);
    }
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, bit->parse_state);
    TEST_ASSERT_EQUAL_STRING(whole->method, bit->method);
    TEST_ASSERT_EQUAL_STRING(whole->path, bit->path);
    TEST_ASSERT_EQUAL_STRING(whole->query, bit->query);
    TEST_ASSERT_EQUAL_UINT(whole->content_length, bit->content_length);
    TEST_ASSERT_EQUAL_UINT(whole->body_len, bit->body_len);
    TEST_ASSERT_EQUAL_STRING((const char *)whole->body, (const char *)bit->body);
    TEST_ASSERT_EQUAL_UINT((unsigned)whole->header_count, (unsigned)bit->header_count);
}

// Storage caps are capacity limits, and not protocol errors. The parser does not store headers past MAX_HEADERS. It
// still counts Host and Content-Length from every field line. The enforcement of sec 3.2 and sec 6.3 cannot depend on
// the count of free header entries.
void test_headers_past_the_cap_still_frame_the_message(void)
{
    HttpReq *r = feed("POST / HTTP/1.1\r\n"
                      "X-1: 1\r\nX-2: 2\r\nX-3: 3\r\nX-4: 4\r\n"
                      "X-5: 5\r\nX-6: 6\r\nX-7: 7\r\nX-8: 8\r\n"
                      "X-9: 9\r\n"
                      "Content-Length: 2\r\n"
                      "\r\nhi");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT((unsigned)MAX_HEADERS, (unsigned)r->header_count);
    TEST_ASSERT_EQUAL_UINT(2u, r->content_length);
    TEST_ASSERT_EQUAL_STRING("hi", (const char *)r->body);
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), r, "Content-Length");
    TEST_ASSERT_NULL(http_parser_text); // past the cap: counted, not stored

    // The same for Host: the parser catches the duplicate, also when it stored neither line.
    r = feed("GET / HTTP/1.1\r\n"
             "X-1: 1\r\nX-2: 2\r\nX-3: 3\r\nX-4: 4\r\n"
             "X-5: 5\r\nX-6: 6\r\nX-7: 7\r\nX-8: 8\r\n"
             "Host: a\r\nHost: b\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_ERROR, r->parse_state);
}

static const char *value_of(const HttpReq *r, const char *name)
{
    return HttpParser.get_header(protocore_http_parser_span(), r, name);
}

// A full table gives up a field that only describes the client software, the last one first. It keeps the order of the
// others, and it says what is not there.
void test_a_full_table_makes_room_for_the_fields_that_matter(void)
{
    const HttpReq *r = feed("GET / HTTP/1.1\r\nHost: h\r\nuser-agent: u\r\nX-1: 1\r\nSec-CH-UA: s\r\nX-2: 2\r\n"
                            "Accept: */*\r\nX-3: 3\r\nX-4: 4\r\nCookie: a=b\r\nSec-Fetch-Mode: m\r\n"
                            "If-None-Match: \"t\"\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT((unsigned)MAX_HEADERS, (unsigned)r->header_count);
    TEST_ASSERT_EQUAL_STRING("a=b", value_of(r, "Cookie"));
    TEST_ASSERT_EQUAL_STRING("\"t\"", value_of(r, "If-None-Match"));
    TEST_ASSERT_EQUAL_STRING("u", value_of(r, "User-Agent"));
    TEST_ASSERT_NULL(value_of(r, "Accept"));
    TEST_ASSERT_NULL(value_of(r, "Sec-CH-UA"));
    TEST_ASSERT_NULL(value_of(r, "Sec-Fetch-Mode"));
    TEST_ASSERT_EQUAL_STRING("X-2", r->headers[3].key);
    TEST_ASSERT_EQUAL_STRING("X-4", r->headers[5].key);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HEADERS_LOST_CLIENT, r->headers_lost);

    // The table has no such field any more. The next one is not there, and the request goes on.
    r = feed("GET / HTTP/1.1\r\nX-1: 1\r\nX-2: 2\r\nX-3: 3\r\nX-4: 4\r\nX-5: 5\r\nX-6: 6\r\nX-7: 7\r\nX-8: 8\r\n"
             "Cookie: a=b\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_NULL(value_of(r, "Cookie"));
    TEST_ASSERT_EQUAL_STRING("8", value_of(r, "X-8"));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HEADERS_LOST_OTHER, r->headers_lost);
    r = feed("GET / HTTP/1.1\r\nX-1: 1\r\n\r\n");
    TEST_ASSERT_EQUAL_UINT8(0u, r->headers_lost);
}

// A pair with no name is not a parameter. The parser drops it, and its value does not reach the pair after it.
void test_a_query_pair_with_no_name_leaves_no_value(void)
{
    HttpReq *r = feed("GET /?=secret&a=b HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(1u, (unsigned)r->query_count);
    TEST_ASSERT_EQUAL_STRING("b", HttpParser.get_query(protocore_http_parser_span(), r, "a"));

    r = feed("GET /?=secret&flag HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_STRING("", HttpParser.get_query(protocore_http_parser_span(), r, "flag"));

    // The first "=" splits the pair, and each later one is a part of the value
    r = feed("GET /?a=b=c HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_STRING("b=c", HttpParser.get_query(protocore_http_parser_span(), r, "a"));
}

// RFC 6265 sec 4.2.1: `cookie-string = cookie-pair *( ';' SP cookie-pair )`. Cookie names are case-sensitive. Sec 4.1.1
// puts the name in a token, with a literal match.
void test_rfc6265_cookie_extraction(void)
{
    char out[64];
    HttpReq *r = feed("GET / HTTP/1.1\r\nCookie: sid=abc123; theme=dark\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);

    embed_bool http_parser_ok = HttpParser.get_cookie(protocore_http_parser_span(), r, "sid", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok);
    TEST_ASSERT_EQUAL_STRING("abc123", out);
    embed_bool http_parser_ok2 =
        HttpParser.get_cookie(protocore_http_parser_span(), r, "theme", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok2);
    TEST_ASSERT_EQUAL_STRING("dark", out);

    // Absent, and case-mismatched, both report false and leave an empty string.
    embed_bool http_parser_ok3 = HttpParser.get_cookie(protocore_http_parser_span(), r, "nope", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok3);
    TEST_ASSERT_EQUAL_STRING("", out);
    embed_bool http_parser_ok4 = HttpParser.get_cookie(protocore_http_parser_span(), r, "SID", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok4);

    // sec 4.1.1: cookie-value may be a DQUOTE-wrapped span; the quotes are not part of the value.
    r = feed("GET / HTTP/1.1\r\nCookie: q=\"quoted value\"\r\n\r\n");
    embed_bool http_parser_ok5 = HttpParser.get_cookie(protocore_http_parser_span(), r, "q", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok5);
    TEST_ASSERT_EQUAL_STRING("quoted value", out);

    // A name that is a prefix of a stored one must not match it.
    r = feed("GET / HTTP/1.1\r\nCookie: session=one\r\n\r\n");
    embed_bool http_parser_ok6 = HttpParser.get_cookie(protocore_http_parser_span(), r, "sess", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok6);
    embed_bool http_parser_ok7 =
        HttpParser.get_cookie(protocore_http_parser_span(), r, "session", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok7);

    // No Cookie header at all.
    r = feed("GET / HTTP/1.1\r\n\r\n");
    embed_bool http_parser_ok8 = HttpParser.get_cookie(protocore_http_parser_span(), r, "sid", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok8);
}

// RFC 7239 sec 4 publishes the Forwarded examples verbatim. Sec 6 defines the node identifier as an IPv4address, a
// bracketed IPv6address, "unknown", or an obfnode that starts with "_". Only the first two name a client. Sec 6.1 says
// that the IPv6 form SHOULD comply with RFC 5952, and this returns that canonical text.
void test_rfc7239_forwarded_client(void)
{
    char ip[PROTOCORE_IP_STR_MAX];
    embed_bool https = EMBED_FALSE;

    // sec 4 example: "Forwarded: for=192.0.2.60;proto=http;by=203.0.113.43".
    HttpReq *r = feed("GET / HTTP/1.1\r\nForwarded: for=192.0.2.60;proto=http\r\n\r\n");
    embed_bool http_parser_ok =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_TRUE(http_parser_ok);
    TEST_ASSERT_EQUAL_STRING("192.0.2.60", ip);
    TEST_ASSERT_FALSE(https);

    // sec 4 example: "Forwarded: for=192.0.2.43, for=198.51.100.17" - the first element is the
    // original client.
    r = feed("GET / HTTP/1.1\r\nForwarded: for=192.0.2.43, for=198.51.100.17\r\n\r\n");
    embed_bool http_parser_ok2 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_TRUE(http_parser_ok2);
    TEST_ASSERT_EQUAL_STRING("192.0.2.43", ip);

    // sec 6 example: "[2001:db8:cafe::17]:47011", quoted because ":" is not a token character.
    r = feed("GET / HTTP/1.1\r\nForwarded: For=\"[2001:db8:cafe::17]:4711\"\r\n\r\n");
    embed_bool http_parser_ok3 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_TRUE(http_parser_ok3);
    TEST_ASSERT_EQUAL_STRING("2001:db8:cafe::17", ip);

    // proto=https is what sets the flag.
    r = feed("GET / HTTP/1.1\r\nForwarded: for=192.0.2.60;proto=https\r\n\r\n");
    https = EMBED_FALSE;
    embed_bool http_parser_ok4 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_TRUE(http_parser_ok4);
    TEST_ASSERT_TRUE(https);

    // sec 6.2 "unknown" and sec 6.3 obfuscated "_gazonk" name no address. Thus the parser returns neither.
    r = feed("GET / HTTP/1.1\r\nForwarded: for=unknown\r\n\r\n");
    embed_bool http_parser_ok5 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_FALSE(http_parser_ok5);
    r = feed("GET / HTTP/1.1\r\nForwarded: for=\"_gazonk\"\r\n\r\n");
    embed_bool http_parser_ok6 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_FALSE(http_parser_ok6);

    // The de-facto X-Forwarded-For / -Proto pair, leftmost first.
    r = feed("GET / HTTP/1.1\r\nX-Forwarded-For: 203.0.113.7, 198.51.100.2\r\n"
             "X-Forwarded-Proto: https\r\n\r\n");
    https = EMBED_FALSE;
    embed_bool http_parser_ok7 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_TRUE(http_parser_ok7);
    TEST_ASSERT_EQUAL_STRING("203.0.113.7", ip);
    TEST_ASSERT_TRUE(https);

    // An IPv4 with the sec 6 optional ":" node-port keeps only the address.
    r = feed("GET / HTTP/1.1\r\nX-Forwarded-For: 203.0.113.7:47011\r\n\r\n");
    embed_bool http_parser_ok8 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_TRUE(http_parser_ok8);
    TEST_ASSERT_EQUAL_STRING("203.0.113.7", ip);

    // Nothing forwarded, and a malformed literal, both report false with an empty result.
    r = feed("GET / HTTP/1.1\r\n\r\n");
    embed_bool http_parser_ok9 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_FALSE(http_parser_ok9);
    TEST_ASSERT_EQUAL_STRING("", ip);
    r = feed("GET / HTTP/1.1\r\nX-Forwarded-For: 999.1.1.1\r\n\r\n");
    embed_bool http_parser_ok10 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
    TEST_ASSERT_FALSE(http_parser_ok10);
}

// An application/x-www-form-urlencoded body is the same "&"-separated key=value list as the query string. Thus the
// parser reads a field from the body in the same way as from the query.
void test_urlencoded_form_fields(void)
{
    char out[64];
    HttpReq *r = feed("POST /f HTTP/1.1\r\n"
                      "Content-Type: application/x-www-form-urlencoded\r\n"
                      "Content-Length: 19\r\n"
                      "\r\n"
                      "user=bob&pass=s3cr3");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    embed_bool http_parser_ok = HttpParser.get_form(protocore_http_parser_span(), r, "user", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok);
    TEST_ASSERT_EQUAL_STRING("bob", out);
    embed_bool http_parser_ok2 = HttpParser.get_form(protocore_http_parser_span(), r, "pass", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok2);
    TEST_ASSERT_EQUAL_STRING("s3cr3", out);
    embed_bool http_parser_ok3 =
        HttpParser.get_form(protocore_http_parser_span(), r, "missing", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok3);
    TEST_ASSERT_EQUAL_STRING("", out);

    // A field with no value is present with an empty one; a prefix of a field name is not a match.
    r = feed("POST /f HTTP/1.1\r\n"
             "Content-Type: application/x-www-form-urlencoded\r\n"
             "Content-Length: 12\r\n"
             "\r\n"
             "flag&user=bo");
    embed_bool http_parser_ok4 = HttpParser.get_form(protocore_http_parser_span(), r, "flag", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(http_parser_ok4);
    TEST_ASSERT_EQUAL_STRING("", out);
    embed_bool http_parser_ok5 = HttpParser.get_form(protocore_http_parser_span(), r, "use", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok5);

    // Any other media type is not a form, whatever the body looks like.
    r = feed("POST /f HTTP/1.1\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: 8\r\n"
             "\r\n"
             "user=bob");
    embed_bool http_parser_ok6 = HttpParser.get_form(protocore_http_parser_span(), r, "user", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok6);
}

// The lookup helpers refuse a null destination or a zero capacity and not writing through it.
void test_lookup_helpers_refuse_a_null_destination(void)
{
    char out[8];
    HttpReq *r = feed("GET / HTTP/1.1\r\nCookie: sid=a\r\n\r\n");

    embed_bool http_parser_ok =
        HttpParser.get_cookie(protocore_http_parser_span(), r, "sid", EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok);
    embed_bool http_parser_ok2 = HttpParser.get_cookie(protocore_http_parser_span(), r, "sid", out, 0);
    TEST_ASSERT_FALSE(http_parser_ok2);
    embed_bool http_parser_ok3 =
        HttpParser.get_cookie(protocore_http_parser_span(), r, EMBED_NULL, out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok3);
    embed_bool http_parser_ok4 =
        HttpParser.get_form(protocore_http_parser_span(), r, "x", EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(http_parser_ok4);
    embed_bool http_parser_ok5 = HttpParser.get_form(protocore_http_parser_span(), r, "x", out, 0);
    TEST_ASSERT_FALSE(http_parser_ok5);
    embed_bool http_parser_ok6 =
        HttpParser.forwarded_client(protocore_http_parser_span(), r, EMBED_NULL, EMBED_SIZEOF(out), EMBED_NULL);
    TEST_ASSERT_FALSE(http_parser_ok6);
    embed_bool http_parser_ok7 = HttpParser.forwarded_client(protocore_http_parser_span(), r, out, 0, EMBED_NULL);
    TEST_ASSERT_FALSE(http_parser_ok7);
    const char *http_parser_text = HttpParser.get_param(protocore_http_parser_span(), r, EMBED_NULL);
    TEST_ASSERT_NULL(http_parser_text);
    const char *http_parser_text2 = HttpParser.get_param(protocore_http_parser_span(), r, "id");
    TEST_ASSERT_NULL(http_parser_text2); // nothing captured a path parameter
}

// Feeds the first request text, then @p count octets of @p fill, then the last text.
static HttpReq *feed_run(const char *head, char fill, embed_word count, const char *tail)
{
    HttpReq *r = feed(head);
    for (embed_word i = 0u; i < count; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)fill);
    }
    for (const char *p = tail; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
    }
    return r;
}

// Each text past its bound loses its end, and the request continues. The storage of each one ends in a NUL.
void test_a_text_past_its_bound_is_cut(void)
{
    HttpReq *r = feed_run("GET /?", 'k', QUERY_KEY_LEN + 4u, "=v HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(QUERY_KEY_LEN - 1u,
                           (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->query_params[0].key,
                                                .cap = EMBED_SIZEOF(r->query_params[0].key)));
    TEST_ASSERT_EQUAL_STRING("v", r->query_params[0].val);

    r = feed_run("GET /?k=", 'v', QUERY_VAL_LEN + 4u, " HTTP/1.1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(QUERY_VAL_LEN - 1u,
                           (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->query_params[0].val,
                                                .cap = EMBED_SIZEOF(r->query_params[0].val)));

    r = feed_run("GET / HTTP/1.1\r\n", 'K', MAX_KEY_LEN + 4u, ": v\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(MAX_KEY_LEN - 1u, (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->headers[0].key,
                                                                  .cap = EMBED_SIZEOF(r->headers[0].key)));
    TEST_ASSERT_EQUAL_STRING("v", r->headers[0].val);
}

// RFC 9112 sec 2.2: "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset
// of US-ASCII".
//
// An octet that the grammar does not permit ends the parse, in each part of the message that has a grammar.
void test_an_octet_outside_the_grammar_is_refused(void)
{
    static const char *const BAD[] = {"GET /a\x01", "GET /?a\x01", "GET / HTTP/1.1\r\nKey\r",
                                      "GET / HTTP/1.1\r\nKey: a\x01"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_ERROR, feed(BAD[i])->parse_state, BAD[i]);
    }
}

// The body never passes its buffer, whatever length the request holds. The parser refuses a long length at the end of
// the headers, and this case sets the length after that.
void test_a_body_past_its_buffer_is_cut(void)
{
    HttpReq *r = feed("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, r->parse_state);
    r->content_length = BODY_BUF_SIZE + 2u;
    for (embed_word i = 0u; i < BODY_BUF_SIZE + 2u; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)'b');
    }
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT((unsigned)BODY_BUF_SIZE, (unsigned)r->body_len);
}

// The parser captures the whole Authorization value, with no OWS at its end, and cuts it at the capture buffer.
void test_the_authorization_value_is_captured(void)
{
    HttpReq *r = feed("GET / HTTP/1.1\r\nAuthorization: Bearer a.b \t\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("Bearer a.b", r->authorization);
    r = feed("GET / HTTP/1.1\r\nAuthorization:\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_STRING("", r->authorization);
    r = feed_run("GET / HTTP/1.1\r\nAuthorization: ", 't', PROTOCORE_AUTH_HDR_CAP + 4u, "\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, r->parse_state);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_AUTH_HDR_CAP - 1u,
                           (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->authorization,
                                                .cap = EMBED_SIZEOF(r->authorization)));
}

// Each row is the value of a Cookie header, and what the cookie "ab" then gives. EMBED_NULL is a cookie that is not
// there.
void test_each_form_of_a_cookie_pair(void)
{
    static const char *const ROW[][2] = {{"x;\tab=1", "1"},   {" ; ab=1", "1"},    {"ab", EMBED_NULL},
                                         {"cd=2; ab=1", "1"}, {"ab= \t; c=2", ""}, {"ab=1 \t; c=2", "1"},
                                         {"ab=", ""},         {"ab=\"", "\""},     {"ab=\"12", "\"12"},
                                         {"ab=12\"", "12\""}, {"ab=\"\"", ""},     {"ab=1234567890", "1234567"}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(ROW) / EMBED_SIZEOF(ROW[0]); i++)
    {
        char out[8];
        (void)feed("GET / HTTP/1.1\r\nCookie: ");
        HttpReq *r = &http_pool[0];
        for (const char *p = ROW[i][0]; *p; p++)
        {
            HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)*p);
        }
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)'\r');
        const embed_bool found = HttpParser.get_cookie(protocore_http_parser_span(), r, "ab", out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_INT_MESSAGE(ROW[i][1] != EMBED_NULL, found, ROW[i][0]);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(ROW[i][1] != EMBED_NULL ? ROW[i][1] : "", out, ROW[i][0]);
    }
}

// One header line, the address that it gives, and the https flag. EMBED_NULL is no address.
typedef struct
{
    const char *line;
    const char *address;
    embed_bool https;
} ForwardedRow;

void test_each_form_of_a_forwarded_address(void)
{
    static const ForwardedRow ROW[] = {
        // RFC 7239 sec 4: a value is a token or a `quoted-string`, and a quoted-pair does not end it
        {"Forwarded: for=\"192.0.2.1\";proto=\"https\"", "192.0.2.1", EMBED_TRUE},
        {"Forwarded: by=\"a;b\";for=192.0.2.1", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: by=\"a\\\";b\";for=192.0.2.1", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: by=\"\";for=192.0.2.1", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: by=\"a;for=192.0.2.1", EMBED_NULL, EMBED_FALSE},
        {"Forwarded: by=\"a,\\\"", EMBED_NULL, EMBED_FALSE},
        {"Forwarded: ;;x;foo=1;for=192.0.2.1", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: proto=https", EMBED_NULL, EMBED_TRUE},
        {"Forwarded: for=192.0.2.1;proto=h", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: for=192.0.2.1;proto=httpx", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: proto=\"https;for=192.0.2.1", EMBED_NULL, EMBED_FALSE},
        {"Forwarded: for=", EMBED_NULL, EMBED_FALSE},
        {"Forwarded: for= \t", EMBED_NULL, EMBED_FALSE},
        // The de-facto X-Forwarded-For has no quotes in its own form, and the parser takes them also
        {"X-Forwarded-For: 192.0.2.1 \t, 192.0.2.2", "192.0.2.1", EMBED_FALSE},
        {"X-Forwarded-For: \"192.0.2.1", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: \"\"", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: \" \t192.0.2.1\"", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: 2001:db8::1", "2001:db8::1", EMBED_FALSE},
        {"X-Forwarded-For: [2001:db8::1", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: [2001:db8::1]:80", "2001:db8::1", EMBED_FALSE},
        {"X-Forwarded-For: :80", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: ,192.0.2.1", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: 12345678901234567890123456789012345678901234567", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-For: [2345678901234567890123456789012345678901234567", EMBED_NULL, EMBED_FALSE},
        {"X-Forwarded-Proto: http", EMBED_NULL, EMBED_FALSE},
        {"Forwarded: for= 192.0.2.1", "192.0.2.1", EMBED_FALSE},
        {"Forwarded: for=\t192.0.2.1", "192.0.2.1", EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(ROW) / EMBED_SIZEOF(ROW[0]); i++)
    {
        char ip[PROTOCORE_IP_STR_MAX];
        embed_bool https = EMBED_FALSE;
        HttpReq *r = feed_run("GET / HTTP/1.1\r\n", ' ', 0u, ROW[i].line);
        HttpParser.feed(protocore_http_parser_span(), r, (embed_u8)'\r');
        TEST_ASSERT_EQUAL_INT_MESSAGE(PARSE_EXPECT_LF, r->parse_state, ROW[i].line);
        embed_bool found = HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), &https);
        TEST_ASSERT_EQUAL_INT_MESSAGE(ROW[i].address != EMBED_NULL, found, ROW[i].line);
        TEST_ASSERT_EQUAL_INT_MESSAGE(ROW[i].https, https, ROW[i].line);
        if (ROW[i].address != EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_STRING_MESSAGE(ROW[i].address, ip, ROW[i].line);
        }

        // A caller that does not ask for the scheme gets the same address, and a short buffer gets none
        found = HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, EMBED_SIZEOF(ip), EMBED_NULL);
        TEST_ASSERT_EQUAL_INT_MESSAGE(ROW[i].address != EMBED_NULL, found, ROW[i].line);
        TEST_ASSERT_FALSE(HttpParser.forwarded_client(protocore_http_parser_span(), r, ip, 4u, EMBED_NULL));
    }
}

void test_lookup_helpers_refuse_a_null_request(void)
{
    char out[8];
    embed_u8 *const work = protocore_http_parser_span();
    TEST_ASSERT_FALSE(HttpParser.get_cookie(work, EMBED_NULL, "a", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(HttpParser.get_form(work, EMBED_NULL, "a", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(HttpParser.forwarded_client(work, EMBED_NULL, out, EMBED_SIZEOF(out), EMBED_NULL));
    TEST_ASSERT_NULL(HttpParser.get_param(work, EMBED_NULL, "a"));
    HttpReq *r = feed("GET / HTTP/1.1\r\nCookie: a=1\r\n\r\n");
    TEST_ASSERT_FALSE(HttpParser.get_cookie(work, r, "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(HttpParser.get_form(work, r, EMBED_NULL, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(HttpParser.get_form(work, r, "a", out, EMBED_SIZEOF(out))); // no Content-Type
}
