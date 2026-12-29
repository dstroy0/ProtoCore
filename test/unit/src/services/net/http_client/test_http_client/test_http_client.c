// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HTTP user agent (services/net/http_client/http_client.h).
//
// Three published sections govern the pure half of this module. RFC 9112 sec 3.2.1 fixes the
// request target: "a client MUST send only the absolute path and query components of the target URI
// as the request-target", and "If the target URI's path component is empty, the client MUST send
// '/'". RFC 9110 sec 4.2.1 / 4.2.2 fix the scheme defaults (http on TCP port 80, https on 443) and
// sec 7.2 the Host field.
//
// RFC 9112 sec 6.3 fixes message-body framing in precedence order. Item 3
// is "the Transfer-Encoding overrides the Content-Length". Item 4 is chunked when it is the final
// coding, and item 6 is a valid Content-Length. Item 8 is the octets that arrive before the server
// closes the connection.
//
// test_body_framing_follows_the_rfc9112_precedence drives all four of those items over the same
// field section. A wrong precedence gives the request smuggling and response splitting that sec 6.3
// item 3 names. Thus a break of this rule is a security bug.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/net/http_client/http_client.h"

#include <unity.h>

static char g_host[80];
static char g_path[160];
static char g_req[768];
static embed_u8 g_msg[512];

// The borrow the entries take. The module keeps its state behind PROTOCORE_HAS_NET_STACK. Without that state it has
// no span. A short pool also gives EMBED_NULL, and every entry refuses it.
static embed_u8 *http_client_work(void)
{
#if PROTOCORE_HAS_NET_STACK
    return protocore_http_client_span();
#else
    return EMBED_NULL;
#endif
}

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_host), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_host)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_path), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_path)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_req), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_req)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_msg)));
    HttpClientV.target.host = g_host;
    HttpClientV.target.host_cap = EMBED_SIZEOF(g_host);
    HttpClientV.target.path = g_path;
    HttpClientV.target.path_cap = EMBED_SIZEOF(g_path);
}

void tearDown(void)
{
}

static embed_bool split(const char *url)
{
    HttpClientV.target.url = url;
    HttpClient.parse_target_uri(http_client_work());
    return HttpClientV.ok;
}

// Frame a response into the message buffer and parse it. The buffer is mutable because chunked
// decoding rewrites it in place.
static void parse(const char *text)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(n <= EMBED_SIZEOF(g_msg));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_msg), .src = (text), .bytes = (n));
    HttpClientV.message.buf = g_msg;
    HttpClientV.message.len = n;
    HttpClient.parse_response(http_client_work());
}

static void assert_body(const char *want)
{
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX),
                             HttpClientV.body_len);
    TEST_ASSERT_EQUAL_MEMORY(want, g_msg + HttpClientV.body_off, HttpClientV.body_len);
}

// RFC 9112 sec 3.2.1 origin-form plus the RFC 9110 sec 4.2.1 / 4.2.2 scheme defaults.
void test_target_uri_split(void)
{
    TEST_ASSERT_TRUE(split("http://example.com/path"));
    TEST_ASSERT_EQUAL_STRING("example.com", g_host);
    TEST_ASSERT_EQUAL_STRING("/path", g_path);
    TEST_ASSERT_EQUAL_UINT16(80u, HttpClientV.target.port);
    TEST_ASSERT_FALSE(HttpClientV.target.https);

    TEST_ASSERT_TRUE(split("https://example.com/path"));
    TEST_ASSERT_EQUAL_UINT16(443u, HttpClientV.target.port);
    TEST_ASSERT_TRUE(HttpClientV.target.https);

    // an explicit port overrides the scheme default
    TEST_ASSERT_TRUE(split("http://example.com:8080/x"));
    TEST_ASSERT_EQUAL_STRING("example.com", g_host);
    TEST_ASSERT_EQUAL_STRING("/x", g_path);
    TEST_ASSERT_EQUAL_UINT16(8080u, HttpClientV.target.port);

    // the query travels with the path, and only those two components do
    TEST_ASSERT_TRUE(split("http://example.com/search?q=a%20b&n=2"));
    TEST_ASSERT_EQUAL_STRING("/search?q=a%20b&n=2", g_path);

    // an empty path component sends "/"
    TEST_ASSERT_TRUE(split("https://example.com"));
    TEST_ASSERT_EQUAL_STRING("example.com", g_host);
    TEST_ASSERT_EQUAL_STRING("/", g_path);

    // the boundary values of the port field
    TEST_ASSERT_TRUE(split("http://h:1/"));
    TEST_ASSERT_EQUAL_UINT16(1u, HttpClientV.target.port);
    TEST_ASSERT_TRUE(split("http://h:65535/"));
    TEST_ASSERT_EQUAL_UINT16(65535u, HttpClientV.target.port);
}

// The split refuses a URI that the user agent cannot dial, and does not parse half of it.
void test_target_uri_refusals(void)
{
    static const char *const BAD[] = {
        "",                  // nothing
        "example.com/x",     // no scheme
        "ftp://example.com", // a scheme this agent does not speak
        "http://",           // no uri-host
        "http://:80/x",      // an empty uri-host
        "http://h:/x",       // a colon with no port
        "http://h:abc/x",    // a non-numeric port
        "http://h:65536/x",  // one past the 16-bit port field
        "http://h:99999/x",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(split(BAD[i]), BAD[i]);
    }

    // the split refuses a host or path longer than the caller's buffer, and does not cut it
    HttpClientV.target.host_cap = 5;
    TEST_ASSERT_FALSE(split("http://example.com/x"));
    HttpClientV.target.host_cap = EMBED_SIZEOF(g_host);
    HttpClientV.target.path_cap = 3;
    TEST_ASSERT_FALSE(split("http://example.com/longer"));
    HttpClientV.target.path_cap = 1; // no room even for "/"
    TEST_ASSERT_FALSE(split("http://example.com"));
    HttpClientV.target.path_cap = EMBED_SIZEOF(g_path);

    // and a call with nowhere to write the parts
    HttpClientV.target.host = EMBED_NULL;
    TEST_ASSERT_FALSE(split("http://example.com/x"));
    HttpClientV.target.host = g_host;
    HttpClientV.target.path = EMBED_NULL;
    TEST_ASSERT_FALSE(split("http://example.com/x"));
    HttpClientV.target.path = g_path;
    TEST_ASSERT_FALSE(split(EMBED_NULL));
}

// RFC 9112 sec 3: "method SP request-target SP HTTP-version", then the field lines, then the
// empty line that ends the field section (sec 2.1).
void test_get_request_message(void)
{
    TEST_ASSERT_TRUE(split("http://example.com/path?q=1"));
    HttpClientV.request.method = "GET";
    HttpClientV.request.body = EMBED_NULL;
    HttpClientV.request.body_len = 0;
    HttpClientV.request.out = g_req;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClient.build_request(http_client_work());

    static const char WANT[] = "GET /path?q=1 HTTP/1.1\r\n"
                               "Host: example.com\r\n"
                               "User-Agent: PC\r\n"
                               "Connection: close\r\n"
                               "\r\n";
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT) - 1, HttpClientV.n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_req, HttpClientV.n);
    // a request with no content declares no Content-Length
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
                                           .other = ("Content-Length"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 9110 sec 7.2 with sec 4.2.1 / 4.2.2: the authority's port is in Host only when it is not the
// scheme's default.
void test_host_field_carries_only_a_non_default_port(void)
{
    HttpClientV.request.method = "GET";
    HttpClientV.request.body = EMBED_NULL;
    HttpClientV.request.body_len = 0;
    HttpClientV.request.out = g_req;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);

    TEST_ASSERT_TRUE(split("http://example.com:80/x"));
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
                                           .other = ("Host: example.com\r\n"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_TRUE(split("https://example.com:443/x"));
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
                                           .other = ("Host: example.com\r\n"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_TRUE(split("http://example.com:8080/x"));
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
                                           .other = ("Host: example.com:8080\r\n"), .other_cap = MMGR_CARCER_MAX)));

    // 443 is not the default for http. Thus the Host field carries it
    TEST_ASSERT_TRUE(split("http://example.com:443/x"));
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
                                           .other = ("Host: example.com:443\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 9110 sec 8.3 Content-Type and sec 8.6 Content-Length accompany the enclosed content, and the
// content follows the empty line.
void test_post_request_message(void)
{
    static const embed_u8 BODY[] = "hello";
    TEST_ASSERT_TRUE(split("http://example.com/submit"));
    HttpClientV.request.method = "POST";
    HttpClientV.request.content_type = "text/plain";
    HttpClientV.request.body = BODY;
    HttpClientV.request.body_len = 5;
    HttpClientV.request.out = g_req;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClient.build_request(http_client_work());

    static const char WANT[] = "POST /submit HTTP/1.1\r\n"
                               "Host: example.com\r\n"
                               "User-Agent: PC\r\n"
                               "Content-Type: text/plain\r\n"
                               "Content-Length: 5\r\n"
                               "Connection: close\r\n"
                               "\r\n"
                               "hello";
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT) - 1, HttpClientV.n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_req, HttpClientV.n);
}

// With content but no stated media type, RFC 9110 sec 8.3's fallback: application/octet-stream.
void test_post_defaults_the_content_type(void)
{
    static const embed_u8 BODY[] = {0x01, 0x02, 0x03};
    TEST_ASSERT_TRUE(split("http://example.com/raw"));
    HttpClientV.request.method = "POST";
    HttpClientV.request.content_type = EMBED_NULL;
    HttpClientV.request.body = BODY;
    HttpClientV.request.body_len = EMBED_SIZEOF(BODY);
    HttpClientV.request.out = g_req;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClient.build_request(http_client_work());

    TEST_ASSERT_TRUE(HttpClientV.n > 0);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
        .other = ("Content-Type: application/octet-stream\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_req), .cap = MMGR_CARCER_MAX,
                                           .other = ("Content-Length: 3\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_MEMORY(BODY, g_req + HttpClientV.n - EMBED_SIZEOF(BODY), EMBED_SIZEOF(BODY));
}

// A buffer that cannot hold the whole message reports 0: half a request-line is a different request.
void test_build_refuses_a_short_buffer(void)
{
    static const embed_u8 BODY[] = "hello";
    TEST_ASSERT_TRUE(split("http://example.com/path"));
    HttpClientV.request.method = "GET";
    HttpClientV.request.body = EMBED_NULL;
    HttpClientV.request.body_len = 0;
    HttpClientV.request.out = g_req;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClient.build_request(http_client_work());
    embed_word full = HttpClientV.n;
    TEST_ASSERT_TRUE(full > 0);

    HttpClientV.request.cap = full; // one octet short of the message plus its NUL
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);

    // the field section fits but the content does not: one octet short of header plus body
    HttpClientV.request.method = "POST";
    HttpClientV.request.content_type = "text/plain";
    HttpClientV.request.body = BODY;
    HttpClientV.request.body_len = 5;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClient.build_request(http_client_work());
    embed_word post_full = HttpClientV.n;
    TEST_ASSERT_TRUE(post_full > 5);

    HttpClientV.request.cap = post_full - 1;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);

    HttpClientV.request.out = EMBED_NULL;
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);
    HttpClientV.request.out = g_req;
    HttpClientV.request.method = EMBED_NULL;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);
}

// RFC 9112 sec 4: "HTTP-version SP status-code SP [ reason-phrase ]", status-code = 3DIGIT.
void test_status_line(void)
{
    parse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);

    parse("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(404, HttpClientV.status);

    // RFC 9110 sec 15: the range is 100..599, at both ends
    parse("HTTP/1.1 099 Below\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse("HTTP/1.1 101 Switching Protocols\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(101, HttpClientV.status);
    parse("HTTP/1.1 599 Whatever\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(599, HttpClientV.status);

    // HTTP/1.0 is still an HTTP-version this parser reads
    parse("HTTP/1.0 204 No Content\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(204, HttpClientV.status);

    // the grammar allows an empty reason-phrase
    parse("HTTP/1.1 301 \r\nLocation: /x\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(301, HttpClientV.status);
}

// A message that is not a status-line, or whose field section never ends, is a parse error, not a
// status of its own.
void test_interim_responses_come_before_the_final_one(void)
{
    // RFC 9110 sec 15.2: a client MUST parse one or more 1xx responses before the final one.
    parse("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    TEST_ASSERT_EQUAL_size_t(2, HttpClientV.body_len);
    TEST_ASSERT_EQUAL_MEMORY("ok", g_msg + HttpClientV.body_off, 2);

    // The fields of an interim response say nothing about the final one.
    parse("HTTP/1.1 103 Early Hints\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
          "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\ngone");
    TEST_ASSERT_EQUAL_INT32(404, HttpClientV.status);
    TEST_ASSERT_EQUAL_size_t(4, HttpClientV.body_len);

    // An interim response with no final one, with a part of it, and with other octets after it
    parse("HTTP/1.1 100 Continue\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Le");
    TEST_ASSERT_EQUAL_INT32(HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse("HTTP/1.1 100 Continue\r\n\r\nno status line here");
    TEST_ASSERT_EQUAL_INT32(HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
}

// RFC 9112 sec 6.3 item 1: these end at the empty line, whatever their fields say.
void test_a_101_a_204_and_a_304_have_no_body(void)
{
    static const char *const RESPONSES[] = {
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\n\r\n\x01\x02",
        "HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\nxx",
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 2\r\n\r\nxx",
    };
    static const embed_i32 STATUSES[] = {101, 204, 304};
    for (embed_word row = 0u; row < EMBED_SIZEOF(STATUSES) / EMBED_SIZEOF(STATUSES[0]); row++)
    {
        parse(RESPONSES[row]);
        TEST_ASSERT_EQUAL_INT32(STATUSES[row], HttpClientV.status);
        TEST_ASSERT_EQUAL_size_t(0, HttpClientV.body_len);
    }
}

void test_malformed_responses_are_refused(void)
{
    static const char *const BAD[] = {
        "",                            // nothing
        "HTTP/1.1",                    // shorter than a status-line can be
        "NOTHTTP/1.1 200 OK\r\n\r\n",  // not an HTTP-version
        "HTTP/1.1 20 OK\r\n\r\n",      // status-code is 3DIGIT
        "HTTP/1.1 2xx OK\r\n\r\n",     // not digits
        "HTTP/1.1 099 X\r\n\r\n",      // below 100
        "HTTP/1.1 600 X\r\n\r\n",      // above 599
        "HTTP/1.1 200 OK\r\nX: 1\r\n", // the field section never ends
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        parse(BAD[i]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status, BAD[i]);
        TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
    }

    HttpClientV.message.buf = EMBED_NULL;
    HttpClientV.message.len = 64;
    HttpClient.parse_response(http_client_work());
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
}

// RFC 9112 sec 6.3, all four items that can decide a response body's length, over one parser.
void test_body_framing_follows_the_rfc9112_precedence(void)
{
    // item 6: a valid Content-Length without Transfer-Encoding
    parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("hello");

    // item 4: chunked as the final coding. "4" and "5" are hex chunk-sizes (sec 7.1). Thus the
    // decoded content is 4 + 5 = 9 octets and the last-chunk ends it.
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("Wikipedia");

    // item 3: with both fields present the Transfer-Encoding wins. Thus the bogus Content-Length is
    // never used to frame the body
    parse("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nTransfer-Encoding: chunked\r\n\r\n"
          "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
    assert_body("Wikipedia");

    // item 8: neither field. Thus the body is what arrived before the close
    parse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nclose delimited");
    assert_body("close delimited");
}

// sec 6.3 item 4 again: chunked that is NOT the final coding does not frame the body. Thus the
// message falls through to the close-delimited rule, and the parse does not decode chunks.
void test_chunked_must_be_the_final_coding(void)
{
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\nrawbytes");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("rawbytes");

    // and a coding list that ends in chunked is the final coding
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    assert_body("abc");

    // whitespace after the coding name does not hide it
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked  \r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    assert_body("abc");

    // a coding merely ending in those letters is not "chunked"
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: unchunked\r\n\r\nrawbytes");
    assert_body("rawbytes");
}

// A response cut short of its declared Content-Length reports only the octets that arrived. A read
// past them gives the caller memory that no peer sent.
//
// RFC 9112 sec 8: "A client that receives an incomplete response message, which can occur when a connection is closed
// prematurely or when decoding a supposedly chunked transfer coding fails, MUST record the message as incomplete."
//
// RFC 9112 sec 6.3: "If the sender closes the connection or the recipient times out before the indicated number of
// octets are received, the recipient MUST consider the message to be incomplete and close the connection."
void test_a_short_body_is_clamped_to_what_arrived(void)
{
    parse("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    TEST_ASSERT_TRUE(HttpClientV.incomplete);
    assert_body("hello");
    parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    TEST_ASSERT_FALSE(HttpClientV.incomplete);

    // The close ends a body with no length. With the connection open, the body can go on.
    parse("HTTP/1.1 200 OK\r\n\r\nhello");
    TEST_ASSERT_FALSE(HttpClientV.incomplete);
    HttpClientV.message.open = EMBED_TRUE;
    parse("HTTP/1.1 200 OK\r\n\r\nhello");
    TEST_ASSERT_TRUE(HttpClientV.incomplete);
    assert_body("hello");
    HttpClientV.message.open = EMBED_FALSE;

    // a Content-Length of zero frames an empty body even with octets in the buffer
    parse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
}

// RFC 9112 sec 7.1: a chunk-size is 1*HEXDIG, and a chunk-ext or BWS can follow it. CRLF follows each chunk-data. A
// line that breaks these rules makes the framing fail (sec 6.3 item 4), and the parse discards the response.
void test_chunked_framing_follows_rfc9112_sec_7_1(void)
{
#define CHUNKED_HEAD "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    static const char *const BAD[] = {
        CHUNKED_HEAD "zz\r\nabc\r\n0\r\n\r\n",                // The chunk-size is not hex.
        CHUNKED_HEAD "\r\nabc\r\n0\r\n\r\n",                  // The chunk-size has no digit.
        CHUNKED_HEAD "3x\r\nabc\r\n0\r\n\r\n",                // A byte that no rule allows follows it.
        CHUNKED_HEAD "3\r\nabcX\r\n0\r\n\r\n",                // No CRLF follows the chunk-data.
        CHUNKED_HEAD "ffffffffffffffff3\r\nabc\r\n0\r\n\r\n", // A chunk-size that wraps an embed_word.
    };
#undef CHUNKED_HEAD
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        parse(BAD[i]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status, BAD[i]);
        TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
    }

    // a chunk-ext and BWS after the chunk-size (sec 7.1.1)
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;name=v\r\nabc\r\n2 \r\nde\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("abcde");
}

// A chunked message that ends early keeps the octets that arrived, as a short Content-Length body does.
void test_a_short_chunked_body_keeps_what_arrived(void)
{
#define CHUNKED_HEAD "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    static const char *const CUT[][2] = {
        {CHUNKED_HEAD "5\r\nab", "ab"},          {CHUNKED_HEAD "3\r\nabc\r", "abc"},
        {CHUNKED_HEAD "3\r\nabc\r\n", "abc"},    {CHUNKED_HEAD "3\r\nabc\r\n4", "abc"},
        {CHUNKED_HEAD "3\r\nabc\r\n4;x", "abc"}, {CHUNKED_HEAD "3\r\nabc\r\n0", "abc"},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CUT) / EMBED_SIZEOF(CUT[0]); i++)
    {
        parse(CUT[i][0]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE(200, HttpClientV.status, CUT[i][0]);
        TEST_ASSERT_TRUE_MESSAGE(HttpClientV.incomplete, CUT[i][0]);
        assert_body(CUT[i][1]);

        // RFC 9112 sec 9.8: a TLS connection that ends with no close_notify can hide the end of the body.
        HttpClientV.message.cut = EMBED_TRUE;
        parse(CUT[i][0]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status, CUT[i][0]);
        TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
        HttpClientV.message.cut = EMBED_FALSE;
    }
    parse(CHUNKED_HEAD "3\r\nabc\r\n0\r\n\r\n");
    TEST_ASSERT_FALSE(HttpClientV.incomplete);
#undef CHUNKED_HEAD
}

// RFC 9110 sec 8.6: Content-Length = 1*DIGIT. A value that is not 1*DIGIT makes the framing fail (RFC 9112 sec 6.3
// item 5). A long run of digits does not wrap to a short length.
void test_content_length_must_be_digits(void)
{
    static const char *const BAD[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello",  "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\nhello",   "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        parse(BAD[i]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status, BAD[i]);
        TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
    }

    // OWS after the value (RFC 9112 sec 5.1)
    parse("HTTP/1.1 200 OK\r\nContent-Length: 3 \t\r\n\r\nhello");
    assert_body("hel");
    // 2^64 + 1 and 2^32 + 1 do not wrap to 1
    parse("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551617\r\n\r\nhello");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("hello");
    parse("HTTP/1.1 200 OK\r\nContent-Length: 4294967297\r\n\r\nhello");
    assert_body("hello");
}

// Field names are case-insensitive (RFC 9112 sec 5), and the value starts past the colon and its
// leading whitespace.
void test_field_names_are_case_insensitive(void)
{
    parse("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello");
    assert_body("hello");
    parse("HTTP/1.1 200 OK\r\nCONTENT-LENGTH:\t5\r\n\r\nhello");
    assert_body("hello");
    parse("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    assert_body("abc");
}

// The body offset points at the first octet after the empty line, for each field section.
void test_body_offset_is_past_the_field_section(void)
{
    static const char MSG[] = "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 3\r\n\r\nabc";
    parse(MSG);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (MSG), .cap = MMGR_CARCER_MAX) - 3,
                             HttpClientV.body_off);
    assert_body("abc");
}

// RFC 3986 sec 2: a URI holds no control and no space. A CR LF in the target ends the request-line. The rest of the
// target then goes out as field lines, or as a request of its own (RFC 9112 sec 11.2).
void test_a_target_uri_cannot_split_the_request(void)
{
    static const char *const BAD[] = {
        "http://h/a\r\nX-Injected: 1",
        "http://h/a HTTP/1.1\r\n\r\nGET /b",
        "http://h/a b",
        "http://h/a\tb",
        "http://h/a\x7F",
        "http://h\r\nX: 1/a",
        "http://user@h/a", // RFC 9110 sec 4.2.4: a sender gives no userinfo
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(split(BAD[i]), BAD[i]);
    }
}

// RFC 3986 sec 3.2: the query or the fragment can come directly after the authority. RFC 9112 sec 3.2.1: the target
// then begins with "/". RFC 9110 sec 7.1: the fragment is not part of the request.
void test_target_uri_query_and_fragment(void)
{
    TEST_ASSERT_TRUE(split("http://h?q=1"));
    TEST_ASSERT_EQUAL_STRING("h", g_host);
    TEST_ASSERT_EQUAL_STRING("/?q=1", g_path);
    TEST_ASSERT_TRUE(split("http://h:81?q=1/2"));
    TEST_ASSERT_EQUAL_UINT16(81u, HttpClientV.target.port);
    TEST_ASSERT_EQUAL_STRING("/?q=1/2", g_path);
    TEST_ASSERT_TRUE(split("http://h#top"));
    TEST_ASSERT_EQUAL_STRING("h", g_host);
    TEST_ASSERT_EQUAL_STRING("/", g_path);
    TEST_ASSERT_TRUE(split("http://h/a?b#top"));
    TEST_ASSERT_EQUAL_STRING("/a?b", g_path);
    TEST_ASSERT_FALSE(split("http://h:80x/a"));
}

void test_build_refuses_each_missing_operand(void)
{
    static char long_host[300];
    static const embed_u8 BODY[] = "hello";
    TEST_ASSERT_TRUE(split("http://example.com/path"));
    HttpClientV.request =
        (HttpRequestArgs){.method = "GET", .body = BODY, .body_len = 0u, .out = g_req, .cap = EMBED_SIZEOF(g_req)};
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_TRUE(HttpClientV.n > 0u); // a body of no octets is no content

    HttpClientV.request.cap = 0u;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);
    HttpClientV.request.cap = EMBED_SIZEOF(g_req);
    HttpClientV.target.path = EMBED_NULL;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);
    HttpClientV.target.path = g_path;
    HttpClientV.target.host = EMBED_NULL;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);

    // A host that does not fit its field is no request. An empty Host field names no host.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_host, .val = (embed_u8)'h', .bytes = EMBED_SIZEOF(long_host) - 1u);
    HttpClientV.target.host = long_host;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.n);
    HttpClientV.target.host = g_host;

    // Each scheme names its own default port only
    HttpClientV.target.https = EMBED_TRUE;
    HttpClientV.target.port = 80u;
    HttpClient.build_request(http_client_work());
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = g_req, .cap = EMBED_SIZEOF(g_req),
                                .other = "Host: example.com:80\r\n",
                                .other_cap = EMBED_SIZEOF("Host: example.com:80\r\n")));
    HttpClientV.target.https = EMBED_FALSE;
}

// RFC 9112 sec 4: one SP follows the version, and the status code has three digits.
void test_each_malformed_status_line_is_refused(void)
{
    static const char *const BAD[] = {
        "HTTP/1.1xxxxxxxxxxxx\r\n\r\n", "HTTP/1.1xxxx 200 OK\r\n\r\n", "HTTP/1.1 x00 OK\r\n\r\n",
        "HTTP/1.1 2x0 OK\r\n\r\n",      "HTTP/1.1 20x OK\r\n\r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        parse(BAD[i]);
        TEST_ASSERT_EQUAL_INT32_MESSAGE((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status, BAD[i]);
    }
}

// Only CRLFCRLF ends the field section. Another run of CR and LF does not.
void test_only_two_crlf_end_the_field_section(void)
{
    parse("HTTP/1.1 200 OK\nA: b\r\nC: d\r\n\rX\r\n\r\nbody");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("body");
    // A name that only begins as the field does is another field
    parse("HTTP/1.1 200 OK\r\nContent-Length-Hint: 1\r\n\r\nbody");
    assert_body("body");
}

// RFC 9112 sec 5.2: "A user agent that receives an obs-fold in a response message that is not within a "message/http"
// container MUST replace each received obs-fold with one or more SP octets".
void test_a_folded_field_is_one_field(void)
{
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,\r\n\tchunked\r\n\r\n2\r\nab\r\n0\r\n\r\n");
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nContent-Length:\r\n \r\n 2\r\nA: b\r\n\r\nabc");
    assert_body("ab");
    // The line behind a fold is no field of its own, and a body can start with a space.
    parse("HTTP/1.1 200 OK\r\nA: b\r\n Content-Length: 1\r\n\r\n\r\n abc");
    assert_body("\r\n abc");
    // A line fold behind an interim response belongs to that response.
    parse("HTTP/1.1 103 Early\r\nA: b\r\n c\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length:\r\n 1\r\n\r\nxy");
    assert_body("x");
}

// RFC 9112 sec 2.2: "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR
// with SP before processing the element".
void test_a_bare_cr_ends_no_line(void)
{
    // The field behind the CR is a part of the value in front of it.
    parse("HTTP/1.1 200 OK\r\nA: b\rContent-Length: 1\r\n\r\nbody");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("body");
    // A CR in a length makes the length no number, also in front of the CRLF.
    parse("HTTP/1.1 200 OK\r\nContent-Length: 1\r2\r\n\r\nbody");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\r\nA: b\r\n\r\nbody");
    assert_body("bo");
    parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\r\n\r\nbody");
    assert_body("bo");
}

// RFC 9112 sec 6.3: with values of Content-Length that are not the same, "the recipient MUST treat it as an
// unrecoverable error". RFC 9112 sec 6.3: "If it is in a response message received by a user agent, the user agent MUST
// close the connection to the server and discard the received response."
void test_two_lengths_that_differ_are_an_error(void)
{
    parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
    parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nA: b\r\nContent-Length: x\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nA: b\r\nContent-Length: 2\r\n\r\nabc");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("ab");
}

// RFC 9110 sec 5.3: the lines of one field are one list. RFC 9112 sec 6.3: Transfer-Encoding overrides Content-Length.
void test_the_last_line_has_the_final_coding(void)
{
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
          "2\r\nab\r\n0\r\n\r\n");
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 1\r\n\r\nabc");
    assert_body("abc");
}

// RFC 9112 sec 6.3: chunked frames the body where it is the last coding, after a comma or OWS.
void test_the_last_coding_after_each_separator(void)
{
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n");
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n");
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,\tchunked\r\n\r\n2\r\nab\r\n0\r\n\r\n");
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\nab");
    assert_body("ab");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nab");
    assert_body("ab");
}

// RFC 9112 sec 7.1: each form of the chunk-size line, and each place where a chunk can break or end.
void test_each_end_of_a_chunk(void)
{
#define CHUNKED_HEAD "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    parse(CHUNKED_HEAD "a \r\n0123456789\r\nA\t\r\nabcdefghij\r\n0\r\n\r\n");
    assert_body("0123456789abcdefghij");
    parse(CHUNKED_HEAD "5\r\nhello\r\n"); // the message ends after a whole chunk
    assert_body("hello");
    parse(CHUNKED_HEAD "5\r\nhello\r"); // it ends inside the CRLF
    assert_body("hello");
    parse(CHUNKED_HEAD "5\r\nhelloX");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse(CHUNKED_HEAD "5\r\nhello\rX");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    parse(CHUNKED_HEAD ";x\r\nhello\r\n");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
#undef CHUNKED_HEAD
}

// A target URI past the two buffers, and a port with more digits than a port has.
void test_a_target_uri_with_a_part_that_is_too_long(void)
{
    static char url[400];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = url, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(url) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = url, .src = "http://h/", .bytes = EMBED_SIZEOF("http://h/") - 1u);
    TEST_ASSERT_FALSE(split(url));
    TEST_ASSERT_FALSE(split("http://h:000080/"));
    TEST_ASSERT_TRUE(split("http://h:00080/"));
    TEST_ASSERT_EQUAL_UINT16(80u, HttpClientV.target.port);
}

// A Transfer-Encoding with no value is the last field of the section. It names no coding, and thus no chunked body.
void test_a_transfer_encoding_with_no_value(void)
{
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n\r\nhi");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("hi");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\nhi");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("hi");
}

// RFC 9112 sec 9.8: a close with no closure alert can cut a message. A chunked body is still whole when its zero-length
// chunk came.
void test_a_chunked_body_is_whole_behind_an_incomplete_close(void)
{
    HttpClientV.message.cut = EMBED_TRUE;
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT32(200, HttpClientV.status);
    assert_body("abc");
    parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, HttpClientV.status);
    HttpClientV.message.cut = EMBED_FALSE;
}

// This build has no network stack. Thus an exchange is a connect error, and it leaves no body of an older one.
void test_an_exchange_with_no_stack_is_a_connect_error(void)
{
#if !PROTOCORE_HAS_NET_STACK
    HttpClientV.body = g_msg;
    HttpClientV.body_len = 1u;
    HttpClient.get(http_client_work());
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_CONNECT, HttpClientV.status);
    TEST_ASSERT_NULL(HttpClientV.body);
    TEST_ASSERT_EQUAL_size_t(0u, HttpClientV.body_len);
    HttpClientV.body = g_msg;
    HttpClient.post(http_client_work());
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_CONNECT, HttpClientV.status);
    TEST_ASSERT_NULL(HttpClientV.body);
#else
    TEST_IGNORE_MESSAGE("the build has a network stack");
#endif
}
