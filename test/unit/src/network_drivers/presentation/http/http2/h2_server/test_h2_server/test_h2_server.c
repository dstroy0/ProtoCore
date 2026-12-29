// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#include "network_drivers/session/session.h" // the per-connection tables this suite stands in for
#include "network_drivers/transport/tcp/common/common.h"

#include "network_drivers/presentation/http/http2/h2_conn/h2_conn.h"
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h"
#include "network_drivers/presentation/http/http2/hpack/hpack.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/tls/tls.h" // TlsConn: the state that the bridge reads and sets
#include "network_drivers/transport/tcp/protocol/protocol.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include <unity.h>

// The session layer owns a connection's state and this suite stands in for it. Declared in
// network_drivers/session/session.h.
embed_u32 http_req_start_ms[CONN_POOL_SLOTS];
const HttpRespSink *http_resp_sink[CONN_POOL_SLOTS];
embed_u8 http_h2[CONN_POOL_SLOTS];
embed_u8 http_h2_checked[CONN_POOL_SLOTS];
embed_u32 http_h2_stream[CONN_POOL_SLOTS];

#define WIRE_MAX 8192

static embed_u8 g_in[WIRE_MAX];
static embed_word g_in_len;
static embed_word g_in_off;
static embed_u8 g_out[WIRE_MAX];
static embed_word g_out_len;

int protocore_tls_read(embed_u8 slot, embed_u8 *buf, embed_word len)
{
    (void)slot;
    embed_word n = g_in_len - g_in_off;
    if (n == 0)
    {
        return 0;
    }
    if (n > len)
    {
        n = len;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (g_in + g_in_off), .bytes = (n));
    g_in_off += n;
    return (int)n;
}

// The suite stands in for TLS: the octets of the engine are in g_out with no record around them.
static TlsConn g_tls;
static embed_bool g_write_fails;

TlsConn *protocore_tls_conn_at(embed_u8 slot)
{
    (void)slot;
    return &g_tls;
}

int protocore_tls_write(embed_u8 slot, const void *data, embed_word len)
{
    (void)slot;
    if (g_write_fails)
    {
        return -1;
    }
    if (g_out_len + len <= WIRE_MAX)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_out + g_out_len), .src = (data), .bytes = (len));
        g_out_len += len;
    }
    return (int)len;
}

static void wire_reset(void)
{
    g_in_len = 0;
    g_in_off = 0;
    g_out_len = 0;
}

static void in_add(const void *p, embed_word n)
{
    TEST_ASSERT_TRUE(g_in_len + n <= WIRE_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_in + g_in_len), .src = (p), .bytes = (n));
    g_in_len += n;
}

static int out_count(embed_u8 type, embed_u32 *last_err)
{
    int n = 0;
    embed_word off = 0;
    while (off + H2_FRAME_HEADER_LEN <= g_out_len)
    {
        H2FrameHeader h;
        (H2FrameV.parse_args.buf = g_out + off, H2FrameV.parse_args.len = H2_FRAME_HEADER_LEN,
         H2Frame.parse_header(EMBED_NULL), *(&h) = H2FrameV.header, H2FrameV.ok);
        if (off + H2_FRAME_HEADER_LEN + h.length > g_out_len)
        {
            break;
        }
        if (h.type == type)
        {
            n++;
            if (last_err && h.length >= 4)
            {
                const embed_u8 *p = g_out + off + H2_FRAME_HEADER_LEN;
                *last_err =
                    ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
            }
        }
        off += H2_FRAME_HEADER_LEN + h.length;
    }
    return n;
}

typedef struct
{
    const char *name;
    const char *value;
} Hdr;

// One DATA frame of a request body.
typedef struct
{
    embed_u32 stream_id;
    const char *data;
    embed_bool end_stream;
} Chunk;

static void data_add(const Chunk *c)
{
    embed_u8 df[H2_FRAME_HEADER_LEN + 512];
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (c->data), .cap = 512);
    H2FrameV.data_args.buf = df;
    H2FrameV.data_args.cap = EMBED_SIZEOF(df);
    H2FrameV.data_args.stream_id = c->stream_id;
    H2FrameV.data_args.data = (const embed_u8 *)c->data;
    H2FrameV.data_args.data_len = len;
    H2FrameV.data_args.end_stream = c->end_stream;
    H2Frame.build_data(EMBED_NULL);
    in_add(df, H2FrameV.n);
}

// One HEADERS frame on @p stream_id with the HPACK block of @p fields.
static void headers_add(embed_u32 stream_id, const Hdr *fields, embed_word n, embed_bool end_stream)
{
    embed_u8 block[1024];
    embed_word bo = 0;
    for (embed_word i = 0; i < n; i++)
    {
        bo += (HpackV.encode_args.out = block + bo, HpackV.encode_args.cap = EMBED_SIZEOF(block) - bo,
               HpackV.encode_args.name = fields[i].name,
               HpackV.encode_args.name_len =
                   EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (fields[i].name), .cap = MMGR_CARCER_MAX),
               HpackV.encode_args.value = fields[i].value,
               HpackV.encode_args.value_len =
                   EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (fields[i].value), .cap = MMGR_CARCER_MAX),
               Hpack.encode_header(EMBED_NULL), HpackV.n);
    }
    embed_u8 hf[H2_FRAME_HEADER_LEN + EMBED_SIZEOF(block)];
    in_add(hf, (H2FrameV.headers_args.buf = hf, H2FrameV.headers_args.cap = EMBED_SIZEOF(hf),
                H2FrameV.headers_args.stream_id = stream_id, H2FrameV.headers_args.block = block,
                H2FrameV.headers_args.block_len = bo, H2FrameV.headers_args.end_stream = end_stream,
                H2Frame.build_headers(EMBED_NULL), H2FrameV.n));
}

// Send the wire that the suite built to the bridge.
static void wire_run(void)
{
    H2Server.slot = 0;
    H2Server.data(protocore_h2_server_span());
}

// The request on stream 1 over a new connection: its HEADERS block, then each DATA frame of @p chunks. With no chunks,
// the HEADERS frame ends the stream.
static void feed_body(const Hdr *fields, embed_word n, const Chunk *chunks, embed_word chunk_count)
{
    wire_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&conn_pool[0]), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(conn_pool[0])));
    conn_pool[0].pcb = protocore_net_host_pcb();
    TEST_ASSERT_NOT_NULL(conn_pool[0].pcb);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    g_tls.state = TLS_CONN_DONE;
    H2Server.slot = 0;
    H2Server.open(protocore_h2_server_span());
    g_out_len = 0;

    embed_u8 sf[9];
    in_add(H2_PREFACE, H2_PREFACE_LEN);
    in_add(sf, (H2FrameV.build_settings_args.buf = sf, H2FrameV.build_settings_args.cap = EMBED_SIZEOF(sf),
                H2FrameV.build_settings_args.ids = EMBED_NULL, H2FrameV.build_settings_args.vals = EMBED_NULL,
                H2FrameV.build_settings_args.n = 0, H2Frame.build_settings(EMBED_NULL), H2FrameV.n));
    headers_add(1u, fields, n, chunk_count == 0u);
    for (embed_word i = 0u; i < chunk_count; i++)
    {
        data_add(&chunks[i]);
    }
    wire_run();
}

static void feed_request(const Hdr *fields, embed_word n)
{
    feed_body(fields, n, EMBED_NULL, 0u);
}

#define BASE3 {":method", "GET"}, {":scheme", "https"}, {":path", "/"}

static void assert_malformed(void)
{
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_UINT8(0, (embed_u8)http_pool[0].method[0]);
    embed_u32 err = 0;
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_RST_STREAM, &err));
    TEST_ASSERT_EQUAL_UINT32(H2_PROTOCOL_ERROR, err);
}

static void assert_accepted(void)
{
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_INT(0, out_count(H2_RST_STREAM, EMBED_NULL));
}

void setUp(void)
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    protocore_net_host_reset();
}
void tearDown(void)
{
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
}

void test_h2s_minimal_request_is_accepted(void)
{
    const Hdr f[] = {BASE3, {":authority", "example.com"}, {"accept", "*/*"}};
    feed_request(f, 5);
    assert_accepted();
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
    TEST_ASSERT_EQUAL_STRING("/", http_pool[0].path);
    // RFC 9113 sec 5.1.1: a client MUST use odd-numbered stream identifiers and 0 cannot establish a
    // stream. Thus the first request on a fresh connection arrives on stream 1.
    TEST_ASSERT_EQUAL_UINT32(1, http_h2_stream[0]);
}

void test_h2s_path_query_split(void)
{
    const Hdr f[] = {{":method", "GET"}, {":scheme", "https"}, {":path", "/api/v1?a=1&b=2"}};
    feed_request(f, 3);
    assert_accepted();
    TEST_ASSERT_EQUAL_STRING("/api/v1", http_pool[0].path);
    TEST_ASSERT_EQUAL_STRING("a=1&b=2", http_pool[0].query);
    TEST_ASSERT_EQUAL_UINT32(7, (embed_u32)http_pool[0].path_idx);
    TEST_ASSERT_EQUAL_UINT32(7, (embed_u32)http_pool[0].query_idx);
}

void test_h2s_missing_method_is_malformed(void)
{
    const Hdr f[] = {{":scheme", "https"}, {":path", "/"}};
    feed_request(f, 2);
    assert_malformed();
}

void test_h2s_missing_scheme_is_malformed(void)
{
    const Hdr f[] = {{":method", "GET"}, {":path", "/"}};
    feed_request(f, 2);
    assert_malformed();
}

void test_h2s_missing_path_is_malformed(void)
{
    const Hdr f[] = {{":method", "GET"}, {":scheme", "https"}};
    feed_request(f, 2);
    assert_malformed();
}

void test_h2s_empty_path_is_malformed(void)
{
    const Hdr f[] = {{":method", "GET"}, {":scheme", "https"}, {":path", ""}};
    feed_request(f, 3);
    assert_malformed();
}

// Sec 8.3.1: the ":path" starts with a '/', and only an OPTIONS request has a "*" there.
void test_h2s_a_path_with_no_slash_is_malformed(void)
{
    static const char *const PATHS[] = {"?x", "x", "http://h/x"};
    for (embed_word row = 0u; row < EMBED_SIZEOF(PATHS) / EMBED_SIZEOF(PATHS[0]); row++)
    {
        const Hdr f[] = {{":method", "GET"}, {":scheme", "https"}, {":path", PATHS[row]}};
        feed_request(f, 3);
        assert_malformed();
        tearDown();
        setUp();
    }
    const Hdr f[] = {{":method", "OPTIONS"}, {":scheme", "https"}, {":path", "*"}};
    feed_request(f, 3);
    TEST_ASSERT_EQUAL_STRING("*", http_pool[0].path);
}

void test_h2s_duplicate_pseudo_is_malformed(void)
{
    const Hdr f[] = {BASE3, {":path", "/other"}};
    feed_request(f, 4);
    assert_malformed();
}

void test_h2s_pseudo_after_regular_is_malformed(void)
{
    const Hdr f[] = {{":method", "GET"}, {":scheme", "https"}, {"accept", "*/*"}, {":path", "/"}};
    feed_request(f, 4);
    assert_malformed();
}

void test_h2s_unknown_pseudo_is_malformed(void)
{
    const Hdr f[] = {BASE3, {":upgrade", "h2c"}};
    feed_request(f, 4);
    assert_malformed();
}

void test_h2s_uppercase_name_is_malformed(void)
{
    const Hdr f[] = {BASE3, {"Accept", "*/*"}};
    feed_request(f, 4);
    assert_malformed();
}

void test_h2s_bad_name_bytes_are_malformed(void)
{
    const Hdr sp[] = {BASE3, {"bad name", "x"}};
    feed_request(sp, 4);
    assert_malformed();

    const Hdr cl[] = {BASE3, {"bad:name", "x"}};
    feed_request(cl, 4);
    assert_malformed();

    const Hdr empty[] = {BASE3, {"", "x"}};
    feed_request(empty, 4);
    assert_malformed();
}

void test_h2s_padded_value_is_malformed(void)
{
    const Hdr lead[] = {BASE3, {"accept", " */*"}};
    feed_request(lead, 4);
    assert_malformed();

    const Hdr trail[] = {BASE3, {"accept", "*/*\t"}};
    feed_request(trail, 4);
    assert_malformed();
}

void test_h2s_connection_specific_is_malformed(void)
{
    static const char *const banned[] = {"connection", "proxy-connection", "keep-alive", "transfer-encoding",
                                         "upgrade"};
    for (embed_word i = 0; i < EMBED_SIZEOF(banned) / EMBED_SIZEOF(banned[0]); i++)
    {
        const Hdr f[] = {BASE3, {banned[i], "x"}};
        feed_request(f, 4);
        assert_malformed();
    }
}

void test_h2s_te_trailers_only(void)
{
    const Hdr ok[] = {BASE3, {"te", "trailers"}};
    feed_request(ok, 4);
    assert_accepted();

    const Hdr bad[] = {BASE3, {"te", "gzip"}};
    feed_request(bad, 4);
    assert_malformed();
}

void test_h2s_mask_clears_between_blocks(void)
{
    const Hdr bad[] = {{":method", "GET"}, {":path", "/"}};
    feed_request(bad, 2);
    assert_malformed();

    const Hdr good[] = {BASE3};
    feed_request(good, 3);
    assert_accepted();
}

// A field that the stream does not reset, with a refusal for the worker to answer on the stream.
static void assert_refused(ParseState state)
{
    TEST_ASSERT_EQUAL_INT((int)state, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_INT(0, out_count(H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(1, http_h2_stream[0]);
}

// RFC 9113 sec 8.2.1: a value with a NUL, a CR or a LF is malformed. A bare ':' is a pseudo-header with no name.
void test_h2s_value_control_bytes_and_a_bare_colon_are_malformed(void)
{
    static const char *const values[] = {"a\rb", "a\nb"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(values) / EMBED_SIZEOF(values[0]); i++)
    {
        const Hdr f[] = {BASE3, {"accept", values[i]}};
        feed_request(f, 4);
        assert_malformed();
    }
    const Hdr colon[] = {BASE3, {":", "x"}};
    feed_request(colon, 4);
    assert_malformed();

    const Hdr empty[] = {BASE3, {"accept", ""}};
    feed_request(empty, 4);
    assert_accepted();
}

// The HTTP/1.1 parser gives 414 for a path or a query too long for its field, and 501 for a method too long for its
// field. The h2 bridge gives the same answers on the stream. A cut text can name another resource or method.
void test_h2s_fields_past_their_bound_are_refused(void)
{
    char path[MAX_PATH_LEN + 2];
    path[0] = '/';
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path + 1, .val = 'a', .bytes = MAX_PATH_LEN);
    path[MAX_PATH_LEN] = 0;
    const Hdr long_path[] = {{":method", "GET"}, {":scheme", "https"}, {":path", path}};
    feed_request(long_path, 3);
    assert_refused(PARSE_URI_TOO_LONG);

    path[MAX_PATH_LEN - 1] = 0;
    const Hdr fit_path[] = {{":method", "GET"}, {":scheme", "https"}, {":path", path}};
    feed_request(fit_path, 3);
    assert_accepted();
    TEST_ASSERT_EQUAL_UINT32(MAX_PATH_LEN - 1, (embed_u32)http_pool[0].path_idx);

    char query[MAX_QUERY_LEN + 4];
    query[0] = '/';
    query[1] = '?';
    EMBED_CALL(memor.set, MemoriaCfg, .dst = query + 2, .val = 'q', .bytes = MAX_QUERY_LEN);
    query[MAX_QUERY_LEN + 2] = 0;
    const Hdr long_query[] = {{":method", "GET"}, {":scheme", "https"}, {":path", query}};
    feed_request(long_query, 3);
    assert_refused(PARSE_URI_TOO_LONG);

    char method[PROTOCORE_METHOD_BUF_SIZE + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = method, .val = 'M', .bytes = PROTOCORE_METHOD_BUF_SIZE);
    method[PROTOCORE_METHOD_BUF_SIZE] = 0;
    const Hdr long_method[] = {{":method", method}, {":scheme", "https"}, {":path", "/"}};
    feed_request(long_method, 3);
    assert_refused(PARSE_NOT_IMPLEMENTED);
}

// The credential of a Digest or JWT login is longer than the value field of a header. The URL of a WebDAV target and a
// list of lock tokens are too. The handler reads each one whole, as it does with HTTP/1.1. A Destination or an If that
// does not fit its buffer gives the 400 of the HTTP/1.1 parser.
void test_h2s_the_long_headers_are_whole(void)
{
    static const char TOKEN[] = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZXZpY2UifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    static const char TARGET[] = "https://device.example/dav/a-name-with-more-characters-than-a-value-field.txt";
    static const char LOCKS[] = "(<opaquelocktoken:01234567-pc>) (<opaquelocktoken:89abcdef-pc>)";
    const Hdr f[] = {BASE3, {"authorization", TOKEN}, {"destination", TARGET}, {"if", LOCKS}};
    feed_request(f, 6);
    assert_accepted();
    TEST_ASSERT_EQUAL_STRING(TOKEN, http_pool[0].authorization);
    TEST_ASSERT_EQUAL_STRING(TARGET, HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "Destination"));
    TEST_ASSERT_EQUAL_STRING(LOCKS, HttpParser.get_header(protocore_http_parser_span(), &http_pool[0], "If"));

    static char past[PROTOCORE_DAV_DESTINATION_CAP + 1u];
    static const char *const NAMES[] = {"destination", "if"};
    EMBED_STATIC_ASSERT(PROTOCORE_DAV_DESTINATION_CAP == PROTOCORE_DAV_IF_CAP, "one text is past both bounds");
    EMBED_CALL(memor.set, MemoriaCfg, .dst = past, .val = 'x', .bytes = PROTOCORE_DAV_DESTINATION_CAP);
    past[PROTOCORE_DAV_DESTINATION_CAP] = 0;
    for (embed_word i = 0u; i < EMBED_SIZEOF(NAMES) / EMBED_SIZEOF(NAMES[0]); i++)
    {
        const Hdr large[] = {BASE3, {NAMES[i], past}};
        feed_request(large, 4);
        assert_refused(PARSE_ERROR);
        const Hdr fits[] = {BASE3, {NAMES[i], past + 1}};
        feed_request(fits, 4);
        assert_accepted();
    }
}

// RFC 9113 sec 8.1.1: a Content-Length that is not 1*DIGIT, a second one, or one that does not fit 32 bits makes the
// request malformed. The engine resets the stream, and the bridge drops the request.
void test_h2s_bad_content_length_resets_the_stream(void)
{
    static const char *const bad[] = {"", "5x", "-1", "4294967297", "18446744073709551617"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        const Hdr f[] = {BASE3, {"content-length", bad[i]}};
        feed_request(f, 4);
        assert_malformed();
    }
    const Hdr two[] = {BASE3, {"content-length", "0"}, {"content-length", "0"}};
    feed_request(two, 5);
    assert_malformed();

    // A request that ends with its headers has no body. Thus its Content-Length must be zero.
    const Hdr some[] = {BASE3, {"content-length", "3"}};
    feed_request(some, 4);
    assert_malformed();

    const Hdr zero[] = {BASE3, {"content-length", "0"}};
    feed_request(zero, 4);
    assert_accepted();
    TEST_ASSERT_EQUAL_UINT(0u, http_pool[0].content_length);
}

// A length past BODY_BUF_SIZE gives 413, as in the HTTP/1.1 parser. A run of ten digits fits 32 bits, but is past
// each body. The bridge reads no run that long, and to_ulong does not wrap it to a short body.
void test_h2s_content_length_past_the_body_is_refused(void)
{
    static const char *const large[] = {"257", "1000000000", "4294967295"};
    const Chunk open[] = {{1u, "", EMBED_FALSE}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(large) / EMBED_SIZEOF(large[0]); i++)
    {
        const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}, {"content-length", large[i]}};
        feed_body(f, 4, open, 1u);
        assert_refused(PARSE_ENTITY_TOO_LARGE);
    }
}

// RFC 9113 sec 8.1: the DATA frames of the stream carry the body, and END_STREAM ends it. The worker gets the request
// only then.
void test_h2s_body_waits_for_the_end_of_the_stream(void)
{
    const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}, {"content-length", "11"}};
    const Chunk open[] = {{1u, "hello ", EMBED_FALSE}};
    feed_body(f, 4, open, 1u);
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_UINT(6u, http_pool[0].body_len);

    const Chunk whole[] = {{1u, "hello ", EMBED_FALSE}, {1u, "world", EMBED_TRUE}};
    feed_body(f, 4, whole, 2u);
    assert_accepted();
    TEST_ASSERT_EQUAL_STRING("hello world", (const char *)http_pool[0].body);
    TEST_ASSERT_EQUAL_UINT(11u, http_pool[0].body_bytes_read);
}

// The body belongs to the stream of the request. When the connection has the request of another stream, DATA on
// stream 1 does not go into its body.
void test_h2s_data_of_another_stream_stays_out_of_the_body(void)
{
    const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}};
    const Chunk open[] = {{1u, "hello ", EMBED_FALSE}};
    feed_body(f, 3, open, 1u);
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, (int)http_pool[0].parse_state);

    http_h2_stream[0] = 3u;
    wire_reset();
    const Chunk late = {1u, "world", EMBED_TRUE};
    data_add(&late);
    wire_run();
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("hello ", (const char *)http_pool[0].body);
}

// RFC 9113 sec 8.1: a trailer section ends the stream, and with it the body. The worker then gets the request.
void test_h2s_trailer_section_ends_the_body(void)
{
    const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}, {"content-length", "3"}};
    const Chunk open[] = {{1u, "abc", EMBED_FALSE}};
    feed_body(f, 4, open, 1u);
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, (int)http_pool[0].parse_state);

    wire_reset();
    const Hdr trailer[] = {{"x-checksum", "abcd"}};
    headers_add(1u, trailer, 1u, EMBED_TRUE);
    wire_run();
    assert_accepted();
    TEST_ASSERT_EQUAL_STRING("abc", (const char *)http_pool[0].body);
    TEST_ASSERT_EQUAL_UINT(3u, http_pool[0].body_len);
}

// RFC 9113 sec 6.4: a RST_STREAM from the client ends the stream. The request on it gets no response. Thus the bridge
// drops it, and does not wait for a body that does not come.
void test_h2s_client_reset_drops_the_request(void)
{
    const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}};
    const Chunk open[] = {{1u, "abc", EMBED_FALSE}};
    feed_body(f, 3, open, 1u);
    TEST_ASSERT_EQUAL_INT(PARSE_BODY, (int)http_pool[0].parse_state);

    wire_reset();
    embed_u8 rf[H2_FRAME_HEADER_LEN + 4];
    H2FrameV.rst_args.buf = rf;
    H2FrameV.rst_args.cap = EMBED_SIZEOF(rf);
    H2FrameV.rst_args.stream_id = 1u;
    H2FrameV.rst_args.error = H2_CANCEL;
    H2Frame.build_rst_stream(EMBED_NULL);
    in_add(rf, H2FrameV.n);
    wire_run();
    TEST_ASSERT_EQUAL_INT(PARSE_METHOD, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_UINT(0u, http_pool[0].body_len);
}

// The connection has one request at a time. A stream that comes too early gets REFUSED_STREAM, and the client can send
// its request again (RFC 9113 sec 8.7). The first request keeps its fields, and it gets the rest of its body.
void test_h2s_a_second_stream_is_refused(void)
{
    const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}, {"x-first", "1"}};
    const Chunk open[] = {{1u, "abc", EMBED_FALSE}};
    feed_body(f, 4, open, 1u);

    wire_reset();
    const Hdr other[] = {{":method", "GET"}, {":scheme", "https"}, {":path", "/other"}};
    headers_add(3u, other, 3u, EMBED_TRUE);
    const Chunk rest = {1u, "def", EMBED_TRUE};
    data_add(&rest);
    wire_run();
    embed_u32 err = 0u;
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_RST_STREAM, &err));
    TEST_ASSERT_EQUAL_UINT32(H2_REFUSED_STREAM, err);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("POST", http_pool[0].method);
    TEST_ASSERT_EQUAL_STRING("/up", http_pool[0].path);
    TEST_ASSERT_EQUAL_UINT(1u, http_pool[0].header_count);
    TEST_ASSERT_EQUAL_STRING("abcdef", (const char *)http_pool[0].body);
    TEST_ASSERT_EQUAL_UINT32(1u, http_h2_stream[0]);
}

// RFC 9113 sec 8.1.1: a body with a sum that does not equal the Content-Length makes the request malformed. The engine
// resets the stream, and the bridge drops the request. A body past BODY_BUF_SIZE gives 413.
void test_h2s_body_that_breaks_its_bounds_is_refused(void)
{
    const Hdr f[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}, {"content-length", "4"}};
    const Chunk short_body[] = {{1u, "abc", EMBED_TRUE}};
    feed_body(f, 4, short_body, 1u);
    assert_malformed();

    const Hdr g[] = {{":method", "POST"}, {":scheme", "https"}, {":path", "/up"}};
    static char big[BODY_BUF_SIZE / 2u + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = 'b', .bytes = BODY_BUF_SIZE / 2u);
    big[BODY_BUF_SIZE / 2u] = 0;
    // The DATA after the 413 does not change the verdict.
    const Chunk over[] = {
        {1u, big, EMBED_FALSE}, {1u, big, EMBED_FALSE}, {1u, "z", EMBED_FALSE}, {1u, "y", EMBED_TRUE}};
    feed_body(g, 3, over, 4u);
    assert_refused(PARSE_ENTITY_TOO_LARGE);

    const Chunk fit[] = {{1u, big, EMBED_FALSE}, {1u, big, EMBED_TRUE}};
    feed_body(g, 3, fit, 2u);
    assert_accepted();
    TEST_ASSERT_EQUAL_UINT(BODY_BUF_SIZE, http_pool[0].body_len);
}

// ---------------------------------------------------------------------------
// The response sink
// ---------------------------------------------------------------------------

#define SINK protocore_h2_resp_sink
#define HEAD_200 "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"

// A request on stream 1, and a connection that sends into the host stack.
static void request_taken(void)
{
    const Hdr fields[] = {BASE3};
    feed_request(fields, 3u);
    assert_accepted();
    g_out_len = 0u;
}

// The head and the body go to the stream of the request, and the last octets end it. The next request then has its
// turn.
void test_h2s_a_response_goes_to_the_stream_of_the_request(void)
{
    request_taken();
    embed_word room = 0u;
    TEST_ASSERT_TRUE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_FALSE));
    TEST_ASSERT_TRUE(SINK.room(0, &room));
    TEST_ASSERT_TRUE(room > 0u);
    TEST_ASSERT_TRUE(SINK.body(0, "abc", 3u, EMBED_FALSE));
    TEST_ASSERT_TRUE(SINK.end(0, HTTP_RESP_WHOLE));
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_HEADERS, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(2, out_count(H2_DATA, EMBED_NULL)); // the second one has only END_STREAM
    TEST_ASSERT_EQUAL_INT(0, out_count(H2_RST_STREAM, EMBED_NULL));
    TEST_ASSERT_FALSE(SINK.room(0, &room));
}

// RFC 9110 sec 10.1.1 and RFC 9113 sec 8.1: the 100 (Continue) goes out before the DATA of the request. The final
// header section comes behind it on the same stream.
void test_h2s_a_client_that_waits_gets_a_continue(void)
{
    const Hdr fields[] = {{":method", "PUT"}, {":scheme", "https"}, {":path", "/"}, {"expect", "100-continue"}};
    static const char HEAD_100[] = "HTTP/1.1 100 Continue\r\n\r\n";
    const Chunk empty = {1u, "", EMBED_FALSE}; // the stream stays open, and no octet of the content came
    feed_body(fields, 4u, &empty, 1u);
    g_out_len = 0u;
    TEST_ASSERT_TRUE(protocore_http_continue_due(&http_pool[0]));
    TEST_ASSERT_TRUE(SINK.interim(0, HEAD_100, EMBED_SIZEOF(HEAD_100) - 1u));
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_HEADERS, EMBED_NULL));

    const Chunk body = {1u, "abc", EMBED_TRUE};
    g_in_len = 0u;
    g_in_off = 0u;
    data_add(&body);
    wire_run();
    assert_accepted();
    TEST_ASSERT_EQUAL_UINT(3u, http_pool[0].body_len);
    TEST_ASSERT_TRUE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(2, out_count(H2_HEADERS, EMBED_NULL));
}

// The room is not more than the windows of the client, and the send storage keeps octets for the control frames.
void test_h2s_the_room_of_a_response_has_two_bounds(void)
{
    request_taken();
    embed_word open = 0u;
    TEST_ASSERT_TRUE(SINK.room(0, &open));
    TEST_ASSERT_TRUE(open < protocore_net_sndbuf(conn_pool[0].pcb));
    embed_word room = 1u;
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 1200u));
    TEST_ASSERT_TRUE(SINK.room(0, &room));
    TEST_ASSERT_TRUE(room > 0u && room < 1200u - 256u);
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 300u));
    TEST_ASSERT_TRUE(SINK.room(0, &room));
    TEST_ASSERT_EQUAL_size_t(0u, room);
}

// A small window of the client bounds the room too (RFC 9113 sec 6.9.2: SETTINGS_INITIAL_WINDOW_SIZE).
void test_h2s_a_small_window_bounds_the_room(void)
{
    static const embed_u8 SETTINGS[6] = {0x00, 0x04, 0x00, 0x00, 0x00, 0x05};
    request_taken();
    embed_u8 frame[H2_FRAME_HEADER_LEN];
    H2FrameV.write_args.buf = frame;
    H2FrameV.write_args.cap = EMBED_SIZEOF(frame);
    H2FrameV.write_args.length = EMBED_SIZEOF(SETTINGS);
    H2FrameV.write_args.type = H2_SETTINGS;
    H2FrameV.write_args.flags = 0u;
    H2FrameV.write_args.stream_id = 0u;
    H2Frame.write_header(EMBED_NULL);
    in_add(frame, EMBED_SIZEOF(frame));
    in_add(SETTINGS, EMBED_SIZEOF(SETTINGS));
    wire_run();
    embed_word room = 0u;
    TEST_ASSERT_TRUE(SINK.room(0, &room));
    TEST_ASSERT_EQUAL_size_t(5u, room);
}

// A response that cannot go on resets its stream. A request that only HTTP/1.1 can answer gets HTTP_1_1_REQUIRED (RFC
// 9113 sec 7).
void test_h2s_a_response_with_no_end_resets_its_stream(void)
{
    embed_u32 error = 0u;
    request_taken();
    TEST_ASSERT_TRUE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_FALSE));
    TEST_ASSERT_TRUE(SINK.end(0, HTTP_RESP_CUT));
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_RST_STREAM, &error));
    TEST_ASSERT_EQUAL_UINT32(H2_INTERNAL_ERROR, error);
    request_taken();
    TEST_ASSERT_TRUE(SINK.end(0, HTTP_RESP_NEEDS_HTTP11));
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_RST_STREAM, &error));
    TEST_ASSERT_EQUAL_UINT32(H2_HTTP_1_1_REQUIRED, error);
    TEST_ASSERT_EQUAL_INT(PARSE_METHOD, (int)http_pool[0].parse_state);
}

// The client cancels stream 1 while its response goes out, and sends a request on stream 3. The rest of the first
// response goes nowhere, and the second request stays.
void test_h2s_a_cancelled_response_leaves_the_next_request(void)
{
    const Hdr next[] = {{":method", "GET"}, {":scheme", "https"}, {":path", "/next"}};
    request_taken();
    TEST_ASSERT_TRUE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_FALSE));
    embed_u8 frame[H2_FRAME_HEADER_LEN + 4u];
    H2FrameV.rst_args.buf = frame;
    H2FrameV.rst_args.cap = EMBED_SIZEOF(frame);
    H2FrameV.rst_args.stream_id = 1u;
    H2FrameV.rst_args.error = H2_CANCEL;
    H2Frame.build_rst_stream(EMBED_NULL);
    in_add(frame, H2FrameV.n);
    headers_add(3u, next, 3u, EMBED_TRUE);
    wire_run();
    embed_word room = 1u;
    TEST_ASSERT_FALSE(SINK.room(0, &room));
    TEST_ASSERT_EQUAL_size_t(0u, room);
    TEST_ASSERT_FALSE(SINK.end(0, HTTP_RESP_CUT));
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("/next", http_pool[0].path);
    TEST_ASSERT_TRUE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_TRUE));
    TEST_ASSERT_TRUE(SINK.end(0, HTTP_RESP_WHOLE));
}

// The client does not get a frame that TLS does not take. The two ends are then out of step, and the connection closes.
void test_h2s_a_frame_that_cannot_go_out_ends_the_connection(void)
{
    request_taken();
    TEST_ASSERT_FALSE(SINK.interim(0, "no head", 7u));
    TEST_ASSERT_FALSE(SINK.head(0, "no head", 7u, EMBED_FALSE));
    g_write_fails = EMBED_TRUE;
    TEST_ASSERT_FALSE(SINK.interim(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u));
    TEST_ASSERT_FALSE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_FALSE));
    embed_word room = 1u;
    TEST_ASSERT_FALSE(SINK.room(0, &room));
    TEST_ASSERT_FALSE(SINK.body(0, "a", 1u, EMBED_TRUE));
    TEST_ASSERT_TRUE(SINK.end(0, HTTP_RESP_CUT));
    TEST_ASSERT_NOT_EQUAL(
        CONN_ACTIVE, (int)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].state));
    g_write_fails = EMBED_FALSE;
}

// The code of the last GOAWAY in the output, or 0xFFFFFFFF with none.
static embed_u32 goaway_code(void)
{
    embed_u32 code = 0xFFFFFFFFu;
    embed_word off = 0;
    while (off + H2_FRAME_HEADER_LEN + 8u <= g_out_len)
    {
        H2FrameV.parse_args.buf = g_out + off;
        H2FrameV.parse_args.len = H2_FRAME_HEADER_LEN;
        H2Frame.parse_header(EMBED_NULL);
        const embed_u8 *const payload = g_out + off + H2_FRAME_HEADER_LEN;
        if (H2FrameV.header.type == H2_GOAWAY)
        {
            code = ((embed_u32)payload[4] << 24) | ((embed_u32)payload[5] << 16) | ((embed_u32)payload[6] << 8) |
                   payload[7];
        }
        off += H2_FRAME_HEADER_LEN + H2FrameV.header.length;
    }
    return code;
}

// RFC 9113 sec 5.4.1: "After sending the GOAWAY frame for an error condition, the endpoint MUST close the TCP
// connection." The bridge sends the GOAWAY with the code of the error, and tells its caller to close.
void test_h2s_a_connection_error_ends_the_connection(void)
{
    static const embed_u8 SHORT_PING[H2_FRAME_HEADER_LEN + 1u] = {0, 0, 1, H2_PING, 0, 0, 0, 0, 0, 0};
    const Hdr f[] = {BASE3};
    feed_request(f, 3);
    TEST_ASSERT_FALSE(H2Server.ended);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, goaway_code());
    in_add(SHORT_PING, EMBED_SIZEOF(SHORT_PING));
    wire_run();
    TEST_ASSERT_TRUE(H2Server.ended);
    TEST_ASSERT_EQUAL_HEX32(H2_FRAME_SIZE_ERROR, goaway_code());
}

// A block with no field is malformed. On a new connection there is no request to drop. Behind a request whose answer is
// in progress, that request stays.
void test_h2s_a_block_with_no_field_resets_its_stream_alone(void)
{
    feed_request(EMBED_NULL, 0u);
    assert_malformed();

    request_taken();
    TEST_ASSERT_TRUE(SINK.head(0, HEAD_200, EMBED_SIZEOF(HEAD_200) - 1u, EMBED_FALSE));
    embed_u8 frame[H2_FRAME_HEADER_LEN + 4u];
    H2FrameV.rst_args.buf = frame;
    H2FrameV.rst_args.cap = EMBED_SIZEOF(frame);
    H2FrameV.rst_args.stream_id = 1u;
    H2FrameV.rst_args.error = H2_CANCEL;
    H2Frame.build_rst_stream(EMBED_NULL);
    in_add(frame, H2FrameV.n);
    headers_add(3u, EMBED_NULL, 0u, EMBED_TRUE);
    g_out_len = 0u;
    wire_run();
    embed_u32 error = 0u;
    TEST_ASSERT_EQUAL_INT(1, out_count(H2_RST_STREAM, &error));
    TEST_ASSERT_EQUAL_UINT32(H2_PROTOCOL_ERROR, error);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[0].parse_state);
}
