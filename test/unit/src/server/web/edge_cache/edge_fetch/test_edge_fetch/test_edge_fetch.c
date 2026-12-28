// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"

#include <unity.h>

static embed_u8 edge_fetch_work[16]; // the borrow an entry takes; EdgeFetch never reads it

void setUp()
{
}
void tearDown()
{
}

typedef struct
{
    const embed_u8 *data;
    embed_word len;
    embed_word cursor;
    embed_word throttle;
    embed_bool closes;
    int open_ret;

    embed_bool send_fail;
    int close_calls;
    int last_closed;
    embed_bool silent; ///< the dial gets no answer
} MockOrigin;

static int m_open(void *c, const char *h, embed_u16 p, embed_u32 t)
{
    (void)h;
    (void)p;
    (void)t;
    return ((MockOrigin *)c)->open_ret;
}
static embed_bool m_send(void *c, int cid, const void *d, embed_word l)
{
    (void)cid;
    (void)d;
    (void)l;
    return !((MockOrigin *)c)->send_fail;
}
static embed_word m_read(void *c, int cid, embed_u8 *buf, embed_word cap)
{
    (void)cid;
    MockOrigin *m = (MockOrigin *)c;
    embed_word avail = m->len - m->cursor;
    embed_word n = avail < cap ? avail : cap;
    if (m->throttle && n > m->throttle)
    {
        n = m->throttle;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (m->data + m->cursor), .bytes = (n));
    m->cursor += n;
    return n;
}
static embed_bool m_closed(void *c, int cid)
{
    (void)cid;
    MockOrigin *m = (MockOrigin *)c;
    return m->closes && m->cursor >= m->len;
}
// The origin sent its answer and its FIN before the first read.
static embed_bool m_closed_at_once(void *c, int cid)
{
    (void)cid;
    return ((MockOrigin *)c)->closes;
}
static void m_close(void *c, int cid)
{
    MockOrigin *m = (MockOrigin *)c;
    m->close_calls++;
    m->last_closed = cid;
}

static embed_bool m_connected(void *c, int cid)
{
    (void)cid;
    return !((MockOrigin *)c)->silent && ((MockOrigin *)c)->open_ret >= 0;
}

static EdgeFetchTransport make_transport(MockOrigin *m)
{
    EdgeFetchTransport t;
    t.open = m_open;
    t.connected = m_connected;
    t.send = m_send;
    t.read = m_read;
    t.closed = m_closed;
    t.close = m_close;
    t.ctx = m;
    return t;
}

static EdgeFetchStatus run_fetch(EdgeFetch *f, const EdgeFetchTransport *t, embed_u32 now)
{
    for (int i = 0; i < 100000 && f->st == EDGE_FETCH_STATUS_PENDING; i++)
    {
        EdgeFetcher.pump(edge_fetch_work, f, t, now);
    }
    return f->st;
}

void test_fetch_content_length()
{
    static const char *R = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    4,
                    EMBED_TRUE,
                    7};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 1000));
    TEST_ASSERT_EQUAL_INT(200, f.status);
    TEST_ASSERT_EQUAL_UINT(5, f.body_len);
    TEST_ASSERT_EQUAL_MEMORY("hello", f.buf + f.body_off, 5);
}

void test_fetch_chunked()
{
    static const char *R =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    3,
                    EMBED_TRUE,
                    9};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 1000));
    TEST_ASSERT_EQUAL_INT(200, f.status);
    TEST_ASSERT_EQUAL_UINT(11, f.body_len);
    TEST_ASSERT_EQUAL_MEMORY("hello world", f.buf + f.body_off, 11);
}

void test_fetch_close_delimited()
{
    static const char *R = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody-till-close";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    0,
                    EMBED_TRUE,
                    5};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 1000));
    TEST_ASSERT_EQUAL_INT(200, f.status);
    TEST_ASSERT_EQUAL_MEMORY("body-till-close", f.buf + f.body_off, 15);
}

void test_fetch_oversize()
{
    static embed_u8 big[PROTOCORE_EDGE_FETCH_BUF + 1024];
    const char *head = "HTTP/1.1 200 OK\r\nContent-Length: 6000\r\n\r\n";
    embed_word hl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (head), .cap = MMGR_CARCER_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (big), .src = (head), .bytes = (hl));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big + hl), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(big) - hl));
    MockOrigin m = {big, EMBED_SIZEOF(big), 0, 0, EMBED_FALSE, 3};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_OVERSIZE, run_fetch(&f, &t, 1000));
}

// RFC 9112 sec 6.3: the close of the origin ends an answer with no length. An answer longer than the buffer is not
// whole at the close, and the fetch never gives a part of it as the answer.
void test_a_close_does_not_make_a_cut_answer_whole(void)
{
    static embed_u8 big[PROTOCORE_EDGE_FETCH_BUF + 1u];
    static const char HEAD[] = "HTTP/1.1 200 OK\r\n\r\n";
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = (embed_u8)'x', .bytes = EMBED_SIZEOF(big));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = big, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    MockOrigin m = {.data = big, .len = EMBED_SIZEOF(big), .closes = EMBED_TRUE, .open_ret = 3};
    EdgeFetchTransport t = make_transport(&m);
    t.closed = m_closed_at_once;
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_PENDING, f.st);
    f.sent = EMBED_TRUE;
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_OVERSIZE, run_fetch(&f, &t, 1000));

    m = (MockOrigin){.data = big, .len = EMBED_SIZEOF(big) - 2u, .closes = EMBED_TRUE, .open_ret = 3};
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    f.sent = EMBED_TRUE;
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 1000));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(big) - 2u - (EMBED_SIZEOF(HEAD) - 1u), f.body_len);
}

void test_fetch_timeout()
{
    static const char *R = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    0,
                    EMBED_FALSE,
                    2};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    EdgeFetchStatus edge_fetcher_status = EdgeFetcher.pump(edge_fetch_work, &f, &t, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_PENDING, edge_fetcher_status);
    EdgeFetchStatus edge_fetcher_status2 =
        EdgeFetcher.pump(edge_fetch_work, &f, &t, 1000 + PROTOCORE_EDGE_FETCH_TIMEOUT_MS);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, edge_fetcher_status2);
}

void test_fetch_open_fail()
{
    MockOrigin m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, -1};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, f.st);
}

void test_resp_complete_unit()
{
    embed_word hl = 0;
    const char *partial = "HTTP/1.1 200 OK\r\nContent-Len";
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)partial,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (partial), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok);
    TEST_ASSERT_EQUAL_UINT(0, hl);

    const char *cl = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    embed_bool edge_fetcher_ok2 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)cl,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cl), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok2);
    const char *cl_short = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab";
    embed_bool edge_fetcher_ok3 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)cl_short,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cl_short), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok3);

    const char *ch_inc = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
    embed_bool edge_fetcher_ok4 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)ch_inc,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ch_inc), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok4);
    const char *ch_ok = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    embed_bool edge_fetcher_ok5 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)ch_ok,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ch_ok), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok5);

    const char *cd = "HTTP/1.1 200 OK\r\n\r\nsome body";
    embed_bool edge_fetcher_ok6 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)cd,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cd), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok6);
    embed_bool edge_fetcher_ok7 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)cd,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cd), .cap = MMGR_CARCER_MAX), EMBED_TRUE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok7);
}

// Begin a fetch of @p request at time zero from the origin @p m.
static void fetch_begin(EdgeFetch *f, const EdgeFetchTransport *t, const char *request, embed_word len)
{
    EdgeFetcher.begin(edge_fetch_work, f, t, "h", 80, request, len, 0u);
}

// A request that is absent, empty or longer than the buffer fails before the dial.
void test_a_request_that_does_not_fit_fails_at_once(void)
{
    static char big[PROTOCORE_EDGE_FETCH_BUF + 1u];
    MockOrigin m = {.open_ret = 7};
    const EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    fetch_begin(&f, &t, EMBED_NULL, 5u);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, f.st);
    fetch_begin(&f, &t, "GET", 0u);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, f.st);
    fetch_begin(&f, &t, big, EMBED_SIZEOF(big));
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, f.st);
}

// The name of the origin resolves later, or never. The fetch goes on with the first connection, and it ends at its time
// limit.
void test_a_fetch_waits_for_the_name_of_its_origin(void)
{
    static const char ANSWER[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    MockOrigin m = {
        .data = (const embed_u8 *)ANSWER, .len = EMBED_SIZEOF(ANSWER) - 1u, .open_ret = PROTOCORE_EDGE_FETCH_OPEN_BUSY};
    const EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    fetch_begin(&f, &t, "GET", 3u);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_PENDING, EdgeFetcher.pump(edge_fetch_work, &f, &t, 1u));
    m.open_ret = 7;
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 2u));

    m.open_ret = PROTOCORE_EDGE_FETCH_OPEN_BUSY;
    fetch_begin(&f, &t, "GET", 3u);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED,
                      EdgeFetcher.pump(edge_fetch_work, &f, &t, PROTOCORE_EDGE_FETCH_TIMEOUT_MS));
    fetch_begin(&f, &t, "GET", 3u);
    m.open_ret = -1;
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, EdgeFetcher.pump(edge_fetch_work, &f, &t, 1u));
}

// An origin that does not answer the dial ends the fetch at its time limit.
void test_a_silent_origin_ends_the_fetch_at_its_limit(void)
{
    MockOrigin m = {.open_ret = 7, .silent = EMBED_TRUE};
    const EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    fetch_begin(&f, &t, "GET", 3u);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_PENDING,
                      EdgeFetcher.pump(edge_fetch_work, &f, &t, PROTOCORE_EDGE_FETCH_TIMEOUT_MS - 1u));
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED,
                      EdgeFetcher.pump(edge_fetch_work, &f, &t, PROTOCORE_EDGE_FETCH_TIMEOUT_MS));
}

// RFC 9112 sec 6.3: a 204 and a 304 end at the header section. The Content-Length of a 304 tells of the body that a 200
// has (RFC 9110 sec 8.6), and the origin sends none.
void test_an_answer_with_no_body_ends_at_its_header_section(void)
{
    static const struct
    {
        const char *answer;
        embed_bool whole;
    } ROWS[] = {
        {"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", EMBED_TRUE},
        {"HTTP/1.1 204 No Content\r\n\r\n", EMBED_TRUE},
        {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", EMBED_FALSE},
        {"HTTP/1.1 304 Not Modified\r\n", EMBED_FALSE},
        {"304\r\n\r\n", EMBED_FALSE},
        {"\n\r\n", EMBED_FALSE},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe", EMBED_FALSE},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r", EMBED_FALSE},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); k++)
    {
        embed_word head_len = 0u;
        const embed_bool whole = EdgeFetcher.edge_resp_complete(
            edge_fetch_work, (const embed_u8 *)ROWS[k].answer,
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ROWS[k].answer, .cap = MMGR_CARCER_MAX), EMBED_FALSE,
            &head_len);
        TEST_ASSERT_EQUAL_MESSAGE(ROWS[k].whole, whole, ROWS[k].answer);
    }
}

void test_fetch_send_fail()
{
    MockOrigin m = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, 4};
    m.send_fail = EMBED_TRUE;
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_PENDING, f.st);
    EdgeFetchStatus edge_fetcher_status = EdgeFetcher.pump(edge_fetch_work, &f, &t, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, edge_fetcher_status);
    TEST_ASSERT_EQUAL_INT(4, f.cid);
}

void test_fetch_end_releases_once()
{
    static const char *R = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    0,
                    EMBED_TRUE,
                    11};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 1000));
    EdgeFetcher.end(edge_fetch_work, &f, &t);
    TEST_ASSERT_EQUAL_INT(1, m.close_calls);
    TEST_ASSERT_EQUAL_INT(11, m.last_closed);
    TEST_ASSERT_EQUAL_INT(-1, f.cid);
    EdgeFetcher.end(edge_fetch_work, &f, &t);
    TEST_ASSERT_EQUAL_INT(1, m.close_calls);

    MockOrigin m2 = {(const embed_u8 *)"", 0, 0, 0, EMBED_FALSE, -1};
    EdgeFetchTransport t2 = make_transport(&m2);
    EdgeFetch f2;
    EdgeFetcher.begin(edge_fetch_work, &f2, &t2, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    EdgeFetcher.end(edge_fetch_work, &f2, &t2);
    TEST_ASSERT_EQUAL_INT(0, m2.close_calls);
}

void test_fetch_pump_after_terminal_is_inert()
{
    static const char *R = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    0,
                    EMBED_TRUE,
                    6};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, run_fetch(&f, &t, 1000));
    embed_word got_before = f.got;
    EdgeFetchStatus edge_fetcher_status = EdgeFetcher.pump(edge_fetch_work, &f, &t, 9999999);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_DONE, edge_fetcher_status);
    TEST_ASSERT_EQUAL_UINT(got_before, f.got);
}

void test_fetch_malformed_status_line()
{
    static const char *R = "NOT-HTTP AT ALL\r\nX: y\r\n\r\nbody";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    0,
                    EMBED_TRUE,
                    3};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, run_fetch(&f, &t, 1000));
}

void test_fetch_closed_before_complete()
{
    static const char *R = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly-this";
    MockOrigin m = {(const embed_u8 *)R,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (R), .cap = MMGR_CARCER_MAX),
                    0,
                    0,
                    EMBED_TRUE,
                    8};
    EdgeFetchTransport t = make_transport(&m);
    EdgeFetch f;
    EdgeFetcher.begin(edge_fetch_work, &f, &t, "h", 80, "GET / HTTP/1.1\r\n\r\n", 18, 1000);
    TEST_ASSERT_EQUAL(EDGE_FETCH_STATUS_FAILED, run_fetch(&f, &t, 1000));
}

void test_chunked_hex_sizes()
{
    embed_word hl = 0;
    const char *lower = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)lower,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (lower), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok);
    const char *upper = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nB\r\n0123456789a\r\n0\r\n\r\n";
    embed_bool edge_fetcher_ok2 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)upper,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (upper), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok2);

    const char *no_lf = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1f";
    embed_bool edge_fetcher_ok3 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)no_lf,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (no_lf), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok3);

    const char *short_data = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
    embed_bool edge_fetcher_ok4 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)short_data,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (short_data), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok4);

    const char *not_hex = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
    embed_bool edge_fetcher_ok5 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)not_hex,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (not_hex), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok5);
}

// Whether the response in @p text is whole, with the connection still open.
static embed_bool resp_whole(const char *text)
{
    embed_word hl = 0;
    return EdgeFetcher.edge_resp_complete(edge_fetch_work, (const embed_u8 *)text,
                                          EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX),
                                          EMBED_FALSE, &hl);
}

// RFC 9112 sec 6.3: "the Transfer-Encoding overrides the Content-Length." A small length does not make an answer whole
// when its last chunk did not come. Thus the cache never keeps the start of a body.
void test_the_coding_decides_before_the_length(void)
{
    TEST_ASSERT_FALSE(
        resp_whole("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello"));
    TEST_ASSERT_TRUE(resp_whole("HTTP/1.1 200 OK\r\nContent-Length: 300\r\nTransfer-Encoding: chunked\r\n\r\n"
                                "5\r\nhello\r\n0\r\n\r\n"));
}

// RFC 9112 sec 6.3 and sec 7.1: a length that no buffer holds cannot complete. A run of digits that overflows the
// counter must not wrap to a small length, and so end the body early.
void test_a_length_past_the_counter_does_not_complete(void)
{
    // 2^64 + 1 wraps to 1 in a 64-bit counter
    TEST_ASSERT_FALSE(resp_whole("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551617\r\n\r\nx"));
    // 2^64 - 1, which wraps the sum of the head and the body
    TEST_ASSERT_FALSE(resp_whole("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nx"));
    // 16^16 wraps to 0 in a 64-bit counter, and a chunk of 0 is the last chunk
    TEST_ASSERT_FALSE(resp_whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n\r\n"));
    // 16^16 - 1 wraps the sum of the offset and the chunk
    TEST_ASSERT_FALSE(resp_whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n\r\n"));
    // a chunk size with an extension after it still completes
    TEST_ASSERT_TRUE(resp_whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;name=v\r\nabc\r\n0\r\n\r\n"));
    // the token of Transfer-Encoding is case-insensitive (RFC 9112 sec 7)
    TEST_ASSERT_TRUE(resp_whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, CHUNKED\r\n\r\n0\r\n\r\n"));
}

void test_chunked_trailers()
{
    embed_word hl = 0;
    const char *trailers = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                           "5\r\nhello\r\n0\r\nX-Checksum: abc\r\nX-Extra: 1\r\n\r\n";
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)trailers,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (trailers), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok);

    const char *cut = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                      "5\r\nhello\r\n0\r\nX-Checksum: abc\r\n";
    embed_bool edge_fetcher_ok2 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)cut,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cut), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok2);

    const char *unterminated = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                               "0\r\nX-Checksum: abc";
    embed_bool edge_fetcher_ok3 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)unterminated,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (unterminated), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok3);

    const char *at_end = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    embed_bool edge_fetcher_ok4 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)at_end,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (at_end), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok4);

    const char *bare_cr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\rX\r\n\r\n";
    embed_bool edge_fetcher_ok5 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)bare_cr,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (bare_cr), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok5);
}

void test_head_end_near_miss_separators()
{
    embed_word hl = 0;
    const char *lone_cr = "HTTP/1.1 200 OK\rX: y\r\n";
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)lone_cr,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (lone_cr), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok);
    TEST_ASSERT_EQUAL_UINT(0, hl);
    const char *crlf_cr = "HTTP/1.1 200 OK\r\n\rX";
    embed_bool edge_fetcher_ok2 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)crlf_cr,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (crlf_cr), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok2);
    const char *lflf = "HTTP/1.1 200 OK\n\nbody";
    embed_bool edge_fetcher_ok3 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)lflf,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (lflf), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok3);
}

void test_unusable_framing_headers_fall_through()
{
    embed_word hl = 0;

    const char *bad_cl = "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nbody";
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)bad_cl,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (bad_cl), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok);
    embed_bool edge_fetcher_ok2 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)bad_cl,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (bad_cl), .cap = MMGR_CARCER_MAX), EMBED_TRUE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok2);

    const char *cl_junk = "HTTP/1.1 200 OK\r\nContent-Length: 4bogus\r\n\r\nabcd";
    embed_bool edge_fetcher_ok3 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)cl_junk,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (cl_junk), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok3);

    const char *te_gzip = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nrawbytes";
    embed_bool edge_fetcher_ok4 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)te_gzip,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (te_gzip), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok4);
    embed_bool edge_fetcher_ok5 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)te_gzip,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (te_gzip), .cap = MMGR_CARCER_MAX), EMBED_TRUE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok5);
}

void test_transfer_encoding_case_and_length_bounds()
{
    embed_word hl = 0;
    const char *mixed = "HTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n0\r\n\r\n";
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)mixed,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (mixed), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok);

    const char *punct = "HTTP/1.1 200 OK\r\nTransfer-Encoding: x-1_2, chunked\r\n\r\n0\r\n\r\n";
    embed_bool edge_fetcher_ok2 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)punct,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (punct), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok2);

    const char *overlong = "HTTP/1.1 200 OK\r\n"
                           "Transfer-Encoding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, chunked\r\n"
                           "\r\nbody";
    embed_bool edge_fetcher_ok3 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)overlong,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (overlong), .cap = MMGR_CARCER_MAX), EMBED_FALSE, &hl);
    TEST_ASSERT_FALSE(edge_fetcher_ok3);
    embed_bool edge_fetcher_ok4 = EdgeFetcher.edge_resp_complete(
        edge_fetch_work, (const embed_u8 *)overlong,
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (overlong), .cap = MMGR_CARCER_MAX), EMBED_TRUE, &hl);
    TEST_ASSERT_TRUE(edge_fetcher_ok4);
}
