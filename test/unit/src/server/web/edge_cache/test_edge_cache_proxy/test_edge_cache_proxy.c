// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the edge-cache server glue (server/web/edge_cache/edge_cache_proxy.h).
//
// The first cases need no origin server. They cover the bounds and the refusals of the route map, the counters
// after a reset, and the purge of an empty store. The cases of the fetch path send the request of a client
// through the server. The peer of the host link answers as the origin.
//
// The map table has PROTOCORE_EDGE_MAP_MAX entries. The case for its bound fills the table. It then shows
// that the next map is a refusal, and that each route stays as it was.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "rx_feed.h"
#include "server/clock/clock.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_proxy/edge_cache_proxy.h"

#include <unity.h>

void setUp(void)
{
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
}
void tearDown(void)
{
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
}

// A reset returns every counter to zero. The cases below then count from zero.
void test_reset_zeroes_every_counter(void)
{
    EdgeCacheStats st;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &st);
    TEST_ASSERT_EQUAL_UINT32(0, st.hits);
    TEST_ASSERT_EQUAL_UINT32(0, st.misses);
    TEST_ASSERT_EQUAL_UINT32(0, st.revalidations_304);
    TEST_ASSERT_EQUAL_UINT32(0, st.replaces_200);
    TEST_ASSERT_EQUAL_UINT32(0, st.stores);
    TEST_ASSERT_EQUAL_UINT32(0, st.evictions);
    TEST_ASSERT_EQUAL_UINT32(0, st.purges);
    TEST_ASSERT_EQUAL_UINT64(0, st.bytes_stored);
}

// A map needs both a prefix and an origin. Neither is optional and a null is refused and not
// stored as an empty route that would match every path.
void test_a_map_needs_both_a_prefix_and_an_origin(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), NULL, "http://origin.local");
    TEST_ASSERT_FALSE(edge_proxy_ok);
    embed_bool edge_proxy_ok2 = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", NULL);
    TEST_ASSERT_FALSE(edge_proxy_ok2);
    embed_bool edge_proxy_ok3 = EdgeProxy.map(protocore_edge_cache_proxy_span(), NULL, NULL);
    TEST_ASSERT_FALSE(edge_proxy_ok3);
}

// A plain http origin maps. This is the shape the header documents:
// "/cdn/" -> "http://origin.local".
void test_a_plain_http_origin_maps(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "http://origin.local");
    TEST_ASSERT_TRUE(edge_proxy_ok);
}

// PROTOCORE_EDGE_MAP_MAX route maps fit and the next one is refused. Thus a full table cannot
// silently drop a route the application believes it registered.
void test_the_map_table_is_bounded(void)
{
    static const char *const prefix[PROTOCORE_EDGE_MAP_MAX] = {"/a/", "/b/", "/c/", "/d/"};
    for (uint32_t i = 0; i < PROTOCORE_EDGE_MAP_MAX; i++)
    {
        embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), prefix[i], "http://origin.local");
        TEST_ASSERT_TRUE(edge_proxy_ok);
    }
    embed_bool edge_proxy_ok2 = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/e/", "http://origin.local");
    TEST_ASSERT_FALSE(edge_proxy_ok2);

    // and a reset frees the table again
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
    embed_bool edge_proxy_ok3 = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/e/", "http://origin.local");
    TEST_ASSERT_TRUE(edge_proxy_ok3);
}

// A prefix longer than the map's own field is refused and not stored truncated: a truncated
// prefix matches more paths than the caller asked for.
void test_an_overlong_prefix_is_refused(void)
{
    char huge[256];
    for (uint32_t i = 0; i < sizeof(huge) - 1u; i++)
    {
        huge[i] = 'x';
    }
    huge[sizeof(huge) - 1u] = '\0';
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), huge, "http://origin.local");
    TEST_ASSERT_FALSE(edge_proxy_ok);
}

// A malformed origin URL is refused. Thus a route can never point at something the fetch path cannot
// dial.
void test_a_malformed_origin_is_refused(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "not-a-url");
    TEST_ASSERT_FALSE(edge_proxy_ok);
    embed_bool edge_proxy_ok2 = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "");
    TEST_ASSERT_FALSE(edge_proxy_ok2);
}

// Purging an empty store reports nothing purged and not claiming a hit, and the counter agrees.
void test_purging_an_empty_store_purges_nothing(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.purge(protocore_edge_cache_proxy_span(), "/nothing/here");
    TEST_ASSERT_FALSE(edge_proxy_ok);
    uint32_t edge_proxy_n = EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), "/nothing/");
    TEST_ASSERT_EQUAL_UINT32(0, edge_proxy_n);
    EdgeCacheStats st;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &st);
    TEST_ASSERT_EQUAL_UINT32(0, st.purges);
}

// A null key is refused and not dereferenced.
void test_purge_refuses_a_null_key(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.purge(protocore_edge_cache_proxy_span(), NULL);
    TEST_ASSERT_FALSE(edge_proxy_ok);
    uint32_t edge_proxy_n = EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), NULL);
    TEST_ASSERT_EQUAL_UINT32(0, edge_proxy_n);
}

// ---------------------------------------------------------------------------
// The fetch path, with the peer of the host link as the origin
// ---------------------------------------------------------------------------

// The octets of a field value that is longer than each buffer of the proxy.
#define X40 "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
#define X160 X40 X40 X40 X40

#define ANSWER_HEAD "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n"

// More passes of the server loop than a fetch and its answer take.
#define FETCH_PASSES 24u

// Set the time, and the stamp of it that the server reads.
static void time_set(uint32_t ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static void origin_begin(void)
{
    time_set(1000u);
    host_peer_begin();
    EdgeProxy.enable(protocore_edge_cache_proxy_span());
    TEST_ASSERT_TRUE(EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "http://10.0.0.5:8080"));
}

// Give entry @p slot of the pool a new connection.
static void connection_open(uint8_t slot)
{
    conn_pool[slot] = (TcpConn){0};
    conn_pool[slot].id = slot;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
               .value = CONN_ACTIVE);
    conn_pool[slot].proto = PROTO_HTTP;
    conn_pool[slot].last_activity_ms = Clock.ms;
    conn_pool[slot].pcb = slot == 0u ? protocore_net_host_pcb() : host_peer_test_open();
    HttpConnV.slot = slot;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
}

// Run the server until each fetch and each answer is over.
static void server_passes(void)
{
    for (uint32_t pass = 0u; pass < FETCH_PASSES; pass++)
    {
        for (uint8_t slot = 0u; slot < 2u; slot++)
        {
            HttpConnV.slot = slot;
            HttpConn.parse(protocore_http_conn_span());
        }
        service_once(0); // the pass that a worker runs, also after begin_http() started the workers
        host_peer_pump();
    }
}

// Send @p request on a new connection. The origin gives @p answer to a fetch, or refuses it where @p answer is NULL.
static void client_gets(const char *request, const char *answer)
{
    protocore_net_host_reply_reset();
    host_peer_syn_answer(8080u, answer != NULL ? HOST_PEER_SYN_ACCEPT : HOST_PEER_SYN_REFUSE);
    connection_open(0u);
    if (answer != NULL)
    {
        protocore_net_host_arm_reply(answer,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = answer, .cap = MMGR_CARCER_MAX));
    }
    push_str(0u, request);
    server_passes();
}

static embed_bool client_got(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                      .other = text, .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE);
}

#define REQUEST_FR "GET /cdn/a HTTP/1.1\r\nHost: h\r\nAccept-Language: fr\r\n\r\n"
#define REQUEST_DE "GET /cdn/a HTTP/1.1\r\nHost: h\r\nAccept-Language: de\r\n\r\n"

// The first answer of the origin goes to the first client. The second client then gets the second answer, thus the
// cache did not serve the first one again.
static void each_client_gets_its_own(const char *first, const char *second_request)
{
    origin_begin();
    client_gets(REQUEST_FR, first);
    TEST_ASSERT_TRUE_MESSAGE(client_got("first"), "the first client got no answer");
    client_gets(second_request, ANSWER_HEAD "\r\nother");
    TEST_ASSERT_FALSE_MESSAGE(client_got("first"), "the cache served an answer that it must not serve");
    TEST_ASSERT_TRUE_MESSAGE(client_got("other"), "the second client got no answer");
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
}

// RFC 9111 sec 4: a fresh answer with no limit on it serves the next request with no fetch.
void test_rfc9111_a_fresh_answer_serves_the_next_client(void)
{
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
    TEST_ASSERT_TRUE(client_got("X-Cache: MISS"));
    client_gets(REQUEST_FR, ANSWER_HEAD "\r\nother");
    TEST_ASSERT_TRUE(client_got("first"));
    TEST_ASSERT_TRUE(client_got("X-Cache: HIT"));
}

// RFC 9111 sec 5.2.2.5 and sec 5.2.2.7: a shared cache does not store an answer with no-store or private. The length
// of the field does not change that.
void test_rfc9111_a_long_cache_control_still_forbids_the_store(void)
{
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: max-age=600, no-store\r\n\r\nfirst", REQUEST_FR);
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: max-age=600, x=\"" X160 "\", no-store\r\n\r\nfirst",
                             REQUEST_FR);
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: max-age=600, x=\"" X160 "\", private\r\n\r\nfirst",
                             REQUEST_FR);
}

// RFC 9110 sec 5.3: the lines of one list field are one list, in their order.
void test_rfc9110_each_line_of_a_list_field_counts(void)
{
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: max-age=600\r\nCache-Control: no-store\r\n\r\nfirst",
                             REQUEST_FR);
    each_client_gets_its_own(
        ANSWER_HEAD "Cache-Control: max-age=600\r\nVary: Accept\r\nVary: Accept-Language\r\n\r\nfirst", REQUEST_DE);
}

// RFC 9111 sec 4.1: an answer that varies serves only a request with the same field values. The length of the Vary
// field does not change that.
void test_rfc9111_a_long_vary_does_not_serve_another_request(void)
{
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: max-age=600\r\nVary: Accept-Language\r\n\r\nfirst",
                             REQUEST_DE);
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: max-age=600\r\nVary: X-" X40 ", X-" X40
                                         ", Accept-Language\r\n\r\nfirst",
                             REQUEST_DE);
}

// RFC 9111 sec 5.2.2.4: an answer with no-cache serves no other request before the origin validates it.
void test_rfc9111_no_cache_asks_the_origin_each_time(void)
{
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: no-cache\r\n\r\nfirst", REQUEST_FR);
    each_client_gets_its_own(ANSWER_HEAD "Cache-Control: no-cache, max-age=600\r\nETag: \"a\"\r\n\r\nfirst",
                             REQUEST_FR);
}

// RFC 9111 sec 4.2.4: a cache does not send a stale answer that a directive forbids. With no such directive, a stale
// copy answers while the origin is not there.
void test_rfc9111_a_directive_forbids_a_stale_answer(void)
{
    static const char *const FORBID[] = {
        ANSWER_HEAD "Cache-Control: no-cache\r\nETag: \"a\"\r\n\r\nfirst",
        ANSWER_HEAD "Cache-Control: max-age=1, must-revalidate\r\nETag: \"a\"\r\n\r\nfirst",
        ANSWER_HEAD "Cache-Control: max-age=1, proxy-revalidate\r\nETag: \"a\"\r\n\r\nfirst",
        ANSWER_HEAD "Cache-Control: s-maxage=1\r\nETag: \"a\"\r\n\r\nfirst",
    };
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=1\r\nETag: \"a\"\r\n\r\nfirst");
    time_set(3000u);
    client_gets(REQUEST_FR, NULL);
    TEST_ASSERT_TRUE(client_got("X-Cache: STALE"));
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
    for (size_t k = 0u; k < sizeof(FORBID) / sizeof(FORBID[0]); k++)
    {
        origin_begin();
        client_gets(REQUEST_FR, FORBID[k]);
        TEST_ASSERT_TRUE(client_got("first"));
        time_set(3000u);
        client_gets(REQUEST_FR, NULL);
        TEST_ASSERT_FALSE_MESSAGE(client_got("first"), FORBID[k]);
        TEST_ASSERT_TRUE_MESSAGE(client_got("502"), FORBID[k]);
        EdgeProxy.reset(protocore_edge_cache_proxy_span());
    }
}

// RFC 9111 sec 4.3.3: a full answer to a validation replaces the stored one. The same applies to a stored answer with
// no validator. Thus the next request finds the new answer, and not the stale one.
void test_a_new_answer_replaces_the_stale_one(void)
{
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=1\r\n\r\nfirst");
    time_set(3000u);
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother");
    TEST_ASSERT_TRUE(client_got("other"));
    client_gets(REQUEST_FR, ANSWER_HEAD "\r\nthird");
    TEST_ASSERT_TRUE(client_got("X-Cache: HIT"));
    TEST_ASSERT_TRUE(client_got("other"));
}

// An entry that a validation names stays in the store until the origin answers. Other answers that fill the store do
// not take it, thus the first client gets its own answer.
void test_an_entry_in_validation_keeps_its_answer(void)
{
    char request[] = "GET /alt/0 HTTP/1.1\r\nHost: h\r\n\r\n";
    origin_begin();
    TEST_ASSERT_TRUE(EdgeProxy.map(protocore_edge_cache_proxy_span(), "/alt/", "http://10.0.0.5:8081"));
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=1\r\nETag: \"a\"\r\n\r\nfirst");
    time_set(3000u);
    host_peer_syn_answer(8080u, HOST_PEER_SYN_ACCEPT);
    connection_open(0u);
    push_str(0u, REQUEST_FR);
    server_passes();
    const int origin = host_peer_conn_to(8080u);
    TEST_ASSERT_TRUE_MESSAGE(origin >= 0, "the validation did not go to the origin");
    for (uint32_t k = 0u; k <= PROTOCORE_EDGE_CACHE_SLOTS; k++)
    {
        // Explicit cast keeps the digit, because the store holds fewer than ten entries here
        request[9] = (char)('0' + (k % 10u));
        connection_open(1u);
        const int client = host_peer_conn_of(conn_pool[1].pcb);
        protocore_net_host_arm_reply(ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother",
                                     sizeof(ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother") - 1u);
        push_str(1u, request);
        server_passes();
        TEST_ASSERT_TRUE(client_got("other"));
        host_peer_reset(client); // the stack gives its block to the next connection
        host_peer_pump();
    }
    static const char VALID[] = "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=600\r\nETag: \"a\"\r\n\r\n";
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(sizeof(VALID) - 1u, host_peer_send(origin, VALID, sizeof(VALID) - 1u));
    host_peer_close(origin);
    server_passes();
    TEST_ASSERT_FALSE_MESSAGE(client_got("other"), "the client got the answer of another path");
    TEST_ASSERT_TRUE(client_got("first"));
}

// ---------------------------------------------------------------------------
// A connection that ends with an answer in flight
// ---------------------------------------------------------------------------

// A body with no end. It fills each window that the client gives.
static size_t endless_body(uint8_t *buf, size_t cap, void *ctx)
{
    (void)ctx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = (uint8_t)'Z', .bytes = cap);
    return cap;
}

static void send_endless(uint8_t slot, HttpReq *req)
{
    (void)req;
    send_chunked(slot, 200, "text/plain", endless_body, NULL);
}

// The connection of @p old ends, and a new client takes its entry of the pool before the server polls that entry.
static int entry_goes_to_a_new_client(int old)
{
    const uint8_t entry = conn_pool[0].id;
    host_peer_reset(old);
    host_peer_pump();
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span()); // the event of the end frees the entry
    const int client = host_peer_connect(80u);
    TEST_ASSERT_TRUE(client >= 0);
    TEST_ASSERT_EQUAL_INT_MESSAGE(client, host_peer_conn_of(conn_pool[entry].pcb), "the entry went to nobody");
    tcp_capture_reset();
    return client;
}

// Run the server on the events of its listener. The event of a request makes the server parse it.
static void listener_passes(void)
{
    for (uint32_t pass = 0u; pass < FETCH_PASSES; pass++)
    {
        service_once(0);
        host_peer_pump();
    }
}

static int listener_client(void)
{
    static embed_bool registered = EMBED_FALSE;
    time_set(1000u);
    host_peer_begin();
    // The server keeps the port that it registered. Thus only the first start gives it one.
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, registered ? proto_begin(NULL) : begin_http(80u, NULL));
    registered = EMBED_TRUE;
    const int client = host_peer_connect(80u);
    TEST_ASSERT_TRUE(client >= 0);
    return client;
}

static void listener_end(void)
{
    stop();
    host_peer_pump();
}

void test_a_new_connection_gets_no_rest_of_an_old_body(void)
{
    static const char REQUEST[] = "GET /endless HTTP/1.1\r\nHost: h\r\n\r\n";
    on_http("/endless", HTTP_GET, send_endless);
    const int client = listener_client();
    host_peer_hold(client, EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(sizeof(REQUEST) - 1u, host_peer_send(client, REQUEST, sizeof(REQUEST) - 1u));
    listener_passes();
    TEST_ASSERT_TRUE_MESSAGE(protocore_resp_holds_slot(0u), "the body did not wait for the window");
    (void)entry_goes_to_a_new_client(client);
    listener_passes();
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, tcp_captured_len(), "the new client got the body of the old one");
    listener_end();
}

void test_a_new_connection_gets_no_answer_of_an_old_fetch(void)
{
    static const char ANSWER[] = ANSWER_HEAD "\r\nfirst";
    origin_begin();
    host_peer_syn_answer(8080u, HOST_PEER_SYN_ACCEPT);
    protocore_net_host_reply_reset();
    const int client = listener_client();
    TEST_ASSERT_EQUAL_size_t(sizeof(REQUEST_FR) - 1u, host_peer_send(client, REQUEST_FR, sizeof(REQUEST_FR) - 1u));
    listener_passes();
    const int origin = host_peer_conn_to(8080u);
    TEST_ASSERT_TRUE_MESSAGE(origin >= 0, "the fetch did not go to the origin");
    (void)entry_goes_to_a_new_client(client);
    (void)host_peer_send(origin, ANSWER, sizeof(ANSWER) - 1u);
    host_peer_close(origin);
    listener_passes();
    TEST_ASSERT_FALSE_MESSAGE(client_got("first"), "the new client got the answer of the old one");
    listener_end();
}

static uint32_t s_polls;
static embed_bool s_owns;

static embed_bool count_poll(uint8_t slot)
{
    TEST_ASSERT_EQUAL_UINT8(0u, slot);
    s_polls++;
    return s_owns;
}

// The poll of a connection asks the fetch first. A fetch that owns the connection stops the poll there, thus the parser
// state of the request stays. A connection with no fetch goes on to its request.
void test_the_poll_of_a_connection_asks_the_fetch_first(void)
{
    s_polls = 0u;
    HttpV.edge_poll = count_poll;
    Http.set_edge_poll(protocore_http_span());
    http_pool[0].slot_id = 0u;

    s_owns = EMBED_TRUE;
    HttpV.slot = 0u;
    Http.poll_slot(protocore_http_span());
    TEST_ASSERT_EQUAL_UINT32(1u, s_polls);

    s_owns = EMBED_FALSE;
    HttpV.slot = 0u;
    Http.poll_slot(protocore_http_span());
    TEST_ASSERT_EQUAL_UINT32(2u, s_polls);

    HttpV.edge_poll = NULL;
    Http.set_edge_poll(protocore_http_span());
    HttpV.slot = 0u;
    Http.poll_slot(protocore_http_span());
    TEST_ASSERT_EQUAL_UINT32(2u, s_polls);
}
