// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/client/client.h"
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

static void client_gets(const char *request, const char *answer);
static embed_bool client_got(const char *text);

// The build has the edge cache, and the application did not start it. The server then answers each request from its
// routes. This case comes first, because the start of the cache lasts to the end of the program.
void test_a_request_before_the_cache_starts(void)
{
    host_peer_begin();
    client_gets("GET /cdn/a HTTP/1.1\r\nHost: h\r\n\r\n", EMBED_NULL);
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 404 "));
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

// A map needs a prefix and an origin. A EMBED_NULL in place of one gets a refusal, because an empty route matches each
// path.
void test_a_map_needs_both_a_prefix_and_an_origin(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), EMBED_NULL, "http://origin.local");
    TEST_ASSERT_FALSE(edge_proxy_ok);
    embed_bool edge_proxy_ok2 = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", EMBED_NULL);
    TEST_ASSERT_FALSE(edge_proxy_ok2);
    embed_bool edge_proxy_ok3 = EdgeProxy.map(protocore_edge_cache_proxy_span(), EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_FALSE(edge_proxy_ok3);
}

// A plain http origin maps. This is the shape the header documents:
// "/cdn/" -> "http://origin.local".
void test_a_plain_http_origin_maps(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "http://origin.local");
    TEST_ASSERT_TRUE(edge_proxy_ok);
}

// PROTOCORE_EDGE_MAP_MAX route maps fit, and the next one gets a refusal. Thus the application knows that a full table
// did not take its route.
void test_the_map_table_is_bounded(void)
{
    static const char *const prefix[PROTOCORE_EDGE_MAP_MAX] = {"/a/", "/b/", "/c/", "/d/"};
    for (embed_u32 i = 0; i < PROTOCORE_EDGE_MAP_MAX; i++)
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

// A prefix longer than the field of the map gets a refusal. A cut prefix matches more paths than the caller asked for.
void test_an_overlong_prefix_is_refused(void)
{
    char huge[256];
    for (embed_u32 i = 0; i < EMBED_SIZEOF(huge) - 1u; i++)
    {
        huge[i] = 'x';
    }
    huge[EMBED_SIZEOF(huge) - 1u] = '\0';
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), huge, "http://origin.local");
    TEST_ASSERT_FALSE(edge_proxy_ok);
}

// A malformed origin URL gets a refusal. Thus each route has an origin that a fetch can dial.
void test_a_malformed_origin_is_refused(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "not-a-url");
    TEST_ASSERT_FALSE(edge_proxy_ok);
    embed_bool edge_proxy_ok2 = EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", "");
    TEST_ASSERT_FALSE(edge_proxy_ok2);
}

// The purge of an empty store reports no entry, and the counter stays at zero.
void test_purging_an_empty_store_purges_nothing(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.purge(protocore_edge_cache_proxy_span(), "/nothing/here");
    TEST_ASSERT_FALSE(edge_proxy_ok);
    embed_u32 edge_proxy_n = EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), "/nothing/");
    TEST_ASSERT_EQUAL_UINT32(0, edge_proxy_n);
    EdgeCacheStats st;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &st);
    TEST_ASSERT_EQUAL_UINT32(0, st.purges);
}

// A EMBED_NULL key gets a refusal.
void test_purge_refuses_a_null_key(void)
{
    embed_bool edge_proxy_ok = EdgeProxy.purge(protocore_edge_cache_proxy_span(), EMBED_NULL);
    TEST_ASSERT_FALSE(edge_proxy_ok);
    embed_u32 edge_proxy_n = EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), EMBED_NULL);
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
static void time_set(embed_u32 ms)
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
static void connection_open(embed_u8 slot)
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
    for (embed_u32 pass = 0u; pass < FETCH_PASSES; pass++)
    {
        for (embed_u8 slot = 0u; slot < 2u; slot++)
        {
            HttpConnV.slot = slot;
            HttpConn.parse(protocore_http_conn_span());
        }
        service_once(0); // the pass that a worker runs, also after begin_http() started the workers
        host_peer_pump();
    }
}

// Send @p request on a new connection. The origin gives @p answer to a fetch, or refuses it where @p answer is
// EMBED_NULL.
static void client_gets(const char *request, const char *answer)
{
    protocore_net_host_reply_reset();
    host_peer_syn_answer(8080u, answer != EMBED_NULL ? HOST_PEER_SYN_ACCEPT : HOST_PEER_SYN_REFUSE);
    connection_open(0u);
    if (answer != EMBED_NULL)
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
    client_gets(REQUEST_FR, EMBED_NULL);
    TEST_ASSERT_TRUE(client_got("X-Cache: STALE"));
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
    for (embed_word k = 0u; k < EMBED_SIZEOF(FORBID) / EMBED_SIZEOF(FORBID[0]); k++)
    {
        origin_begin();
        client_gets(REQUEST_FR, FORBID[k]);
        TEST_ASSERT_TRUE(client_got("first"));
        time_set(3000u);
        client_gets(REQUEST_FR, EMBED_NULL);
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
    for (embed_u32 k = 0u; k <= PROTOCORE_EDGE_CACHE_SLOTS; k++)
    {
        // Explicit cast keeps the digit, because the store holds fewer than ten entries here
        request[9] = (char)('0' + (k % 10u));
        connection_open(1u);
        const int client = host_peer_conn_of(conn_pool[1].pcb);
        protocore_net_host_arm_reply(ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother",
                                     EMBED_SIZEOF(ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother") - 1u);
        push_str(1u, request);
        server_passes();
        TEST_ASSERT_TRUE(client_got("other"));
        host_peer_reset(client); // the stack gives its block to the next connection
        host_peer_pump();
    }
    static const char VALID[] = "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=600\r\nETag: \"a\"\r\n\r\n";
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(VALID) - 1u, host_peer_send(origin, VALID, EMBED_SIZEOF(VALID) - 1u));
    host_peer_close(origin);
    server_passes();
    TEST_ASSERT_FALSE_MESSAGE(client_got("other"), "the client got the answer of another path");
    TEST_ASSERT_TRUE(client_got("first"));
}

// ---------------------------------------------------------------------------
// A connection that ends with an answer in flight
// ---------------------------------------------------------------------------

// A body with no end. It fills each window that the client gives.
static embed_word endless_body(embed_u8 *buf, embed_word cap, void *ctx)
{
    (void)ctx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = (embed_u8)'Z', .bytes = cap);
    return cap;
}

static void send_endless(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_chunked(slot, 200, "text/plain", endless_body, EMBED_NULL);
}

// The connection of @p old ends, and a new client takes its entry of the pool before the server polls that entry.
static int entry_goes_to_a_new_client(int old)
{
    const embed_u8 entry = conn_pool[0].id;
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
    for (embed_u32 pass = 0u; pass < FETCH_PASSES; pass++)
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
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, registered ? proto_begin(EMBED_NULL) : begin_http(80u, EMBED_NULL));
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
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(REQUEST) - 1u, host_peer_send(client, REQUEST, EMBED_SIZEOF(REQUEST) - 1u));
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
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(REQUEST_FR) - 1u,
                             host_peer_send(client, REQUEST_FR, EMBED_SIZEOF(REQUEST_FR) - 1u));
    listener_passes();
    const int origin = host_peer_conn_to(8080u);
    TEST_ASSERT_TRUE_MESSAGE(origin >= 0, "the fetch did not go to the origin");
    (void)entry_goes_to_a_new_client(client);
    (void)host_peer_send(origin, ANSWER, EMBED_SIZEOF(ANSWER) - 1u);
    host_peer_close(origin);
    listener_passes();
    TEST_ASSERT_FALSE_MESSAGE(client_got("first"), "the new client got the answer of the old one");
    listener_end();
}

// ---------------------------------------------------------------------------
// The fields and the bodies that the proxy passes on
// ---------------------------------------------------------------------------

static EdgeCacheStats stats_now(void)
{
    EdgeCacheStats st;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &st);
    return st;
}

// RFC 9111 sec 5.2: a proxy passes each cache directive on, and the Vary field with it. This applies to the first
// answer and to each one from the cache.
void test_rfc9111_the_client_gets_the_cache_directives(void)
{
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=600, public\r\nVary: Accept-Language\r\n"
                                        "Content-Encoding: gzip\r\nAge: 7\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                                        "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\nfirst");
    static const char *const FIELDS[] = {"Cache-Control: max-age=600, public\r\n",
                                         "Vary: Accept-Language\r\n",
                                         "Content-Encoding: gzip\r\n",
                                         "Age: 7\r\n",
                                         "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n",
                                         "Content-Type: text/plain\r\n"};
    for (embed_u32 round = 0u; round < 2u; round++)
    {
        for (embed_word k = 0u; k < EMBED_SIZEOF(FIELDS) / EMBED_SIZEOF(FIELDS[0]); k++)
        {
            TEST_ASSERT_TRUE_MESSAGE(client_got(FIELDS[k]), FIELDS[k]);
        }
        client_gets(REQUEST_FR, EMBED_NULL);
        TEST_ASSERT_TRUE(client_got("X-Cache: HIT"));
    }
}

// An answer that the cache does not store goes on with its directives. A list that does not fit the answer becomes
// no-store, thus a client that did not get a directive cannot act against it.
void test_an_answer_past_the_cache_has_its_directives(void)
{
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: no-store\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("Cache-Control: no-store\r\n"));
    TEST_ASSERT_TRUE(client_got("X-Cache: MISS"));

    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=60, x=\"" X40 X40 X40 "\"\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("max-age=60, x=\"" X40 X40 X40 "\"\r\n"));
    TEST_ASSERT_TRUE(client_got("first"));
    TEST_ASSERT_EQUAL_UINT32(0u, stats_now().stores);

    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=60, x=\"" X160 X160 "\"\r\n\r\nfirst");
    TEST_ASSERT_FALSE(client_got("max-age=60"));
    TEST_ASSERT_TRUE(client_got("Cache-Control: no-store\r\n"));
    TEST_ASSERT_TRUE(client_got("first"));

    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=60\r\nVary: " X160 X160 "\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("Cache-Control: no-store\r\n"));
    TEST_ASSERT_TRUE(client_got("first"));
}

// A redirect goes on with its target. One whose target does not fit is a 502, because it leads nowhere.
void test_a_redirect_goes_on_with_its_target(void)
{
    origin_begin();
    client_gets(REQUEST_FR, "HTTP/1.1 301 Moved Permanently\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 301 Moved Permanently\r\n"));
    TEST_ASSERT_TRUE(client_got("Location: /other\r\n"));
    client_gets(REQUEST_FR, "HTTP/1.1 301 Moved Permanently\r\nLocation: /" X160 X160 "\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 Bad Gateway\r\n"));
    TEST_ASSERT_FALSE(client_got("Location"));
    client_gets(REQUEST_FR,
                "HTTP/1.1 301 Moved Permanently\r\nLocation: /" X160 X160 X160 X160 "\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
    client_gets(REQUEST_FR, "HTTP/1.1 404 Not Found\r\nContent-Encoding: " X160 X160 "\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
    client_gets(REQUEST_FR, "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnone");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 404 "));
    TEST_ASSERT_TRUE(client_got("Content-Type: application/octet-stream\r\n"));
    TEST_ASSERT_TRUE(client_got("none"));
}

// A 204 has no body (RFC 9110 sec 15.3.5). A 304 to a request with no condition is an error of the origin.
void test_an_answer_with_no_body(void)
{
    origin_begin();
    client_gets(REQUEST_FR, "HTTP/1.1 204 No Content\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 204 "));
    TEST_ASSERT_FALSE(client_got("Transfer-Encoding"));
    client_gets(REQUEST_FR, "HTTP/1.1 304 Not Modified\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
}

// A field that an entry cannot hold whole keeps the answer out of the cache.
void test_a_field_past_the_entry_keeps_the_answer_out(void)
{
    static const char *const LONG[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nCache-Control: max-age=600\r\nContent-Type: text/" X40 X40
        "\r\n\r\nfirst",
        ANSWER_HEAD "Cache-Control: max-age=600\r\nContent-Encoding: " X40 "\r\n\r\nfirst"};
    for (embed_word k = 0u; k < EMBED_SIZEOF(LONG) / EMBED_SIZEOF(LONG[0]); k++)
    {
        origin_begin();
        client_gets(REQUEST_FR, LONG[k]);
        TEST_ASSERT_TRUE(client_got("first"));
        TEST_ASSERT_EQUAL_UINT32(0u, stats_now().stores);
        EdgeProxy.reset(protocore_edge_cache_proxy_span());
    }
    origin_begin();
    client_gets(REQUEST_FR, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nCache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("Content-Type: application/octet-stream\r\n"));
    TEST_ASSERT_EQUAL_UINT32(1u, stats_now().stores);
}

// A body longer than an entry is a 502. The client never gets a part of it as the whole answer.
void test_a_body_past_the_entry_is_a_502(void)
{
    static char answer[PROTOCORE_EDGE_FETCH_BUF];
    static const char HEAD[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    EMBED_CALL(memor.set, MemoriaCfg, .dst = answer, .val = 'b', .bytes = EMBED_SIZEOF(answer));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = answer, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    EMBED_STATIC_ASSERT(EMBED_SIZEOF(HEAD) + PROTOCORE_EDGE_BODY_MAX + 1u < PROTOCORE_EDGE_FETCH_BUF,
                        "the fetch must hold the body");
    answer[EMBED_SIZEOF(HEAD) - 1u + PROTOCORE_EDGE_BODY_MAX + 1u] = '\0';
    origin_begin();
    client_gets(REQUEST_FR, answer);
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
    TEST_ASSERT_FALSE(client_got("bbbb"));
}

// RFC 9110 sec 8.6: a 304 can have the Content-Length of the stored body. The validation ends with its header section,
// and it does not wait for octets that do not come.
void test_a_304_with_a_length_ends_the_validation(void)
{
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=1\r\nETag: \"a\"\r\n\r\nfirst");
    time_set(3000u);
    client_gets(REQUEST_FR,
                "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nCache-Control: max-age=60\r\nETag: \"a\"\r\n\r\n");
    TEST_ASSERT_TRUE(client_got("X-Cache: REVALIDATED"));
    TEST_ASSERT_TRUE(client_got("Cache-Control: max-age=60\r\n"));
    TEST_ASSERT_TRUE(client_got("first"));
    TEST_ASSERT_EQUAL_UINT32(1u, stats_now().revalidations_304);
}

// RFC 9110 sec 9.3.2: the answer to a HEAD has the fields of a GET and no body.
void test_a_head_gets_the_fields_only(void)
{
    static const char REQUEST_HEAD[] = "HEAD /cdn/a HTTP/1.1\r\nHost: h\r\n\r\n";
    origin_begin();
    client_gets(REQUEST_HEAD, ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("X-Cache: MISS"));
    TEST_ASSERT_FALSE(client_got("first"));
    client_gets(REQUEST_HEAD, EMBED_NULL);
    TEST_ASSERT_TRUE(client_got("X-Cache: HIT"));
    TEST_ASSERT_FALSE(client_got("first"));
}

// The cache takes a GET or a HEAD of a path with an origin, with no Authorization and with a key that fits. Each other
// request goes to the routes of the server, and here none has it.
void test_the_cache_leaves_other_requests_alone(void)
{
    static const char *const OTHER[] = {
        "POST /cdn/a HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n",
        "GET /cdn/a HTTP/1.1\r\nHost: h\r\nAuthorization: Basic eA==\r\n\r\n",
        "GET /elsewhere HTTP/1.1\r\nHost: h\r\n\r\n",
        "GET /cdn/" X40 "?" X40 X40 " HTTP/1.1\r\nHost: h\r\n\r\n",
    };
    origin_begin();
    for (embed_word k = 0u; k < EMBED_SIZEOF(OTHER) / EMBED_SIZEOF(OTHER[0]); k++)
    {
        client_gets(OTHER[k], ANSWER_HEAD "\r\nfirst");
        TEST_ASSERT_FALSE_MESSAGE(client_got("first"), OTHER[k]);
        TEST_ASSERT_TRUE_MESSAGE(client_got("HTTP/1.1 404 "), OTHER[k]);
        TEST_ASSERT_EQUAL_UINT32(0u, stats_now().misses);
    }
    // An HTTP/1.0 request can have no Host field. Its key then has no host.
    client_gets("GET /cdn/a HTTP/1.0\r\n\r\n", ANSWER_HEAD "\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
}

static embed_u32 g_quiet_calls;

static void h_quiet(embed_u8 slot, HttpReq *req)
{
    (void)slot;
    (void)req;
    g_quiet_calls++;
}

// A route handler can send no answer. The server then ends the request, and the connection takes the next one.
void test_a_route_with_no_answer_ends_its_request(void)
{
    origin_begin();
    on_http("/quiet", HTTP_GET, h_quiet);
    g_quiet_calls = 0u;
    client_gets("GET /quiet HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "\r\nfirst");
    TEST_ASSERT_EQUAL_UINT32(1u, g_quiet_calls);
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_NOT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

// With each fetch in use, one more request goes to the routes of the server.
void test_a_request_past_the_fetches_goes_to_the_routes(void)
{
    origin_begin();
    host_peer_syn_answer(8080u, HOST_PEER_SYN_DROP);
    for (embed_u8 slot = 0u; slot <= PROTOCORE_EDGE_FETCH_SLOTS; slot++)
    {
        connection_open(slot);
        push_str(slot, REQUEST_FR);
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        service_once(0);
        TEST_ASSERT_EQUAL_MESSAGE(slot == PROTOCORE_EDGE_FETCH_SLOTS, client_got("HTTP/1.1 404 "),
                                  slot == PROTOCORE_EDGE_FETCH_SLOTS ? "the last request got no answer"
                                                                     : "a request did not wait for its fetch");
    }
    // The clients leave. The next pass ends their fetches, and a new request gets one.
    for (embed_u8 slot = 0u; slot <= PROTOCORE_EDGE_FETCH_SLOTS; slot++)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span());
    }
    server_passes();
    client_gets(REQUEST_FR, ANSWER_HEAD "\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
}

// An origin with a name waits for the resolver. When nothing answers, the client gets a 502.
void test_an_origin_with_a_name_that_does_not_resolve(void)
{
    origin_begin();
    TEST_ASSERT_TRUE(EdgeProxy.map(protocore_edge_cache_proxy_span(), "/n/", "http://origin.test"));
    connection_open(0u);
    push_str(0u, "GET /n/a HTTP/1.1\r\nHost: h\r\n\r\n");
    server_passes();
    TEST_ASSERT_FALSE(client_got("HTTP/1.1 "));
    time_set(1000u + PROTOCORE_EDGE_FETCH_TIMEOUT_MS + 1u);
    conn_pool[0].last_activity_ms = Clock.ms;
    server_passes();
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
}

// This build has no TLS for the side of a client. Thus an https origin gets a refusal.
void test_an_https_origin_is_refused(void)
{
    TEST_ASSERT_FALSE(EdgeProxy.map(protocore_edge_cache_proxy_span(), "/s/", "https://origin.test"));
}

// The origin gets the query of the request, and the key has it too.
void test_the_origin_gets_the_query(void)
{
    origin_begin();
    client_gets("GET /cdn/a?q=1 HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("GET /cdn/a?q=1 HTTP/1.1\r\n"));
    client_gets("GET /cdn/a?q=2 HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother");
    TEST_ASSERT_TRUE(client_got("other"));
}

// An answer longer than the fetch buffer is a 502.
void test_an_answer_past_the_fetch_buffer_is_a_502(void)
{
    static char answer[PROTOCORE_EDGE_FETCH_BUF + 200u];
    static const char HEAD[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    EMBED_CALL(memor.set, MemoriaCfg, .dst = answer, .val = 'b', .bytes = EMBED_SIZEOF(answer) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = answer, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    origin_begin();
    client_gets(REQUEST_FR, answer);
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
}

// RFC 9111 sec 4.1: the field values of the request are a part of the key. A request whose values do not fit the entry
// gets the answer of the origin, and the cache keeps nothing. The same applies to directives that the entry cannot
// hold.
void test_a_key_or_a_directive_past_the_entry_is_not_stored(void)
{
    origin_begin();
    client_gets("GET /cdn/a HTTP/1.1\r\nHost: h\r\nAccept-Language: " X40 "xxxxxxx\r\n\r\n",
                ANSWER_HEAD "Cache-Control: max-age=600\r\nVary: Accept-Language\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
    TEST_ASSERT_EQUAL_UINT32(0u, stats_now().stores);
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=60, x=\"" X40 X40 "\"\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("max-age=60, x=\"" X40 X40 "\"\r\n"));
    TEST_ASSERT_TRUE(client_got("first"));
    TEST_ASSERT_EQUAL_UINT32(0u, stats_now().stores);
}

// Each entry has a client that reads it slowly. One more answer finds no entry, thus its client gets a 502, and each
// slow client gets the rest of its own body.
void test_an_answer_with_no_entry_is_a_502(void)
{
    static const char HEAD[] = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nConnection: close\r\n\r\n";
    static char answer[EMBED_SIZEOF(HEAD) + 1500u];
    char request[] = "GET /cdn/0 HTTP/1.1\r\nHost: h\r\n\r\n";
    EMBED_STATIC_ASSERT(PROTOCORE_EDGE_CACHE_SLOTS < MAX_CONNS, "each entry needs a client, and one more asks");
    origin_begin();
    for (embed_u8 k = 0u; k < PROTOCORE_EDGE_CACHE_SLOTS; k++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = answer, .val = (embed_u8)('0' + k),
                   .bytes = EMBED_SIZEOF(answer) - 1u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = answer, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
        request[9] = (char)('0' + k); // Explicit cast: a digit
        client_gets(request, answer);
        TEST_ASSERT_TRUE(client_got("X-Cache: MISS"));
    }
    for (embed_u8 k = 0u; k < PROTOCORE_EDGE_CACHE_SLOTS; k++)
    {
        const embed_u8 slot = (embed_u8)(k + 1u); // Explicit cast: a number of a connection
        request[9] = (char)('0' + k);             // Explicit cast: a digit
        connection_open(slot);
        TEST_ASSERT_TRUE(host_peer_room(conn_pool[slot].pcb, RESP_HDR_BUF_SIZE));
        push_str(slot, request);
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        service_once(0);
        TEST_ASSERT_TRUE_MESSAGE(protocore_resp_holds_slot(slot), "the body did not wait for its client");
    }
    client_gets("GET /cdn/new HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
    client_gets("GET /cdn/new HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "Cache-Control: no-store\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 502 "));
    // One client leaves, and a new answer gets its entry
    ConnPoolV.slot = 1u;
    ConnPool.close(protocore_conn_pool_span());
    server_passes();
    client_gets("GET /cdn/new HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
    for (embed_u8 slot = 2u; slot <= PROTOCORE_EDGE_CACHE_SLOTS; slot++)
    {
        host_peer_hold(host_peer_conn_of(conn_pool[slot].pcb), EMBED_FALSE);
    }
    server_passes();
    for (embed_u8 slot = 1u; slot <= PROTOCORE_EDGE_CACHE_SLOTS; slot++)
    {
        TEST_ASSERT_FALSE(protocore_resp_holds_slot(slot));
    }
    client_gets("GET /cdn/new HTTP/1.1\r\nHost: h\r\n\r\n", ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
}

// A reset of the cache with a body in flight: the client gets the whole body, and the cache has no entry of it then.
void test_a_reset_with_a_body_in_flight(void)
{
    static const char HEAD[] = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nConnection: close\r\n\r\n";
    static char answer[EMBED_SIZEOF(HEAD) + 1500u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = answer, .val = 'z', .bytes = EMBED_SIZEOF(answer) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = answer, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    origin_begin();
    client_gets(REQUEST_FR, answer);
    connection_open(1u);
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[1].pcb, RESP_HDR_BUF_SIZE));
    push_str(1u, REQUEST_FR);
    HttpConnV.slot = 1u;
    HttpConn.parse(protocore_http_conn_span());
    service_once(0);
    TEST_ASSERT_TRUE(protocore_resp_holds_slot(1u));
    EdgeProxy.reset(protocore_edge_cache_proxy_span());
    EdgeProxy.enable(protocore_edge_cache_proxy_span());
    host_peer_hold(host_peer_conn_of(conn_pool[1].pcb), EMBED_FALSE);
    server_passes();
    TEST_ASSERT_FALSE(protocore_resp_holds_slot(1u));
    // The filler of the peer can stand before the answer. Thus the case reads the capture by its length.
    static const char LAST_CHUNK[] = "\r\n0\r\n\r\n";
    const embed_word end_len = EMBED_SIZEOF(LAST_CHUNK) - 1u;
    embed_word len = 0u;
    embed_word body_octets = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_TRUE(len > end_len);
    for (embed_word at = 0u; at < len; at++)
    {
        body_octets += sent[at] == (embed_u8)'z' ? 1u : 0u; // Explicit cast: one octet of the body
    }
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(answer) - EMBED_SIZEOF(HEAD), body_octets);
    TEST_ASSERT_EQUAL_MEMORY(LAST_CHUNK, sent + len - end_len, end_len);
    origin_begin();
    client_gets(REQUEST_FR, answer);
    TEST_ASSERT_TRUE(client_got("X-Cache: MISS"));
}

// With no client connection left, a fetch cannot start. The request then goes to the routes of the server.
void test_a_fetch_that_cannot_start_goes_to_the_routes(void)
{
    int dialed[16];
    embed_word count = 0u;
    origin_begin();
    host_peer_syn_answer(9999u, HOST_PEER_SYN_DROP);
    for (embed_bool open = EMBED_TRUE; open;)
    {
        DialV.dial.host = "10.0.0.5";
        DialV.dial.port = 9999u;
        DialV.dial.timeout_ms = 1000u;
        Dial.open(protocore_tcp_client_span());
        open = (embed_bool)(DialV.i32 >= 0);
        if (open)
        {
            TEST_ASSERT_TRUE(count < EMBED_SIZEOF(dialed) / EMBED_SIZEOF(dialed[0]));
            dialed[count] = DialV.i32;
            count++;
        }
    }
    connection_open(0u);
    push_str(0u, REQUEST_FR);
    server_passes();
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 404 "));
    for (embed_word k = 0u; k < count; k++)
    {
        TcpClientV.cid = dialed[k];
        TcpClient.close(protocore_tcp_client_span());
    }
    client_gets(REQUEST_FR, ANSWER_HEAD "\r\nfirst");
    TEST_ASSERT_TRUE(client_got("first"));
}

// RFC 9110 sec 14: a cached answer serves the part that the client asks for, on the first request and on a later one.
// A range past the body is a 416 with the length, and a field that is no range has no effect.
void test_rfc9110_a_range_of_a_cached_answer(void)
{
#define REQUEST_RANGE(range) "GET /cdn/a HTTP/1.1\r\nHost: h\r\nRange: " range "\r\n\r\n"
    origin_begin();
    client_gets(REQUEST_RANGE("bytes=1-2"), ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    for (embed_u32 round = 0u; round < 2u; round++)
    {
        TEST_ASSERT_TRUE(client_got("HTTP/1.1 206 "));
        TEST_ASSERT_TRUE(client_got("Content-Range: bytes 1-2/5\r\n"));
        TEST_ASSERT_TRUE(client_got("\r\n\r\n2\r\nir\r\n0\r\n\r\n"));
        client_gets(REQUEST_RANGE("bytes=1-2"), EMBED_NULL);
    }
    client_gets(REQUEST_RANGE("bytes=9-"), EMBED_NULL);
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 416 "));
    TEST_ASSERT_TRUE(client_got("Content-Range: bytes */5\r\n"));
    client_gets(REQUEST_RANGE("lines=1-2"), EMBED_NULL);
    TEST_ASSERT_TRUE(client_got("HTTP/1.1 200 "));
    TEST_ASSERT_TRUE(client_got("Accept-Ranges: bytes\r\n"));
    TEST_ASSERT_TRUE(client_got("first"));
}

// A purge takes the entry out, and the next request goes to the origin again. A call with no place for the counters
// changes nothing.
void test_a_purge_takes_an_entry_out(void)
{
    origin_begin();
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nfirst");
    TEST_ASSERT_TRUE(EdgeProxy.purge(protocore_edge_cache_proxy_span(), "GET\nh\n/cdn/a"));
    client_gets(REQUEST_FR, ANSWER_HEAD "Cache-Control: max-age=600\r\n\r\nother");
    TEST_ASSERT_TRUE(client_got("other"));
    TEST_ASSERT_EQUAL_UINT32(1u, EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), "/cdn/"));
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT32(2u, stats_now().purges);
}

static embed_u32 s_polls;
static embed_bool s_owns;

static embed_bool count_poll(embed_u8 slot)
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

    HttpV.edge_poll = EMBED_NULL;
    Http.set_edge_poll(protocore_http_span());
    HttpV.slot = 0u;
    Http.poll_slot(protocore_http_span());
    TEST_ASSERT_EQUAL_UINT32(2u, s_polls);
}
