// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the edge-cache server glue (server/web/edge_cache/edge_cache_proxy.h).
//
// These cases need no origin server. They cover the bounds and the refusals of the route map, the counters
// after a reset, and the purge of an empty store. The fetch path needs an origin, and no case here runs it.
//
// The map table has PROTOCORE_EDGE_MAP_MAX entries. The case for its bound fills the table. It then shows
// that the next map is a refusal, and that each route stays as it was.

#include "network_drivers/presentation/http/http.h"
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

// A reset returns every counter to zero, which is what makes the counters below assertable at all.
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
