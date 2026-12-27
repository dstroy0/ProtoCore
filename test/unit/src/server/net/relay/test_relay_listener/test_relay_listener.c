// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DNAT listener (relay_listener.h). The suite tests the bind table, and a live forward between two
// connections of the host peer. The live cases send bytes in the two directions and close each end. They also check
// that the listener closes an accept with no origin, no free bridge or no free client connection.
//
// No standard governs a DNAT bind table. Thus each expectation here comes from two sources. The first is the contract
// of RelayListener.publish in relay_listener.h: "false if the origin host is null/too long or the bind table is full
// (PROTOCORE_RELAY_MAX_PUBLISH)". The second is the bounds in protocore_config.h: PROTOCORE_RELAY_MAX_PUBLISH,
// PROTOCORE_RELAY_MAX_CONNS and PROTOCORE_RELAY_HOST_MAX. Each other assertion is true for any implementation. The
// table never goes past its bound, a publish that fails takes no entry, and reset makes the table empty.
//
// The suite includes the module source, and does not link it. Thus the test can call the bind lookup and the bridge
// allocator directly. They are file-static, and a caller cannot get to them. Thus the environment must not also build
// relay_listener.c.
//
// test_the_borrow_covers_the_context is the most important case. Each entry and each helper reads its state through
// RELAY_LISTENER_CTX(work). A PROTOCORE_RELAY_LISTENER_BORROW smaller than sizeof(RelayListenerCtx) would corrupt the
// next span of the arena. The static_assert in relay_listener.c proves the size at compile time. This case proves that
// the accessor gives the span.

#include "server/net/relay/relay_listener/relay_listener.c"

#include "network_drivers/transport/tcp/server/server.h" // TcpListener: the front port of the live cases
#include "server/clock/clock.h"                          // Clock.millis: what a dispatch pass stamps
#include "test/core_setup/hal/host/host_peer.h"          // the peer that plays the client and the origin

#include <unity.h>

static embed_u8 *work; // the module's own span, the borrow every entry runs out of

void setUp(void)
{
    work = protocore_relay_listener_span();
    RelayListener.reset(work);
}

void tearDown(void)
{
}

// The accessor hands out the persistent span, and it covers the context the offsets carve.
void test_the_borrow_covers_the_context(void)
{
    TEST_ASSERT_NOT_NULL(work);
    TEST_ASSERT_EQUAL_PTR(work, protocore_relay_listener_span()); // taken once, same bytes after
    TEST_ASSERT_TRUE(EMBED_SIZEOF(RelayListenerCtx) <= PROTOCORE_RELAY_LISTENER_BORROW);
    TEST_ASSERT_EQUAL_PTR(work, (embed_u8 *)RELAY_LISTENER_CTX(work));
}

// Header: publish binds a listener id to an origin and returns true.
void test_publish_binds_a_listener_to_an_origin(void)
{
    embed_bool relay_listener_ok = RelayListener.publish(work, 3, "192.168.1.60", 80);
    TEST_ASSERT_TRUE(relay_listener_ok);

    RelayBind *b = bind_by_listener(work, 3);
    TEST_ASSERT_NOT_NULL(b);
    TEST_ASSERT_TRUE(b->active);
    TEST_ASSERT_EQUAL_UINT8(3, b->listener_id);
    TEST_ASSERT_EQUAL_UINT16(80, b->port);
    TEST_ASSERT_EQUAL_STRING("192.168.1.60", b->host);
}

// A listener id with no bind has no entry. The lookup fails closed, and does not give entry 0.
void test_lookup_of_an_unpublished_listener_finds_nothing(void)
{
    TEST_ASSERT_NULL(bind_by_listener(work, 7));
    RelayListener.publish(work, 3, "10.0.0.1", 8080);
    TEST_ASSERT_NOT_NULL(bind_by_listener(work, 3));
    TEST_ASSERT_NULL(bind_by_listener(work, 4)); // the next id has no bind
}

// Header: "false if the origin host is null/too long". The call gives false for each, and none takes an entry.
void test_a_bad_origin_host_is_refused_and_takes_no_slot(void)
{
    char toolong[PROTOCORE_RELAY_HOST_MAX + 8];
    for (embed_word i = 0; i < EMBED_SIZEOF(toolong) - 1; i++)
    {
        toolong[i] = 'a';
    }
    toolong[EMBED_SIZEOF(toolong) - 1] = '\0';

    embed_bool relay_listener_ok = RelayListener.publish(work, 1, EMBED_NULL, 80);
    TEST_ASSERT_FALSE(relay_listener_ok);

    embed_bool relay_listener_ok2 = RelayListener.publish(work, 1, "", 80);
    TEST_ASSERT_FALSE(relay_listener_ok2); // an empty host names no origin

    embed_bool relay_listener_ok3 = RelayListener.publish(work, 1, toolong, 80);
    TEST_ASSERT_FALSE(relay_listener_ok3);

    TEST_ASSERT_NULL(bind_by_listener(work, 1)); // none of the three took an entry
}

// Header: PROTOCORE_RELAY_HOST_MAX is the length "incl. NUL". Thus HOST_MAX-1 characters is the
// longest host that fits and HOST_MAX characters is the first that does not.
void test_the_host_length_boundary(void)
{
    char host[PROTOCORE_RELAY_HOST_MAX + 1];
    for (embed_word i = 0; i < PROTOCORE_RELAY_HOST_MAX; i++)
    {
        host[i] = 'h';
    }
    host[PROTOCORE_RELAY_HOST_MAX] = '\0'; // exactly HOST_MAX characters: one too many

    embed_bool relay_listener_ok = RelayListener.publish(work, 1, host, 80);
    TEST_ASSERT_FALSE(relay_listener_ok);

    host[PROTOCORE_RELAY_HOST_MAX - 1] = '\0'; // HOST_MAX-1 characters plus the NUL: the longest fit
    embed_bool relay_listener_ok2 = RelayListener.publish(work, 1, host, 80);
    TEST_ASSERT_TRUE(relay_listener_ok2);
    TEST_ASSERT_EQUAL_STRING(host, bind_by_listener(work, 1)->host);
}

// Header: "false if ... the bind table is full (PROTOCORE_RELAY_MAX_PUBLISH)".
void test_the_table_fills_at_its_bound_and_then_refuses(void)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        embed_bool relay_listener_ok = RelayListener.publish(work, (embed_u8)i, "10.0.0.1", (embed_u16)(1000 + i));
        TEST_ASSERT_TRUE_MESSAGE(relay_listener_ok, "a bind inside the bound was refused");
    }
    embed_bool relay_listener_ok2 = RelayListener.publish(work, 99, "10.0.0.2", 9999);
    TEST_ASSERT_FALSE(relay_listener_ok2); // one past the bound

    TEST_ASSERT_NULL(bind_by_listener(work, 99));
    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        TEST_ASSERT_NOT_NULL(bind_by_listener(work, (embed_u8)i)); // the refusal disturbed none of them
    }
}

// Header: reset "clear[s] all published binds and active bridges (start from empty)".
void test_reset_returns_the_table_to_empty(void)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        RelayListener.publish(work, (embed_u8)i, "10.0.0.1", 80);
    }
    RELAY_LISTENER_CTX(work)->bridges[0].active = EMBED_TRUE;

    RelayListener.reset(work);

    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        TEST_ASSERT_NULL(bind_by_listener(work, (embed_u8)i));
    }
    for (int i = 0; i < PROTOCORE_RELAY_MAX_CONNS; i++)
    {
        TEST_ASSERT_FALSE(RELAY_LISTENER_CTX(work)->bridges[i].active);
    }
    TEST_ASSERT_EQUAL_INT(0, bridge_find_free(work)); // the whole bridge table is free again
}

// The bridge allocator gives each free bridge once, and gives -1 when none is free. Thus two inbound connections never
// get the same bridge.
void test_the_bridge_allocator_hands_out_each_slot_once(void)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_CONNS; i++)
    {
        int idx = bridge_find_free(work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(i, idx, "a free bridge slot was handed out twice");
        RELAY_LISTENER_CTX(work)->bridges[idx].active = EMBED_TRUE;
    }
    TEST_ASSERT_EQUAL_INT(-1, bridge_find_free(work)); // full

    RELAY_LISTENER_CTX(work)->bridges[2].active = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(2, bridge_find_free(work)); // the bridge that the case frees is the next one out
}

// The lookup finds a bridge by the index of its inbound connection, and not by the index of the bridge. Thus the close
// and poll callbacks get the correct bridge.
void test_a_bridge_is_found_by_its_connection_slot(void)
{
    TEST_ASSERT_NULL(bridge_by_conn(work, 5));

    RELAY_LISTENER_CTX(work)->bridges[1].active = EMBED_TRUE;
    RELAY_LISTENER_CTX(work)->bridges[1].conn_slot = 5;
    RelayBridge *br = bridge_by_conn(work, 5);
    TEST_ASSERT_NOT_NULL(br);
    TEST_ASSERT_EQUAL_PTR(&RELAY_LISTENER_CTX(work)->bridges[1], br);

    RELAY_LISTENER_CTX(work)->bridges[1].active = EMBED_FALSE;
    TEST_ASSERT_NULL(bridge_by_conn(work, 5)); // an inactive bridge is not a match
}

// Two listener ids can forward to the same origin. A second publish of the same id takes a second entry, and does not
// write over the first. The fill order of the table gives this result.
void test_each_publish_takes_its_own_slot(void)
{
    embed_bool relay_listener_ok = RelayListener.publish(work, 2, "10.0.0.1", 80);
    TEST_ASSERT_TRUE(relay_listener_ok);
    embed_bool relay_listener_ok2 = RelayListener.publish(work, 2, "10.0.0.1", 80);
    TEST_ASSERT_TRUE(relay_listener_ok2);

    TEST_ASSERT_TRUE(RELAY_LISTENER_CTX(work)->binds[0].active);
    TEST_ASSERT_TRUE(RELAY_LISTENER_CTX(work)->binds[1].active);
    // the lookup answers with the first match. Thus the earlier bind is the live one
    TEST_ASSERT_EQUAL_PTR(&RELAY_LISTENER_CTX(work)->binds[0], bind_by_listener(work, 2));
}

// ---- a live forward, between two connections of the host peer ----------------------------------------------------
// The peer at HOST_PEER_IP plays both ends. It opens the client connection to the front port of the stack, and it
// accepts the origin connection that the stack dials to ORIGIN_PORT. Session.tick gives the accept, the data and the
// close of the client connection to the handler. A case calls the poll of the handler, as the server loop does.

#define FRONT_PORT 9000u
#define ORIGIN_PORT 8080u
#define ORIGIN_HOST "192.0.2.2"

// The accepted client connection takes the lowest free entry of the pool.
#define CLIENT_SLOT 0u

static void live_tick(void)
{
    host_peer_pump();
    SessionV.worker_id = 0;
    SessionV.conn_timeout_ms = 60000u;
    Session.tick(protocore_session_span());
    host_peer_pump();
}

// A stack with a DNAT listener on FRONT_PORT at listener index 0, and a peer that holds no connection.
static void live_begin(void)
{
    set_millis(0);
    Clock.millis(Clock.internal);
    for (int i = 0; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TcpClientV.cid = i;
        TcpClient.close(protocore_tcp_client_span());
    }
    host_peer_begin();
    queue_stage_reset();
    ConnPoolV.life.conn_timeout_ms = 60000u;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = FRONT_PORT;
    TcpListenerV.bind.proto = PROTO_RELAY;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
}

static void live_end(void)
{
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
}

// Opens the client connection, and lets the accept dial the origin. Gives the client connection of the peer, and
// writes the origin connection of the peer to @p origin.
static int live_open(int *origin)
{
    TEST_ASSERT_TRUE(RelayListener.publish(work, 0, ORIGIN_HOST, ORIGIN_PORT));
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    *origin = host_peer_conn_to(ORIGIN_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, *origin);
    RelayBridge *br = bridge_by_conn(work, CLIENT_SLOT);
    TEST_ASSERT_NOT_NULL(br);
    TEST_ASSERT_FALSE(br->dialing);
    return client;
}

// The bytes of the client go to the origin, and the bytes of the origin go to the client, in order and unchanged.
void test_a_relayed_connection_carries_bytes_both_ways(void)
{
    int origin = -1;
    live_begin();
    const int client = live_open(&origin);

    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(5u, host_peer_send(client, "HELLO", 5u));
    live_tick();
    TEST_ASSERT_EQUAL_STRING("HELLO", tcp_captured());

    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(6u, host_peer_send(origin, "WORLD!", 6u));
    host_peer_pump();
    relay_on_poll(CLIENT_SLOT);
    host_peer_pump();
    TEST_ASSERT_EQUAL_STRING("WORLD!", tcp_captured());

    RelayBridge *br = bridge_by_conn(work, CLIENT_SLOT);
    TEST_ASSERT_NOT_NULL(br);
    TEST_ASSERT_EQUAL_UINT32(5u, br->relay.bytes_a2b);
    TEST_ASSERT_EQUAL_UINT32(6u, br->relay.bytes_b2a);
    live_end();
}

// The origin closes. Its last bytes reach the client, then the stack closes the client connection and frees the
// bridge.
void test_the_close_of_the_origin_ends_the_bridge(void)
{
    int origin = -1;
    live_begin();
    const int client = live_open(&origin);

    tcp_capture_reset();
    TEST_ASSERT_EQUAL_size_t(3u, host_peer_send(origin, "BYE", 3u));
    host_peer_close(origin);
    host_peer_pump();
    relay_on_poll(CLIENT_SLOT);
    host_peer_pump();
    relay_on_poll(CLIENT_SLOT);
    host_peer_pump();
    TEST_ASSERT_EQUAL_STRING("BYE", tcp_captured());
    TEST_ASSERT_NULL(bridge_by_conn(work, CLIENT_SLOT));
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    live_end();
}

// The client closes. The handler closes the origin connection and frees the bridge. The transport closes the client
// connection.
void test_the_close_of_the_client_ends_the_bridge(void)
{
    int origin = -1;
    live_begin();
    const int client = live_open(&origin);

    host_peer_close(client);
    live_tick();
    TEST_ASSERT_NULL(bridge_by_conn(work, CLIENT_SLOT));
    TEST_ASSERT_TRUE(host_peer_fin_seen(origin));
    live_end();
}

// A listener with no published origin closes each connection that it accepts, and dials nothing.
void test_a_listener_with_no_origin_closes_the_connection(void)
{
    live_begin();
    TEST_ASSERT_TRUE(RelayListener.publish(work, 5, ORIGIN_HOST, ORIGIN_PORT)); // another listener index
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    TEST_ASSERT_NULL(bridge_by_conn(work, CLIENT_SLOT));
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(ORIGIN_PORT));
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    live_end();
}

// An origin by name waits for its query. The bridge keeps the client connection, and each pass asks the dial again.
// The peer is the name server here, and it does not answer. Thus the query stays out.
void test_an_origin_by_name_waits_for_its_query(void)
{
    live_begin();
    ResolverV.server.ip = ORIGIN_HOST;
    Resolver.set_server(protocore_dns_resolver_span());
    TEST_ASSERT_TRUE(ResolverV.ok);
    TEST_ASSERT_TRUE(RelayListener.publish(work, 0, "origin.example", ORIGIN_PORT));
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    RelayBridge *br = bridge_by_conn(work, CLIENT_SLOT);
    TEST_ASSERT_NOT_NULL(br);
    TEST_ASSERT_TRUE(br->dialing);
    relay_on_poll(CLIENT_SLOT);
    TEST_ASSERT_TRUE(br->dialing);
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(ORIGIN_PORT));
    TEST_ASSERT_FALSE(host_peer_fin_seen(client));
    live_end();
}

// With each client connection in use, the dial of the origin fails. The bridge closes the client connection.
void test_a_dial_with_no_free_client_entry_closes_the_connection(void)
{
    live_begin();
    for (int i = 0; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TcpClientV.dial.ipv4 = HOST_PEER_IP;
        TcpClientV.dial.port = 80u;
        TcpClientV.dial.timeout_ms = 1000u;
        TcpClient.open(protocore_tcp_client_span());
        TEST_ASSERT_TRUE(TcpClientV.i32 >= 0);
    }
    TEST_ASSERT_TRUE(RelayListener.publish(work, 0, ORIGIN_HOST, ORIGIN_PORT));
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    TEST_ASSERT_NULL(bridge_by_conn(work, CLIENT_SLOT));
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(ORIGIN_PORT));
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    // Data for a connection with no bridge does nothing.
    relay_on_data(CLIENT_SLOT);
    TEST_ASSERT_NULL(bridge_by_conn(work, CLIENT_SLOT));
    live_end();
}

// With each bridge in use, an accept has no bridge, and so it closes the connection.
void test_a_full_bridge_table_closes_the_connection(void)
{
    live_begin();
    TEST_ASSERT_TRUE(RelayListener.publish(work, 0, ORIGIN_HOST, ORIGIN_PORT));
    for (int i = 0; i < PROTOCORE_RELAY_MAX_CONNS; i++)
    {
        RELAY_LISTENER_CTX(work)->bridges[i].active = EMBED_TRUE;
        RELAY_LISTENER_CTX(work)->bridges[i].conn_slot = 200u;
    }
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    TEST_ASSERT_NULL(bridge_by_conn(work, CLIENT_SLOT));
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(ORIGIN_PORT));
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    live_end();
}
