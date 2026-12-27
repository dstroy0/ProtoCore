// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the security layer of src/network_drivers/transport/tcp/protocol/protocol.h. A connection with tls set
// has a context in the security layer. The pool must release that context at each end of the connection. Otherwise the
// next connection on the entry finds the keys of the last one.
//
// RFC 8446 sec 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection,
// unless it has already sent some error alert." Thus a graceful end calls conn_end, which sends the alert, and an
// abort calls conn_free, which sends none.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "server/clock/clock.h"

#include <unity.h>

#define SECURE_PORT 443u

static unsigned s_ends;
static unsigned s_frees;
static unsigned s_writes;

static int layer_write(embed_u8 slot, const void *data, embed_word len)
{
    (void)slot;
    (void)data;
    s_writes++;
    return (int)len; // explicit cast: a case writes a few octets
}

// A layer that adds 22 octets to each send
static embed_word layer_room(embed_word wire)
{
    return wire > 22u ? wire - 22u : 0u;
}

static void layer_end(embed_u8 slot)
{
    TEST_ASSERT_EQUAL_UINT8(0u, slot);
    TEST_ASSERT_NOT_NULL_MESSAGE(conn_pool[slot].pcb, "the alert has no block to go out on");
    s_ends++;
}

static void layer_free(embed_u8 slot)
{
    // The stop of the pool releases each entry. The cases count entry 0, which has the connection.
    if (slot == 0u)
    {
        s_frees++;
    }
}

static const TcpSecureLayer LAYER = {
    .write = layer_write, .room = layer_room, .conn_end = layer_end, .conn_free = layer_free};

static void advance_to(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static void layer_install(const TcpSecureLayer *layer)
{
    ConnPoolV.secure = layer;
    ConnPool.secure_install(protocore_conn_pool_span());
}

static ConnState state_of(embed_u8 slot)
{
    // Explicit cast narrows the word, which holds one ConnState value
    return (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[slot].state);
}

void setUp(void)
{
    advance_to(0);
    host_peer_begin();
    queue_stage_reset();
    mock_abort_call_reset();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPoolV.life.worker_id = 0;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = SECURE_PORT;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_TRUE;
    TcpListener.add(protocore_tcp_listener_span());
    layer_install(&LAYER);
    s_ends = 0u;
    s_frees = 0u;
    s_writes = 0u;
}

void tearDown(void)
{
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    layer_install(EMBED_NULL);
}

// A peer connects to the port, and takes entry 0 with tls set.
static int secure_open(void)
{
    const int conn = host_peer_connect(SECURE_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    TEST_ASSERT_NOT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_TRUE(conn_pool[0].tls);
    ConnPoolV.slot = 0;
    return conn;
}

// The peer holds its ACK of octets that the stack sent on entry 0. Thus a close of the entry dwells.
static void dwell_begin(int conn)
{
    host_peer_hold(conn, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK,
                          protocore_net_write(conn_pool[0].pcb, "held", 4u, PROTOCORE_NET_WRITE_COPY));
    (void)protocore_net_output(conn_pool[0].pcb);
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, state_of(0));
}

// Entry 0 is free, with no block, after @p ends calls of conn_end and @p frees calls of conn_free.
static void released(unsigned ends, unsigned frees)
{
    TEST_ASSERT_EQUAL(CONN_FREE, state_of(0));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_UINT32(0u,
                             EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].end));
    TEST_ASSERT_EQUAL_UINT(ends, s_ends);
    TEST_ASSERT_EQUAL_UINT(frees, s_frees);
}

// The connection on entry 0 ended, and the stack task released no security context. The worker takes the end. The pool
// then releases the context, after @p ends calls of conn_end and @p frees calls of conn_free in all.
static void released_by_the_worker(unsigned ends, unsigned frees)
{
    TEST_ASSERT_NOT_EQUAL(0u,
                          EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].end));
    TEST_ASSERT_EQUAL_UINT(ends + frees - 1u, s_ends + s_frees);
    ConnPoolV.slot = 0;
    ConnPool.end(protocore_conn_pool_span());
    released(ends, frees);
}

// A record adds a header and a tag to its text (RFC 8446 sec 5.2). Thus the security layer turns the room of the stack
// into the room of a send. A connection with tls set and no layer has no room.
void test_the_security_layer_gives_the_send_room(void)
{
    (void)secure_open();
    ConnPool.sndbuf(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT16(protocore_net_sndbuf(conn_pool[0].pcb) - 22u, ConnPoolV.u16);
    layer_install(EMBED_NULL);
    ConnPoolV.slot = 0;
    ConnPool.sndbuf(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT16(0u, ConnPoolV.u16);
    layer_install(&LAYER);
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 22u));
    ConnPool.sndbuf(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT16(0u, ConnPoolV.u16);
}

// The bytes of a send go to the security layer, and a flush after them reports a success.
void test_a_send_goes_to_the_security_layer(void)
{
    (void)secure_open();
    ConnPoolV.io.data = "text";
    ConnPoolV.io.len = 4u;
    ConnPool.send(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT(1u, s_writes);
    ConnPoolV.ok = EMBED_FALSE;
    ConnPool.flush(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
}

void test_a_close_ends_the_session_and_an_abort_frees_it(void)
{
    (void)secure_open();
    ConnPool.close(protocore_conn_pool_span());
    released(1u, 0u);
    (void)secure_open();
    ConnPool.abort_slot(protocore_conn_pool_span());
    released(1u, 1u);
}

void test_the_end_of_the_dwell_ends_the_session(void)
{
    const int conn = secure_open();
    dwell_begin(conn);
    host_peer_hold(conn, EMBED_FALSE);
    released(1u, 0u);
}

// RFC 9293 sec 3.9.1.4: a dwell that ends with data that has no ACK is an abort. The same is true for data that
// arrives after the close (sec 3.6.1 SHLD-3).
void test_a_dwell_that_aborts_frees_the_session(void)
{
    dwell_begin(secure_open());
    advance_to(PROTOCORE_CLOSING_TIMEOUT_MS);
    ConnPool.check_timeouts(protocore_conn_pool_span());
    released(0u, 1u);

    const int conn = secure_open();
    dwell_begin(conn);
    (void)host_peer_send(conn, "late", 4u);
    released(0u, 2u);
}

void test_the_stop_of_the_pool_frees_the_session(void)
{
    (void)secure_open();
    ConnPool.stop(protocore_conn_pool_span());
    released(0u, 1u);
}

// The worker uses the context until it takes the end of the connection. Each end then releases it: the FIN of the peer
// as a graceful end, and the reset and the idle sweep as an abort.
void test_the_worker_releases_the_session_of_an_ended_connection(void)
{
    host_peer_close(secure_open());
    released_by_the_worker(1u, 0u);
    host_peer_reset(secure_open());
    released_by_the_worker(1u, 1u);
    (void)secure_open();
    advance_to(Clock.ms + CONN_TIMEOUT_MS);
    ConnPool.check_timeouts(protocore_conn_pool_span());
    released_by_the_worker(1u, 2u);
}

// With no security layer, each end of the connection frees the entry, and a send fails.
void test_the_pool_ends_a_connection_with_no_security_layer(void)
{
    layer_install(EMBED_NULL);
    (void)secure_open();
    ConnPoolV.io.data = "text";
    ConnPoolV.io.len = 4u;
    ConnPool.send(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    ConnPool.begin_close(protocore_conn_pool_span());
    released(0u, 0u);
    (void)secure_open();
    ConnPool.abort_slot(protocore_conn_pool_span());
    released(0u, 0u);
}
