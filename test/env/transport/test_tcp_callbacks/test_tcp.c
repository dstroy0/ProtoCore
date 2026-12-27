// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The transport over the stack of idemIP. The peer at the far end of the host link opens each connection with a real
// three-way handshake. Thus the accept of the stack calls the callback of the listener. Each callback of the
// transport runs from the segment that the peer sent.
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"

#include "protocore_net_host.h"
#include <unity.h>

#define PORT 8080

void setUp()
{
    protocore_net_host_reset();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = PORT;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
}

void tearDown()
{
    TcpListener.stop_all(protocore_tcp_listener_span());
}

// The peer opens one connection to the listener, and the stack accepts it into entry 0 of the pool.
static protocore_pcb *accept_one(void)
{
    TEST_ASSERT_TRUE(host_peer_connect(PORT) >= 0);
    TEST_ASSERT_NOT_NULL(conn_pool[0].pcb);
    return conn_pool[0].pcb;
}

void test_accept_wires_every_callback_on_the_pcb()
{
    protocore_pcb *peer = accept_one();

    TEST_ASSERT_NOT_NULL(peer->on_recv);
    TEST_ASSERT_NOT_NULL(peer->on_sent);
    TEST_ASSERT_NOT_NULL(peer->on_err);
    TEST_ASSERT_EQUAL_PTR(peer, conn_pool[0].pcb);
}

void test_delivery_through_the_wired_callback_fills_the_ring()
{
    protocore_pcb *peer = accept_one();

    char seg[] = "GET / HTTP/1.1\r\n";
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_host_deliver(peer, seg, (embed_u16)(EMBED_SIZEOF(seg) - 1)));

    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(seg) - 1, (embed_u32)rx_used(&conn_pool[0]));
    TEST_ASSERT_EQUAL_MEMORY(seg, conn_pool[0].rx_buffer, EMBED_SIZEOF(seg) - 1);
}

void test_peer_fin_through_the_wired_callback_closes_the_slot()
{
    protocore_pcb *peer = accept_one();
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    (void)protocore_net_host_close_peer(peer);

    // The FIN ended the connection. The entry closes when the worker takes the end.
    TEST_ASSERT_NOT_EQUAL(0u,
                          EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].end));
    ConnPoolV.slot = 0;
    ConnPool.end(protocore_conn_pool_span());
    TEST_ASSERT_NOT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                             .word = &conn_pool[0].state));
}

void test_marshaled_send_reaches_the_capture()
{
    (void)accept_one();

    tcp_capture_reset();
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "PONG";
    ConnPoolV.io.len = 4;
    ConnPool.send_flush(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);

    TEST_ASSERT_EQUAL_UINT32(4, (embed_u32)tcp_captured_len());
    TEST_ASSERT_EQUAL_MEMORY("PONG", tcp_captured(), 4);
}

void test_marshaled_close_releases_the_slot()
{
    (void)accept_one();

    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span());

    TEST_ASSERT_NOT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                             .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}
