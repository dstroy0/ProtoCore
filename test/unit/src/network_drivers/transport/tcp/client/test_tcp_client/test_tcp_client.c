// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/transport/tcp/client/client.h - the outbound client pool.
//
// The tests cover the connection claim, and the connect pump, which does not block. They also cover the bound on the
// connect, the wire ring, and the window updates that the ring drives.
//
// The RFC anchor is the same as for the server side: RFC 9293 sec 3.8.6. The algorithm of the receiver (3.8.6.2.2) sets
// RCV.WND to RCV.BUFF-RCV.USER. SHLD-14 says that a receiver SHOULD NOT shrink the window. For exactly that reason, the
// client opens the window again on consume. Thus the test can assert the amount that it gives back.
//
// The client dials the peer of the host link, and the peer answers each SYN as a server does. The stack callbacks of
// the client are static. A case that needs a segment the wire does not carry calls them through the block of the stack.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "network_drivers/transport/tcp/tcp.h"

#include <unity.h>

static embed_u8 g_payload[512];

static void close_all(void)
{
    for (int i = 0; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TcpClientV.cid = i;
        TcpClient.close(protocore_tcp_client_span());
    }
}

void setUp(void)
{
    set_millis(0);
    // Give every connection back, then start a stack that holds no connection, and a peer that holds none.
    close_all();
    host_peer_begin();
    mock_abort_call_reset();
    for (embed_word i = 0; i < EMBED_SIZEOF(g_payload); i++)
    {
        g_payload[i] = (embed_u8)(i & 0xFF);
    }
}

void tearDown(void)
{
    close_all();
    host_peer_syn_answer(80u, HOST_PEER_SYN_ACCEPT);
}

// One open of the client to @p ipv4 : @p port. Returns the connection id, or the refusal of the open.
static int open_to(embed_u32 ipv4, embed_u16 port, embed_u32 timeout_ms)
{
    TcpClientV.dial.ipv4 = ipv4;
    TcpClientV.dial.port = port;
    TcpClientV.dial.timeout_ms = timeout_ms;
    TcpClient.open(protocore_tcp_client_span());
    return TcpClientV.i32;
}

// The connection of the peer that the client opened to @p port. The pump lets the handshake finish first.
static int peer_end(embed_u16 port)
{
    host_peer_pump();
    return host_peer_conn_to(port);
}

// The block of the stack that the client wired its callbacks onto, for the connection to @p port of the peer.
static protocore_pcb *wired_pcb(embed_u16 port)
{
    return host_peer_stack_pcb(peer_end(port));
}

// One segment given to the receive callback of the client directly, for a segment that the wire does not carry.
static protocore_net_err deliver(protocore_pcb *pcb, embed_word off, embed_u16 len)
{
    protocore_pbuf p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    p.payload = &g_payload[off];
    p.len = len;
    p.tot_len = len;
    return pcb->on_recv(pcb->arg, pcb, &p, PROTOCORE_NET_OK);
}

// ---------------------------------------------------------------------------
// Opening
// ---------------------------------------------------------------------------

// The transport dials an address. Thus the connect goes out inside open(), and the handshake settles on the first poll.
void test_open_to_an_address_connects_in_the_opening_call(void)
{
    int cid = open_to(0x0A000005u, 8080, 5000);
    TEST_ASSERT_TRUE(cid >= 0);
    host_peer_pump();
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);

    protocore_pcb *pcb = wired_pcb(8080);
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_UINT16(8080, pcb->remote_port);
}

// Zero is no address. Thus the open takes no connection entry.
void test_open_rejects_a_zero_address(void)
{
    TEST_ASSERT_EQUAL_INT(-2, open_to(0u, 80, 1000));
}

// The pool has a fixed size, and is static. After all connections are in use, the next open reports it, and does not
// grow the pool.
void test_open_reports_a_full_pool(void)
{
    for (int i = 0; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TEST_ASSERT_TRUE(open_to(0x0A000005u, 80, 1000) >= 0);
    }
    TEST_ASSERT_EQUAL_INT(-1, open_to(0x0A000005u, 80, 1000));
}

// Each open takes a distinct connection, and a close gives it back to the pool.
void test_slots_are_distinct_and_returned_on_close(void)
{
    int a = open_to(0x0A000005u, 80, 1000);
    int b = open_to(0x0A000006u, 80, 1000);
    TEST_ASSERT_TRUE(a >= 0);
    TEST_ASSERT_TRUE(b >= 0);
    TEST_ASSERT_NOT_EQUAL(a, b);

    TEST_ASSERT_EQUAL_INT(-1, open_to(0x0A000007u, 80, 1000)); // full at two
    TcpClientV.cid = a;
    TcpClient.close(protocore_tcp_client_span());
    int c = open_to(0x0A000007u, 80, 1000);
    TEST_ASSERT_EQUAL_INT(a, c); // the next open gets the freed connection
}

// A stack that cannot give out a control block fails the open. The connection then reports closed, and does not stay
// half-open forever.
void test_open_closes_the_slot_when_no_control_block_is_available(void)
{
    // Each new block holds a TCB of its own, and so the open finds none left.
    protocore_pcb *held[IDEMIP_TCP_PCBS];
    embed_word taken = 0u;
    for (; taken < IDEMIP_TCP_PCBS; taken++)
    {
        held[taken] = protocore_net_new(PROTOCORE_NET_TYPE_V4);
        if (held[taken] == EMBED_NULL)
        {
            break;
        }
    }
    int cid = open_to(0x0A000005u, 80, 1000);
    TEST_ASSERT_TRUE(cid >= 0); // the open claimed a connection...
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    for (embed_word i = 0u; i < taken; i++)
    {
        protocore_net_close(held[i]);
    }
}

// The handshake of a connection stays on record after the peer closes. An id outside the pool, and an entry with no
// connection, have no handshake.
void test_opened_stays_true_after_the_peer_closes(void)
{
    const int cid = open_to(0x0A000005u, 8080, 5000);
    TcpClientV.cid = cid;
    TcpClient.opened(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    host_peer_pump();
    TcpClient.opened(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    host_peer_reset(host_peer_conn_to(8080u));
    host_peer_pump();
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TcpClient.opened(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClient.close(protocore_tcp_client_span());
    const int none[] = {cid, -1, PROTOCORE_CLIENT_CONNS};
    for (embed_word k = 0u; k < EMBED_SIZEOF(none) / EMBED_SIZEOF(none[0]); k++)
    {
        TcpClientV.cid = none[k];
        TcpClient.opened(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
    }
}

// A refused connect (the peer resets the SYN) settles the connection as closed, and not as connected.
void test_a_refused_connect_closes_the_slot(void)
{
    host_peer_syn_answer(80u, HOST_PEER_SYN_REFUSE);
    int cid = open_to(0x0A000005u, 80, 1000);
    TEST_ASSERT_TRUE(cid >= 0);
    host_peer_pump();
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
}

// A peer that does not answer the SYN leaves the connection open and not connected. The caller steps it from its own
// loop, and the timeout of the caller bounds the connect. Thus a silent peer cannot hold a connection of the fixed pool
// forever.
void test_the_open_timeout_bounds_a_connect_with_no_answer(void)
{
    host_peer_syn_answer(80u, HOST_PEER_SYN_DROP);
    int cid = open_to(0x0A000005u, 80, 2000);
    TEST_ASSERT_TRUE(cid >= 0);
    host_peer_pump();
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok); // the SYN is out, with no answer yet

    set_millis(1999);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok); // inside the caller's budget
    set_millis(2000);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok); // out of time
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
}

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

// An unknown connection id reports closed, carries nothing, and accepts nothing. If is_closed answers true for an id
// that never opened, that is the safe direction. A caller that polls it then stops, and does not wait on a connection
// that does not exist.
void test_an_unknown_connection_id_is_inert(void)
{
    const int bad[] = {-1, -99, PROTOCORE_CLIENT_CONNS, PROTOCORE_CLIENT_CONNS + 5};
    embed_u8 buf[8];
    for (embed_word i = 0; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        TcpClientV.cid = bad[i];
        TcpClient.is_closed(protocore_tcp_client_span());
        TEST_ASSERT_TRUE(TcpClientV.ok);
        TcpClientV.cid = bad[i];
        TcpClient.connected(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
        TcpClientV.cid = bad[i];
        TcpClientV.io.data = "x";
        TcpClientV.io.len = 1;
        TcpClient.send(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
        TcpClientV.cid = bad[i];
        TcpClient.available(protocore_tcp_client_span());
        TEST_ASSERT_EQUAL_UINT(0, TcpClientV.n);
        TcpClientV.cid = bad[i];
        TcpClientV.io.buf = buf;
        TcpClientV.io.cap = EMBED_SIZEOF(buf);
        TcpClient.read(protocore_tcp_client_span());
        TEST_ASSERT_EQUAL_UINT(0, TcpClientV.n);
        TcpClientV.cid = bad[i];
        TcpClient.ended(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
        TcpClientV.cid = bad[i];
        TcpClient.sndbuf(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
        TEST_ASSERT_EQUAL_UINT(0, TcpClientV.n);
        TcpClientV.cid = bad[i];
        TcpClientV.dial.secure_name = "host.test";
        TcpClient.secure(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
        TEST_ASSERT_NULL(TcpClientV.dial.secure_name);
        TcpClientV.cid = bad[i];
        TcpClient.close(protocore_tcp_client_span()); // must not fault
    }
}

// A connection that never opened reports nothing, and does not report a stale connection.
void test_an_unopened_slot_reports_no_connection(void)
{
    TcpClientV.cid = 0;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TcpClientV.cid = 0;
    TcpClientV.io.data = "x";
    TcpClientV.io.len = 1;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
}

// ---------------------------------------------------------------------------
// Send path
// ---------------------------------------------------------------------------

void test_send_reaches_the_wire(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    host_peer_pump();
    embed_word before = tcp_captured_len();
    TcpClientV.cid = cid;
    TcpClientV.io.data = "PING";
    TcpClientV.io.len = 4;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(before + 4, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY("PING", protocore_net_host_tx + before, 4);
}

// One send of the stack takes 65535 octets. The client takes no octet of a larger one. An
// answer of "sent" for a part of it loses the octets behind that part.
void test_a_send_past_the_count_of_the_stack_is_refused_whole(void)
{
    const int cid = open_to(0x0A000005u, 80, 1000);
    host_peer_pump();
    const embed_word before = tcp_captured_len();
    TcpClientV.cid = cid;
    TcpClientV.io.data = g_payload;
    TcpClientV.io.len = 0x10000u;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(before, tcp_captured_len());
}

// TLS starts on a connection that is up and has no unread octets. A name is necessary, and a client with no TLS layer
// refuses. RFC 3207 sec 4.2 has the start of TLS inside a connection.
void test_tls_does_not_start_with_no_name_or_no_connection(void)
{
    TcpClientV.cid = 0;
    TcpClientV.dial.secure_name = "host.test";
    TcpClient.secure(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    const int cid = open_to(0x0A000005u, 80, 1000);
    host_peer_pump();
    const char *const names[] = {EMBED_NULL, "host.test"};
    for (embed_word i = 0; i < EMBED_SIZEOF(names) / EMBED_SIZEOF(names[0]); i++)
    {
        TcpClientV.cid = cid;
        TcpClientV.dial.secure_name = names[i];
        TcpClient.secure(protocore_tcp_client_span());
        TEST_ASSERT_FALSE(TcpClientV.ok);
    }
    // The connection stays usable with no TLS
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
}

// The client refuses a send on a connection that has no control block. It does not write through a stale pointer.
void test_send_is_refused_once_the_connection_is_gone(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);

    host_peer_reset(conn); // the stack frees the block under the client
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClientV.io.data = "x";
    TcpClientV.io.len = 1;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
}

// The client reports a write that the stack cannot queue as a failure. It does not hide the failure.
void test_send_reports_a_full_send_buffer(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    protocore_pcb *pcb = wired_pcb(80);
    TEST_ASSERT_NOT_NULL(pcb);
    // The peer holds its ACKs back, and the send storage of the stack has no room left.
    TEST_ASSERT_TRUE(host_peer_room(pcb, 0u));
    TcpClientV.cid = cid;
    TcpClientV.io.data = "x";
    TcpClientV.io.len = 1;
    TcpClient.send(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);
    host_peer_hold(host_peer_conn_of(pcb), EMBED_FALSE);
}

// ---------------------------------------------------------------------------
// Receive path - RFC 9293 sec 3.8.6
// ---------------------------------------------------------------------------

void test_delivered_bytes_are_readable_in_order(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    TEST_ASSERT_EQUAL_UINT(128, host_peer_send(conn, g_payload, 128));
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(128, TcpClientV.n);

    embed_u8 got[128];
    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(128, TcpClientV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_payload, got, 128);
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(0, TcpClientV.n);
}

// The window does not open again as the segment copies, because the bytes are still in the ring.
void test_arrival_alone_reopens_no_window(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    const embed_u32 open_wnd = host_peer_window(conn);

    TEST_ASSERT_EQUAL_UINT(64, host_peer_send(conn, g_payload, 64));
    TEST_ASSERT_EQUAL_UINT32(open_wnd - 64u, host_peer_window(conn));
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(64, TcpClientV.n);
}

// It reopens on the read, by exactly what the read took. RFC 9293 sec 3.8.6.2.2 MUST-39: the window stays where it is
// until it can open by half of the buffer. Thus a small read alone opens nothing.
void test_the_window_reopens_by_exactly_what_was_read(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    const embed_u32 open_wnd = host_peer_window(conn);
    TEST_ASSERT_EQUAL_UINT(512, host_peer_send(conn, g_payload, 512));

    embed_u8 got[70];
    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(70, TcpClientV.n);
    TEST_ASSERT_EQUAL_UINT32(open_wnd - 512u, host_peer_window(conn));

    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(442, TcpClientV.n); // the rest still charged

    embed_word drained = 70;
    for (;;)
    {
        TcpClientV.cid = cid;
        TcpClientV.io.buf = got;
        TcpClientV.io.cap = EMBED_SIZEOF(got);
        TcpClient.read(protocore_tcp_client_span());
        if (TcpClientV.n == 0)
        {
            break;
        }
        drained += TcpClientV.n;
    }
    TEST_ASSERT_EQUAL_UINT(512, drained);
    TEST_ASSERT_EQUAL_UINT32(open_wnd, host_peer_window(conn)); // reopened == consumed, exactly
}

// A read that finds nothing opens no window.
void test_an_empty_read_reopens_no_window(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    TEST_ASSERT_EQUAL_UINT(32, host_peer_send(conn, g_payload, 32));
    embed_u8 got[32];
    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    const embed_u32 drained_wnd = host_peer_window(conn);
    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(0, TcpClientV.n);
    TEST_ASSERT_EQUAL_UINT32(drained_wnd, host_peer_window(conn));
}

// The client refuses a whole segment that does not fit the ring. Thus the stack keeps it, and delivers it again. That
// is the same lossless backpressure as on the server side. No data drops. The window of the stack is smaller than the
// ring. Thus the wire never fills the ring, and the segments go to the callback directly.
void test_a_segment_that_will_not_fit_is_refused_whole(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    protocore_pcb *pcb = wired_pcb(80);
    TEST_ASSERT_NOT_NULL(pcb);

    // Fill the ring to one byte short of its usable capacity.
    embed_word filled = 0;
    while (filled + EMBED_SIZEOF(g_payload) <= PROTOCORE_CLIENT_RX_BUF - 1)
    {
        TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, deliver(pcb, 0, (embed_u16)EMBED_SIZEOF(g_payload)));
        filled += EMBED_SIZEOF(g_payload);
    }
    embed_word room = (PROTOCORE_CLIENT_RX_BUF - 1) - filled;
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_MEM, deliver(pcb, 0, (embed_u16)(room + 1)));
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(filled, TcpClientV.n); // untouched
}

// A chained segment lands as one contiguous run. The receive path of the stack gives one buffer. Thus the chain goes to
// the callback directly.
void test_a_multi_buffer_segment_is_reassembled_in_order(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    protocore_pcb *pcb = wired_pcb(80);
    TEST_ASSERT_NOT_NULL(pcb);

    protocore_pbuf head, tail;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&head), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(head)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&tail), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(tail)));
    head.payload = &g_payload[0];
    head.len = 30;
    head.tot_len = 90;
    head.next = &tail;
    tail.payload = &g_payload[30];
    tail.len = 60;
    tail.tot_len = 60;

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, pcb->on_recv(pcb->arg, pcb, &head, PROTOCORE_NET_OK));

    embed_u8 got[90];
    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(90, TcpClientV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_payload, got, 90);
}

// The buffer of the caller bounds a read, and the rest stays in the queue.
void test_a_short_read_leaves_the_remainder_queued(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    TEST_ASSERT_EQUAL_UINT(100, host_peer_send(conn, g_payload, 100));

    embed_u8 got[40];
    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(40, TcpClientV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_payload, got, 40);
    TcpClientV.cid = cid;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(60, TcpClientV.n);

    TcpClientV.cid = cid;
    TcpClientV.io.buf = got;
    TcpClientV.io.cap = EMBED_SIZEOF(got);
    TcpClient.read(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(40, TcpClientV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(&g_payload[40], got, 40);
}

// ---------------------------------------------------------------------------
// Closing
// ---------------------------------------------------------------------------

// A peer FIN arrives as a null segment, and marks the connection closed.
void test_a_peer_fin_closes_the_slot(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok);

    host_peer_close(conn);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClient.connected(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok); // connected is false once closed
}

// The error callback fires after the stack freed the control block. Thus the connection drops its reference, and must
// not close or abort it again.
void test_the_error_callback_drops_the_control_block_without_reusing_it(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    int aborts_before = mock_abort_call_count();

    host_peer_reset(conn);
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());

    // Closing afterwards is safe: there is no control block left to act on.
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
}

// A close disconnects the callbacks. Thus a late delivery for that control block cannot get to a connection that is
// back in the pool.
void test_close_unwires_the_stack_callbacks(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    protocore_pcb *pcb = wired_pcb(80);
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_NOT_NULL(pcb->on_recv);

    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    TEST_ASSERT_NULL(pcb->on_recv);
    TEST_ASSERT_NULL(pcb->on_err);
    TEST_ASSERT_NULL(pcb->arg);
}

// RFC 9293 sec 3.10.4 CLOSE: the FIN goes behind each octet that the client wrote, also where the send storage is full.
void test_a_close_with_a_full_storage_sends_the_fin_later(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    protocore_pcb *pcb = wired_pcb(80);
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = peer_end(80);
    TEST_ASSERT_TRUE(host_peer_room(pcb, 0u));
    int aborts_before = mock_abort_call_count();
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    host_peer_hold(conn, EMBED_FALSE);
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
}

// Two closes are safe, because the second call finds the connection already back in the pool.
void test_close_is_idempotent(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    int aborts_before = mock_abort_call_count();
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
}

// A connection opened again does not keep the buffered bytes or the closed flag of the previous one.
void test_a_reopened_slot_starts_clean(void)
{
    int cid = open_to(0x0A000005u, 80, 1000);
    const int conn = peer_end(80);
    TEST_ASSERT_EQUAL_UINT(64, host_peer_send(conn, g_payload, 64));
    host_peer_close(conn); // peer FIN
    TcpClientV.cid = cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(TcpClientV.ok);
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());

    int again = open_to(0x0A000006u, 81, 1000);
    TEST_ASSERT_EQUAL_INT(cid, again);
    TcpClientV.cid = again;
    TcpClient.available(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_UINT(0, TcpClientV.n); // no carry-over bytes
    TcpClientV.cid = again;
    TcpClient.is_closed(protocore_tcp_client_span());
    TEST_ASSERT_FALSE(TcpClientV.ok); // no carry-over close
}

// A generator makes the runner. auto/generate_test_runner.rb of Unity scans this file for void test_*(void), and writes
// main() with every case registered. It stamps each case with the line of its definition. See test/gen_test_runners.py.
