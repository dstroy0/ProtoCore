// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/transport/tcp/protocol/protocol.h. They check the connection pool, its RX
// ring, and the stack callback seam against the normative text of RFC 9293.
//
// The RFC anchors, quoted from docs/learn/rfc/text/rfc9293.txt:
//
// ```
//   sec 3.6    "A TCP implementation will reliably deliver all buffers SENT before the connection
//              was CLOSED"; case 1: "All segments preceding and including FIN will be retransmitted
//              until acknowledged."  MUST-12: on a close driven by the remote side "the local
//              application MUST be informed whether it closed normally or was aborted".
//   sec 3.6.1  MAY-1 permits a half-duplex close; SHLD-3: if new data is received after CLOSE is
//              called "its TCP implementation SHOULD send a RST to show that data was lost".
//   sec 3.8.6  SHLD-14: "A TCP receiver SHOULD NOT shrink the window, i.e., move the right window
//              edge to the left."  The receiver's algorithm (3.8.6.2.2) divides RCV.BUFF into
//              RCV.USER (received, not yet consumed) + RCV.WND (advertised) + reduction, and sets
//              RCV.WND to RCV.BUFF-RCV.USER.
//   sec 3.10.5 ABORT in ESTABLISHED sends a reset segment and flushes the queues.
//   sec 3.10.8 USER TIMEOUT: "flush all queues, signal the user 'error: connection aborted due to
//              user timeout' ... delete the TCB, enter the CLOSED state".
// ```
//
// This layer is not the RFC state machine. The stack under it owns LISTEN/ESTABLISHED/FIN-WAIT/etc,
// as common.h says. These cases check the part of the RFC that this layer owns. That is how much
// window it opens again and when, and if a close drains before the release. It is also the signal
// that the layer above gets for a normal close, and for an abort.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h" // conn_pool, listener_pool: the rows these cases read
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include "server/clock/clock.h" // Clock.millis: what a dispatch pass stamps

#include <unity.h>

#define RING_USABLE (RX_BUF_SIZE - 1) // one position stays free, to tell full from empty

static embed_u8 g_payload[RX_BUF_SIZE * 2];

// Move the virtual clock, and take the stamp that a dispatch pass takes. Clock.ms holds the last
// reading. service_once() refreshes it one time on each pass, before Session.tick gets to this
// module. A case that drives the module directly does the work of that pass.
static void advance_to(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

void setUp(void)
{
    advance_to(0);
    // Each case starts with a stack that holds no connection, and a peer that holds none.
    host_peer_begin();
    queue_stage_reset();
    mock_abort_call_reset();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    for (embed_word i = 0; i < EMBED_SIZEOF(g_payload); i++)
    {
        g_payload[i] = (embed_u8)(i & 0xFF);
    }
}

void tearDown(void)
{
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
}

// Drain the listener queue into @p out; returns the count of events in the queue.
static int drain_events(TcpEvt *out, int cap)
{
    int n = 0;
    while (n < cap && protocore_platform_queue_recv(listener_pool[0].queue, &out[n], 0) == PROTOCORE_PLATFORM_OK)
    {
        n++;
    }
    return n;
}

// How the connection on entry @p slot ended, or 0.
static embed_u8 end_of(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPoolV.life.worker_id = 0;
    ConnPool.ended(protocore_conn_pool_span());
    return ConnPoolV.u8;
}

// The connection on entry @p slot ended with @p end. The worker takes the end, as the session layer does. The entry
// goes free here, and not before. The listener queue holds no end.
static void take_the_end(embed_u8 slot, EvtType end)
{
    TcpEvt evt;
    while (drain_events(&evt, 1) == 1)
    {
        TEST_ASSERT_LESS_THAN_UINT8_MESSAGE(EVT_DISCONNECT, evt.type, "the queue holds an end");
    }
    TEST_ASSERT_EQUAL_UINT8(end, end_of(slot));
    TEST_ASSERT_NOT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[slot].state));
    ConnPool.end(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8(0u, end_of(slot));
}

// Put entry @p slot in the state that an accept leaves, with a real accept: a connection from the peer comes to the
// listener on port 80. The accept takes the lowest free entry. Thus each free entry below @p slot stays taken until
// the accept ran. The accept posts EVT_CONNECT, and the drain takes it. Returns the connection of the peer.
static int arm_slot(embed_u8 slot)
{
    embed_bool held[MAX_CONNS] = {0};
    for (embed_u8 i = 0; i < slot; i++)
    {
        held[i] =
            EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[i].state) == CONN_FREE;
        if (held[i])
        {
            ConnPoolV.slot = i;
            ConnPoolV.st = CONN_ACTIVE;
            ConnPool.set_state(protocore_conn_pool_span());
        }
    }
    const int conn = host_peer_connect(80u);
    for (embed_u8 i = 0; i < slot; i++)
    {
        if (held[i])
        {
            ConnPoolV.slot = i;
            ConnPoolV.st = CONN_FREE;
            ConnPool.set_state(protocore_conn_pool_span());
        }
    }
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    TEST_ASSERT_NOT_NULL(conn_pool[slot].pcb);
    drain_events((TcpEvt[4]){0}, 4);
    return conn;
}

// @p len octets of g_payload from @p off, sent by the peer on connection @p conn. The stack takes them and gives
// them to the receive callback of the transport.
static void send_from_peer(int conn, embed_word off, embed_word len)
{
    TEST_ASSERT_EQUAL_UINT(len, host_peer_send(conn, &g_payload[off], len));
}

// One segment of @p len octets of g_payload from @p off, given to the receive callback of entry @p slot directly. A
// case takes this path for a segment that the wire does not carry. The window of the stack is the free room of the
// ring. Thus a peer never sends more than the ring takes.
static protocore_net_err deliver(embed_u8 slot, embed_word off, embed_u16 len)
{
    protocore_pbuf p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    p.payload = &g_payload[off];
    p.len = len;
    p.tot_len = len;
    return lowlevel_recv_cb(&conn_pool[slot], conn_pool[slot].pcb, &p, PROTOCORE_NET_OK);
}

// Leave @p len octets of the stack unacknowledged on entry @p slot: the peer holds its ACKs back, and the entry sends
// the octets. A close of the entry then dwells until the peer acknowledges them.
static void send_unacked(int conn, embed_u8 slot, embed_u16 len)
{
    host_peer_hold(conn, EMBED_TRUE);
    ConnPoolV.slot = slot;
    ConnPoolV.io.data = g_payload;
    ConnPoolV.io.len = len;
    ConnPool.send_flush(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    host_peer_pump();
    TEST_ASSERT_NOT_EQUAL_UINT(0, conn_pool[slot].pcb->snd_queuelen);
}

// ---------------------------------------------------------------------------
// RFC 9293 sec 3.8.6 - window management (ack-on-consume)
// ---------------------------------------------------------------------------

// The receive path must not open the window again while it copies. RCV.WND is RCV.BUFF-RCV.USER
// (3.8.6.2.2), and the unread bytes in the ring ARE RCV.USER. Thus an ack on copy advertises space
// that is still in use.
void test_recv_does_not_reopen_the_window_on_copy(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 64);
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(64, ConnPoolV.n);
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 64, host_peer_window(conn));
}

// The window reopens by exactly what the reader took, and by nothing else. RFC 9293 sec 3.8.6.2.2 MUST-39: it stays
// where it is until it can open by half of the buffer. Thus a small read alone opens nothing.
void test_window_reopens_by_exactly_the_bytes_consumed(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 700);
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 700, host_peer_window(conn));

    static const embed_word TAKE[2] = {80u, 520u};
    static const embed_u32 WINDOW[2] = {RING_USABLE - 700, RING_USABLE - 700 + 600};
    embed_u8 buf[520];
    for (embed_word row = 0u; row < 2u; row++)
    {
        ConnPoolV.slot = 0;
        ConnPoolV.io.buf = buf;
        ConnPoolV.io.cap = TAKE[row];
        ConnPool.read(protocore_conn_pool_span());
        TEST_ASSERT_EQUAL_UINT(TAKE[row], ConnPoolV.n);
        ConnPoolV.slot = 0;
        ConnPool.ack_consumed(protocore_conn_pool_span());
        TEST_ASSERT_EQUAL_UINT32(WINDOW[row], host_peer_window(conn));
    }

    // Bytes still unread stay charged against the window.
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(100, ConnPoolV.n);
}

// A second ack with no bytes used between the two opens no more window. The right window edge does
// not move, and SHLD-14 asks that of a receiver.
void test_ack_with_nothing_consumed_issues_no_window_update(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 600);

    embed_u8 buf[550];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = buf;
    ConnPoolV.io.cap = EMBED_SIZEOF(buf);
    ConnPool.read(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 600 + 550, host_peer_window(conn));

    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 600 + 550, host_peer_window(conn));
}

// The invariant behind ack-on-consume. Across each sequence of arrivals and partial drains, the
// total window that opens again is never more than the total bytes that the reader took. More
// advertises buffer space that unread bytes still use. The part that did not open yet is below half of the
// buffer (RFC 9293 sec 3.8.6.2.2 MUST-39).
void test_reopened_window_never_exceeds_bytes_consumed(void)
{
    const int conn = arm_slot(0);
    const embed_u16 arrive[] = {300, 100, 400, 250, 64, 500};
    const embed_word take[] = {128, 64, 700, 32, 300, 200};
    embed_u32 consumed_total = 0;
    embed_u32 delivered_total = 0;
    embed_u8 buf[1024];

    for (embed_word r = 0; r < EMBED_SIZEOF(arrive) / EMBED_SIZEOF(arrive[0]); r++)
    {
        if (arrive[r] <= host_peer_window(conn))
        {
            send_from_peer(conn, r * 32, arrive[r]);
            delivered_total += arrive[r];
        }
        ConnPoolV.slot = 0;
        ConnPoolV.io.buf = buf;
        ConnPoolV.io.cap = take[r];
        ConnPool.read(protocore_conn_pool_span());
        consumed_total += (embed_u32)ConnPoolV.n;
        ConnPoolV.slot = 0;
        ConnPool.ack_consumed(protocore_conn_pool_span());

        // The window that opened again is the window now, less what the unread octets left of it.
        const embed_u32 opened = host_peer_window(conn) + delivered_total - RING_USABLE;
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(consumed_total, opened);
        TEST_ASSERT_LESS_THAN_UINT32(RING_USABLE / 2, consumed_total - opened);
        // Unread bytes plus the space handed back never exceeds the buffer.
        ConnPoolV.slot = 0;
        ConnPool.available(protocore_conn_pool_span());
        TEST_ASSERT_TRUE(ConnPoolV.n <= RING_USABLE);
    }
}

// The ack cursor is a modular difference over RX_BUF_SIZE. At the largest fill of the ring, a drain
// of all bytes must report RING_USABLE, and not zero. A full-buffer drain that reports zero leaves
// the window shut with an empty ring, and stalls the connection.
void test_ack_at_maximum_occupancy_reports_the_whole_ring(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, RING_USABLE);
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(RING_USABLE, ConnPoolV.n);
    TEST_ASSERT_EQUAL_UINT32(0, host_peer_window(conn));

    embed_u8 buf[RX_BUF_SIZE];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = buf;
    ConnPoolV.io.cap = EMBED_SIZEOF(buf);
    ConnPool.read(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(RING_USABLE, ConnPoolV.n);
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE, host_peer_window(conn));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n);
}

// The same count across the wrap: head and tail both past the end of the buffer.
void test_ack_is_correct_across_the_ring_wrap(void)
{
    const int conn = arm_slot(0);
    embed_u8 buf[RX_BUF_SIZE];

    // Push the cursors close to the wrap point and drain. Thus the next segment straddles it.
    send_from_peer(conn, 0, RX_BUF_SIZE - 16);
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = buf;
    ConnPoolV.io.cap = RX_BUF_SIZE - 16;
    ConnPool.read(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());

    send_from_peer(conn, 0, 600); // 16 bytes to the end of the buffer, 584 after the wrap
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 600, host_peer_window(conn));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(600, ConnPoolV.n);
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = buf;
    ConnPoolV.io.cap = EMBED_SIZEOF(buf);
    ConnPool.read(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(600, ConnPoolV.n);
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE, host_peer_window(conn));

    // The bytes survived the wrap in order.
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_payload, buf, 600);
}

// Lossless backpressure: the layer refuses a whole segment that does not fit. The stack keeps it, and
// delivers it again. Thus no received octet drops, and no window opens for space that does not exist.
void test_oversized_segment_is_refused_whole_and_opens_no_window(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, RING_USABLE - 10); // ring now has 10 bytes free
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    embed_word occupancy = ConnPoolV.n;

    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_MEM, deliver(0, 0, 64));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(occupancy, ConnPoolV.n);       // the ring took nothing
    TEST_ASSERT_EQUAL_UINT32(10, host_peer_window(conn)); // and no window opened
}

// A refused segment is not progress. A refresh of the idle timer on a refusal keeps a connection
// that never drains alive forever. Thus a peer can keep a pool connection forever with a full ring.
void test_refused_segment_does_not_refresh_the_idle_timer(void)
{
    const int conn = arm_slot(0);
    advance_to(1000);
    send_from_peer(conn, 0, RING_USABLE - 10);
    TEST_ASSERT_EQUAL_UINT32(1000, conn_pool[0].last_activity_ms);

    advance_to(2000);
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_MEM, deliver(0, 0, 64));
    TEST_ASSERT_EQUAL_UINT32(1000, conn_pool[0].last_activity_ms); // unchanged
}

// Accepted data is progress, and does refresh it.
void test_accepted_segment_refreshes_the_idle_timer(void)
{
    const int conn = arm_slot(0);
    advance_to(1000);
    send_from_peer(conn, 0, 16);
    TEST_ASSERT_EQUAL_UINT32(1000, conn_pool[0].last_activity_ms);
    advance_to(2500);
    send_from_peer(conn, 0, 16);
    TEST_ASSERT_EQUAL_UINT32(2500, conn_pool[0].last_activity_ms);
}

// The session layer owns the request-completion deadline, and the transport does not. It is in
// http_req_start_ms[], and the session arms it where it drains events, and not where bytes arrive.
// Its cases are in test_session: it arms on the first byte, does not slide, and arms at time zero.

// A connection that does not receive acks nothing: ack_consumed is a no-op off the active state.
void test_ack_consumed_is_inert_off_the_active_state(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 600);
    embed_u8 buf[600];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = buf;
    ConnPoolV.io.cap = EMBED_SIZEOF(buf);
    ConnPool.read(protocore_conn_pool_span());

    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 600, host_peer_window(conn));

    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[0].pcb = EMBED_NULL;
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 600, host_peer_window(conn));
}

// An ack of an entry past the pool opens no window, also while a live connection owes one.
void test_ack_consumed_rejects_an_out_of_range_slot(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 600);
    embed_u8 buf[600];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = buf;
    ConnPoolV.io.cap = EMBED_SIZEOF(buf);
    ConnPool.read(protocore_conn_pool_span());
    ConnPoolV.slot = MAX_CONNS;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    ConnPoolV.slot = (embed_u8)(MAX_CONNS + 40);
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE - 600, host_peer_window(conn));
}

// ---------------------------------------------------------------------------
// RFC 9293 sec 3.6 - closing a connection
// ---------------------------------------------------------------------------

// sec 3.6: a TCP implementation delivers all buffers that it sent before the close. With a fixed
// pool, the dwell honors that. The connection stays, and the pool does not use it again, while the
// peer still owes an ACK for the sent bytes.
void test_close_dwells_while_the_peer_still_owes_an_ack(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 3); // response still unacknowledged

    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));
    TEST_ASSERT_NOT_NULL(conn_pool[0].pcb); // the entry is still bound to its connection

    // Peer acks the last of it; the sent callback finalizes.
    host_peer_hold(conn, EMBED_FALSE);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

// No bytes wait for an ACK at close time: the same call releases the connection, with no dwell.
void test_close_with_a_drained_queue_releases_immediately(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// A sent callback while data still waits for an ACK must not release the connection early. That
// gives the connection to another peer under bytes that the first peer did not acknowledge.
void test_sent_callback_does_not_release_a_slot_that_is_still_draining(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 5);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));

    host_peer_ack(conn, 1u); // partial ack, queue not empty
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));
}

// The end of the dwell is the case of sec 3.9.1.4. With a poor user-level protocol, the side that
// closes cannot send all its data before its timeout. Then CLOSE becomes ABORT, and that side stops.
// sec 3.10.8 gets to the same place for a user timeout. It flushes all queues, signals the error
// "connection aborted due to user timeout", deletes the TCB, and enters the CLOSED state.
//
// Thus a stop of the wait for the ACK of the peer is an abort, and not a graceful close. RFC 9293 sec
// 3.6 retransmits the segments up to the FIN until their ACK arrives, for a close that completes.
// That promise does not cover the end that stops the wait.
void test_dwell_expiry_aborts_the_connection(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 2); // peer never acks
    advance_to(1000);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));

    int aborts_before = mock_abort_call_count();
    advance_to(1000 + PROTOCORE_CLOSING_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count()); // CLOSE turned into ABORT
}

static ConnState state_of(embed_u8 slot)
{
    // Explicit cast narrows the word, which holds one ConnState value
    return (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[slot].state);
}

// RFC 9112 sec 9.6: a server that refuses a request can close while the client still sends. It then reads on until the
// client closes, because a reset can erase the answer. The client here sends more than the ring holds.
void test_rfc9112_s9_6_a_refused_request_is_read_to_its_end(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 600); // the application reads none of it
    send_unacked(conn, 0, 3);     // the answer
    const int aborts_before = mock_abort_call_count();

    ConnPoolV.slot = 0;
    ConnPool.begin_refuse(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, state_of(0));
    TEST_ASSERT_EQUAL_UINT32(RING_USABLE, host_peer_window(conn)); // the ring holds no octet now

    host_peer_hold(conn, EMBED_FALSE); // the answer arrives, and the client still sends
    for (embed_word sent = 0u; sent < 4u * RX_BUF_SIZE; sent += 400u)
    {
        send_from_peer(conn, 0, 400);
        TEST_ASSERT_EQUAL(CONN_CLOSING, state_of(0));
    }
    host_peer_close(conn);
    host_peer_pump();
    TEST_ASSERT_EQUAL(CONN_FREE, state_of(0));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count()); // no reset
}

// A client that never closes holds the entry for one bound, and then gets a FIN.
void test_rfc9112_s9_6_a_client_that_stays_open_has_a_bound(void)
{
    const int conn = arm_slot(0);
    const int aborts_before = mock_abort_call_count();
    advance_to(1000);
    ConnPoolV.slot = 0;
    ConnPool.begin_refuse(protocore_conn_pool_span());
    advance_to(1000 + PROTOCORE_CLOSING_TIMEOUT_MS - 1);
    send_from_peer(conn, 0, 100);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, state_of(0));

    advance_to(1000 + PROTOCORE_CLOSING_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    host_peer_pump();
    TEST_ASSERT_EQUAL(CONN_FREE, state_of(0));
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
}

// The dwell is a deadline, and not a grace period that a quiet peer can extend. Before its end, the
// sweep does not touch the connection.
void test_dwell_is_not_reaped_before_its_deadline(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 2);
    advance_to(1000);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());

    advance_to(1000 + PROTOCORE_CLOSING_TIMEOUT_MS - 1);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));
}

// begin_close acts only on a live connection. A connection that an error during the write already
// freed stays as it is, and does not go back into a dwell.
void test_begin_close_is_a_no_op_off_the_active_state(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    ConnPoolV.slot = MAX_CONNS;
    ConnPool.begin_close(protocore_conn_pool_span()); // out of range
    ConnPoolV.slot = (embed_u8)(MAX_CONNS + 7);
    ConnPool.begin_close(protocore_conn_pool_span());
}

// ---------------------------------------------------------------------------
// RFC 9293 sec 3.6.1 - data that arrives after the application closed
// ---------------------------------------------------------------------------

// This transport takes the half-duplex close that sec 3.6.1 MAY-1 permits. When a connection has
// the state CONN_CLOSING, the application cannot continue to read. Thus data after the close never arrives
// at the application. SHLD-3 covers exactly that case: for new data after CLOSE, the TCP SHOULD send
// a RST to show the data loss.
//
// An ACK of the bytes is a promise to deliver them. RFC 9293 sec 3.10.7 makes the two the same act.
// A TCP endpoint that delivers data to the user must also acknowledge it. An ACK and then a discard
// tells the peer that its data arrived, and never tells it otherwise. SHLD-3 exists to prevent that.
void test_data_after_close_resets_the_connection(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 4); // hold the connection in the dwell
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));

    int aborts_before = mock_abort_call_count();
    TEST_ASSERT_EQUAL_UINT32(0, host_peer_unacked(conn));

    (void)host_peer_send(conn, g_payload, 48);

    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count()); // the RST SHLD-3 asks for
    TEST_ASSERT_EQUAL_UINT32(48, host_peer_unacked(conn));             // never acknowledged
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n); // never ringed
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

// A zero-length segment carries no data. Thus the peer loses no data, and there is no reason for a reset.
void test_a_zero_length_segment_during_the_dwell_does_not_reset(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 4);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    int aborts_before = mock_abort_call_count();

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, deliver(0, 0, 0));
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));
}

// A peer FIN during the dwell means that both sides finished. It is not the ordinary remote-close
// path, and it must not post a close event again.
void test_peer_fin_during_the_dwell_leaves_the_slot_closing(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 4);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    drain_events((TcpEvt[4]){0}, 4);

    host_peer_close(conn);
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));

    TcpEvt evts[4];
    TEST_ASSERT_EQUAL_INT(0, drain_events(evts, 4));
}

// ---------------------------------------------------------------------------
// RFC 9293 sec 3.6 MUST-12 - normal close and abort are distinguishable
// ---------------------------------------------------------------------------
//
// MUST-12: the remote side can close the connection with a FIN or RST. The local application must
// then learn if the close was normal, or an abort. At this seam, the signal is the end that the pool
// reports.

void test_remote_fin_reports_a_normal_close(void)
{
    const int conn = arm_slot(0);
    host_peer_close(conn);
    take_the_end(0, EVT_DISCONNECT);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// The worker did not take the end of entry 0 when a second peer connects. The allocator takes the lowest free entry.
// Thus entry 0 must not read free until the worker takes that end, or the end closes the second connection.
void test_a_connect_while_an_end_waits_takes_another_entry(void)
{
    const int first = arm_slot(0);
    host_peer_close(first);

    const int second = host_peer_connect(80u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, second);
    TEST_ASSERT_NOT_NULL(conn_pool[1].pcb);

    TcpEvt evts[4];
    TEST_ASSERT_EQUAL_INT(1, drain_events(evts, 4));
    TEST_ASSERT_EQUAL(EVT_CONNECT, evts[0].type);
    TEST_ASSERT_EQUAL_UINT8(1, evts[0].slot_id);
    take_the_end(0, EVT_DISCONNECT);
    TEST_ASSERT_EQUAL_UINT8(0u, end_of(1));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[1].state));
}

void test_stack_error_reports_an_abort(void)
{
    const int conn = arm_slot(0);
    host_peer_reset(conn);
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    take_the_end(0, EVT_ERROR);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// The two signals are different values. Thus a session layer with a switch on the type can tell a
// normal close from an abort. That is all of MUST-12 at this boundary.
void test_normal_close_and_abort_are_distinct_signals(void)
{
    TEST_ASSERT_NOT_EQUAL(EVT_DISCONNECT, EVT_ERROR);
}

// The error callback fires after the stack has already freed the control block. Thus this layer must
// not close or abort it again - it only drops its own reference.
void test_error_callback_does_not_touch_the_freed_control_block(void)
{
    const int conn = arm_slot(0);
    int aborts_before = mock_abort_call_count();
    host_peer_reset(conn);
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

// An error on a connection already in the dwell is not a second close. Its response is out, and the
// session already knows. The layer releases the connection with no other event.
void test_error_during_the_dwell_posts_no_further_event(void)
{
    const int conn = arm_slot(0);
    send_unacked(conn, 0, 2);
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    drain_events((TcpEvt[4]){0}, 4);

    host_peer_reset(conn);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    TcpEvt evts[4];
    TEST_ASSERT_EQUAL_INT(0, drain_events(evts, 4));
}

void test_callbacks_tolerate_a_null_slot_argument(void)
{
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, lowlevel_sent_cb(EMBED_NULL, EMBED_NULL, 0));
    lowlevel_err_cb(EMBED_NULL, PROTOCORE_NET_ERR_RST);
}

// The layer refuses a segment for a connection that is not active and not closing. It does not
// put it in the ring.
void test_recv_on_a_free_slot_is_refused(void)
{
    conn_pool[0].id = 0;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_VAL, deliver(0, 0, 16));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n);
}

// ---------------------------------------------------------------------------
// RFC 9293 sec 3.10.8 - USER TIMEOUT
// ---------------------------------------------------------------------------
//
// For each state, at the end of the user timeout, the TCP flushes all queues, and signals the error
// "connection aborted due to user timeout". It then deletes the TCB, and enters the CLOSED state.
// The idle sweep is that timeout. It aborts (sec 3.10.5: a reset, and the queues flush), and signals
// an error, and not a graceful disconnect.

void test_idle_timeout_aborts_the_connection_and_signals_an_error(void)
{
    (void)arm_slot(0);
    advance_to(1000);
    conn_pool[0].last_activity_ms = 1000;
    drain_events((TcpEvt[4]){0}, 4);

    int aborts_before = mock_abort_call_count();
    ConnPool.timeout_ms(protocore_conn_pool_span());
    advance_to(1000 + ConnPoolV.u32);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());

    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count()); // a reset, per sec 3.10.5

    take_the_end(0, EVT_ERROR); // "aborted", not a normal close
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_idle_timeout_does_not_fire_before_its_deadline(void)
{
    (void)arm_slot(0);
    advance_to(1000);
    conn_pool[0].last_activity_ms = 1000;
    ConnPool.timeout_ms(protocore_conn_pool_span());
    advance_to(1000 + ConnPoolV.u32 - 1);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

// The elapsed comparison is an unsigned subtraction. Thus it stays correct when the millisecond
// counter wraps past 2^32 mid-connection.
void test_idle_timeout_survives_the_millisecond_counter_wrap(void)
{
    (void)arm_slot(0);
    conn_pool[0].last_activity_ms = 0xFFFFF000u;
    ConnPool.timeout_ms(protocore_conn_pool_span());
    advance_to(0xFFFFF000u + ConnPoolV.u32); // wraps through zero
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    take_the_end(0, EVT_ERROR);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// Each worker sweeps only the connections that it owns. Thus it does not touch a connection of
// another worker.
void test_sweep_skips_slots_owned_by_another_worker(void)
{
    (void)arm_slot(0);
    conn_pool[0].owner = 1;
    conn_pool[0].last_activity_ms = 0;
    ConnPool.timeout_ms(protocore_conn_pool_span());
    advance_to(ConnPoolV.u32 + 1000);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

// A response that still pages out is not idle. touch_active starts the clock again. Thus the sweep
// does not truncate a body larger than one window.
void test_touch_active_defers_the_sweep_for_a_streaming_response(void)
{
    (void)arm_slot(0);
    conn_pool[0].last_activity_ms = 0;
    ConnPool.timeout_ms(protocore_conn_pool_span());
    advance_to(ConnPoolV.u32 - 1);
    ConnPoolV.slot = 0;
    ConnPool.touch_active(protocore_conn_pool_span());
    ConnPool.timeout_ms(protocore_conn_pool_span());
    advance_to(ConnPoolV.u32 + 10);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_touch_active_is_bounded_and_state_guarded(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[0].last_activity_ms = 7;
    advance_to(9999);
    ConnPoolV.slot = 0;
    ConnPool.touch_active(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(7, conn_pool[0].last_activity_ms); // only CONN_ACTIVE gets a refresh

    ConnPoolV.slot = MAX_CONNS;
    ConnPool.touch_active(protocore_conn_pool_span()); // out of range: no write, no crash
}

// ---------------------------------------------------------------------------
// Connection count
// ---------------------------------------------------------------------------

// The allocator takes the lowest connection that is free and has no hold. A hold keeps an index out
// of use while a transfer still owns its bytes. In the pool, it stands in for RFC 9293 sec 3.6.1.
// That section keeps the identifier of a closed connection out of use (the TIME-WAIT linger of MUST-13).
void test_allocator_takes_the_lowest_free_slot(void)
{
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(0, ConnPoolV.i32);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(1, ConnPoolV.i32);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(0, ConnPoolV.i32);
}

void test_a_held_slot_is_not_allocatable_though_it_reads_free(void)
{
    (void)EMBED_CALL(anularis.loculus_hold, AnularisCfg, .ring = &protocore_conn_slots, .index = 0u,
                     .src = conn_pool[0].rx_buffer, .bytes = RX_BUF_SIZE);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state)); // free...
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(1, ConnPoolV.i32); // ...but not handed out
    EMBED_CALL(anularis.loculus_drop, AnularisCfg, .ring = &protocore_conn_slots, .index = 0u);
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(0, ConnPoolV.i32);
}

void test_allocator_reports_exhaustion_when_every_slot_is_taken(void)
{
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        ConnPoolV.slot = i;
        ConnPoolV.st = CONN_ACTIVE;
        ConnPool.set_state(protocore_conn_pool_span());
    }
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(-1, ConnPoolV.i32);
}

// Only set_state writes the free bitmap. Thus it can never disagree with the states.
void test_free_bitmap_tracks_every_state_write(void)
{
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        ConnState st = (i % 3 == 0) ? CONN_ACTIVE : (i % 3 == 1) ? CONN_CLOSING : CONN_FREE;
        ConnPoolV.slot = i;
        ConnPoolV.st = st;
        ConnPool.set_state(protocore_conn_pool_span());
    }
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        embed_bool free_bit =
            (EMBED_CALL(anularis.loculus_ready, AnularisCfg, .ring = &protocore_conn_slots) >> i) & 1u;
        embed_bool is_free =
            EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[i].state) == CONN_FREE;
        TEST_ASSERT_EQUAL(is_free, free_bit);
    }
}

void test_set_state_ignores_a_slot_past_the_pool(void)
{
    ConnPoolV.slot = CONN_POOL_SLOTS;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = (embed_u8)(CONN_POOL_SLOTS + 5);
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT32(0, ConnPoolV.i32); // pool untouched
}

void test_active_count_counts_only_live_slots(void)
{
    ConnPool.active_count(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8(0, ConnPoolV.u8);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 2;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span()); // a drain is not active
    ConnPool.active_count(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8(2, ConnPoolV.u8);
}

// Every layer above uses the single predicate protocore_conn_active() to ask if it can write to a
// connection. It folds the state test and the control-block test. Thus no caller checks one alone.
void test_active_predicate_requires_both_the_state_and_a_control_block(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPool.active(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);

    protocore_pcb *const pcb = conn_pool[0].pcb;
    conn_pool[0].pcb = EMBED_NULL;
    ConnPoolV.slot = 0;
    ConnPool.active(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok); // state alone is not enough

    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.active(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok); // a control block alone is not enough
}

// ---------------------------------------------------------------------------
// Pool lifecycle
// ---------------------------------------------------------------------------

void test_init_leaves_every_slot_free_and_indexed(void)
{
    protocore_pcb *const pcb = protocore_net_host_pcb();
    TEST_ASSERT_NOT_NULL(pcb);
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i].pcb = pcb;
        ConnPoolV.slot = i;
        ConnPoolV.st = CONN_ACTIVE;
        ConnPool.set_state(protocore_conn_pool_span());
    }
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());

    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
        TEST_ASSERT_NULL(conn_pool[i].pcb);
        TEST_ASSERT_EQUAL_UINT8(i, conn_pool[i].id);
        ConnPoolV.slot = i;
        ConnPool.available(protocore_conn_pool_span());
        TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n);
        TEST_ASSERT_EQUAL_UINT32(0, conn_pool[i].last_activity_ms);
    }
}

// The idle bound arrives on the handle, and not inside a config object. The call begin() reads the
// WebServerConfig of the caller one time, and puts here the one field that the pool needs.
void test_init_takes_the_idle_bound_it_is_given(void)
{
    ConnPoolV.life.conn_timeout_ms = 12345;
    ConnPool.init(protocore_conn_pool_span());
    ConnPool.timeout_ms(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(12345, ConnPoolV.u32);

    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    ConnPool.timeout_ms(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(CONN_TIMEOUT_MS, ConnPoolV.u32);
}

// stop() resets every connection: a shutdown is an abort, and not a graceful close.
void test_stop_resets_live_slots_and_leaves_the_pool_free(void)
{
    (void)arm_slot(0);
    (void)arm_slot(2);
    ConnPoolV.slot = 2;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    int aborts_before = mock_abort_call_count();

    ConnPool.stop(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT(aborts_before + 2, mock_abort_call_count());
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
        TEST_ASSERT_NULL(conn_pool[i].pcb);
    }
}

// ---------------------------------------------------------------------------
// Send path
// ---------------------------------------------------------------------------

// The connection can close after the worker captured the control block, and before the op runs.
// The op must then skip it, and not write through it. The op reads the state from the pool.
void test_send_on_a_torn_down_slot_is_refused(void)
{
    (void)arm_slot(0);
    conn_pool[0].pcb = EMBED_NULL;
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.send(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.send_flush(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
}

void test_send_writes_through_to_the_wire(void)
{
    (void)arm_slot(0);
    embed_word before = tcp_captured_len();
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "HELLO";
    ConnPoolV.io.len = 5;
    ConnPool.send_flush(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT(before + 5, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY("HELLO", protocore_net_host_tx + before, 5);
}

void test_raw_send_rejects_a_null_control_block(void)
{
    ConnPoolV.pcb = EMBED_NULL;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.raw_send(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
}

// The layer reports the room of the stack for the next write directly, when there is a connection.
// With no connection, it reports zero.
void test_sndbuf_reports_zero_without_a_control_block(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPool.sndbuf(protocore_conn_pool_span());
    TEST_ASSERT_NOT_EQUAL_UINT16(0, ConnPoolV.u16);
    TEST_ASSERT_EQUAL_UINT16(protocore_net_sndbuf(conn_pool[0].pcb), ConnPoolV.u16);
    conn_pool[0].pcb = EMBED_NULL;
    ConnPoolV.slot = 0;
    ConnPool.sndbuf(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT16(0, ConnPoolV.u16);
}

// close() detaches and frees the connection before the FIN goes out. Thus a late callback for that
// control block finds nothing to walk into.
void test_close_frees_the_slot_before_handing_the_pcb_to_the_stack(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

// RFC 9293 sec 3.10.4 CLOSE: the FIN goes behind each octet that the connection wrote, also where the send storage is
// full.
void test_a_close_with_a_full_storage_sends_the_fin_later(void)
{
    const int conn = arm_slot(0);
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 0u));
    int aborts_before = mock_abort_call_count();
    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span());
    host_peer_hold(conn, EMBED_FALSE);
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
}

// Post events for entry 0 until the queue of the listener refuses one.
static void queue_fill(void)
{
    const TcpEvt evt = {EVT_DATA, 0u, 0u};
    unsigned posted = 0u;
    while (protocore_tcp_listener_post(0u, &evt))
    {
        posted++;
        TEST_ASSERT_LESS_OR_EQUAL_UINT(EVT_QUEUE_DEPTH, posted);
    }
}

// Entry 0 is free, and it names no block.
static void entry_is_free(void)
{
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_UINT8(0u, end_of(0));
}

static void sweep(void)
{
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
}

// The connection on entry 0 ended with @p end while its queue was full. The sweep does not change the end. The entry
// goes free when the worker takes it.
static void an_ended_entry_stays_taken(EvtType end)
{
    advance_to(Clock.ms + CONN_TIMEOUT_MS);
    sweep();
    take_the_end(0, end);
    entry_is_free();
}

// The protocol of a connection can hold state of its own, and it must hear of the end. No queue holds the end. Thus a
// full queue does not lose it.
void test_a_full_queue_does_not_lose_an_end(void)
{
    int conn = arm_slot(0);
    queue_fill();
    host_peer_close(conn);
    an_ended_entry_stays_taken(EVT_DISCONNECT);

    conn = arm_slot(0);
    queue_fill();
    host_peer_reset(conn);
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    an_ended_entry_stays_taken(EVT_ERROR);

    (void)arm_slot(0);
    queue_fill();
    advance_to(Clock.ms + CONN_TIMEOUT_MS);
    sweep();
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    an_ended_entry_stays_taken(EVT_ERROR);

    (void)arm_slot(0);
    queue_fill();
    ConnPoolV.slot = 0;
    ConnPool.hang_up(protocore_conn_pool_span());
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    an_ended_entry_stays_taken(EVT_DISCONNECT);
}

// A worker sees the ends of its own connections. An entry that is not in the pool never ends.
void test_an_end_is_for_the_worker_of_the_connection(void)
{
    host_peer_close(arm_slot(0));
    TEST_ASSERT_EQUAL_UINT8(EVT_DISCONNECT, end_of(0));
    ConnPoolV.slot = 0;
    ConnPoolV.life.worker_id = 1;
    ConnPool.ended(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8(0u, ConnPoolV.u8);
    TEST_ASSERT_EQUAL_UINT8(0u, end_of(MAX_CONNS));
    take_the_end(0, EVT_DISCONNECT);
}

// A hang-up closes the block at once, and the entry goes free after the worker took the end. The peer can close too,
// before or after the hang-up, and the connection still ends one time.
void test_a_hang_up_ends_the_connection_one_time(void)
{
    TcpEvt evt[4];
    int conn = arm_slot(0);
    ConnPoolV.slot = 0;
    ConnPool.hang_up(protocore_conn_pool_span());
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    host_peer_close(conn);
    ConnPoolV.slot = 0;
    ConnPool.hang_up(protocore_conn_pool_span());
    take_the_end(0, EVT_DISCONNECT);
    entry_is_free();

    conn = arm_slot(0);
    host_peer_close(conn);
    ConnPoolV.slot = 0;
    ConnPool.hang_up(protocore_conn_pool_span());
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    take_the_end(0, EVT_DISCONNECT);
    entry_is_free();

    ConnPoolV.slot = MAX_CONNS;
    ConnPool.hang_up(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.hang_up(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(0, drain_events(evt, 4));
}

// The FIN of the peer on a block that the pool detached. No worker closes that block. Thus the callback closes it, and
// the FIN of the stack goes out.
void test_the_fin_of_the_peer_closes_a_detached_block(void)
{
    const int conn = arm_slot(0);
    protocore_net_arg(conn_pool[0].pcb, EMBED_NULL);
    host_peer_close(conn);
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(0, mock_abort_call_count());
}

// The pool detached the block, and the peer still sends. The callback takes the data, and no entry gets it.
void test_data_on_a_detached_block_goes_to_no_entry(void)
{
    const int conn = arm_slot(0);
    protocore_net_arg(conn_pool[0].pcb, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(4u, host_peer_send(conn, g_payload, 4u));
    host_peer_advance(500u); // RFC 9293 sec 3.8.6.3 MUST-40: the delay of an ACK is less than 0.5 seconds
    TEST_ASSERT_EQUAL_UINT32(0u, host_peer_unacked(conn));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(0u, ConnPoolV.n);
    TEST_ASSERT_EQUAL_INT(0, drain_events((TcpEvt[4]){0}, 4));
}

// A reset took the block, and the end waits for the worker. The entry is active with no block until then. The sweep
// does not end it again, the entry reports no address, a stop frees it, and a close needs no block.
void test_an_ended_entry_can_have_no_block(void)
{
    host_peer_reset(arm_slot(0));
    TEST_ASSERT_EQUAL_UINT8(EVT_ERROR, end_of(0));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    ConnPoolV.slot = 0;
    ConnPool.remote_ip(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(0u, ConnPoolV.u32);
    protocore_ip address;
    ConnPoolV.out = &address;
    ConnPool.remote_addr(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    advance_to(Clock.ms + CONN_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8(EVT_ERROR, end_of(0));
    ConnPoolV.slot = 0;
    ConnPool.begin_close(protocore_conn_pool_span());
    take_the_end(0, EVT_ERROR);
    entry_is_free();

    host_peer_reset(arm_slot(0));
    ConnPool.stop(protocore_conn_pool_span());
    entry_is_free();
}

void test_close_and_abort_slot_ignore_out_of_range_and_empty_slots(void)
{
    int aborts_before = mock_abort_call_count();
    ConnPoolV.slot = MAX_CONNS;
    ConnPool.close(protocore_conn_pool_span());
    ConnPoolV.slot = MAX_CONNS;
    ConnPool.abort_slot(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span()); // free entry, no control block
    ConnPoolV.slot = 0;
    ConnPool.abort_slot(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(aborts_before, mock_abort_call_count());
}

void test_abort_slot_resets_the_connection_and_frees_the_slot(void)
{
    (void)arm_slot(0);
    int aborts_before = mock_abort_call_count();
    ConnPoolV.slot = 0;
    ConnPool.abort_slot(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

// ---------------------------------------------------------------------------
// Peer address
// ---------------------------------------------------------------------------

void test_remote_address_is_reported_only_for_a_live_connection(void)
{
    (void)arm_slot(0);

    protocore_ip out;
    ConnPoolV.slot = 0;
    ConnPoolV.out = &out;
    ConnPool.remote_addr(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_IP_V4, out.family);
    ConnPoolV.slot = 0;
    ConnPool.remote_ip(protocore_conn_pool_span());
    TEST_ASSERT_NOT_EQUAL(0, ConnPoolV.u32);

    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    out.family = PROTOCORE_IP_V4;
    ConnPoolV.slot = 0;
    ConnPoolV.out = &out;
    ConnPool.remote_addr(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_IP_NONE, out.family); // cleared even on the failure path
    ConnPoolV.slot = 0;
    ConnPool.remote_ip(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(0, ConnPoolV.u32);
}

void test_remote_address_rejects_a_null_output_and_a_bad_slot(void)
{
    (void)arm_slot(0);
    protocore_ip out;
    ConnPoolV.slot = 0;
    ConnPoolV.out = EMBED_NULL;
    ConnPool.remote_addr(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    ConnPoolV.slot = MAX_CONNS;
    ConnPoolV.out = &out;
    ConnPool.remote_addr(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_IP_NONE, out.family);
    ConnPoolV.slot = MAX_CONNS;
    ConnPool.remote_ip(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(0, ConnPoolV.u32);
}

// ---------------------------------------------------------------------------
// Ring accessors
// ---------------------------------------------------------------------------

void test_peek_reads_without_consuming(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, 32);

    embed_u8 look[8];
    ConnPoolV.slot = 0;
    ConnPoolV.io.off = 4;
    ConnPoolV.io.buf = look;
    ConnPoolV.io.count = EMBED_SIZEOF(look);
    ConnPool.peek(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(&g_payload[4], look, 8);
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(32, ConnPoolV.n); // nothing taken

    ConnPoolV.slot = 0;
    ConnPoolV.io.count = 4;
    ConnPool.consume(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(28, ConnPoolV.n);

    ConnPoolV.slot = 0;
    ConnPool.read_byte(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT8(g_payload[4], ConnPoolV.u8); // the byte is a result member now
}

void test_read_byte_reports_an_empty_ring(void)
{
    (void)arm_slot(0);
    ConnPoolV.u8 = 0xAA;
    ConnPoolV.slot = 0;
    ConnPool.read_byte(protocore_conn_pool_span());
    TEST_ASSERT_FALSE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT8(0xAA, ConnPoolV.u8); // left untouched
}

// A segment that arrives as a chain of buffers goes into the ring as one contiguous run.
void test_a_multi_buffer_segment_is_reassembled_in_order(void)
{
    (void)arm_slot(0);
    protocore_pbuf head, tail;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&head), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(head)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&tail), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(tail)));
    head.payload = &g_payload[0];
    head.len = 40;
    head.tot_len = 100;
    head.next = &tail;
    tail.payload = &g_payload[40];
    tail.len = 60;
    tail.tot_len = 60;

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], conn_pool[0].pcb, &head, PROTOCORE_NET_OK));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(100, ConnPoolV.n);

    embed_u8 got[100];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = got;
    ConnPoolV.io.cap = EMBED_SIZEOF(got);
    ConnPool.read(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(100, ConnPoolV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_payload, got, 100);
}

// The layer accepts a zero-length segment, and posts nothing, because there is no data to report.
void test_zero_length_segment_posts_no_event(void)
{
    (void)arm_slot(0);
    drain_events((TcpEvt[8]){0}, 8);
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, deliver(0, 0, 0));

    TcpEvt evts[8];
    TEST_ASSERT_EQUAL_INT(0, drain_events(evts, 8));
}

// Accepted data posts EVT_DATA with the byte count. Thus the session layer knows that there is
// data to drain.
void test_accepted_data_posts_its_length(void)
{
    const int conn = arm_slot(0);
    drain_events((TcpEvt[8]){0}, 8);
    send_from_peer(conn, 0, 77);

    TcpEvt evts[8];
    TEST_ASSERT_EQUAL_INT(1, drain_events(evts, 8));
    TEST_ASSERT_EQUAL(EVT_DATA, evts[0].type);
    TEST_ASSERT_EQUAL_UINT8(0, evts[0].slot_id);
    TEST_ASSERT_EQUAL_UINT(77, evts[0].data_len);
}

// A refused segment still wakes the loop. Thus the reader drains and the window can reopen. Without
// it a full ring and an idle worker deadlock each other.
void test_a_refused_segment_still_wakes_the_reader(void)
{
    const int conn = arm_slot(0);
    send_from_peer(conn, 0, RING_USABLE - 10);
    drain_events((TcpEvt[8]){0}, 8);

    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_MEM, deliver(0, 0, 64));

    TcpEvt evts[8];
    TEST_ASSERT_EQUAL_INT(1, drain_events(evts, 8));
    TEST_ASSERT_EQUAL(EVT_DATA, evts[0].type);
    TEST_ASSERT_EQUAL_UINT(0, evts[0].data_len); // a nudge, not a delivery
}

// A generator makes the runner. auto/generate_test_runner.rb of Unity scans this file for
// void test_*(void), and writes main() with every case registered. It stamps each case with the
// line of its definition. See test/gen_test_runners.py.
