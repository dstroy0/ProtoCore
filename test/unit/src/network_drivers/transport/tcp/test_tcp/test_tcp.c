// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/transport/tcp/tcp.h, the table that joins the halves of the transport.
//
// tcp.c holds no logic. Thus the cases check what each half points at. Each half must point at the module that owns
// it, and each member must call the function that its name tells.
//
// The members of the table are function pointers of one type. An initializer by position binds them in the order of the
// struct, and gives no error. Thus a new member in the header can move each member after it, and the code still
// compiles. Each case calls a member, and asserts a behavior that only this member has. Thus a member that moved fails
// here, and not on a device.
//
// Each entry takes the borrow that holds the state of its module, and reports in the namespace. Thus a case sets the
// operands, calls with the span, and reads the outcome from the same handle.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/lower/lower.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "ports/idemip/idemip_net.h" // protocore_net_tcp_find
#include "server/clock/clock.h"

#include <unity.h>

static uint8_t *g_conn;     // the borrow of the pool
static uint8_t *g_listener; // the borrow of the listener
static uint8_t *g_lower;    // the borrow of the seam

// Move the virtual clock, and take the stamp that a dispatch pass takes. Clock.ms holds the last reading. Thus a case
// that drives a module directly does the work of that pass.
static void advance_to(uint32_t ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

void setUp(void)
{
    g_conn = protocore_conn_pool_span();
    g_listener = protocore_tcp_listener_span();
    g_lower = protocore_tcp_lower_span();
    TEST_ASSERT_NOT_NULL(g_conn);
    TEST_ASSERT_NOT_NULL(g_listener);

    TEST_ASSERT_NOT_NULL(g_lower);
    advance_to(0);
    // Each case starts with a stack that holds no connection, and a peer that holds none.
    host_peer_begin();
    queue_stage_reset();
    mock_abort_call_reset();

    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    Tcp.conn->init(g_conn);

    Tcp.listener->stop_all(g_listener);
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    Tcp.listener->add(g_listener);
}

void tearDown(void)
{
    Tcp.listener->stop_all(g_listener);
}

// Put entry @p slot in the state that an accept leaves, with a real accept: a connection from the peer comes to the
// listener on port 80. The accept takes the lowest free entry. Thus each free entry below @p slot stays taken until
// the accept ran. Returns the connection of the peer.
static int arm_slot(uint8_t slot)
{
    embed_bool held[MAX_CONNS] = {0};
    for (uint8_t i = 0; i < slot; i++)
    {
        held[i] =
            EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[i].state) == CONN_FREE;
        if (held[i])
        {
            ConnPoolV.slot = i;
            ConnPoolV.st = CONN_ACTIVE;
            Tcp.conn->set_state(g_conn);
        }
    }
    const int conn = host_peer_connect(80u);
    for (uint8_t i = 0; i < slot; i++)
    {
        if (held[i])
        {
            ConnPoolV.slot = i;
            ConnPoolV.st = CONN_FREE;
            Tcp.conn->set_state(g_conn);
        }
    }
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    TEST_ASSERT_NOT_NULL(conn_pool[slot].pcb);
    return conn;
}

// RFC 9293 sec 3.10.7.4 second check: a RST to a passive OPEN in SYN-RECEIVED returns the connection to LISTEN. The
// listener stays in LISTEN, and the TCB that the SYN opened goes back. A SYN for each TCB and one more, each
// refused, thus leaves each TCB free, and a connection opens after them.
void test_a_refused_syn_ack_gives_its_tcb_back(void)
{
    for (unsigned i = 0u; i <= IDEMIP_TCP_PCBS; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(host_peer_syn_refused(80u), "a SYN found no free TCB");
    }
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect(80u));
}

// RFC 9293 sec 3.8.6.3 MUST-40: the delay of an ACK "MUST be less than 0.5 seconds". A lone segment gets its ACK at
// that deadline, although the server sends nothing. Data that the server sends before it carries the ACK.
void test_a_lone_segment_gets_its_ack_in_less_than_half_a_second(void)
{
    const int conn = arm_slot(0);
    TEST_ASSERT_EQUAL_UINT(4u, host_peer_send(conn, "ping", 4u));
    host_peer_advance(400u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, host_peer_unacked(conn), "the ACK of a lone segment did not go out");

    TEST_ASSERT_EQUAL_UINT(4u, host_peer_send(conn, "ping", 4u));
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "pong";
    ConnPoolV.io.len = 4u;
    Tcp.conn->send_flush(g_conn);
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, host_peer_unacked(conn), "the data carried no ACK");
}

// RFC 4987 sec 3.6: a SYN that finds no TCB free gets a SYN,ACK whose ISS is a cookie, and the SYN leaves no state.
// The ACK of the client brings the cookie back in SEG.ACK - 1. A valid cookie opens a TCB then, and the listener
// accepts the connection. Each TCB holds an open connection when the SYN arrives. Thus only a cookie answers it. One
// connection then goes, and the ACK opens a TCB in its place.
void test_a_syn_cookie_opens_the_connection_at_the_ack(void)
{
    int open[IDEMIP_TCP_PCBS];
    for (unsigned i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        open[i] = host_peer_connect(HOST_PEER_TEST_PORT);
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(-1, open[i], "a connection did not open to fill the TCBs");
    }
    const int conn = host_peer_syn_held(HOST_PEER_TEST_PORT);
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(-1, conn, "a SYN that found no TCB free got no SYN,ACK");
    TEST_ASSERT_NULL_MESSAGE(host_peer_stack_pcb(conn), "the SYN opened a TCB, and a cookie leaves no state");
    host_peer_reset(open[0]);
    host_peer_handshake_finish(conn);
    TEST_ASSERT_NOT_NULL_MESSAGE(host_peer_stack_pcb(conn), "the ACK with the cookie opened no connection");
}

// RFC 9293 sec 3.10.4 CLOSE in CLOSE-WAIT: "Queue this request until all preceding SENDs have been segmentized; then
// send a FIN segment, enter LAST-ACK state." The peer closed and reads nothing, and so the data and the FIN wait. An
// ACK of each octet that went out is not an ACK of the FIN, which did not go out. When the peer reads again, the data
// and the FIN arrive.
void test_a_close_behind_waiting_data_sends_the_data_and_the_fin(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = host_peer_conn_of(pcb);
    host_peer_close(conn);
    host_peer_stall(conn, EMBED_TRUE);
    tcp_capture_reset();
    static const char text[] = "pc-close-behind-data";
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK,
                          protocore_net_write(pcb, text, (uint16_t)(sizeof(text) - 1u), PROTOCORE_NET_WRITE_COPY));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_close(pcb));
    (void)host_peer_window(conn);
    host_peer_stall(conn, EMBED_FALSE);
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT(sizeof(text) - 1u, tcp_captured_len());
    TEST_ASSERT_TRUE_MESSAGE(host_peer_fin_seen(conn), "the FIN behind the data did not go out");
}

// RFC 9293 sec 3.10.4 CLOSE in ESTABLISHED: "In any case, enter FIN-WAIT-1 state." The FIN of this end waits behind
// data. The stalled peer does not take that data, and the FIN of the peer arrives first. Sec 3.10.7.4 eighth:
// FIN-WAIT-1 with our FIN not acknowledged enters CLOSING. The ACK of our FIN then enters TIME-WAIT (sec 3.10.7.4
// fifth), and the TIME-WAIT TCB keeps its block until the 2 MSL timeout. A path through LAST-ACK frees the block at
// that ACK.
void test_a_close_before_the_fin_of_the_peer_ends_in_time_wait(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = host_peer_conn_of(pcb);
    const uint16_t local_port = pcb->local_port;
    const uint16_t remote_port = pcb->remote_port;
    host_peer_stall(conn, EMBED_TRUE);
    tcp_capture_reset();
    static const char text[] = "pc-close-first";
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK,
                          protocore_net_write(pcb, text, (uint16_t)(sizeof(text) - 1u), PROTOCORE_NET_WRITE_COPY));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_close(pcb));
    TEST_ASSERT_FALSE_MESSAGE(host_peer_fin_seen(conn), "the FIN went out before the data that it waits behind");
    host_peer_close(conn);
    (void)host_peer_window(conn);
    host_peer_stall(conn, EMBED_FALSE);
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT(sizeof(text) - 1u, tcp_captured_len());
    TEST_ASSERT_TRUE_MESSAGE(host_peer_fin_seen(conn), "the FIN behind the data did not go out");
    TEST_ASSERT_NOT_NULL_MESSAGE(protocore_net_tcp_find(local_port, remote_port),
                                 "the TCB left TIME-WAIT out: it went through LAST-ACK and closed");
}

// ---------------------------------------------------------------------------
// The halves
// ---------------------------------------------------------------------------

// Each half of the table is the module that owns it. A caller gets to both halves through one symbol.
//
// The case compares a member of each half, and not the address of the half. A namespace table is `static const` in its
// header. Thus each translation unit that takes the address gets a copy of its own. `&ConnPool` here is not the pointer
// that tcp.c holds. An equal member shows that the pointer names the same table.
void test_each_half_points_at_the_module_that_owns_it(void)
{
    TEST_ASSERT_NOT_NULL(Tcp.conn);
    TEST_ASSERT_EQUAL_PTR(ConnPool.close, Tcp.conn->close);
    TEST_ASSERT_NOT_NULL(Tcp.listener);
    TEST_ASSERT_EQUAL_PTR(TcpListener.add, Tcp.listener->add);
#if PROTOCORE_ENABLE_TCP_CLIENT
    TEST_ASSERT_NOT_NULL(Tcp.client);
    TEST_ASSERT_EQUAL_PTR(TcpClient.open, Tcp.client->open);
#endif
}

void test_no_member_of_the_pool_half_is_unbound(void)
{
    TEST_ASSERT_NOT_NULL(Tcp.conn->alloc_free);
    TEST_ASSERT_NOT_NULL(Tcp.conn->sndbuf);
    TEST_ASSERT_NOT_NULL(Tcp.conn->init);
    TEST_ASSERT_NOT_NULL(Tcp.conn->stop);
    TEST_ASSERT_NOT_NULL(Tcp.conn->check_timeouts);
    TEST_ASSERT_NOT_NULL(Tcp.conn->timeout_ms);
    TEST_ASSERT_NOT_NULL(Tcp.conn->set_state);
    TEST_ASSERT_NOT_NULL(Tcp.conn->send);
    TEST_ASSERT_NOT_NULL(Tcp.conn->send_flush);
    TEST_ASSERT_NOT_NULL(Tcp.conn->flush);
    TEST_ASSERT_NOT_NULL(Tcp.conn->touch_active);
    TEST_ASSERT_NOT_NULL(Tcp.conn->ack_consumed);
    TEST_ASSERT_NOT_NULL(Tcp.conn->active_count);
    TEST_ASSERT_NOT_NULL(Tcp.conn->raw_send);
    TEST_ASSERT_NOT_NULL(Tcp.conn->close);
    TEST_ASSERT_NOT_NULL(Tcp.conn->begin_close);
    TEST_ASSERT_NOT_NULL(Tcp.conn->abort_slot);
    TEST_ASSERT_NOT_NULL(Tcp.conn->remote_ip);
    TEST_ASSERT_NOT_NULL(Tcp.conn->remote_addr);
}

void test_no_member_of_the_listener_half_is_unbound(void)
{
    TEST_ASSERT_NOT_NULL(Tcp.listener->stop);
    TEST_ASSERT_NOT_NULL(Tcp.listener->stop_all);
    TEST_ASSERT_NOT_NULL(Tcp.listener->stop_dynamic);
    TEST_ASSERT_NOT_NULL(Tcp.listener->add);
    TEST_ASSERT_NOT_NULL(Tcp.listener->add_dynamic);
    TEST_ASSERT_NOT_NULL(Tcp.listener->enqueue);
    TEST_ASSERT_NOT_NULL(Tcp.listener->set_dscp);
    TEST_ASSERT_NOT_NULL(Tcp.listener->accept_allowed);
    TEST_ASSERT_NOT_NULL(Tcp.listener->accept_throttle_reset);
    TEST_ASSERT_NOT_NULL(Tcp.listener->accept_allowed_ip);
    TEST_ASSERT_NOT_NULL(Tcp.listener->per_ip_throttle_reset);
    TEST_ASSERT_NOT_NULL(Tcp.listener->ip_allow_add);
    TEST_ASSERT_NOT_NULL(Tcp.listener->ip_allow_add_cidr);
    TEST_ASSERT_NOT_NULL(Tcp.listener->ip_allowed);
    TEST_ASSERT_NOT_NULL(Tcp.listener->ip_allowlist_reset);
}

// ---------------------------------------------------------------------------
// Each member of the pool calls the function that its name tells
// ---------------------------------------------------------------------------

// The seam below the pool is a module of its own. It detaches and resets a control block, and the pool does not. RFC
// 9293 sec 3.9.2 puts each call into the lower-level protocol there.
void test_the_seam_below_the_pool_owns_the_raw_control_block_calls(void)
{
    TEST_ASSERT_NOT_NULL(TcpLower.detach);
    TEST_ASSERT_NOT_NULL(TcpLower.abort);
    TEST_ASSERT_NOT_NULL(TcpLower.marshal);
    TEST_ASSERT_NOT_NULL(TcpLower.set_ttl);
    TEST_ASSERT_NOT_NULL(TcpLower.apply_ttl);
}

void test_alloc_free_reports_a_slot_index(void)
{
    Tcp.conn->alloc_free(g_conn);
    TEST_ASSERT_EQUAL_INT32(0, ConnPoolV.i32);

    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    Tcp.conn->set_state(g_conn);

    Tcp.conn->alloc_free(g_conn);
    TEST_ASSERT_EQUAL_INT32(1, ConnPoolV.i32); // moves on. Thus it is the allocator
}

void test_set_state_writes_the_state_it_is_given(void)
{
    ConnPoolV.slot = 3;
    ConnPoolV.st = CONN_CLOSING;
    Tcp.conn->set_state(g_conn);
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[3].state));

    ConnPoolV.slot = 3;
    ConnPoolV.st = CONN_FREE;
    Tcp.conn->set_state(g_conn);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[3].state));
}

void test_timeout_ms_reports_what_init_was_configured_with(void)
{
    ConnPoolV.life.conn_timeout_ms = 4242;
    Tcp.conn->init(g_conn);
    Tcp.conn->timeout_ms(g_conn);
    TEST_ASSERT_EQUAL_UINT32(4242, ConnPoolV.u32); // init and timeout_ms each reach their own function
}

void test_active_count_counts_and_stop_clears(void)
{
    (void)arm_slot(0);
    (void)arm_slot(1);
    Tcp.conn->active_count(g_conn);
    TEST_ASSERT_EQUAL_UINT8(2, ConnPoolV.u8);

    Tcp.conn->stop(g_conn);
    Tcp.conn->active_count(g_conn);
    TEST_ASSERT_EQUAL_UINT8(0, ConnPoolV.u8);
}

void test_sndbuf_reports_the_room_the_stack_offers(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    Tcp.conn->sndbuf(g_conn);
    TEST_ASSERT_NOT_EQUAL_UINT16(0, ConnPoolV.u16);
    TEST_ASSERT_EQUAL_UINT16(protocore_net_sndbuf(conn_pool[0].pcb), ConnPoolV.u16);
}

// send and send_flush both write, and only send_flush pushes. The case checks both by the octets on the wire. No other
// member of their type puts octets there.
void test_send_and_send_flush_both_reach_the_wire(void)
{
    (void)arm_slot(0);
    size_t before = tcp_captured_len();

    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "AB";
    ConnPoolV.io.len = 2;
    Tcp.conn->send(g_conn);
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT(before + 2, tcp_captured_len());

    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "CD";
    ConnPoolV.io.len = 2;
    Tcp.conn->send_flush(g_conn);
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT(before + 4, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY("ABCD", protocore_net_host_tx + before, 4);
}

void test_raw_send_writes_to_a_control_block_with_no_slot(void)
{
    (void)arm_slot(0); // raw_send sends only from a block that an entry holds
    size_t before = tcp_captured_len();

    ConnPoolV.pcb = conn_pool[0].pcb;
    ConnPoolV.io.data = "RAW";
    ConnPoolV.io.len = 3;
    Tcp.conn->raw_send(g_conn);
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT(before + 3, tcp_captured_len());
}

void test_flush_is_accepted_on_a_live_slot(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    Tcp.conn->flush(g_conn); // no wire effect to observe; it must not disturb the entry
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_touch_active_moves_the_idle_stamp(void)
{
    (void)arm_slot(0);
    conn_pool[0].last_activity_ms = 0;
    advance_to(777);
    ConnPoolV.slot = 0;
    Tcp.conn->touch_active(g_conn);
    TEST_ASSERT_EQUAL_UINT32(777, conn_pool[0].last_activity_ms);
}

void test_close_frees_the_slot_and_abort_slot_resets_it(void)
{
    (void)arm_slot(0);
    ConnPoolV.slot = 0;
    Tcp.conn->close(g_conn);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    (void)arm_slot(1);
    int aborts_before = mock_abort_call_count();
    ConnPoolV.slot = 1;
    Tcp.conn->abort_slot(g_conn);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count()); // only the reset tells them apart
}

void test_begin_close_takes_the_slot_into_the_drain_dwell(void)
{
    const int conn = arm_slot(0);
    // The peer holds its ACKs back, and so the two octets that the entry sends stay unacknowledged.
    host_peer_hold(conn, EMBED_TRUE);
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "AB";
    ConnPoolV.io.len = 2;
    Tcp.conn->send_flush(g_conn);
    host_peer_pump();
    ConnPoolV.slot = 0;
    Tcp.conn->begin_close(g_conn);
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state)); // not close(), which frees it
}

// A port with its own idle limit, as an SSH port has, keeps a quiet connection past the limit of the pool. It frees the
// connection at its own limit.
void test_a_port_idle_limit_outlasts_the_pool_limit(void)
{
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.idle_ms = 4u * CONN_TIMEOUT_MS;
    Tcp.listener->set_idle(g_listener);
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    (void)arm_slot(0);
    TEST_ASSERT_EQUAL_UINT32(4u * CONN_TIMEOUT_MS, conn_pool[0].idle_ms);
    conn_pool[0].last_activity_ms = 0;
    ConnPoolV.life.worker_id = 0;

    advance_to(CONN_TIMEOUT_MS + 1u);
    Tcp.conn->check_timeouts(g_conn);
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    advance_to(4u * CONN_TIMEOUT_MS + 1u);
    Tcp.conn->check_timeouts(g_conn);
    // The sweep posted EVT_ERROR, the last event of the connection. The entry goes free when the worker consumes it.
    TEST_ASSERT_TRUE(conn_pool[0].end_queued);
    ConnPoolV.slot = 0;
    Tcp.conn->end(g_conn);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TcpListenerV.bind.idle_ms = 0u;
}

// The limit names a bound port alone. A set on a port that no listener binds reports a failure.
void test_setting_an_idle_limit_on_an_unbound_port_reports_failure(void)
{
    TcpListenerV.bind.port = 8081;
    TcpListenerV.bind.idle_ms = 1000u;
    Tcp.listener->set_idle(g_listener);
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.bind.idle_ms = 0u;
}

void test_check_timeouts_reaps_a_stale_slot(void)
{
    (void)arm_slot(0);
    conn_pool[0].last_activity_ms = 0;
    Tcp.conn->timeout_ms(g_conn);
    advance_to(ConnPoolV.u32 + 1);

    ConnPoolV.life.worker_id = 0;
    Tcp.conn->check_timeouts(g_conn);
    TEST_ASSERT_TRUE(conn_pool[0].end_queued);
    ConnPoolV.slot = 0;
    Tcp.conn->end(g_conn);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// RFC 9293 sec 3.8.6.2.2 MUST-39: the window opens again when the reader took half of the buffer or more.
void test_ack_consumed_reopens_the_window(void)
{
    const int conn = arm_slot(0);
    uint8_t payload[RX_BUF_SIZE / 2];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (uint8_t)(0xAB), .bytes = (sizeof(payload)));
    TEST_ASSERT_EQUAL_UINT(sizeof(payload), host_peer_send(conn, payload, sizeof(payload)));
    TEST_ASSERT_EQUAL_UINT32(RX_BUF_SIZE - 1 - sizeof(payload), host_peer_window(conn));

    uint8_t got[sizeof(payload)];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = got;
    ConnPoolV.io.cap = sizeof(got);
    Tcp.conn->read(g_conn);

    ConnPoolV.slot = 0;
    Tcp.conn->ack_consumed(g_conn);
    TEST_ASSERT_EQUAL_UINT32(RX_BUF_SIZE - 1, host_peer_window(conn));
}

// The listener takes both IP versions. A connection over IPv6 takes the same entry, and its block names the IPv6
// address of the peer. Its text arrives whole (RFC 9293 over RFC 8200).
void test_a_connection_over_ipv6_is_accepted_and_carries_text(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    const int conn = host_peer_connect6(80u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    TEST_ASSERT_NOT_NULL(conn_pool[0].pcb);
    static const uint8_t peer6[16] = HOST_PEER_IP6;
    TEST_ASSERT_TRUE(protocore_net_ip_is_v6(&conn_pool[0].pcb->remote_ip));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(peer6, conn_pool[0].pcb->remote_ip.bytes, 16);

    const uint8_t payload[] = "over the sixth version";
    TEST_ASSERT_EQUAL_UINT(sizeof(payload), host_peer_send(conn, payload, sizeof(payload)));
    uint8_t got[sizeof(payload)];
    ConnPoolV.slot = 0;
    ConnPoolV.io.buf = got;
    ConnPoolV.io.cap = sizeof(got);
    Tcp.conn->read(g_conn);
    TEST_ASSERT_EQUAL_MEMORY(payload, got, sizeof(payload));

    // A read of less than half of the buffer leaves the right edge of the window where it is (RFC 9293 sec 3.8.6.2.2)
    ConnPoolV.slot = 0;
    Tcp.conn->ack_consumed(g_conn);
    TEST_ASSERT_EQUAL_UINT32(RX_BUF_SIZE - 1 - sizeof(payload), host_peer_window(conn));
}

// A connection in LAST-ACK that still retransmits its data must not disturb a connection on the next TCB. The first
// peer closed, and the stack closed after it with data in flight (RFC 9293 sec 3.10.4 CLOSE in CLOSE-WAIT). The second
// connection then carries data both ways across the retransmissions of the first.
void test_a_second_connection_runs_while_the_first_retransmits_in_last_ack(void)
{
    const int first = arm_slot(0);
    protocore_pcb *const first_pcb = conn_pool[0].pcb;
    host_peer_hold(first, EMBED_TRUE);
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "old data";
    ConnPoolV.io.len = 8;
    Tcp.conn->send_flush(g_conn);
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    host_peer_close(first);
    TcpLowerV.pcb = first_pcb;
    TcpLowerV.slot = 0;
    TcpLower.detach(g_lower);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_close(first_pcb));
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_FREE;
    Tcp.conn->set_state(g_conn);
    conn_pool[0].pcb = NULL;

    // The peer gives the record of the first connection to the second, as its FIN went out. It then answers no
    // retransmission of the first, as a client that left answers none.
    const int second = arm_slot(0);
    // The capture keeps the data of the second connection alone, as the peer drops each segment of the first. Thus its
    // octets are the replies in order, with no octet of the first among them.
    tcp_capture_reset();
    for (uint32_t round = 1u; round <= 4u; round++)
    {
        // Each round lets the first connection retransmit, then moves data both ways on the second.
        advance_to(round * 1500u);
        host_peer_pump();
        static const char request[] = "request";
        TEST_ASSERT_EQUAL_UINT(sizeof(request) - 1u, host_peer_send(second, request, sizeof(request) - 1u));
        uint8_t got[16] = {0};
        ConnPoolV.slot = 0;
        ConnPoolV.io.buf = got;
        ConnPoolV.io.cap = sizeof(got);
        Tcp.conn->read(g_conn);
        TEST_ASSERT_EQUAL_UINT(sizeof(request) - 1u, ConnPoolV.n);
        TEST_ASSERT_EQUAL_MEMORY(request, got, sizeof(request) - 1u);
        ConnPoolV.slot = 0;
        Tcp.conn->ack_consumed(g_conn);

        const size_t before = tcp_captured_len();
        ConnPoolV.slot = 0;
        ConnPoolV.io.data = "reply";
        ConnPoolV.io.len = 5;
        Tcp.conn->send_flush(g_conn);
        TEST_ASSERT_TRUE(ConnPoolV.ok);
        host_peer_pump();
        TEST_ASSERT_EQUAL_UINT(before + 5u, tcp_captured_len());
        TEST_ASSERT_EQUAL_UINT32(0u, host_peer_unacked(second));
    }
    TEST_ASSERT_EQUAL_STRING("replyreplyreplyreply", tcp_captured());
}

static int g_v6_connected;
static protocore_net_err on_v6_connected(void *arg, protocore_pcb *pcb, protocore_net_err err)
{
    (void)arg;
    (void)pcb;
    g_v6_connected = (err == PROTOCORE_NET_OK) ? 1 : -1;
    return PROTOCORE_NET_OK;
}

// An active open over IPv6 (RFC 9293 sec 3.10.1 over RFC 8200). The SYN goes from the global address of the stack,
// the handshake completes, and the block names both IPv6 ends.
void test_an_active_open_over_ipv6_completes(void)
{
    protocore_net_ip own;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&own));
    protocore_pcb *const pcb = protocore_net_new(PROTOCORE_NET_TYPE_ANY);
    TEST_ASSERT_NOT_NULL(pcb);
    static const protocore_net_ip peer = {PROTOCORE_IP_V6, HOST_PEER_IP6};
    g_v6_connected = 0;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_connect(pcb, &peer, 8080u, on_v6_connected));
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT(1, g_v6_connected);
    TEST_ASSERT_TRUE(protocore_net_ip_is_v6(&pcb->local_ip));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(own.bytes, pcb->local_ip.bytes, 16);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(peer.bytes, pcb->remote_ip.bytes, 16);
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_conn_to(8080u));
    protocore_net_abort(pcb);
}

// detach and abort are calls of the seam below the pool. They act on a bare control block that no entry holds. A late
// callback can find such a block after the end of its connection.
void test_detach_and_abort_act_on_a_bare_control_block(void)
{
    protocore_pcb *const bare = protocore_net_host_pcb();
    TEST_ASSERT_NOT_NULL(bare);
    protocore_net_arg(bare, (void *)0x1234);

    TcpLowerV.pcb = bare;
    TcpLowerV.slot = 0;
    TcpLower.detach(g_lower);
    TEST_ASSERT_NULL(bare->arg); // detach drops the back-reference

    int aborts_before = mock_abort_call_count();
    TcpLowerV.pcb = bare;
    TcpLowerV.slot = 0;
    TcpLower.abort(g_lower);
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count());
}

// An application can set the TTL that the seam stamps (RFC 9293 sec 3.9.2 MUST-49). The seam refuses zero, because RFC
// 1122 sec 3.2.1.7 does not let a host send a datagram with a TTL of zero.
void test_set_ttl_takes_a_code_point_and_refuses_zero(void)
{
    TcpLowerV.len = 0;
    TcpLower.set_ttl(g_lower);
    TEST_ASSERT_FALSE(TcpLowerV.ok);

    TcpLowerV.len = 32;
    TcpLower.set_ttl(g_lower);
    TEST_ASSERT_TRUE(TcpLowerV.ok);

    protocore_pcb *const pcb = protocore_net_host_pcb();
    TEST_ASSERT_NOT_NULL(pcb);
    TcpLowerV.pcb = pcb;
    TcpLowerV.slot = 0;
    TcpLower.apply_ttl(g_lower);
    TEST_ASSERT_EQUAL_UINT8(32, pcb->ttl);

    TcpLowerV.len = PROTOCORE_TCP_TTL; // put it back for whatever runs next
    TcpLower.set_ttl(g_lower);
}

void test_remote_ip_and_remote_addr_report_the_peer(void)
{
    // The peer is at HOST_PEER_IP, 192.0.2.2.
    (void)arm_slot(0);

    ConnPoolV.slot = 0;
    Tcp.conn->remote_ip(g_conn);
    TEST_ASSERT_NOT_EQUAL(0, ConnPoolV.u32);

    protocore_ip out;
    ConnPoolV.slot = 0;
    ConnPoolV.out = &out;
    Tcp.conn->remote_addr(g_conn);
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_V4, out.family);
    TEST_ASSERT_EQUAL_UINT8(192, out.bytes[0]);
    TEST_ASSERT_EQUAL_UINT8(0, out.bytes[1]);
    TEST_ASSERT_EQUAL_UINT8(2, out.bytes[2]);
    TEST_ASSERT_EQUAL_UINT8(2, out.bytes[3]);
}

// ---------------------------------------------------------------------------
// Each member of the listener calls the function that its name tells
// ---------------------------------------------------------------------------

void test_add_binds_a_port_and_stop_takes_it_down(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8081;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    Tcp.listener->add(g_listener);
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_EQUAL_UINT16(8081, listener_pool[1].port);

    TcpListenerV.idx = 1;
    Tcp.listener->stop(g_listener);
    TEST_ASSERT_FALSE(listener_pool[1].active);
}

// A listener that add_dynamic starts is a plaintext bridge. stop_dynamic stops these listeners only.
void test_add_dynamic_and_stop_dynamic_are_their_own_pair(void)
{
    TcpListenerV.idx = 2;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_TRUE; // a forwarded port is plaintext whatever this says
    Tcp.listener->add_dynamic(g_listener);
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_FALSE(listener_pool[2].tls);

    TcpListenerV.idx = 2;
    Tcp.listener->stop_dynamic(g_listener);
    TEST_ASSERT_FALSE(listener_pool[2].active);
    TEST_ASSERT_TRUE(listener_pool[0].active); // the one setUp bound stays active
}

// set_dscp names the port, and not the row. It keeps the sentinel as it is, with no mask on it.
void test_set_dscp_installs_a_code_point_on_the_port_it_names(void)
{
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.dscp = 46;
    Tcp.listener->set_dscp(g_listener);
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TEST_ASSERT_EQUAL_UINT8(46, listener_pool[0].dscp);

    TcpListenerV.bind.port = 65535;
    TcpListenerV.bind.dscp = 46;
    Tcp.listener->set_dscp(g_listener);
    TEST_ASSERT_FALSE(TcpListenerV.ok); // no port bound there
}

void test_stop_all_takes_every_listener_down(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8081;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    Tcp.listener->add(g_listener);

    Tcp.listener->stop_all(g_listener);
    TEST_ASSERT_FALSE(listener_pool[0].active);
    TEST_ASSERT_FALSE(listener_pool[1].active);
}
