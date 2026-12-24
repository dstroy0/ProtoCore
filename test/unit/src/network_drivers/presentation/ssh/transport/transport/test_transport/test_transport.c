// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/presentation.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include "server/clock/clock.h"
#include "shared/ip/ip.h"
#include <unity.h>

static uint8_t ip_work[16]; // the borrow an entry takes; Ip never reads it

// Move the virtual clock, and take the stamp of a pass. The function service_once() reads the source one time in each
// pass. Each module measures against that stamp. A case that drives a module directly does the work of the pass. Thus
// it takes the stamp too.
static void set_now_ms(uint32_t ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

// A listener of the stack on @p port, outside the transport, so that the port is in use. NULL where the stack takes
// none.
static protocore_pcb *hold_port(uint16_t port)
{
    protocore_pcb *const pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    if (pcb == NULL)
    {
        return NULL;
    }
    const protocore_net_err bound = protocore_net_bind(pcb, PROTOCORE_NET_ADDR_ANY, port);
    if (bound != PROTOCORE_NET_OK)
    {
        (void)protocore_net_close(pcb);
        return NULL;
    }
    protocore_pcb *const listener = protocore_net_listen(pcb, 1u);
    if (listener == NULL)
    {
        // A refused listen leaves the block with its TCB, and the close gives the TCB back.
        (void)protocore_net_close(pcb);
    }
    return listener;
}

static protocore_ip v4w(uint32_t host_order)
{
    return protocore_ip_from_v4_octets((uint8_t)(host_order >> 24), (uint8_t)(host_order >> 16),
                                       (uint8_t)(host_order >> 8), (uint8_t)host_order);
}

void setUp()
{
    set_now_ms(0);
    // Each case starts with a stack that holds no connection, and a peer that holds none.
    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
}

void tearDown()
{
}

// One block of the stack: a connection from the peer to the test listener.
static protocore_pcb *open_block(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    return pcb;
}

// Takes each send segment of the stack on the connection of @p pcb, and the peer holds its ACK of them back. The FIN
// of a close then finds none, and the stack refuses the close.
static void fill_segments(protocore_pcb *pcb)
{
    TEST_ASSERT_TRUE(host_peer_segments(pcb, 0u));
}

void test_pool_capacity_default_is_eight()
{

    TEST_ASSERT_EQUAL(8, MAX_CONNS);
}
void test_rx_buffer_size_is_one_kb()
{
    TEST_ASSERT_EQUAL(1024, RX_BUF_SIZE);
}
void test_timeout_constant_is_5000ms()
{
    TEST_ASSERT_EQUAL(5000, CONN_TIMEOUT_MS);
}

void test_all_slots_free_after_init()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
    }
}

void test_all_pcbs_null_after_init()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_NULL(conn_pool[i].pcb);
    }
}

void test_all_ring_buffers_empty_after_init()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(0u, rx_used(&conn_pool[i]));
    }
}

void test_slot_ids_match_indices()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(i, conn_pool[i].id);
    }
}

void test_ring_empty_when_head_equals_tail()
{
    TcpConn s = {0};
    TEST_ASSERT_EQUAL(0u, rx_used(&s));
}

void test_ring_wrap_at_boundary()
{
    size_t next = (size_t)(RX_BUF_SIZE - 1 + 1) % RX_BUF_SIZE;
    TEST_ASSERT_EQUAL(0, (int)next);
}

void test_ring_full_sentinel_one_slot_reserved()
{
    size_t tail = 0;
    size_t head = RX_BUF_SIZE - 1;
    TEST_ASSERT_EQUAL(tail, (head + 1) % RX_BUF_SIZE);
}

void test_ring_can_store_size_minus_one_bytes()
{
    TcpConn s = {0};
    rx_reset(&s);
    size_t count = 0;
    while (EMBED_TRUE)
    {
        if (rx_vacant(&s) == 0u)
        {
            break;
        }
        rx_put(&s, (uint8_t)((uint8_t)count));
        count++;
    }
    TEST_ASSERT_EQUAL(RX_BUF_SIZE - 1, (int)count);
}

void test_event_types_are_distinct()
{
    TEST_ASSERT_NOT_EQUAL((int)EVT_CONNECT, (int)EVT_DATA);
    TEST_ASSERT_NOT_EQUAL((int)EVT_DATA, (int)EVT_DISCONNECT);
    TEST_ASSERT_NOT_EQUAL((int)EVT_DISCONNECT, (int)EVT_ERROR);
    TEST_ASSERT_NOT_EQUAL((int)EVT_CONNECT, (int)EVT_ERROR);
}

void test_timeout_does_not_fire_on_free_slot()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    set_now_ms(CONN_TIMEOUT_MS + 1);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_timeout_does_not_fire_before_deadline()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = NULL;
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(CONN_TIMEOUT_MS - 1);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

// The worker consumed the EVT_ERROR that the sweep posted for entry @p slot, and ends it as the session layer does. The
// entry goes free here, and not at the sweep. A sweep whose post found the queue full freed the entry at once, and
// left no event to consume.
static void end_reaped(uint8_t slot)
{
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[slot].end) != 0u)
    {
        ConnPoolV.slot = slot;
        ConnPool.end(protocore_conn_pool_span());
    }
}

void test_timeout_fires_at_deadline()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = NULL;
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(CONN_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    end_reaped(0);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

void test_timeout_fires_only_on_stale_slots()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = NULL;
    conn_pool[0].last_activity_ms = 0;

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].pcb = NULL;
    conn_pool[1].last_activity_ms = CONN_TIMEOUT_MS;

    set_now_ms(CONN_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    end_reaped(0);

    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[1].state));
}

void test_active_send_not_reaped()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = NULL;
    conn_pool[0].last_activity_ms = 0;

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].pcb = NULL;
    conn_pool[1].last_activity_ms = 0;

    set_now_ms(CONN_TIMEOUT_MS + 10);
    ConnPoolV.slot = 0;
    ConnPool.touch_active(protocore_conn_pool_span());
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    end_reaped(1);

    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
}

void test_pool_init_applies_custom_config()
{
    ConnPoolV.life.conn_timeout_ms = 12345;
    ConnPool.init(protocore_conn_pool_span());
    ConnPool.timeout_ms(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_UINT32(12345, ConnPoolV.u32);
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
}

void test_init_succeeds_on_native()
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    int32_t ok = TcpListenerV.i32;
    TEST_ASSERT_EQUAL(1, ok);
}

void test_listener_add_bounds_and_stack_failure_paths()
{
    TcpListenerV.idx = (uint8_t)MAX_LISTENERS;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);

    // The test takes each TCB of the stack. Thus the new call of the add finds none.
    protocore_pcb *taken[IDEMIP_TCP_PCBS] = {NULL};
    size_t count = 0u;
    protocore_pcb *pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    while (pcb != NULL && count < IDEMIP_TCP_PCBS)
    {
        taken[count] = pcb;
        count++;
        pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    }
    TEST_ASSERT_NULL(pcb);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 81;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    for (size_t i = 0u; i < count; i++)
    {
        (void)protocore_net_close(taken[i]);
    }

    // A listener of the stack holds port 81. Thus the bind of the add refuses it.
    protocore_pcb *const holder = hold_port(81u);
    TEST_ASSERT_NOT_NULL(holder);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 81;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    (void)protocore_net_close(holder);

    // The test takes each listen entry of the stack. Thus the listen of the add refuses. The add gives its block back,
    // and so its TCB is free for a new block after the refusal.
    protocore_pcb *held[IDEMIP_TCP_LISTEN_PCBS] = {NULL};
    size_t listeners = 0u;
    protocore_pcb *listener = hold_port(9000u);
    while (listener != NULL && listeners < IDEMIP_TCP_LISTEN_PCBS)
    {
        held[listeners] = listener;
        listeners++;
        // Explicit cast narrows the port, which IDEMIP_TCP_LISTEN_PCBS holds far below 56536 past 9000
        listener = hold_port((uint16_t)(9000u + listeners));
    }
    TEST_ASSERT_NULL(listener);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 81;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    protocore_pcb *const returned = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(returned);
    (void)protocore_net_close(returned);
    for (size_t i = 0u; i < listeners; i++)
    {
        (void)protocore_net_close(held[i]);
    }

    mock_queue_create_fail_once();
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 81;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 81;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span());
}

void test_listener_stop_rejects_out_of_range_idx()
{
    TcpListenerV.idx = (uint8_t)MAX_LISTENERS;
    TcpListener.stop(protocore_tcp_listener_span());
}

void test_listener_stop_and_stop_dynamic_tolerate_a_missing_queue()
{
    listener_pool[0].active = EMBED_TRUE;
    listener_pool[0].queue = NULL;
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(listener_pool[0].active);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 5555;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    listener_pool[1].queue = NULL;
    TcpListenerV.idx = 1;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(listener_pool[1].active);
}

void test_all_last_activity_ms_zero_after_init()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(0, (int)conn_pool[i].last_activity_ms);
    }
}

void test_queue_not_null_after_init()
{
    TEST_ASSERT_NOT_NULL(listener_pool[0].queue);
}

void stress_ring_buffer_fill_drain_integrity()
{
    TcpConn *s = &conn_pool[0];
    rx_reset(s);
    const int FILL = RX_BUF_SIZE - 1;

    for (int i = 0; i < FILL; i++)
    {
        rx_put(s, (uint8_t)((uint8_t)(i & 0xFF)));
    }

    TEST_ASSERT_EQUAL(RX_BUF_SIZE - 1, (int)rx_used(s));

    for (int i = 0; i < FILL; i++)
    {
        uint8_t expected = (uint8_t)(i & 0xFF);
        uint8_t actual = rx_take(s);
        TEST_ASSERT_EQUAL_MESSAGE(expected, actual, "ring buffer byte mismatch");
    }

    TEST_ASSERT_EQUAL(0u, rx_used(s));
}

void stress_ring_buffer_multi_cycle_no_corruption()
{
    TcpConn *s = &conn_pool[0];
    rx_reset(s);

    uint8_t write_val = 0;
    uint8_t read_val = 0;

    for (int cycle = 0; cycle < 8; cycle++)
    {
        const int BATCH = RX_BUF_SIZE / 2;

        for (int i = 0; i < BATCH; i++)
        {
            TEST_ASSERT_TRUE_MESSAGE(rx_vacant(s) != 0u, "ring full during stress write");
            rx_put(s, (uint8_t)(write_val++));
        }

        while (rx_used(s) != 0u)
        {
            TEST_ASSERT_EQUAL_MESSAGE(read_val, rx_take(s), "ring corrupt on drain");
            read_val++;
        }
    }

    TEST_ASSERT_EQUAL(0u, rx_used(s));
}

void stress_all_slots_timeout_simultaneously()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].pcb = NULL;
        conn_pool[i].last_activity_ms = 0;
    }

    set_now_ms(CONN_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());

    for (int i = 0; i < MAX_CONNS; i++)
    {
        end_reaped((uint8_t)i);
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
        TEST_ASSERT_NULL(conn_pool[i].pcb);
        TEST_ASSERT_EQUAL(i, conn_pool[i].id);
    }
}

void stress_timeout_arm_recover_cycle()
{
    for (int cycle = 0; cycle < 5; cycle++)
    {
        for (int i = 0; i < MAX_CONNS; i++)
        {
            EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                       .value = CONN_ACTIVE);
            conn_pool[i].pcb = NULL;
            conn_pool[i].last_activity_ms = 0;
        }

        set_now_ms((uint32_t)(CONN_TIMEOUT_MS * (cycle + 1)));
        ConnPoolV.life.worker_id = 0;
        ConnPool.check_timeouts(protocore_conn_pool_span());

        for (int i = 0; i < MAX_CONNS; i++)
        {
            end_reaped((uint8_t)i);
            TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                               .word = &conn_pool[i].state));
        }
    }
}

void stress_check_timeouts_high_call_rate()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].pcb = NULL;
    conn_pool[1].last_activity_ms = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[2].state, .value = CONN_ACTIVE);
    conn_pool[2].pcb = NULL;
    conn_pool[2].last_activity_ms = CONN_TIMEOUT_MS;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[3].state, .value = CONN_FREE);

    set_now_ms(CONN_TIMEOUT_MS);

    for (int i = 0; i < 2000; i++)
    {
        ConnPoolV.life.worker_id = 0;
        ConnPool.check_timeouts(protocore_conn_pool_span());
    }
    // Each sweep after the first finds the last event of entries 0 and 1 in the queue, and posts no second one.
    end_reaped(0);
    end_reaped(1);

    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[2].state));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[3].state));
}

void stress_ring_buffer_byte_by_byte_fill_and_drain()
{
    TcpConn *s = &conn_pool[0];
    rx_reset(s);

    int written = 0;
    while (EMBED_TRUE)
    {
        if (rx_vacant(s) == 0u)
        {
            break;
        }
        rx_put(s, (uint8_t)((uint8_t)(written & 0xFF)));
        written++;
    }
    TEST_ASSERT_EQUAL(RX_BUF_SIZE - 1, written);

    int read = 0;
    while (rx_used(s) != 0u)
    {
        TEST_ASSERT_EQUAL((uint8_t)(read & 0xFF), rx_take(s));
        read++;
    }
    TEST_ASSERT_EQUAL(written, read);
}

void test_accept_throttle_blocks_over_budget()
{
    TcpListener.accept_throttle_reset(protocore_tcp_listener_span());
    for (int i = 0; i < PROTOCORE_ACCEPT_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_accept_throttle_window_refills()
{
    TcpListener.accept_throttle_reset(protocore_tcp_listener_span());
    for (int i = 0; i < PROTOCORE_ACCEPT_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.now_ms = 10;
        TcpListener.accept_allowed(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.now_ms = 10;
    TcpListener.accept_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.now_ms = 10 + PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_accept_throttle_handles_rollover()
{
    TcpListener.accept_throttle_reset(protocore_tcp_listener_span());
    uint32_t near_max = 0xFFFFFFFFu - 5;
    TcpListenerV.gate.now_ms = near_max;
    TcpListener.accept_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.now_ms = near_max + PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_per_ip_throttle_blocks_over_budget()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    protocore_ip ip = v4w(0xC0A80005u);
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.addr = &ip;
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.addr = &ip;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_per_ip_throttle_isolates_addresses()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    protocore_ip noisy = v4w(0x0A000001u), quiet = v4w(0x0A000002u);
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.addr = &noisy;
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.addr = &noisy;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &quiet;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_per_ip_throttle_window_refills()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    protocore_ip ip = v4w(0x0A000003u);
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.addr = &ip;
        TcpListenerV.gate.now_ms = 50;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.addr = &ip;
    TcpListenerV.gate.now_ms = 50;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &ip;
    TcpListenerV.gate.now_ms = 50 + PROTOCORE_PER_IP_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_per_ip_throttle_evicts_when_full()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_SLOTS; i++)
    {
        protocore_ip ip = v4w(0xAC100001u + (uint32_t)i);
        TcpListenerV.gate.addr = &ip;
        TcpListenerV.gate.now_ms = 100;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    protocore_ip fresh = v4w(0xDEADBEEFu);
    TcpListenerV.gate.addr = &fresh;
    TcpListenerV.gate.now_ms = 100;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_per_ip_throttle_zero_ip_always_allowed()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    protocore_ip none;
    none.family = PROTOCORE_IP_NONE;
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX + 5; i++)
    {
        TcpListenerV.gate.addr = &none;
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
}

void test_per_ip_throttle_v6_distinct()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    protocore_ip a;
    a.family = PROTOCORE_IP_NONE;
    protocore_ip b;
    b.family = PROTOCORE_IP_NONE;
    IpV.args.text = "2001:db8::1";
    IpV.args.out = &a;
    Ip.parse(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
    IpV.args.text = "2001:db8::2";
    IpV.args.out = &b;
    Ip.parse(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.addr = &a;
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.addr = &a;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &b;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_per_ip_throttle_handles_rollover()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    protocore_ip ip = v4w(0x0A000009u);
    uint32_t near_max = 0xFFFFFFFFu - 5;
    TcpListenerV.gate.addr = &ip;
    TcpListenerV.gate.now_ms = near_max;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &ip;
    TcpListenerV.gate.now_ms = near_max + PROTOCORE_PER_IP_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_ip_allowlist_empty_allows_all()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip a = v4w(0xC0A8010Au), b = v4w(0x08080808u);
    protocore_ip none;
    none.family = PROTOCORE_IP_NONE;
    TcpListenerV.gate.addr = &a;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &b;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &none;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_ip_allowlist_host_match()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip net = v4w(0xC0A8010Au);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 32;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip host = v4w(0xC0A8010Au), near = v4w(0xC0A8010Bu), far = v4w(0x0A000001u);
    TcpListenerV.gate.addr = &host;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &near;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &far;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_cidr_match()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip net = v4w(0xC0A80100u);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 24;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip lo = v4w(0xC0A80101u), hi = v4w(0xC0A801FEu), out = v4w(0xC0A80201u);
    TcpListenerV.gate.addr = &lo;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &hi;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &out;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_masks_host_bits()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip net = v4w(0xC0A80137u);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 24;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip lo = v4w(0xC0A80101u), hi = v4w(0xC0A801C8u);
    TcpListenerV.gate.addr = &lo;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &hi;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_ip_allowlist_multiple_rules()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip r1 = v4w(0x0A000000u), r2 = v4w(0xC0A80000u);
    TcpListenerV.gate.addr = &r1;
    TcpListenerV.gate.prefix_len = 8;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &r2;
    TcpListenerV.gate.prefix_len = 16;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip a = v4w(0x0A010203u), b = v4w(0xC0A80505u), out = v4w(0xAC100001u);
    TcpListenerV.gate.addr = &a;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &b;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &out;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_zero_prefix_matches_all()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip z = v4w(0u);
    TcpListenerV.gate.addr = &z;
    TcpListenerV.gate.prefix_len = 0;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip a = v4w(0x01020304u), b = v4w(0xFFFFFFFFu);
    TcpListenerV.gate.addr = &a;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &b;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_ip_allowlist_v6_cidr()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    TcpListenerV.gate.cidr = "2001:db8::/32";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip in;
    in.family = PROTOCORE_IP_NONE;
    protocore_ip out;
    out.family = PROTOCORE_IP_NONE;
    IpV.args.text = "2001:db8:0:0:1234::abcd";
    IpV.args.out = &in;
    Ip.parse(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
    IpV.args.text = "2001:db9::1";
    IpV.args.out = &out;
    Ip.parse(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
    TcpListenerV.gate.addr = &in;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &out;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    protocore_ip v4peer = v4w(0xC0A80101u);
    TcpListenerV.gate.addr = &v4peer;
    TcpListener.ip_allowed(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_rejects_bad_prefix()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    protocore_ip net = v4w(0xC0A80100u);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 33;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_table_full()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    for (int i = 0; i < PROTOCORE_IP_ALLOWLIST_SLOTS; i++)
    {
        protocore_ip r = v4w(0x0A000000u + (uint32_t)i);
        TcpListenerV.gate.addr = &r;
        TcpListenerV.gate.prefix_len = 32;
        TcpListener.ip_allow_add(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    protocore_ip overflow = v4w(0x0A010000u);
    TcpListenerV.gate.addr = &overflow;
    TcpListenerV.gate.prefix_len = 32;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_per_ip_throttle_scans_expired_and_lru_across_a_full_table()
{
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_SLOTS; i++)
    {
        protocore_ip ip = v4w(0x0A000000u + (uint32_t)(i + 1));
        uint32_t start = (uint32_t)(PROTOCORE_PER_IP_THROTTLE_SLOTS - 1 - i) * 100;
        TcpListenerV.gate.addr = &ip;
        TcpListenerV.gate.now_ms = start;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    uint32_t now = PROTOCORE_PER_IP_THROTTLE_WINDOW_MS + (uint32_t)PROTOCORE_PER_IP_THROTTLE_SLOTS * 100;
    protocore_ip fresh = v4w(0xAC100001u);
    TcpListenerV.gate.addr = &fresh;
    TcpListenerV.gate.now_ms = now;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());

    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

void test_ip_allowlist_rejects_null_args()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    TcpListenerV.gate.addr = NULL;
    TcpListenerV.gate.prefix_len = 24;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.cidr = NULL;
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);

    protocore_ip none;
    none.family = PROTOCORE_IP_NONE;
    TcpListenerV.gate.addr = &none;
    TcpListenerV.gate.prefix_len = 24;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_rejects_overlong_address_text()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    char too_long[64];
    for (int i = 0; i < 60; i++)
    {
        too_long[i] = '1';
    }
    too_long[60] = '\0';
    TcpListenerV.gate.cidr = too_long;
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_ip_allowlist_rejects_non_digit_prefix()
{
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    TcpListenerV.gate.cidr = "10.0.0.0/2x";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.cidr = "10.0.0.0/-1";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_enqueue_rejects_out_of_range_listener_id()
{
    TcpEvt evt = {EVT_DATA, 0, 0};
    TcpListenerV.idx = (uint8_t)MAX_LISTENERS;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);

    mock_queue_send_fail_once();
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);

    listener_pool[0].active = EMBED_TRUE;
    listener_pool[0].queue = NULL;
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());

    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_dynamic_listener_lifecycle()
{
    TcpListenerV.idx = (uint8_t)MAX_LISTENERS;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);

    mock_queue_create_fail_once();
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_TRUE(listener_pool[1].active);
    TEST_ASSERT_FALSE(listener_pool[1].tls);
    TEST_ASSERT_NOT_NULL(listener_pool[1].queue);
    TEST_ASSERT_NOT_NULL(listener_pool[1].listen_pcb);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 3333;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());

    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_EQUAL_UINT16(3333, listener_pool[1].port);
    TcpListenerV.idx = (uint8_t)MAX_LISTENERS;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
    TcpListenerV.idx = 1;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(listener_pool[1].active);
    TEST_ASSERT_NULL(listener_pool[1].queue);
    TEST_ASSERT_NULL(listener_pool[1].listen_pcb);
    TcpListenerV.idx = 1;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(listener_pool[1].active);
}

void test_freeslot_bitmask_alloc()
{
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(0, ConnPoolV.i32);
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(1, ConnPoolV.i32);

    for (uint8_t i = 1; i < MAX_CONNS; i++)
    {
        ConnPoolV.slot = i;
        ConnPoolV.st = CONN_ACTIVE;
        ConnPool.set_state(protocore_conn_pool_span());
    }
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(-1, ConnPoolV.i32);
    ConnPoolV.slot = 3;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(3, ConnPoolV.i32);
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(1, ConnPoolV.i32);
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(3, ConnPoolV.i32);
}

void test_bounds_guards_reject_out_of_range_slots()
{
    ConnPool.alloc_free(protocore_conn_pool_span());

    int32_t before = ConnPoolV.i32;
    ConnPoolV.slot = (uint8_t)CONN_POOL_SLOTS;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(before, ConnPoolV.i32);
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 50);
    ConnPool.ack_consumed(protocore_conn_pool_span());
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 50);
    ConnPool.close(protocore_conn_pool_span());
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 50);
    ConnPool.abort_slot(protocore_conn_pool_span());
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 50);
    ConnPool.touch_active(protocore_conn_pool_span());

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].last_activity_ms = 0;
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 50);
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_null_pcb_slots_are_safe_no_ops()
{
    conn_pool[0].pcb = NULL;
    ConnPoolV.slot = 0;
    ConnPool.sndbuf(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_UINT16(0, ConnPoolV.u16);
    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span());
    ConnPoolV.slot = 0;
    ConnPool.abort_slot(protocore_conn_pool_span());

    protocore_pcb *const pcb = open_block();
    conn_pool[1].pcb = pcb;
    ConnPoolV.slot = 1;
    ConnPool.sndbuf(protocore_conn_pool_span());

    TEST_ASSERT_NOT_EQUAL_UINT16(0, ConnPoolV.u16);
    TEST_ASSERT_EQUAL_UINT16(protocore_net_sndbuf(pcb), ConnPoolV.u16);
}

void test_ack_consumed_bounds_inactive_and_real_advance()
{
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 1);
    ConnPool.ack_consumed(protocore_conn_pool_span());

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    conn_pool[0].rx_unacked = 5;
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(5u, (size_t)conn_pool[0].rx_unacked);

    protocore_pcb *const pcb = open_block();
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[0].rx_unacked = 3;
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(0u, (size_t)conn_pool[0].rx_unacked);
    ConnPoolV.slot = 0;
    ConnPool.ack_consumed(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(0u, (size_t)conn_pool[0].rx_unacked);
}

void test_send_flush_success_and_write_failure()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.send_flush(protocore_conn_pool_span());

    TEST_ASSERT_TRUE(ConnPoolV.ok);

    // The peer holds its ACKs back, and the stack has no send storage left.
    TEST_ASSERT_TRUE(host_peer_room(pcb, 0u));
    ConnPoolV.slot = 0;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.send_flush(protocore_conn_pool_span());

    TEST_ASSERT_FALSE(ConnPoolV.ok);
    host_peer_hold(host_peer_conn_of(pcb), EMBED_FALSE);
}

void test_raw_send_null_success_and_failure()
{
    ConnPoolV.pcb = NULL;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.raw_send(protocore_conn_pool_span());

    TEST_ASSERT_FALSE(ConnPoolV.ok);

    protocore_pcb *const pcb = open_block();
    ConnPoolV.pcb = pcb;
    ConnPoolV.io.data = "hello";
    ConnPoolV.io.len = 5;
    ConnPool.raw_send(protocore_conn_pool_span());

    TEST_ASSERT_FALSE(ConnPoolV.ok);

    conn_pool[0].pcb = pcb;
    ConnPoolV.pcb = pcb;
    ConnPoolV.io.data = "hello";
    ConnPoolV.io.len = 5;
    ConnPool.raw_send(protocore_conn_pool_span());

    TEST_ASSERT_TRUE(ConnPoolV.ok);

    // The peer holds its ACKs back, and the stack has no send storage left.
    TEST_ASSERT_TRUE(host_peer_room(pcb, 0u));
    ConnPoolV.pcb = pcb;
    ConnPoolV.io.data = "x";
    ConnPoolV.io.len = 1;
    ConnPool.raw_send(protocore_conn_pool_span());

    TEST_ASSERT_FALSE(ConnPoolV.ok);
    host_peer_hold(host_peer_conn_of(pcb), EMBED_FALSE);

    conn_pool[0].pcb = NULL;
}

void test_close_falls_back_to_abort_on_tcp_close_failure()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());

    int before = mock_abort_call_count();
    fill_segments(pcb);
    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(before + 1, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    before = mock_abort_call_count();
    ConnPoolV.slot = 0;
    ConnPool.close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(before, mock_abort_call_count());
}

void test_begin_close_finalizes_immediately_with_and_without_a_pcb()
{

    conn_pool[1].id = 1;
    conn_pool[1].pcb = NULL;
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    ConnPoolV.slot = 1;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));

    protocore_pcb *const pcb = open_block();
    conn_pool[2].id = 2;
    conn_pool[2].pcb = pcb;
    ConnPoolV.slot = 2;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    int before = mock_abort_call_count();
    ConnPoolV.slot = 2;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[2].state));
    TEST_ASSERT_EQUAL_INT(before, mock_abort_call_count());

    protocore_pcb *const pcb2 = open_block();
    conn_pool[3].id = 3;
    conn_pool[3].pcb = pcb2;
    ConnPoolV.slot = 3;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    // The send segments are one pool for each TCB. Another connection takes all of them. Thus the queue of this block
    // is empty, the begin_close closes at once, and its FIN finds no segment.
    fill_segments(open_block());
    before = mock_abort_call_count();
    ConnPoolV.slot = 3;
    ConnPool.begin_close(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(before + 1, mock_abort_call_count());
}

void test_remote_addr_accessors_host_stub()
{
    ConnPoolV.slot = 0;
    ConnPool.remote_ip(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_UINT32(0, ConnPoolV.u32);

    protocore_ip out;
    ConnPoolV.slot = 0;
    ConnPoolV.out = &out;
    ConnPool.remote_addr(protocore_conn_pool_span());

    TEST_ASSERT_FALSE(ConnPoolV.ok);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_IP_NONE, (int)out.family);
    ConnPoolV.slot = 0;
    ConnPoolV.out = NULL;
    ConnPool.remote_addr(protocore_conn_pool_span());

    TEST_ASSERT_FALSE(ConnPoolV.ok);
}

void test_stop_aborts_live_slots_and_skips_the_rest()
{
    protocore_pcb *const active_pcb = open_block();
    protocore_pcb *const closing_pcb = open_block();

    conn_pool[0].id = 0;
    conn_pool[0].pcb = active_pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());

    conn_pool[1].id = 1;
    conn_pool[1].pcb = closing_pcb;
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());

    conn_pool[2].id = 2;
    conn_pool[2].pcb = NULL;
    ConnPoolV.slot = 2;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());

    conn_pool[3].id = 3;
    conn_pool[3].pcb = NULL;
    ConnPoolV.slot = 3;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());

    int before = mock_abort_call_count();
    ConnPool.stop(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(before + 2, mock_abort_call_count());

    for (int i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
        TEST_ASSERT_NULL(conn_pool[i].pcb);
    }
}

void test_check_timeouts_reaps_stale_closing_slots()
{
    protocore_pcb *const pcb = open_block();

    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[0].last_activity_ms = 0;

    conn_pool[1].id = 1;
    conn_pool[1].pcb = NULL;
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[1].last_activity_ms = 0;

    set_now_ms(PROTOCORE_CLOSING_TIMEOUT_MS - 1);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[1].state));

    int before = mock_abort_call_count();
    set_now_ms(PROTOCORE_CLOSING_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
    TEST_ASSERT_EQUAL_INT(before + 1, mock_abort_call_count());
}

void test_check_timeouts_detaches_and_aborts_a_real_pcb()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[0].last_activity_ms = 0;

    int before = mock_abort_call_count();
    set_now_ms(CONN_TIMEOUT_MS);
    ConnPoolV.life.worker_id = 0;
    ConnPool.check_timeouts(protocore_conn_pool_span());
    end_reaped(0);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_INT(before + 1, mock_abort_call_count());
}

void test_touch_active_bounds_and_state_guard()
{
    ConnPoolV.slot = (uint8_t)(MAX_CONNS + 1);
    ConnPool.touch_active(protocore_conn_pool_span());

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    conn_pool[0].last_activity_ms = 111;
    set_now_ms(999);
    ConnPoolV.slot = 0;
    ConnPool.touch_active(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT32(111, conn_pool[0].last_activity_ms);
}

// A block that the pool detached has no entry to read it. The FIN of the peer then closes it. If not, the TCB stays
// in CLOSE-WAIT with no owner, and the peer waits for a FIN that never comes.
void test_recv_cb_fin_on_an_unowned_block_closes_it()
{
    protocore_pcb *const pcb = open_block();
    const int conn = host_peer_conn_of(pcb);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(NULL, pcb, NULL, PROTOCORE_NET_OK));
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
}

void test_recv_cb_closing_reset()
{
    protocore_pcb *const pcb = open_block();

    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, NULL, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL(CONN_CLOSING, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                          .word = &conn_pool[0].state));

    protocore_pbuf seg = {0};
    uint8_t payload[4] = {1, 2, 3, 4};
    seg.payload = payload;
    seg.len = 4;
    seg.tot_len = 4;
    seg.next = NULL;
    int before = mock_abort_call_count();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ABRT, lowlevel_recv_cb(&conn_pool[0], pcb, &seg, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_INT(before + 1, mock_abort_call_count());
}

void test_recv_cb_fin_close_falls_back_to_abort_on_tcp_close_failure()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    conn_pool[0].listener_id = 0;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());

    fill_segments(pcb);
    int before = mock_abort_call_count();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, NULL, PROTOCORE_NET_OK));
    // The FIN ended the connection. The entry and its block wait for the worker.
    TEST_ASSERT_EQUAL_INT(before, mock_abort_call_count());
    TEST_ASSERT_NOT_EQUAL(0u,
                          EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].end));
    TEST_ASSERT_EQUAL_PTR(pcb, conn_pool[0].pcb);
    // The worker takes the end and closes the block. The close finds no room for the FIN, and aborts.
    ConnPoolV.slot = 0;
    ConnPool.end(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(before + 1, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_NULL(conn_pool[0].pcb);
}

void test_recv_cb_fin_close_ordinary_path_does_not_abort()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    conn_pool[0].listener_id = 0;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());

    int before = mock_abort_call_count();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, NULL, PROTOCORE_NET_OK));
    ConnPoolV.slot = 0;
    ConnPool.end(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(before, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_recv_cb_rejects_non_active_slot()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL, lowlevel_recv_cb(&conn_pool[0], pcb, NULL, PROTOCORE_NET_OK));
}

void test_recv_cb_refuses_a_segment_that_does_not_fit()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    rx_reset(&conn_pool[0]);
    for (size_t fill = 0; fill < RX_BUF_SIZE - 2u; fill++)
    {
        rx_put(&conn_pool[0], 0u);
    }
    conn_pool[0].last_activity_ms = 5;

    protocore_pbuf seg = {0};
    uint8_t payload[10] = {0};
    seg.payload = payload;
    seg.len = 10;
    seg.tot_len = 10;
    seg.next = NULL;

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_MEM, lowlevel_recv_cb(&conn_pool[0], pcb, &seg, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_UINT32(5, conn_pool[0].last_activity_ms);
}

void test_recv_cb_accepts_and_copies_a_two_pbuf_segment()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    conn_pool[0].listener_id = 0;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    rx_reset(&conn_pool[0]);
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(4242);

    uint8_t part1[3] = {'a', 'b', 'c'};
    uint8_t part2[2] = {'d', 'e'};
    protocore_pbuf seg2 = {0};
    seg2.payload = part2;
    seg2.len = 2;
    seg2.tot_len = 2;
    seg2.next = NULL;
    protocore_pbuf seg1 = {0};
    seg1.payload = part1;
    seg1.len = 3;
    seg1.tot_len = 5;
    seg1.next = &seg2;

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, &seg1, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_UINT32(4242, conn_pool[0].last_activity_ms);
    TEST_ASSERT_EQUAL(5u, rx_used(&conn_pool[0]));

    uint8_t got[5];
    for (int i = 0; i < 5; i++)
    {
        got[i] = conn_pool[0].rx_buffer[i];
    }
    TEST_ASSERT_EQUAL_INT(0, ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = ("abcde"), .other = (got), .bytes = (5))));

    uint8_t part3[1] = {'f'};
    protocore_pbuf seg3 = {0};
    seg3.payload = part3;
    seg3.len = 1;
    seg3.tot_len = 1;
    seg3.next = NULL;
    set_now_ms(5000);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, &seg3, PROTOCORE_NET_OK));
}

void test_recv_cb_zero_clock_and_zero_length_segment_edge_cases()
{
    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    conn_pool[0].listener_id = 0;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    rx_reset(&conn_pool[0]);
    set_now_ms(0);

    uint8_t byte = 'z';
    protocore_pbuf seg = {0};
    seg.payload = &byte;
    seg.len = 1;
    seg.tot_len = 1;
    seg.next = NULL;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, &seg, PROTOCORE_NET_OK));

    protocore_pbuf empty_seg = {0};
    empty_seg.payload = NULL;
    empty_seg.len = 0;
    empty_seg.tot_len = 0;
    empty_seg.next = NULL;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_recv_cb(&conn_pool[0], pcb, &empty_seg, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL(1u, rx_used(&conn_pool[0]));
}

void test_sent_cb_null_active_and_closing()
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_sent_cb(NULL, NULL, 0));

    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(777);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_sent_cb(&conn_pool[0], pcb, 10));
    TEST_ASSERT_EQUAL_UINT32(777, conn_pool[0].last_activity_ms);
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    conn_pool[1].id = 1;
    conn_pool[1].pcb = pcb;
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, lowlevel_sent_cb(&conn_pool[1], pcb, 0));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
}

void test_err_cb_null_active_and_closing()
{
    lowlevel_err_cb(NULL, PROTOCORE_NET_ERR_ABRT);

    protocore_pcb *const pcb = open_block();
    conn_pool[0].id = 0;
    conn_pool[0].pcb = pcb;
    ConnPoolV.slot = 0;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    lowlevel_err_cb(&conn_pool[0], PROTOCORE_NET_ERR_ABRT);
    // The stack freed the block. The entry goes free when the worker takes the end.
    TEST_ASSERT_NULL(conn_pool[0].pcb);
    TEST_ASSERT_NOT_EQUAL(0u,
                          EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].end));
    ConnPoolV.slot = 0;
    ConnPool.end(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    conn_pool[1].id = 1;
    conn_pool[1].pcb = pcb;
    ConnPoolV.slot = 1;
    ConnPoolV.st = CONN_CLOSING;
    ConnPool.set_state(protocore_conn_pool_span());
    lowlevel_err_cb(&conn_pool[1], PROTOCORE_NET_ERR_ABRT);
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
    TEST_ASSERT_NULL(conn_pool[1].pcb);
}

void test_accept_cb_rejects_error_and_null_pcb()
{
    protocore_pcb *const pcb = open_block();
    ConnPool.alloc_free(protocore_conn_pool_span());

    int32_t before = ConnPoolV.i32;

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL, listener_accept_cb((void *)(uintptr_t)0, pcb, PROTOCORE_NET_ERR_ABRT));
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(before, ConnPoolV.i32);

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL, listener_accept_cb((void *)(uintptr_t)0, NULL, PROTOCORE_NET_OK));
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(before, ConnPoolV.i32);
}

void test_accept_cb_rejects_out_of_range_listener_idx()
{
    protocore_pcb *const pcb = open_block();
    int before_aborts = mock_abort_call_count();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL,
                          listener_accept_cb((void *)(uintptr_t)MAX_LISTENERS, pcb, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_INT(before_aborts, mock_abort_call_count());
}

void test_accept_cb_rejects_when_pool_full()
{
    for (uint8_t i = 0; i < MAX_CONNS; i++)
    {
        ConnPoolV.slot = i;
        ConnPoolV.st = CONN_ACTIVE;
        ConnPool.set_state(protocore_conn_pool_span());
    }
    ConnPool.alloc_free(protocore_conn_pool_span());

    TEST_ASSERT_EQUAL_INT32(-1, ConnPoolV.i32);

    protocore_pcb *const pcb = open_block();
    int before_aborts = mock_abort_call_count();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ABRT, listener_accept_cb((void *)(uintptr_t)0, pcb, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_INT(before_aborts + 1, mock_abort_call_count());
}

void test_accept_cb_claims_slot_and_wires_connection()
{
    protocore_pcb *const pcb = open_block();
    set_now_ms(9001);

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(uintptr_t)0, pcb, PROTOCORE_NET_OK));

    TcpConn *c = &conn_pool[0];
    TEST_ASSERT_EQUAL(CONN_ACTIVE,
                      (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state));
    TEST_ASSERT_EQUAL_PTR(pcb, c->pcb);
    TEST_ASSERT_EQUAL_UINT32(9001, c->last_activity_ms);
    TEST_ASSERT_EQUAL_UINT32(0, http_req_start_ms[c->id]);
    TEST_ASSERT_EQUAL(0u, rx_used(c));
    TEST_ASSERT_EQUAL_UINT8(0, c->listener_id);
    TEST_ASSERT_EQUAL_INT((int)PROTO_HTTP, (int)c->proto);

    TEST_ASSERT_EQUAL_UINT32(0, protocore_ap_ip);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_IF_WIFI_STA, (int)c->iface);
    TEST_ASSERT_EQUAL_UINT8(0, c->tls);
}

void test_accept_cb_classifies_the_ap_interface()
{
    // The address of the softAP is the address of the stack, which the block of the connection carries.
    protocore_pcb *const pcb = open_block();
    protocore_ap_ip = protocore_net_ip4_u32(protocore_net_ip_as_v4(&pcb->local_ip));

    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(uintptr_t)0, pcb, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_IF_WIFI_AP, (int)conn_pool[0].iface);

    protocore_ap_ip = 0;
}

void test_accept_cb_second_accept_claims_a_different_slot()
{
    protocore_pcb *const pcb1 = open_block();
    protocore_pcb *const pcb2 = open_block();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(uintptr_t)0, pcb1, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(uintptr_t)0, pcb2, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_PTR(pcb1, conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_PTR(pcb2, conn_pool[1].pcb);
}

void test_accept_cb_survives_a_failed_enqueue()
{
    listener_pool[0].active = EMBED_FALSE;
    protocore_pcb *const pcb = open_block();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(uintptr_t)0, pcb, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL_PTR(pcb, conn_pool[0].pcb);
}

int main()
{
    UNITY_BEGIN();

    RUN_TEST(test_pool_capacity_default_is_eight);
    RUN_TEST(test_rx_buffer_size_is_one_kb);
    RUN_TEST(test_timeout_constant_is_5000ms);
    RUN_TEST(test_all_slots_free_after_init);
    RUN_TEST(test_all_pcbs_null_after_init);
    RUN_TEST(test_all_ring_buffers_empty_after_init);
    RUN_TEST(test_slot_ids_match_indices);
    RUN_TEST(test_freeslot_bitmask_alloc);
    RUN_TEST(test_ring_empty_when_head_equals_tail);
    RUN_TEST(test_ring_wrap_at_boundary);
    RUN_TEST(test_ring_full_sentinel_one_slot_reserved);
    RUN_TEST(test_ring_can_store_size_minus_one_bytes);
    RUN_TEST(test_event_types_are_distinct);
    RUN_TEST(test_timeout_does_not_fire_on_free_slot);
    RUN_TEST(test_timeout_does_not_fire_before_deadline);
    RUN_TEST(test_timeout_fires_at_deadline);
    RUN_TEST(test_timeout_fires_only_on_stale_slots);
    RUN_TEST(test_active_send_not_reaped);
    RUN_TEST(test_pool_init_applies_custom_config);
    RUN_TEST(test_init_succeeds_on_native);
    RUN_TEST(test_listener_add_bounds_and_stack_failure_paths);
    RUN_TEST(test_listener_stop_rejects_out_of_range_idx);
    RUN_TEST(test_listener_stop_and_stop_dynamic_tolerate_a_missing_queue);
    RUN_TEST(test_all_last_activity_ms_zero_after_init);
    RUN_TEST(test_queue_not_null_after_init);

    RUN_TEST(stress_ring_buffer_fill_drain_integrity);
    RUN_TEST(stress_ring_buffer_multi_cycle_no_corruption);
    RUN_TEST(stress_all_slots_timeout_simultaneously);
    RUN_TEST(stress_timeout_arm_recover_cycle);
    RUN_TEST(stress_check_timeouts_high_call_rate);
    RUN_TEST(stress_ring_buffer_byte_by_byte_fill_and_drain);

    RUN_TEST(test_accept_throttle_blocks_over_budget);
    RUN_TEST(test_accept_throttle_window_refills);
    RUN_TEST(test_accept_throttle_handles_rollover);

    RUN_TEST(test_per_ip_throttle_blocks_over_budget);
    RUN_TEST(test_per_ip_throttle_isolates_addresses);
    RUN_TEST(test_per_ip_throttle_window_refills);
    RUN_TEST(test_per_ip_throttle_evicts_when_full);
    RUN_TEST(test_per_ip_throttle_zero_ip_always_allowed);
    RUN_TEST(test_per_ip_throttle_v6_distinct);
    RUN_TEST(test_per_ip_throttle_handles_rollover);
    RUN_TEST(test_per_ip_throttle_scans_expired_and_lru_across_a_full_table);

    RUN_TEST(test_ip_allowlist_empty_allows_all);
    RUN_TEST(test_ip_allowlist_host_match);
    RUN_TEST(test_ip_allowlist_cidr_match);
    RUN_TEST(test_ip_allowlist_masks_host_bits);
    RUN_TEST(test_ip_allowlist_multiple_rules);
    RUN_TEST(test_ip_allowlist_zero_prefix_matches_all);
    RUN_TEST(test_ip_allowlist_v6_cidr);
    RUN_TEST(test_ip_allowlist_rejects_bad_prefix);
    RUN_TEST(test_ip_allowlist_table_full);
    RUN_TEST(test_ip_allowlist_rejects_null_args);
    RUN_TEST(test_ip_allowlist_rejects_overlong_address_text);
    RUN_TEST(test_ip_allowlist_rejects_non_digit_prefix);
    RUN_TEST(test_enqueue_rejects_out_of_range_listener_id);
    RUN_TEST(test_dynamic_listener_lifecycle);

    RUN_TEST(test_bounds_guards_reject_out_of_range_slots);
    RUN_TEST(test_null_pcb_slots_are_safe_no_ops);
    RUN_TEST(test_ack_consumed_bounds_inactive_and_real_advance);
    RUN_TEST(test_send_flush_success_and_write_failure);
    RUN_TEST(test_raw_send_null_success_and_failure);
    RUN_TEST(test_close_falls_back_to_abort_on_tcp_close_failure);
    RUN_TEST(test_begin_close_finalizes_immediately_with_and_without_a_pcb);
    RUN_TEST(test_remote_addr_accessors_host_stub);
    RUN_TEST(test_stop_aborts_live_slots_and_skips_the_rest);
    RUN_TEST(test_check_timeouts_reaps_stale_closing_slots);
    RUN_TEST(test_check_timeouts_detaches_and_aborts_a_real_pcb);
    RUN_TEST(test_touch_active_bounds_and_state_guard);
    RUN_TEST(test_recv_cb_fin_on_an_unowned_block_closes_it);
    RUN_TEST(test_recv_cb_closing_reset);
    RUN_TEST(test_recv_cb_fin_close_falls_back_to_abort_on_tcp_close_failure);
    RUN_TEST(test_recv_cb_fin_close_ordinary_path_does_not_abort);
    RUN_TEST(test_recv_cb_rejects_non_active_slot);
    RUN_TEST(test_recv_cb_refuses_a_segment_that_does_not_fit);
    RUN_TEST(test_recv_cb_accepts_and_copies_a_two_pbuf_segment);
    RUN_TEST(test_recv_cb_zero_clock_and_zero_length_segment_edge_cases);
    RUN_TEST(test_sent_cb_null_active_and_closing);
    RUN_TEST(test_err_cb_null_active_and_closing);

    RUN_TEST(test_accept_cb_rejects_error_and_null_pcb);
    RUN_TEST(test_accept_cb_rejects_out_of_range_listener_idx);
    RUN_TEST(test_accept_cb_rejects_when_pool_full);
    RUN_TEST(test_accept_cb_claims_slot_and_wires_connection);
    RUN_TEST(test_accept_cb_classifies_the_ap_interface);
    RUN_TEST(test_accept_cb_second_accept_claims_a_different_slot);
    RUN_TEST(test_accept_cb_survives_a_failed_enqueue);

    return UNITY_END();
}
