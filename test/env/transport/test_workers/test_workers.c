// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "locus_carcerum/locus_carcerum.h" // protocore_worker_count / _self / _set_self
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "server/clock/clock.h" // Clock.ms: the stamp check_timeouts judges against
#include "server/core/worker/worker.h"
#include <Arduino.h>
#include <unity.h>

void setUp(void)
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
}
void tearDown(void)
{
}

void test_worker_count_is_two(void)
{
    TEST_ASSERT_EQUAL_INT(2, protocore_worker_count());
}

// How connection @p slot of worker @p worker_id ended, or 0.
static embed_u8 end_of(embed_u8 slot, embed_u8 worker_id)
{
    ConnPoolV.slot = slot;
    ConnPoolV.life.worker_id = worker_id;
    ConnPool.ended(protocore_conn_pool_span());
    return ConnPoolV.u8;
}

// The sweep of a worker ends its own stale connections. The entry goes free when the session of that worker takes the
// end, and the other worker does not see it.
static void take_the_end(embed_u8 slot)
{
    TEST_ASSERT_EQUAL_UINT8(EVT_ERROR, end_of(slot, slot));
    TEST_ASSERT_EQUAL_UINT8(0u, end_of(slot, (embed_u8)(1u - slot)));
    ConnPool.end(protocore_conn_pool_span());
}

void test_check_timeouts_reaps_only_owned_slots(void)
{
    set_millis(100000);

    conn_pool[0].owner = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].pcb = EMBED_NULL;
    conn_pool[0].last_activity_ms = 0;

    conn_pool[1].owner = 1;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].pcb = EMBED_NULL;
    conn_pool[1].last_activity_ms = 0;

    ConnPoolV.life.worker_id = 0;
    Clock.ms = CONN_TIMEOUT_MS + 1u; // the last activity of each entry is at 0. Thus this makes them stale
    ConnPool.check_timeouts(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT8(0u, end_of(1u, 1u));
    take_the_end(0u);
    TEST_ASSERT_EQUAL_INT(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL_INT(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                             .word = &conn_pool[1].state));

    ConnPoolV.life.worker_id = 1;
    Clock.ms = CONN_TIMEOUT_MS + 1u; // the last activity of each entry is at 0. Thus this makes them stale
    ConnPool.check_timeouts(protocore_conn_pool_span());
    take_the_end(1u);
    TEST_ASSERT_EQUAL_INT(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[1].state));
}

void test_pool_init_defaults_owner_zero(void)
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL_UINT8(0, conn_pool[i].owner);
    }
}

void test_worker_self_id_roundtrip(void)
{

    protocore_worker_set_self(1);
    TEST_ASSERT_EQUAL_INT(1, protocore_worker_self());
    protocore_worker_set_self(0);
    TEST_ASSERT_EQUAL_INT(0, protocore_worker_self());
}

void test_worker_lifecycle_raises_and_lowers_the_run_flag(void)
{
    Workers.running(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
    WorkersV.pump = EMBED_NULL;
    Workers.start(protocore_worker_span());
    Workers.running(protocore_worker_span());
    TEST_ASSERT_TRUE(WorkersV.ok);
    WorkersV.pump = EMBED_NULL;
    Workers.start(protocore_worker_span());
    Workers.running(protocore_worker_span());
    TEST_ASSERT_TRUE(WorkersV.ok);
    WorkersV.worker_id = 0;
    Workers.wake(protocore_worker_span());
    WorkersV.worker_id = -1;
    Workers.wake(protocore_worker_span());
    WorkersV.worker_id = PROTOCORE_WORKER_COUNT;
    Workers.wake(protocore_worker_span());
    Workers.stop(protocore_worker_span());
    Workers.running(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
    Workers.stop(protocore_worker_span());
    Workers.running(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
}

static void set_flag_to_42(void *arg)
{
    *(int *)arg = 42;
}

void test_defer_queues_and_run_deferred_runs_it(void)
{
    int flag = 0;
    WorkersV.pump = EMBED_NULL;
    Workers.start(protocore_worker_span());

    WorkersV.worker_id = 0;
    WorkersV.defer_args.fn = EMBED_NULL;
    WorkersV.defer_args.arg = EMBED_NULL;
    Workers.defer(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
    WorkersV.worker_id = -1;
    WorkersV.defer_args.fn = set_flag_to_42;
    WorkersV.defer_args.arg = &flag;
    Workers.defer(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
    WorkersV.worker_id = PROTOCORE_WORKER_COUNT;
    WorkersV.defer_args.fn = set_flag_to_42;
    WorkersV.defer_args.arg = &flag;
    Workers.defer(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);

    WorkersV.worker_id = 0;
    WorkersV.defer_args.fn = set_flag_to_42;
    WorkersV.defer_args.arg = &flag;
    Workers.defer(protocore_worker_span());
    TEST_ASSERT_TRUE(WorkersV.ok);
    TEST_ASSERT_EQUAL_INT(0, flag);
    WorkersV.worker_id = 0;
    Workers.run_deferred(protocore_worker_span());
    TEST_ASSERT_EQUAL_INT(42, flag);

    flag = 0;
    WorkersV.worker_id = 0;
    Workers.run_deferred(protocore_worker_span());
    WorkersV.worker_id = -1;
    Workers.run_deferred(protocore_worker_span());
    TEST_ASSERT_EQUAL_INT(0, flag);

    Workers.stop(protocore_worker_span());
}

void test_listener_worker_queues_init_and_lookup(void)
{
    TcpListener.worker_queues_init(protocore_tcp_listener_span());
    TcpListenerV.q.worker_id = 0;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_NULL(TcpListenerV.queue);
    TcpListenerV.q.worker_id = 1;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_NULL(TcpListenerV.queue);
    TcpListenerV.q.worker_id = -1;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NULL(TcpListenerV.queue);
    TcpListenerV.q.worker_id = PROTOCORE_WORKER_COUNT;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NULL(TcpListenerV.queue);

    TcpListener.worker_queues_init(protocore_tcp_listener_span());
    TcpListenerV.q.worker_id = 0;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_NULL(TcpListenerV.queue);
}

void test_enqueue_routes_by_slot_owner_and_rejects_bad_owner(void)
{
    TcpListener.worker_queues_init(protocore_tcp_listener_span());
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());

    conn_pool[0].owner = 1;
    TcpEvt evt = {EVT_DATA, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);

    conn_pool[0].owner = PROTOCORE_WORKER_COUNT;
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);

    conn_pool[0].owner = 0;
    mock_queue_send_fail_once();
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_accept_cb_round_robins_slot_owner(void)
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);

    protocore_pcb pcb1 = {0}, pcb2 = {0}, pcb3 = {0};
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(embed_address)0, &pcb1, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(embed_address)0, &pcb2, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, listener_accept_cb((void *)(embed_address)0, &pcb3, PROTOCORE_NET_OK));

    TEST_ASSERT_TRUE(conn_pool[0].owner <= 1);
    TEST_ASSERT_TRUE(conn_pool[1].owner <= 1);
    TEST_ASSERT_TRUE(conn_pool[2].owner <= 1);
    TEST_ASSERT_NOT_EQUAL(conn_pool[0].owner, conn_pool[1].owner);
    TEST_ASSERT_EQUAL_UINT8(conn_pool[0].owner, conn_pool[2].owner);
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
}

void test_dynamic_listener_creates_worker_queues(void)
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.bind.port = 2;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TcpListenerV.q.worker_id = 0;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_NULL(TcpListenerV.queue);
    TcpListenerV.q.worker_id = 1;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_NULL(TcpListenerV.queue);
    TcpListenerV.idx = 2;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
}

static int g_pumps[PROTOCORE_WORKER_COUNT];

static void pump_by_id(int id)
{
    TEST_ASSERT_EQUAL_INT(id, protocore_worker_self());
    g_pumps[id]++;
}

// Each worker task pumps under its own id, again after a stop and a start. A stopped worker ends, and its context is
// then no worker.
void test_each_worker_task_has_its_own_id(void)
{
    WorkersV.pump = pump_by_id;
    for (int turn = 1; turn <= 4; turn++)
    {
        protocore_platform_host_tasks_reset();
        g_pumps[0] = 0;
        g_pumps[1] = 0;
        Workers.start(protocore_worker_span());
        TEST_ASSERT_TRUE(WorkersV.ok);
        TEST_ASSERT_EQUAL_INT(2, protocore_platform_host_tasks_run_all());
        TEST_ASSERT_TRUE(g_pumps[0] > 0);
        TEST_ASSERT_TRUE(g_pumps[1] > 0);
        TEST_ASSERT_EQUAL_INT(1, protocore_worker_self());

        Workers.stop(protocore_worker_span());
        g_pumps[1] = 0;
        TEST_ASSERT_EQUAL_INT(2, protocore_platform_host_tasks_run_all());
        TEST_ASSERT_EQUAL_INT(0, g_pumps[1]);
        TEST_ASSERT_EQUAL_INT(0, protocore_worker_self());
    }
    protocore_platform_host_tasks_reset();
    WorkersV.pump = EMBED_NULL;
    Workers.start(protocore_worker_span());
    TEST_ASSERT_EQUAL_INT(2, protocore_platform_host_tasks_run_all());
    Workers.stop(protocore_worker_span());
    TEST_ASSERT_EQUAL_INT(2, protocore_platform_host_tasks_run_all());
    Workers.stop(protocore_worker_span());
    protocore_platform_host_tasks_reset();
}

// A task that does not start leaves no worker behind it.
void test_a_task_that_does_not_start_stops_the_workers(void)
{
    protocore_platform_host_tasks_reset();
    WorkersV.pump = EMBED_NULL;
    mock_task_start_fail_once();
    Workers.start(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
    Workers.running(protocore_worker_span());
    TEST_ASSERT_FALSE(WorkersV.ok);
    protocore_platform_host_tasks_reset();
}

// A full queue refuses the next callback, and a drain runs each one that is in it. A worker with no queue takes none.
void test_a_full_queue_refuses_a_callback(void)
{
    static EMBED_ALIGN(16) embed_u8 fresh[PROTOCORE_WORKER_BORROW];
    int flag = 0;
    WorkersV.pump = EMBED_NULL;
    Workers.start(protocore_worker_span());
    WorkersV.worker_id = 1;
    WorkersV.defer_args.fn = set_flag_to_42;
    WorkersV.defer_args.arg = &flag;
    embed_word taken = 0u;
    for (Workers.defer(protocore_worker_span()); WorkersV.ok; Workers.defer(protocore_worker_span()))
    {
        taken++;
        TEST_ASSERT_TRUE(taken <= PROTOCORE_DEFER_QUEUE_DEPTH);
    }
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_DEFER_QUEUE_DEPTH, taken);
    Workers.run_deferred(protocore_worker_span());
    TEST_ASSERT_EQUAL_INT(42, flag);
    Workers.defer(protocore_worker_span());
    TEST_ASSERT_TRUE(WorkersV.ok);
    Workers.run_deferred(protocore_worker_span());
    Workers.stop(protocore_worker_span());

    Workers.defer(fresh);
    TEST_ASSERT_FALSE(WorkersV.ok);
    Workers.run_deferred(fresh);
    WorkersV.worker_id = PROTOCORE_WORKER_COUNT;
    Workers.run_deferred(fresh);
    protocore_platform_host_tasks_reset();
}

// A bound context borrows from the cellblocks of its worker. A worker with no cellblock, and a context with no worker,
// borrow from the ones of the library.
PROTOCORE_POOL_STORAGE(own_plain, 4096u);
PROTOCORE_POOL_STORAGE(own_secure, 4096u);
LocusCarcerum(own_site, MMGR_MINIMUM_SECURITY(own_plain), MMGR_MAXIMUM_SECURITY(own_secure));

void test_a_worker_borrows_from_its_own_cellblocks(void)
{
    const MinimumSecurityGuard *const plain = protocore_plain_guard();
    const MaxSecurityGuard *const secure = protocore_secure_guard();
    protocore_cellblocks_bind(1, &own_site.own_plain, &own_site.own_secure);
    protocore_cellblocks_bind(-1, &own_site.own_plain, &own_site.own_secure);
    protocore_cellblocks_bind(PROTOCORE_WORKER_COUNT, &own_site.own_plain, &own_site.own_secure);
    TEST_ASSERT_EQUAL_PTR(plain, protocore_plain_guard());
    TEST_ASSERT_EQUAL_PTR(secure, protocore_secure_guard());

    protocore_worker_set_self(1);
    TEST_ASSERT_EQUAL_PTR(&own_site.own_plain, protocore_plain_guard());
    TEST_ASSERT_EQUAL_PTR(&own_site.own_secure, protocore_secure_guard());
    TEST_ASSERT_NULL(protocore_plain_body_alloc(8192u));
    protocore_worker_set_self(0);
    TEST_ASSERT_NULL(protocore_plain_body_alloc(PROTOCORE_WORD_MAX));

    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GHOST_WORKER_SLOT, protocore_worker_self());
    TEST_ASSERT_EQUAL_PTR(plain, protocore_plain_guard());
    TEST_ASSERT_EQUAL_PTR(secure, protocore_secure_guard());
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT + 1);
    TEST_ASSERT_EQUAL_INT(0, protocore_worker_self());
    protocore_cellblocks_bind(1, EMBED_NULL, EMBED_NULL);
    protocore_worker_set_self(0);
}

// A cellblock with no room gives no persistent cell.
void test_a_full_cellblock_gives_no_persistent_cell(void)
{
    TEST_ASSERT_NULL(protocore_plain_persist_from(&own_site.own_plain, 8192u));
    TEST_ASSERT_NULL(protocore_secure_persist_from(&own_site.own_secure, 8192u));
}
