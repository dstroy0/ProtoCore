// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "network_drivers/presentation/presentation.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include "server/clock/clock.h"
#include "server/core/proto_handler/proto_handler.h"
#include <unity.h>

// Move the virtual clock and take the pass stamp. service_once() reads the source once per pass,
// before anything reads the time, and every module measures against that stamp; a case that drives
// a module directly is standing in for the pass. Thus it takes the stamp the pass would have.
static void set_now_ms(uint32_t ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static void push_to_slot(uint8_t slot, const char *data)
{
    TcpConn *s = &conn_pool[slot];
    for (size_t i = 0; data[i]; i++)
    {
        rx_put(s, (uint8_t)((uint8_t)data[i]));
    }
}

void setUp()
{
    set_now_ms(0);
    queue_stage_reset();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    for (int i = 0; i < MAX_CONNS; i++)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        HttpConnV.slot = (uint8_t)i;
        HttpConn.reset(protocore_http_conn_span());
    }
}

void tearDown()
{
}

void test_empty_queue_does_not_crash()
{
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_PASS();
}

void test_pool_initializes_to_parse_method()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[i].parse_state);
    }
}

void test_reset_clears_mid_parse_state()
{
    http_pool[0].parse_state = PARSE_HEADER_KEY;
    http_pool[0].header_count = 3;
    HttpConnV.slot = (uint8_t)0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, http_pool[0].header_count);
}

void test_tick_fires_check_timeouts_stale_slot_freed()
{
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(CONN_TIMEOUT_MS);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_tick_does_not_free_fresh_connection()
{
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(CONN_TIMEOUT_MS - 1);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_fn_tick_timeout_before_event_drain_ordering()
{
    conn_pool[1].last_activity_ms = 0;
    set_now_ms(CONN_TIMEOUT_MS);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));

    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
}

void test_fn_tick_only_active_slots_expire()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].last_activity_ms = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[2].state, .value = CONN_FREE);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[3].state, .value = CONN_ACTIVE);
    conn_pool[3].last_activity_ms = CONN_TIMEOUT_MS;

    set_now_ms(CONN_TIMEOUT_MS);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[2].state));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[3].state));
}

void test_stress_1000_idle_ticks_stable()
{
    set_now_ms(0);
    for (int i = 0; i < 1000; i++)
    {
        SessionV.worker_id = 0;
        Session.tick(protocore_session_span());
    }
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                             .word = &conn_pool[i].state));
    }
}

void test_stress_timeout_all_slots_10_cycles()
{
    for (int cycle = 0; cycle < 10; cycle++)
    {
        for (int i = 0; i < MAX_CONNS; i++)
        {
            EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                       .value = CONN_ACTIVE);
            conn_pool[i].pcb = NULL;
            conn_pool[i].last_activity_ms = 0;
        }
        set_now_ms((uint32_t)(CONN_TIMEOUT_MS * (cycle + 1)));
        SessionV.worker_id = 0;
        Session.tick(protocore_session_span());
        for (int i = 0; i < MAX_CONNS; i++)
        {
            TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                               .word = &conn_pool[i].state));
        }
    }
}

void test_stress_mixed_fresh_stale_slots_many_ticks()
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].last_activity_ms = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].last_activity_ms = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[2].state, .value = CONN_ACTIVE);
    conn_pool[2].last_activity_ms = CONN_TIMEOUT_MS;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[3].state, .value = CONN_ACTIVE);
    conn_pool[3].last_activity_ms = CONN_TIMEOUT_MS;

    set_now_ms(CONN_TIMEOUT_MS);
    for (int tick = 0; tick < 200; tick++)
    {
        SessionV.worker_id = 0;
        Session.tick(protocore_session_span());
    }

    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[1].state));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[2].state));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[3].state));
}

void test_evt_connect_calls_http_reset()
{
    http_pool[1].parse_state = PARSE_HEADER_KEY;
    http_pool[1].header_count = 3;

    TcpEvt evt = {EVT_CONNECT, 1, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[1].parse_state);
    TEST_ASSERT_EQUAL(0, http_pool[1].header_count);
}

void test_evt_disconnect_calls_http_reset()
{
    http_pool[0].parse_state = PARSE_COMPLETE;
    http_pool[0].header_count = 2;

    TcpEvt evt = {EVT_DISCONNECT, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(0, http_pool[0].header_count);
}

void test_evt_error_calls_http_reset()
{
    http_pool[2].parse_state = PARSE_ERROR;

    TcpEvt evt = {EVT_ERROR, 2, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[2].parse_state);
}

void test_evt_data_calls_http_parse()
{
    push_to_slot(0, "GET /evt HTTP/1.1\r\n\r\n");

    TcpEvt evt = {EVT_DATA, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[0].method);
    TEST_ASSERT_EQUAL_STRING("/evt", http_pool[0].path);
}

void test_multiple_events_drained_in_one_tick()
{

    http_pool[0].parse_state = PARSE_COMPLETE;
    TcpEvt e0 = {EVT_CONNECT, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &e0;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;

    push_to_slot(1, "GET / HTTP/1.1\r\n\r\n");
    TcpEvt e1 = {EVT_DATA, 1, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &e1;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;

    http_pool[2].parse_state = PARSE_HEADER_VAL;
    TcpEvt e2 = {EVT_DISCONNECT, 2, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &e2;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;

    SessionV.worker_id = 0;

    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[1].parse_state);
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[2].parse_state);
}

void test_protocore_register_out_of_range_is_nop()
{
    ProtocolsV.proto = (ProtoConn)250;
    ProtocolsV.h = NULL;
    Protocols.add(protocore_session_span());
    TEST_PASS();
}

void test_protocore_get_out_of_range_returns_null()
{
    ProtocolsV.proto = (ProtoConn)250;
    Protocols.get(protocore_session_span());
    TEST_ASSERT_NULL(ProtocolsV.handler);
}

// The very first lookup also bootstraps the built-in handlers, and that bootstrap runs back through
// THIS namespace - protocore_builtins.c sets Protocols.proto once per entry. A lookup that read
// Protocols.proto after it would answer for whichever protocol registered last. Thus the first
// request a server ever dispatched went to the wrong handler and produced nothing. Only the first
// lookup was affected: every one after it skips the bootstrap.
// The first lookup of a server's life also bootstraps the built-in handlers, and that bootstrap
// runs back through THIS namespace: protocore_builtins.c registers each built-in by setting
// Protocols.proto and calling add. A lookup that read Protocols.proto afterwards answered for
// whichever protocol registered last instead of the one asked for - so the first request a server
// ever dispatched went to the wrong handler and produced nothing, and every request after it was
// fine. Asking for a protocol no built-in owns makes that visible whatever the build compiles in.
void test_the_bootstrapping_lookup_still_answers_for_the_protocol_asked_for()
{
    static const ProtoHandler mine = {NULL, NULL, NULL, NULL};
    const ProtoConn asked = (ProtoConn)(PROTO_MAX_HANDLERS - 1); // in range, and no built-in claims it

    ProtocolsV.proto = asked;
    ProtocolsV.h = &mine;
    Protocols.add(protocore_session_span());

    // PROTO_HTTP's entry is the sentinel the bootstrap keys on. Thus clearing it puts the registry
    // back where it is before that first lookup.
    ProtocolsV.proto = PROTO_HTTP;
    ProtocolsV.h = NULL;
    Protocols.add(protocore_session_span());

    ProtocolsV.proto = asked;
    Protocols.get(protocore_session_span());
    TEST_ASSERT_EQUAL_PTR(&mine, ProtocolsV.handler);
    TEST_ASSERT_EQUAL_UINT32((uint32_t)asked, (uint32_t)ProtocolsV.proto);

    // and the bootstrap still happened: PROTO_HTTP is registered again.
    ProtocolsV.proto = PROTO_HTTP;
    Protocols.get(protocore_session_span());
    TEST_ASSERT_NOT_NULL(ProtocolsV.handler);
}

void test_dispatch_drops_unregistered_protocol_event()
{
    conn_pool[0].proto = PROTO_NONE;
    http_pool[0].parse_state = PARSE_COMPLETE;

    TcpEvt evt = {EVT_CONNECT, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_dispatch_skips_null_callback_fields()
{
    static const ProtoHandler fake_handler = {NULL, NULL, NULL, NULL};
    ProtocolsV.proto = PROTO_TELNET;
    ProtocolsV.h = &fake_handler;
    Protocols.add(protocore_session_span());

    conn_pool[0].proto = PROTO_TELNET;
    http_pool[0].parse_state = PARSE_COMPLETE;

    TcpEvt e0 = {EVT_CONNECT, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &e0;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    TcpEvt e1 = {EVT_DATA, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &e1;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    TcpEvt e2 = {EVT_DISCONNECT, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &e2;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);

    conn_pool[0].proto = PROTO_HTTP;
}

void test_dispatch_ignores_unknown_evt_type()
{
    http_pool[0].parse_state = PARSE_COMPLETE;

    TcpEvt evt = {(EvtType)99, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    (void)TcpListenerV.ok;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(PARSE_COMPLETE, http_pool[0].parse_state);
}

void test_tick_skips_active_listener_with_null_queue()
{
    listener_pool[1].active = EMBED_TRUE;
    listener_pool[1].queue = NULL;
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    listener_pool[1].active = EMBED_FALSE;
    TEST_PASS();
}

void test_race_external_free_between_ticks()
{
    conn_pool[0].last_activity_ms = 0;

    set_now_ms(CONN_TIMEOUT_MS);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));

    SessionV.worker_id = 0;

    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_race_activity_update_saves_slot_from_timeout()
{
    conn_pool[0].last_activity_ms = 0;
    set_now_ms(CONN_TIMEOUT_MS - 1);

    SessionV.worker_id = 0;

    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));

    conn_pool[0].last_activity_ms = CONN_TIMEOUT_MS - 1;

    set_now_ms(CONN_TIMEOUT_MS);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

void test_race_all_expire_then_idle_tick()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].last_activity_ms = 0;
    }
    set_now_ms(CONN_TIMEOUT_MS);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
    }

    SessionV.worker_id = 0;

    Session.tick(protocore_session_span());
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                           .word = &conn_pool[i].state));
    }
}

void test_race_millis_wraparound_no_spurious_timeout()
{

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].last_activity_ms = 0xFFFFFFFF - 100u;

    set_now_ms((uint32_t)(CONN_TIMEOUT_MS - 200));
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

static void stage_data_evt(uint8_t slot)
{
    TcpEvt evt = {EVT_DATA, slot, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
}

void test_first_data_event_arms_the_request_deadline()
{
    http_req_start_ms[0] = 0;
    set_now_ms(4242);
    stage_data_evt(0);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL_UINT32(4242, http_req_start_ms[0]);
}

void test_a_request_already_under_way_keeps_its_arm()
{
    http_req_start_ms[0] = 0;
    set_now_ms(4242);
    stage_data_evt(0);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    // A live connection, the way one carrying a second segment is. server_tick sweeps BEFORE it
    // drains, and a slot it reaps takes an EVT_ERROR whose conn_release clears the arm - so a slot
    // left idle past CONN_TIMEOUT_MS would have this case measuring the sweep instead.
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].last_activity_ms = 9999;
    set_now_ms(9999);
    stage_data_evt(0);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL_UINT32(4242, http_req_start_ms[0]);
}

void test_a_zero_stamp_still_reads_as_armed()
{
    http_req_start_ms[0] = 0;
    set_now_ms(0);
    stage_data_evt(0);
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, http_req_start_ms[0]);
    // The stamp is never later than the clock. An elapsed time from a later stamp wraps past each deadline.
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(1u, 0u - http_req_start_ms[0]);
}
