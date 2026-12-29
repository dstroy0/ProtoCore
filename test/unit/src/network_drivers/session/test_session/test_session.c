// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

// Move the virtual clock, and take the stamp of a pass. The function service_once() reads the source one time in each
// pass. Each module measures against that stamp. A case that drives a module directly does the work of the pass. Thus
// it takes the stamp too.
static void set_now_ms(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static void push_to_slot(embed_u8 slot, const char *data)
{
    TcpConn *s = &conn_pool[slot];
    for (embed_word i = 0; data[i]; i++)
    {
        rx_put(s, (embed_u8)((embed_u8)data[i]));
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
        HttpConnV.slot = (embed_u8)i;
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
    HttpConnV.slot = (embed_u8)0;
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
            conn_pool[i].pcb = EMBED_NULL;
            conn_pool[i].last_activity_ms = 0;
        }
        set_now_ms((embed_u32)(CONN_TIMEOUT_MS * (cycle + 1)));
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
    ProtocolsV.h = EMBED_NULL;
    Protocols.add(protocore_session_span());
    TEST_PASS();
}

void test_protocore_get_out_of_range_returns_null()
{
    ProtocolsV.proto = (ProtoConn)250;
    Protocols.get(protocore_session_span());
    TEST_ASSERT_NULL(ProtocolsV.handler);
}

// The first lookup of a server also registers the built-in handlers, and that step uses the same namespace. The file
// protocore_builtins.c writes the protocol of each one there. Thus the lookup must take its operand before that step.
// If not, it answers for the protocol that registered last. The case uses a protocol that no built-in handler has.
void test_the_bootstrapping_lookup_still_answers_for_the_protocol_asked_for()
{
    static const ProtoHandler mine = {EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL};
    const ProtoConn asked = (ProtoConn)(PROTO_MAX_HANDLERS - 1); // in range, and no built-in claims it

    ProtocolsV.proto = asked;
    ProtocolsV.h = &mine;
    Protocols.add(protocore_session_span());

    // The first lookup tests the entry of PROTO_HTTP. Thus an empty entry there puts the registry in the state before
    // that lookup.
    ProtocolsV.proto = PROTO_HTTP;
    ProtocolsV.h = EMBED_NULL;
    Protocols.add(protocore_session_span());

    ProtocolsV.proto = asked;
    Protocols.get(protocore_session_span());
    TEST_ASSERT_EQUAL_PTR(&mine, ProtocolsV.handler);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)asked, (embed_u32)ProtocolsV.proto);

    // The step ran, and PROTO_HTTP has its handler again.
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

// What the handler of the cases below got: its data events, its closes, and its data events before the last close.
static unsigned s_data;
static unsigned s_closes;
static unsigned s_data_before_close;

static void count_data(embed_u8 slot)
{
    TEST_ASSERT_EQUAL_UINT8(0u, slot);
    s_data++;
}

static void count_close(embed_u8 slot)
{
    TEST_ASSERT_EQUAL_UINT8(0u, slot);
    s_closes++;
    s_data_before_close = s_data;
}

static const ProtoHandler COUNTED = {.on_data = count_data, .on_close = count_close};

// Entry 0 goes to the counted handler.
static void count_entry_0(void)
{
    ProtocolsV.proto = PROTO_TELNET;
    ProtocolsV.h = &COUNTED;
    Protocols.add(protocore_session_span());
    conn_pool[0].proto = PROTO_TELNET;
    s_data = 0u;
    s_closes = 0u;
    s_data_before_close = 0u;
}

static void tick(void)
{
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());
}

static ConnState state_of_entry_0(void)
{
    // Explicit cast narrows the word, which holds one ConnState value
    return (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[0].state);
}

// The queue is full when the stack reports the error. The protocol gets each event of the queue, then one close, and
// the entry goes free.
void test_an_end_behind_a_full_queue_comes_after_each_event()
{
    const TcpEvt data = {EVT_DATA, 0u, 0u};
    unsigned posted = 0u;
    count_entry_0();
    while (protocore_tcp_listener_post(0u, &data))
    {
        posted++;
        TEST_ASSERT_LESS_OR_EQUAL_UINT(EVT_QUEUE_DEPTH, posted);
    }
    lowlevel_err_cb(&conn_pool[0], PROTOCORE_NET_ERR_ABRT);
    TEST_ASSERT_EQUAL(CONN_ACTIVE, state_of_entry_0());
    tick();
    TEST_ASSERT_EQUAL_UINT(posted, s_data);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, s_closes, "the protocol never heard of the end");
    TEST_ASSERT_EQUAL_UINT(posted, s_data_before_close);
    TEST_ASSERT_EQUAL(CONN_FREE, state_of_entry_0());
    tick();
    TEST_ASSERT_EQUAL_UINT(1u, s_closes);
}

// A listener can stop while its connection stays open, as the listener of an SSH forward does. The connection then ends
// before the stop or after it, and its protocol gets one close.
void test_an_end_after_the_stop_of_the_listener_gets_to_the_protocol()
{
    count_entry_0();
    lowlevel_err_cb(&conn_pool[0], PROTOCORE_NET_ERR_ABRT);
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    tick();
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, s_closes, "the stop lost the end");
    TEST_ASSERT_EQUAL(CONN_FREE, state_of_entry_0());

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    lowlevel_err_cb(&conn_pool[0], PROTOCORE_NET_ERR_ABRT);
    tick();
    TEST_ASSERT_EQUAL_UINT(2u, s_closes);
    TEST_ASSERT_EQUAL(CONN_FREE, state_of_entry_0());
}

// No handler takes the events of the connection. Its entry still goes free at the end.
void test_an_end_with_no_handler_frees_the_entry()
{
    conn_pool[0].proto = PROTO_NONE;
    lowlevel_err_cb(&conn_pool[0], PROTOCORE_NET_ERR_ABRT);
    tick();
    TEST_ASSERT_EQUAL(CONN_FREE, state_of_entry_0());

    setUp();
    conn_pool[0].proto = PROTO_NONE;
    TcpEvt evt = {EVT_DISCONNECT, 0, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    tick();
    TEST_ASSERT_EQUAL(CONN_FREE, state_of_entry_0());
}

void test_dispatch_skips_null_callback_fields()
{
    static const ProtoHandler fake_handler = {EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL};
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

static unsigned s_aborts;
static void count_abort(embed_u8 slot)
{
    (void)slot;
    s_aborts++;
}

// RFC 9293 sec 3.6 MUST-12: the application must learn that the peer aborted. A protocol with no handler for an abort
// gets it as a close. A protocol with none of the two handlers gets nothing.
void test_an_abort_goes_to_its_handler_or_to_the_close()
{
    static const ProtoHandler HANDLERS[] = {
        {.on_close = count_close, .on_abort = count_abort}, {.on_close = count_close}, {EMBED_NULL}};
    static const unsigned ABORTS[] = {1u, 0u, 0u};
    static const unsigned CLOSES[] = {0u, 1u, 0u};
    for (embed_word at = 0u; at < EMBED_SIZEOF(HANDLERS) / EMBED_SIZEOF(HANDLERS[0]); at++)
    {
        setUp();
        s_aborts = 0u;
        s_closes = 0u;
        ProtocolsV.proto = PROTO_TELNET;
        ProtocolsV.h = &HANDLERS[at];
        Protocols.add(protocore_session_span());
        conn_pool[0].proto = PROTO_TELNET;
        TcpEvt evt = {EVT_ERROR, 0, 0};
        TcpListenerV.idx = 0;
        TcpListenerV.q.evt = &evt;
        TcpListener.enqueue(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
        tick();
        TEST_ASSERT_EQUAL_UINT(ABORTS[at], s_aborts);
        TEST_ASSERT_EQUAL_UINT(CLOSES[at], s_closes);
    }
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
    listener_pool[1].queue = EMBED_NULL;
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

    set_now_ms((embed_u32)(CONN_TIMEOUT_MS - 200));
    SessionV.worker_id = 0;
    Session.tick(protocore_session_span());

    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
}

static void stage_data_evt(embed_u8 slot)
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

    // The connection is live, and a second segment comes. The tick sweeps before it drains. An idle connection ends
    // there, and its release takes the arm away. Thus the entry has a new activity time.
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
