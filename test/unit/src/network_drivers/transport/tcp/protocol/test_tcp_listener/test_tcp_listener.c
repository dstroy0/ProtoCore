// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/transport/tcp/server/server.h - bound ports, their event
// queues, and the accept-time gates.
//
// The RFC anchors, from docs/learn/rfc/text/:
//
// - RFC 9293 sec 3.10.5: ABORT in ESTABLISHED sends a reset segment, and flushes the queues. A
//   connection that this layer refuses already completed its handshake in the stack below. Thus
//   the refusal is an abort, and not a quiet drop.
// - RFC 4632 sec 3.1: CIDR compares an address against a prefix of the stated length. The bits
//   past that length are not part of the comparison.
// - RFC 2474 sec 3: the DS field carries a 6-bit DSCP in the high bits. The low two bits have no
//   use now. Thus the octet is DSCP << 2.
//
// The accept callback is non-static for exactly this reason: on the host there is no real accept
// event to drive it. Thus a test calls it with a fabricated control block.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/diffserv/diffserv.h" // the DSCP code points the marking tests name
#include "network_drivers/transport/tcp/common/common.h" // conn_pool, listener_pool, protocore_ap_ip
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include "server/clock/clock.h" // Clock.millis: what a dispatch pass stamps
#include "shared/ip/ip.h"

#include <unity.h>

static protocore_pcb g_newpcb;

// Move the virtual clock, and take the stamp that a dispatch pass takes. Clock.ms holds the last reading.
// service_once() refreshes it one time on each pass, before code here reads the time. A case that drives the accept
// callback directly does the work of that pass.
static void advance_to(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

void setUp(void)
{
    advance_to(0);
    queue_stage_reset();
    mock_abort_call_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_newpcb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_newpcb)));
    protocore_ap_ip = 0;
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListener.stop_all(protocore_tcp_listener_span());
    TcpListener.accept_throttle_reset(protocore_tcp_listener_span());
    TcpListener.per_ip_throttle_reset(protocore_tcp_listener_span());
    TcpListener.ip_allowlist_reset(protocore_tcp_listener_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
}

void tearDown(void)
{
    TcpListener.stop_all(protocore_tcp_listener_span());
}

// The accept callback takes its listener index through the user data of the control block, as listener_add() stamps it
// onto the listen pcb.
static protocore_net_err accept_on(embed_u8 idx, protocore_pcb *pcb)
{
    return listener_accept_cb((void *)(embed_address)idx, pcb, PROTOCORE_NET_OK);
}

static int drain_events(embed_u8 idx, TcpEvt *out, int cap)
{
    int n = 0;
    while (n < cap && protocore_platform_queue_recv(listener_pool[idx].queue, &out[n], 0) == PROTOCORE_PLATFORM_OK)
    {
        n++;
    }
    return n;
}

static protocore_ip v4(embed_u8 a, embed_u8 b, embed_u8 c, embed_u8 d)
{
    protocore_ip ip;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&ip), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ip)));
    ip.family = PROTOCORE_IP_V4;
    ip.bytes[0] = a;
    ip.bytes[1] = b;
    ip.bytes[2] = c;
    ip.bytes[3] = d;
    return ip;
}

// ---------------------------------------------------------------------------
// Accept: the claim and the stamp of a connection
// ---------------------------------------------------------------------------

// An accept claims the lowest free connection, and leaves it ready to receive. Its cursors are at zero, and it has no
// armed request deadline. Its stack callbacks connect to the control block.
void test_accept_claims_a_slot_and_wires_the_connection(void)
{
    advance_to(4321);
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));

    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL_PTR(&g_newpcb, conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_UINT8(0, conn_pool[0].listener_id);
    TEST_ASSERT_EQUAL(PROTO_HTTP, conn_pool[0].proto);
    TEST_ASSERT_EQUAL_UINT32(4321, conn_pool[0].last_activity_ms);
    // The accept does not arm the request deadline, and the transport does not own it. It is in http_req_start_ms[],
    // armed on EVT_DATA where the session drains events (test_session).
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n);

    // The control block now points back at the connection, and carries the callbacks of this layer.
    TEST_ASSERT_EQUAL_PTR(&conn_pool[0], g_newpcb.arg);
    TEST_ASSERT_NOT_NULL(g_newpcb.on_recv);
    TEST_ASSERT_NOT_NULL(g_newpcb.on_sent);
    TEST_ASSERT_NOT_NULL(g_newpcb.on_err);
}

// An accept resets the ring cursors of the connection. Thus an entry that served a previous connection does not keep
// the unread bytes of that connection.
void test_accept_resets_the_ring_of_a_reused_slot(void)
{
    rx_reset(&conn_pool[0]);
    rx_put(&conn_pool[0], 0x41u);
    rx_put(&conn_pool[0], 0x42u);
    conn_pool[0].rx_unacked = 100;

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n);
    TEST_ASSERT_EQUAL_UINT(0, conn_pool[0].rx_unacked);
}

// Each accept posts EVT_CONNECT, with the connection that it claimed. Thus the session layer learns that a connection
// exists.
void test_accept_posts_a_connect_event(void)
{
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));

    TcpEvt evts[4];
    TEST_ASSERT_EQUAL_INT(1, drain_events(0, evts, 4));
    TEST_ASSERT_EQUAL(EVT_CONNECT, evts[0].type);
    TEST_ASSERT_EQUAL_UINT8(0, evts[0].slot_id);
    TEST_ASSERT_EQUAL_UINT(0, evts[0].data_len);
}

// Two accepts take two different connections.
void test_successive_accepts_take_distinct_slots(void)
{
    protocore_pcb second;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&second), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(second)));
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &second));

    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[1].state));
    TEST_ASSERT_EQUAL_PTR(&g_newpcb, conn_pool[0].pcb);
    TEST_ASSERT_EQUAL_PTR(&second, conn_pool[1].pcb);
}

// RFC 9293 sec 3.10.5: the handshake already completed below this layer. Thus the layer aborts a connection that it
// refuses for a full pool. It sends a reset, and does not leave the connection open.
void test_accept_resets_the_connection_when_the_pool_is_full(void)
{
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        ConnPoolV.slot = i;
        ConnPoolV.st = CONN_ACTIVE;
        ConnPool.set_state(protocore_conn_pool_span());
    }
    int aborts_before = mock_abort_call_count();

    // A connection from the peer reaches the accept callback of the listener on port 80, which refuses it.
    (void)host_peer_connect(80u);
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count());
}

// The layer rejects a failed accept from the stack, or an absent control block, before it touches a pool entry.
void test_accept_rejects_a_failed_handshake_or_a_null_control_block(void)
{
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_VAL, listener_accept_cb((void *)0, EMBED_NULL, PROTOCORE_NET_OK));
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_VAL, listener_accept_cb((void *)0, &g_newpcb, PROTOCORE_NET_ERR_ABRT));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

void test_accept_rejects_a_listener_index_past_the_pool(void)
{
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_VAL, accept_on(MAX_LISTENERS, &g_newpcb));
    TEST_ASSERT_EQUAL(PROTOCORE_NET_ERR_VAL, accept_on((embed_u8)(MAX_LISTENERS + 3), &g_newpcb));
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// The layer tags the connection with the interface of its arrival. It compares the local address against the configured
// access-point address. Per-route interface filters read that tag.
void test_accept_tags_the_ingress_interface(void)
{
    protocore_net_ip4_set(&g_newpcb.local_ip, 192, 168, 4, 1);
    protocore_ap_ip = protocore_net_ip4_u32(&g_newpcb.local_ip);

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    ConnPoolV.slot = 0;
    ConnPool.iface(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(PROTOCORE_IF_WIFI_AP, ConnPoolV.if_kind);
}

void test_accept_tags_a_station_connection_when_no_access_point_matches(void)
{
    protocore_net_ip4_set(&g_newpcb.local_ip, 10, 0, 0, 7);
    protocore_ap_ip = 0;

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    ConnPoolV.slot = 0;
    ConnPool.iface(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL(PROTOCORE_IF_WIFI_STA, ConnPoolV.if_kind);
}

// The layer stamps the protocol of the listener onto every connection that it accepts. Thus the traffic of one port
// cannot go to the handler of another port.
void test_each_listener_stamps_its_own_protocol(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 23;
    TcpListenerV.bind.proto = PROTO_TELNET;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    protocore_pcb second;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&second), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(second)));

    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(1, &second));

    TEST_ASSERT_EQUAL(PROTO_HTTP, conn_pool[0].proto);
    TEST_ASSERT_EQUAL_UINT8(0, conn_pool[0].listener_id);
    TEST_ASSERT_EQUAL(PROTO_TELNET, conn_pool[1].proto);
    TEST_ASSERT_EQUAL_UINT8(1, conn_pool[1].listener_id);
}

// An accept whose event does not fit the queue still leaves a usable connection. The layer drops the event, and not the
// connection. The idle sweep is the backstop.
void test_accept_survives_a_full_event_queue(void)
{
    mock_queue_send_fail_once();
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    TEST_ASSERT_EQUAL(CONN_ACTIVE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                         .word = &conn_pool[0].state));
    TEST_ASSERT_EQUAL_PTR(&g_newpcb, conn_pool[0].pcb);
}

// ---------------------------------------------------------------------------
// RFC 2474 - DiffServ marking on accepted connections
// ---------------------------------------------------------------------------

// sec 3: the DS field is a 6-bit DSCP in the high bits, over two bits with no use now. Thus the octet of a connection
// is the code point, shifted left by two.
void test_a_listener_dscp_marks_the_connections_it_accepts(void)
{
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.dscp = PROTOCORE_DSCP_EF;
    TcpListener.set_dscp(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(PROTOCORE_DSCP_EF << 2), g_newpcb.tos);
    TEST_ASSERT_EQUAL_UINT8(0, g_newpcb.tos & 0x03); // the two unused bits stay clear
}

// The layer masks a code point wider than six bits to the field. Thus it cannot spill into the low bits.
void test_a_listener_dscp_is_masked_to_six_bits(void)
{
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.dscp = 0x7E;
    TcpListener.set_dscp(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok); // 0b1111110 -> 0b111110
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)((0x7E & 0x3F) << 2), g_newpcb.tos);
}

// The per-listener mark applies only to its own port.
void test_setting_a_dscp_on_an_unbound_port_reports_failure(void)
{
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.dscp = PROTOCORE_DSCP_EF;
    TcpListener.set_dscp(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// Best effort leaves the field alone and not writing a zero code point over it.
void test_an_unmarked_listener_leaves_the_ds_field_clear(void)
{
    TEST_ASSERT_EQUAL(PROTOCORE_NET_OK, accept_on(0, &g_newpcb));
    TEST_ASSERT_EQUAL_UINT8(0, g_newpcb.tos);
}

// The layer does not mark a live connection again, and no call does that. RFC 9293 sec 3.9.2 SHLD-23 says that an
// application should not change the Diffserv field during a connection. Thus a bound port is the finest granularity.
// TcpListener.set_dscp is that granularity. test_diffserv covers it from end to end: the override, the sentinel, and
// the stamp of the accept callback.

// ---------------------------------------------------------------------------
// Accept-rate gates
// ---------------------------------------------------------------------------

// The global throttle is a fixed window. Accepts spend the budget, and it refills when the window rolls.
void test_the_global_throttle_spends_and_refills_its_window(void)
{
    for (int i = 0; i < PROTOCORE_ACCEPT_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);

    TcpListenerV.gate.now_ms = PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

// The elapsed test is an unsigned subtraction. Thus the window still rolls across the counter wrap.
void test_the_global_throttle_survives_the_counter_wrap(void)
{
    embed_u32 late = 0xFFFFFF00u;
    for (int i = 0; i < PROTOCORE_ACCEPT_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.now_ms = late;
        TcpListener.accept_allowed(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.now_ms = late;
    TcpListener.accept_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.now_ms = late + PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

// The layer resets an accept past the budget. It does not drop it with no signal, and it claims no connection.
void test_an_accept_over_the_global_budget_is_reset(void)
{
    for (int i = 0; i < PROTOCORE_ACCEPT_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    int aborts_before = mock_abort_call_count();

    // A connection from the peer reaches the accept callback of the listener on port 80, which refuses it.
    (void)host_peer_connect(80u);
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// Each source address gets its own budget. Thus one noisy client cannot spend another's.
void test_each_address_has_its_own_budget(void)
{
    protocore_ip a = v4(10, 0, 0, 1);
    protocore_ip b = v4(10, 0, 0, 2);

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
    TEST_ASSERT_FALSE(TcpListenerV.ok); // the budget of a is empty
    TcpListenerV.gate.addr = &b;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok); // b is not
}

// The key of the bucket is the whole address. Thus a v6 peer cannot match a v4 one.
void test_an_address_family_does_not_share_a_bucket(void)
{
    protocore_ip v4a = v4(0, 0, 0, 1);
    protocore_ip v6a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v6a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v6a)));
    v6a.family = PROTOCORE_IP_V6;
    v6a.bytes[15] = 1; // ::1, the same last octet as the v4 address

    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX; i++)
    {
        TcpListenerV.gate.addr = &v4a;
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    TcpListenerV.gate.addr = &v4a;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &v6a;
    TcpListenerV.gate.now_ms = 0;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok); // its own bucket
}

// The global throttle handles an address that has no attribution. It does not share one bucket with every other
// untrackable peer.
void test_an_unspecified_address_defers_to_the_global_throttle(void)
{
    protocore_ip none;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&none), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(none)));
    none.family = PROTOCORE_IP_NONE;
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_MAX + 4; i++)
    {
        TcpListenerV.gate.addr = &none;
        TcpListenerV.gate.now_ms = 0;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
}

// The bucket table has a bound. Thus a flood of distinct addresses evicts entries, and the table does not grow.
void test_the_bucket_table_is_bounded_and_evicts(void)
{
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_SLOTS + 4; i++)
    {
        protocore_ip ip = v4(10, 0, 1, (embed_u8)i);
        TcpListenerV.gate.addr = &ip;
        TcpListenerV.gate.now_ms = (embed_u32)i;
        TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
}

void test_a_per_address_window_refills(void)
{
    protocore_ip a = v4(10, 0, 0, 1);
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
    TcpListenerV.gate.addr = &a;
    TcpListenerV.gate.now_ms = PROTOCORE_PER_IP_THROTTLE_WINDOW_MS;
    TcpListener.accept_allowed_ip(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

// ---------------------------------------------------------------------------
// RFC 4632 - the source-address allowlist
// ---------------------------------------------------------------------------

// No rules means no filter. Thus the feature, on before the first rule, cannot lock the device out.
void test_an_empty_allowlist_admits_everything(void)
{
    protocore_ip any = v4(203, 0, 113, 9);
    TcpListenerV.gate.addr = &any;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

// sec 3.1: only the leading prefix_len bits take part in the comparison; the host bits do not.
void test_a_prefix_matches_on_its_network_bits_alone(void)
{
    protocore_ip net = v4(192, 168, 1, 0);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 24;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);

    protocore_ip inside = v4(192, 168, 1, 200); // differs only in host bits
    protocore_ip outside = v4(192, 168, 2, 1);  // differs inside the prefix
    TcpListenerV.gate.addr = &inside;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &outside;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// Host bits set in the rule itself are not part of the comparison either.
void test_host_bits_in_a_rule_are_ignored(void)
{
    protocore_ip sloppy = v4(192, 168, 1, 77); // a /24 written with a host address
    TcpListenerV.gate.addr = &sloppy;
    TcpListenerV.gate.prefix_len = 24;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);

    protocore_ip other = v4(192, 168, 1, 5);
    TcpListenerV.gate.addr = &other;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

// A zero-length prefix covers the whole address space.
void test_a_zero_length_prefix_matches_every_address(void)
{
    protocore_ip net = v4(0, 0, 0, 0);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 0;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip anything = v4(198, 51, 100, 4);
    TcpListenerV.gate.addr = &anything;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
}

// A full-length prefix is a single host.
void test_a_full_length_prefix_matches_one_host(void)
{
    protocore_ip host = v4(10, 1, 2, 3);
    TcpListenerV.gate.addr = &host;
    TcpListenerV.gate.prefix_len = 32;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &host;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip neighbour = v4(10, 1, 2, 4);
    TcpListenerV.gate.addr = &neighbour;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// A rule of one family never admits an address of the other.
void test_a_rule_never_matches_across_families(void)
{
    protocore_ip net = v4(0, 0, 0, 0);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 0;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok); // "everything", in v4

    protocore_ip v6a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v6a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v6a)));
    v6a.family = PROTOCORE_IP_V6;
    v6a.bytes[15] = 1;
    TcpListenerV.gate.addr = &v6a;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// One of several rules that admit the address is enough.
void test_any_matching_rule_admits_the_address(void)
{
    protocore_ip a = v4(10, 0, 0, 0);
    protocore_ip b = v4(192, 168, 0, 0);
    TcpListenerV.gate.addr = &a;
    TcpListenerV.gate.prefix_len = 8;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &b;
    TcpListenerV.gate.prefix_len = 16;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);

    protocore_ip in_a = v4(10, 9, 9, 9);
    protocore_ip in_b = v4(192, 168, 5, 5);
    protocore_ip in_neither = v4(172, 16, 0, 1);
    TcpListenerV.gate.addr = &in_a;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &in_b;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &in_neither;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// The textual form parses address and prefix, and a bare address is a host route.
void test_a_cidr_string_parses_its_address_and_prefix(void)
{
    TcpListenerV.gate.cidr = "10.0.0.0/8";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip inside = v4(10, 255, 255, 1);
    protocore_ip outside = v4(11, 0, 0, 1);
    TcpListenerV.gate.addr = &inside;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &outside;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_a_bare_address_is_a_host_route(void)
{
    TcpListenerV.gate.cidr = "172.16.3.4";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    protocore_ip exact = v4(172, 16, 3, 4);
    protocore_ip near = v4(172, 16, 3, 5);
    TcpListenerV.gate.addr = &exact;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    TcpListenerV.gate.addr = &near;
    TcpListener.ip_allowed(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// A prefix longer than the family allows is not a valid rule.
void test_a_prefix_wider_than_the_family_is_rejected(void)
{
    protocore_ip net = v4(10, 0, 0, 0);
    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = 33;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.cidr = "10.0.0.0/33";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.cidr = "10.0.0.0/999";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_malformed_rules_are_rejected(void)
{
    TcpListenerV.gate.addr = EMBED_NULL;
    TcpListenerV.gate.prefix_len = 8;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.cidr = EMBED_NULL;
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.gate.cidr = "10.0.0.0/";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok); // no prefix digits
    TcpListenerV.gate.cidr = "10.0.0.0/8x";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok); // not a number
    TcpListenerV.gate.cidr = "not-an-address/8";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);

    protocore_ip none;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&none), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(none)));
    none.family = PROTOCORE_IP_NONE;
    TcpListenerV.gate.addr = &none;
    TcpListenerV.gate.prefix_len = 0;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok); // no family to size a prefix against
}

// The rule table has a bound. When it is full, the layer refuses more rules, and does not overwrite old ones.
void test_the_rule_table_is_bounded(void)
{
    for (int i = 0; i < PROTOCORE_IP_ALLOWLIST_SLOTS; i++)
    {
        protocore_ip net = v4(10, (embed_u8)i, 0, 0);
        TcpListenerV.gate.addr = &net;
        TcpListenerV.gate.prefix_len = 16;
        TcpListener.ip_allow_add(protocore_tcp_listener_span());
        TEST_ASSERT_TRUE(TcpListenerV.ok);
    }
    protocore_ip extra = v4(10, 200, 0, 0);
    TcpListenerV.gate.addr = &extra;
    TcpListenerV.gate.prefix_len = 16;
    TcpListener.ip_allow_add(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

// The layer refuses an address outside every rule at accept time, with a reset.
void test_an_address_outside_the_allowlist_is_reset_at_accept(void)
{
    TcpListenerV.gate.cidr = "10.0.0.0/8";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);
    // The address of the peer, 192.0.2.2, is outside the rule.
    int aborts_before = mock_abort_call_count();

    // A connection from the peer reaches the accept callback of the listener on port 80, which refuses it.
    (void)host_peer_connect(80u);
    TEST_ASSERT_EQUAL_INT(aborts_before + 1, mock_abort_call_count());
    TEST_ASSERT_EQUAL(CONN_FREE, (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                                       .word = &conn_pool[0].state));
}

// ---------------------------------------------------------------------------
// Listener lifecycle
// ---------------------------------------------------------------------------

void test_add_binds_a_port_and_creates_its_queue(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_TRUE(listener_pool[1].active);
    TEST_ASSERT_NOT_NULL(listener_pool[1].queue);
    TEST_ASSERT_NOT_NULL(listener_pool[1].listen_pcb);
    TEST_ASSERT_EQUAL_UINT16(8080, listener_pool[1].port);
}

void test_add_rejects_an_index_past_the_pool(void)
{
    TcpListenerV.idx = MAX_LISTENERS;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TcpListenerV.idx = MAX_LISTENERS;
    TcpListenerV.bind.port = 80;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
}

void test_stop_deactivates_the_listener_and_releases_its_queue(void)
{
    TEST_ASSERT_TRUE(listener_pool[0].active);
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(listener_pool[0].active);
    TEST_ASSERT_NULL(listener_pool[0].queue);
    TEST_ASSERT_NULL(listener_pool[0].listen_pcb);
}

void test_stop_tolerates_an_index_past_the_pool_and_an_inactive_row(void)
{
    TcpListenerV.idx = MAX_LISTENERS;
    TcpListener.stop(protocore_tcp_listener_span());
    TcpListenerV.idx = MAX_LISTENERS;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span()); // never added
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span()); // already stopped
}

void test_stop_all_clears_every_listener(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TcpListenerV.idx = 2;
    TcpListenerV.bind.port = 8081;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TcpListener.stop_all(protocore_tcp_listener_span());
    for (embed_u8 i = 0; i < MAX_LISTENERS; i++)
    {
        TEST_ASSERT_FALSE(listener_pool[i].active);
        TEST_ASSERT_NULL(listener_pool[i].queue);
    }
}

// A new add on an index in use removes the old listener first. Thus one row never binds a port two times.
void test_add_replaces_an_active_listener(void)
{
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 9090;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_TRUE(listener_pool[0].active);
    TEST_ASSERT_EQUAL_UINT16(9090, listener_pool[0].port);
}

// A queue that the kernel cannot create unwinds the add, and does not leave a half-built listener.
void test_add_unwinds_when_the_queue_cannot_be_created(void)
{
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span());
    mock_queue_create_fail_once();
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TEST_ASSERT_FALSE(listener_pool[1].active);
}

// A listener of the stack on @p port, outside the transport, so that the port is in use. EMBED_NULL where the stack has
// no block for it.
static protocore_pcb *hold_port(embed_u16 port)
{
    protocore_pcb *const pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    if (pcb == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    const protocore_net_err bound = protocore_net_bind(pcb, PROTOCORE_NET_ADDR_ANY, port);
    if (bound != PROTOCORE_NET_OK)
    {
        protocore_net_close(pcb);
        return EMBED_NULL;
    }
    protocore_pcb *const listener = protocore_net_listen(pcb, 1u);
    if (listener == EMBED_NULL)
    {
        // A refused listen leaves the block with its TCB, and the close gives the TCB back.
        protocore_net_close(pcb);
    }
    return listener;
}

// A port already in use unwinds the add and releases the queue it built. The bind refuses a port that a listener of
// the stack holds.
void test_add_unwinds_and_releases_its_queue_when_the_bind_fails(void)
{
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span());
    protocore_pcb *const holder = hold_port(8080);
    TEST_ASSERT_NOT_NULL(holder);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TEST_ASSERT_FALSE(listener_pool[1].active);
    TEST_ASSERT_NULL(listener_pool[1].queue);
    protocore_net_close(holder);
}

// The test takes each TCB of the stack. Thus the new call of the add finds none.
void test_add_unwinds_when_the_control_block_pool_is_spent(void)
{
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span());
    protocore_pcb *taken[IDEMIP_TCP_PCBS] = {EMBED_NULL};
    embed_word count = 0u;
    protocore_pcb *pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    while (pcb != EMBED_NULL && count < IDEMIP_TCP_PCBS)
    {
        taken[count] = pcb;
        count++;
        pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    }
    TEST_ASSERT_NULL(pcb);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TEST_ASSERT_FALSE(listener_pool[1].active);
    TEST_ASSERT_NULL(listener_pool[1].queue);
    for (embed_word i = 0u; i < count; i++)
    {
        protocore_net_close(taken[i]);
    }
}

// Other blocks hold each listen entry of the stack. Thus the listen of the add finds none.
void test_add_unwinds_when_the_listen_call_fails(void)
{
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span());
    protocore_pcb *held[IDEMIP_TCP_LISTEN_PCBS] = {EMBED_NULL};
    embed_word count = 0u;
    protocore_pcb *holder = hold_port(9000u);
    while (holder != EMBED_NULL && count < IDEMIP_TCP_LISTEN_PCBS)
    {
        held[count] = holder;
        count++;
        // Explicit cast narrows the port, which IDEMIP_TCP_LISTEN_PCBS holds far below 56536 past 9000
        holder = hold_port((embed_u16)(9000u + count));
    }
    TEST_ASSERT_NULL(holder);
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(-1, TcpListenerV.i32);
    TEST_ASSERT_FALSE(listener_pool[1].active);
    for (embed_word i = 0u; i < count; i++)
    {
        protocore_net_close(held[i]);
    }
}

// A dynamically added listener is a plaintext bridge and lives on the same row machinery.
void test_a_dynamic_listener_binds_and_stops(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListener.add_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_INT32(1, TcpListenerV.i32);
    TEST_ASSERT_TRUE(listener_pool[1].active);
    TEST_ASSERT_FALSE(listener_pool[1].tls); // forwarded ports are never TLS
    TcpListenerV.idx = 1;
    TcpListener.stop_dynamic(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(listener_pool[1].active);
    TEST_ASSERT_NULL(listener_pool[1].queue);
}

// ---------------------------------------------------------------------------
// Event queue
// ---------------------------------------------------------------------------

void test_enqueue_delivers_an_event_to_the_listener_queue(void)
{
    TcpEvt evt = {EVT_DATA, 0, 42};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);

    TcpEvt got[2];
    TEST_ASSERT_EQUAL_INT(1, drain_events(0, got, 2));
    TEST_ASSERT_EQUAL(EVT_DATA, got[0].type);
    TEST_ASSERT_EQUAL_UINT(42, got[0].data_len);
}

void test_enqueue_rejects_a_null_event_and_a_slot_past_the_pool(void)
{
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = EMBED_NULL;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpEvt bad = {EVT_DATA, (embed_u8)CONN_POOL_SLOTS, 0};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &bad;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_enqueue_rejects_an_unknown_or_inactive_listener(void)
{
    TcpEvt evt = {EVT_DATA, 0, 0};
    TcpListenerV.idx = MAX_LISTENERS;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
}

void test_enqueue_reports_a_full_queue(void)
{
    TcpEvt evt = {EVT_DATA, 0, 0};
    mock_queue_send_fail_once();
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_FALSE(TcpListenerV.ok);
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok); // the latch was one-shot
}

// Each listener drains its own queue. Thus an event for one port does not appear on another.
void test_each_listener_owns_its_own_queue(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 8080;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TcpEvt evt = {EVT_DATA, 0, 7};
    TcpListenerV.idx = 0;
    TcpListenerV.q.evt = &evt;
    TcpListener.enqueue(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(TcpListenerV.ok);

    TcpEvt got[2];
    TEST_ASSERT_EQUAL_INT(0, drain_events(1, got, 2)); // nothing on the other port
    TEST_ASSERT_EQUAL_INT(1, drain_events(0, got, 2));
}

// A generator makes the runner. auto/generate_test_runner.rb of Unity scans this file for void test_*(void), and writes
// main() with every case registered. It stamps each case with the line of its definition. See test/gen_test_runners.py.
