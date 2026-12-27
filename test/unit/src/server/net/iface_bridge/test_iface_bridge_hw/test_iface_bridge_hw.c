// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the interface-bridge glue (iface_bridge_hw.h). The suite tests the bind table, and a live bridge
// from a connection of the host peer to the host bus seams. The live cases run TRANSACTION frames on I2C, SPI and
// UART, and pipe a STREAM target in the two directions. They also close a connection on a frame past the cap or on a
// bus fault.
//
// No standard governs a device-server bind table. Thus each expectation comes from two sources. The first is the
// contract of IfaceBridgeHw.publish in iface_bridge_hw.h: "false if the target is null, the rule table is full, or
// the bind table is full". The second is the bounds in protocore_config.h (PROTOCORE_BRIDGE_MAX_RULES,
// PROTOCORE_BRIDGE_STREAM_CHUNK).
//
// Each other assertion is true for any implementation. A publish that fails takes no entry, and reset makes the
// table empty. A connection index gives the rule that its publish named.
//
// The suite includes the module source, and does not link it. Thus the test can call rule_for_slot directly. It is
// file-static, and each accept and poll callback runs its lookup through it. Thus the environment must not also
// build iface_bridge_hw.c.
//
// test_publish_walks_the_pure_table is the most important case. The call publish is the seam between the pure rule
// table (iface_bridge.c) and the bind table of the glue. A bind to the wrong rule sends the bytes of a socket to the
// wrong bus.

#include "memoria_operor/memoria_operor.h"
#include "server/net/iface_bridge/iface_bridge_hw/iface_bridge_hw.c"

#include "network_drivers/transport/tcp/server/server.h" // TcpListener: the front port of the live cases
#include "test/core_setup/hal/host/host_peer.h"          // the peer that plays the client

#include <unity.h>

static embed_u8 *work; // the glue's own span, the borrow every entry runs out of

static BridgeTarget uart_target(embed_u32 baud)
{
    BridgeTarget t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &t, .val = 0, .bytes = EMBED_SIZEOF(t));
    t.bus = BRIDGE_BUS_UART;
    t.mode = BRIDGE_MODE_STREAM;
    t.rate = baud;
    return t;
}

void setUp(void)
{
    work = protocore_iface_bridge_hw_span();
    IfaceBridgeHw.reset(work);
    IfaceBridge.clear(protocore_iface_bridge_span());
}

void tearDown(void)
{
}

// The accessor hands out the persistent span, and it covers the context the offsets carve.
void test_the_borrow_covers_the_context(void)
{
    TEST_ASSERT_NOT_NULL(work);
    TEST_ASSERT_EQUAL_PTR(work, protocore_iface_bridge_hw_span()); // taken once, same bytes after
    TEST_ASSERT_TRUE(EMBED_SIZEOF(BridgeGlueCtx) <= PROTOCORE_IFACE_BRIDGE_HW_BORROW);
    TEST_ASSERT_EQUAL_PTR(work, (embed_u8 *)IFACE_BRIDGE_HW_CTX(work));
}

// publish stores the rule in the pure table and binds the listener to the rule it just stored.
void test_publish_walks_the_pure_table(void)
{
    BridgeTarget t = uart_target(115200);
    IfaceBridgeHwV.publish_args.listener_id = 2;
    IfaceBridgeHwV.publish_args.port = 4001;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridgeHwV.publish_args.target = &t;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_TRUE(IfaceBridgeHwV.ok);

    // the pure table holds it
    IfaceBridge.count(protocore_iface_bridge_span());
    TEST_ASSERT_EQUAL_UINT8(1, IfaceBridgeV.u8);
    IfaceBridgeV.find_args.port = 4001;
    IfaceBridgeV.find_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridge.find(protocore_iface_bridge_span());
    TEST_ASSERT_NOT_NULL(IfaceBridgeV.rule);

    // and the bind points at that same rule
    TEST_ASSERT_TRUE(IFACE_BRIDGE_HW_CTX(work)->binds[0].active);
    TEST_ASSERT_EQUAL_UINT8(2, IFACE_BRIDGE_HW_CTX(work)->binds[0].listener_id);
    TEST_ASSERT_EQUAL_PTR(IfaceBridgeV.rule, IFACE_BRIDGE_HW_CTX(work)->binds[0].rule);
    TEST_ASSERT_EQUAL_UINT32(115200u, IFACE_BRIDGE_HW_CTX(work)->binds[0].rule->target.rate);
}

// Header: "false if the target is null". The publish that fails takes no entry in the two tables.
void test_a_null_target_is_refused_and_takes_no_slot(void)
{
    IfaceBridgeHwV.publish_args.listener_id = 1;
    IfaceBridgeHwV.publish_args.port = 4001;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridgeHwV.publish_args.target = EMBED_NULL;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_FALSE(IfaceBridgeHwV.ok);

    TEST_ASSERT_FALSE(IFACE_BRIDGE_HW_CTX(work)->binds[0].active);
    IfaceBridge.count(protocore_iface_bridge_span());
    TEST_ASSERT_EQUAL_UINT8(0, IfaceBridgeV.u8);
}

// The pure table refuses a duplicate port+proto, and publish reports that refusal and not
// binding a listener to a rule that was never stored.
void test_a_duplicate_port_is_refused(void)
{
    BridgeTarget t = uart_target(9600);
    IfaceBridgeHwV.publish_args.listener_id = 1;
    IfaceBridgeHwV.publish_args.port = 4001;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridgeHwV.publish_args.target = &t;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_TRUE(IfaceBridgeHwV.ok);

    IfaceBridgeHwV.publish_args.listener_id = 2; // same port + proto
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_FALSE(IfaceBridgeHwV.ok);

    TEST_ASSERT_FALSE(IFACE_BRIDGE_HW_CTX(work)->binds[1].active); // no second bind
    IfaceBridge.count(protocore_iface_bridge_span());
    TEST_ASSERT_EQUAL_UINT8(1, IfaceBridgeV.u8);
}

// The same port on the other protocol is a different rule. Thus it binds.
void test_the_protocol_is_part_of_the_key(void)
{
    BridgeTarget t = uart_target(9600);
    IfaceBridgeHwV.publish_args.listener_id = 1;
    IfaceBridgeHwV.publish_args.port = 4001;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridgeHwV.publish_args.target = &t;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_TRUE(IfaceBridgeHwV.ok);

    IfaceBridgeHwV.publish_args.listener_id = 2;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_UDP;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_TRUE(IfaceBridgeHwV.ok);

    IfaceBridge.count(protocore_iface_bridge_span());
    TEST_ASSERT_EQUAL_UINT8(2, IfaceBridgeV.u8);
    TEST_ASSERT_TRUE(IFACE_BRIDGE_HW_CTX(work)->binds[1].active);
}

// Header: PROTOCORE_BRIDGE_MAX_RULES is the bound of the bind table. The publish past it fails, and does not write
// over a live bind.
void test_the_bind_table_fills_at_its_bound(void)
{
    BridgeTarget t = uart_target(9600);
    for (int i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        IfaceBridgeHwV.publish_args.listener_id = (embed_u8)i;
        IfaceBridgeHwV.publish_args.port = (embed_u16)(5000 + i);
        IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
        IfaceBridgeHwV.publish_args.target = &t;
        IfaceBridgeHw.publish(work);
        TEST_ASSERT_TRUE_MESSAGE(IfaceBridgeHwV.ok, "a publish inside the bound was refused");
    }
    IfaceBridgeHwV.publish_args.listener_id = 99;
    IfaceBridgeHwV.publish_args.port = 6000;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_FALSE(IfaceBridgeHwV.ok); // one past the bound

    for (int i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        TEST_ASSERT_TRUE(IFACE_BRIDGE_HW_CTX(work)->binds[i].active); // none disturbed
    }
}

// Header: reset clears "all listener bindings and rules (start from empty)" in the two tables. Thus a new
// provision cannot get a rule whose listener no longer exists.
void test_reset_clears_every_bind_and_every_rule(void)
{
    BridgeTarget t = uart_target(9600);
    IfaceBridgeHwV.publish_args.listener_id = 1;
    IfaceBridgeHwV.publish_args.port = 4001;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridgeHwV.publish_args.target = &t;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_TRUE(IFACE_BRIDGE_HW_CTX(work)->binds[0].active);

    IfaceBridgeHw.reset(work);

    for (int i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        TEST_ASSERT_FALSE(IFACE_BRIDGE_HW_CTX(work)->binds[i].active);
    }
    IfaceBridge.count(protocore_iface_bridge_span()); // "and rules": the pure table goes too
    TEST_ASSERT_EQUAL_UINT8(0, IfaceBridgeV.u8);
}

// The stream chunk is in the borrow. Thus the assert of the context also holds the chunk, and the chunk
// has the size that protocore_config.h states.
void test_the_stream_chunk_is_in_the_borrow(void)
{
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_BRIDGE_STREAM_CHUNK, EMBED_SIZEOF(IFACE_BRIDGE_HW_CTX(work)->stream));
    embed_u8 *chunk = IFACE_BRIDGE_HW_CTX(work)->stream;
    TEST_ASSERT_TRUE(chunk >= work);
    TEST_ASSERT_TRUE(chunk + PROTOCORE_BRIDGE_STREAM_CHUNK <= work + PROTOCORE_IFACE_BRIDGE_HW_BORROW);
}

// ---- a live bridge, from a connection of the host peer to the host bus seams --------------------------------------
//
// The peer opens a connection to the front port of the stack. Session.tick gives the accept, the data and the close
// of the connection to the handler. The bus seams record each transfer, and the preload queue gives the bytes that a
// read returns. A case calls the poll of the handler, as the server loop does.

#define FRONT_PORT 4100u
#define CLIENT_SLOT 0u // the accepted connection takes the lowest free entry of the pool
#define I2C_PART 0x48u
#define SPI_CS_PIN 5u

static embed_u8 g_frame[4u * (PROTOCORE_BRIDGE_TXN_HDR + PROTOCORE_BRIDGE_TXN_MAX)];

static void live_tick(void)
{
    host_peer_pump();
    SessionV.worker_id = 0;
    SessionV.conn_timeout_ms = 60000u;
    Session.tick(protocore_session_span());
    host_peer_pump();
}

// A stack with a bridge listener on FRONT_PORT at listener index 0, a peer with no connection, and quiet buses.
static void live_begin(void)
{
    set_millis(0);
    Clock.millis(Clock.internal);
    host_peer_begin();
    queue_stage_reset();
    ConnPoolV.life.conn_timeout_ms = 60000u;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = FRONT_PORT;
    TcpListenerV.bind.proto = PROTO_BRIDGE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    protocore_bus_host_detach_all();
    protocore_bus_host_reset();
}

static void live_end(void)
{
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
    protocore_bus_host_reset();
}

static void live_publish(embed_u8 listener_id, const BridgeTarget *t)
{
    IfaceBridgeHwV.publish_args.listener_id = listener_id;
    IfaceBridgeHwV.publish_args.port = FRONT_PORT;
    IfaceBridgeHwV.publish_args.proto = BRIDGE_PROTO_TCP;
    IfaceBridgeHwV.publish_args.target = t;
    IfaceBridgeHw.publish(work);
    TEST_ASSERT_TRUE(IfaceBridgeHwV.ok);
}

// Publishes @p t for listener 0, opens the connection of the peer, and lets the accept run.
static int live_open(const BridgeTarget *t)
{
    live_publish(0u, t);
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    protocore_bus_host_reset(); // the begin of the bus at publish is not a transfer of a frame
    tcp_capture_reset();
    return client;
}

static BridgeTarget txn_target(BridgeBus bus, embed_u16 addr_cs, embed_u32 rate)
{
    BridgeTarget t;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &t, .val = 0, .bytes = EMBED_SIZEOF(t));
    t.bus = bus;
    t.mode = BRIDGE_MODE_TRANSACTION;
    t.addr_cs = addr_cs;
    t.rate = rate;
    return t;
}

// Puts one frame at @p at in g_frame: the big-endian write length, the read length, then the write bytes. Gives the
// offset after the frame.
static embed_word frame_put(embed_word at, embed_u16 wlen, embed_u16 rlen, const embed_u8 *wdata)
{
    g_frame[at] = (embed_u8)(wlen >> 8);
    g_frame[at + 1u] = (embed_u8)wlen;
    g_frame[at + 2u] = (embed_u8)(rlen >> 8);
    g_frame[at + 3u] = (embed_u8)rlen;
    if (wlen)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_frame[at + 4u], .src = wdata, .bytes = wlen);
    }
    return at + 4u + wlen;
}

static void reply_is(const embed_u8 *want, embed_word len)
{
    TEST_ASSERT_EQUAL_size_t(len, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, protocore_net_host_tx, len);
}

static void transfer_is(embed_u32 i, embed_u8 kind, embed_u16 target, embed_u32 wlen, embed_u32 rlen)
{
    const protocore_bus_host_rec *rec = protocore_bus_host_txn_at(i);
    TEST_ASSERT_NOT_NULL(rec);
    TEST_ASSERT_EQUAL_UINT8(kind, rec->kind);
    TEST_ASSERT_EQUAL_UINT16(target, rec->target);
    TEST_ASSERT_EQUAL_UINT32(wlen, rec->wlen);
    TEST_ASSERT_EQUAL_UINT32(rlen, rec->rlen);
}

// An I2C frame with a write and a read is one transfer with a repeated start. The read bytes go back to the peer.
void test_an_i2c_frame_writes_then_reads_the_part(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_I2C, I2C_PART, 0u);
    const int client = live_open(&t);

    const embed_u8 reg = 0x01u;
    const embed_u8 answer[2] = {0xABu, 0xCDu};
    protocore_bus_host_preload(answer, 2u);
    const embed_word n = frame_put(0u, 1u, 2u, &reg);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(client, g_frame, n));
    live_tick();

    TEST_ASSERT_EQUAL_UINT32(1u, protocore_bus_host_count());
    transfer_is(0u, PROTOCORE_BUS_HOST_I2C, I2C_PART, 1u, 2u);
    embed_u32 wlen = 0u;
    TEST_ASSERT_EQUAL_UINT8(reg, protocore_bus_host_txn_bytes(0u, &wlen)[0]);
    reply_is(answer, 2u);

    // A poll of a TRANSACTION connection moves nothing. Requests drive this mode.
    bridge_on_poll(CLIENT_SLOT);
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_bus_host_count());
    live_end();
}

// Each half of an I2C frame is optional. A write alone and a read alone are one transfer each, and a frame with
// neither does not touch the bus. One segment carries the three frames, and the handler runs each of them.
void test_each_half_of_an_i2c_frame_is_optional(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_I2C, I2C_PART, 0u);
    const int client = live_open(&t);

    const embed_u8 cmd[2] = {0x10u, 0x20u};
    const embed_u8 answer = 0x5Au;
    protocore_bus_host_preload(&answer, 1u);
    embed_word n = frame_put(0u, 2u, 0u, cmd);
    n = frame_put(n, 0u, 1u, EMBED_NULL);
    n = frame_put(n, 0u, 0u, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(client, g_frame, n));
    live_tick();

    TEST_ASSERT_EQUAL_UINT32(2u, protocore_bus_host_count());
    transfer_is(0u, PROTOCORE_BUS_HOST_I2C, I2C_PART, 2u, 0u);
    transfer_is(1u, PROTOCORE_BUS_HOST_I2C, I2C_PART, 0u, 1u);
    reply_is(&answer, 1u);
    live_end();
}

// An SPI frame is a write transfer, then a read transfer, at the clock and the bit order of the target.
void test_an_spi_frame_is_a_write_then_a_read(void)
{
    live_begin();
    BridgeTarget t = txn_target(BRIDGE_BUS_SPI, SPI_CS_PIN, 1000000u);
    t.bit_order = 1u;
    t.spi_mode = 3u;
    const int client = live_open(&t);

    const embed_u8 opcode = 0x9Fu;
    const embed_u8 answer[3] = {0xEFu, 0x40u, 0x18u};
    protocore_bus_host_preload(answer, 3u);
    const embed_word n = frame_put(0u, 1u, 3u, &opcode);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(client, g_frame, n));
    live_tick();

    TEST_ASSERT_EQUAL_UINT32(2u, protocore_bus_host_count());
    transfer_is(0u, PROTOCORE_BUS_HOST_SPI, PROTOCORE_SPI_HOST, 1u, 0u);
    transfer_is(1u, PROTOCORE_BUS_HOST_SPI, PROTOCORE_SPI_HOST, 0u, 3u);
    reply_is(answer, 3u);
    live_end();
}

// A UART frame writes its bytes, then reads the reply. A short reply goes back with zeros to the read length.
void test_a_short_uart_reply_is_filled_with_zeros(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_UART, 0u, 0u);
    const int client = live_open(&t);

    const embed_u8 cmd[2] = {0x10u, 0x11u};
    const embed_u8 answer = 0x42u;
    protocore_bus_host_preload(&answer, 1u);
    const embed_word n = frame_put(0u, 2u, 3u, cmd);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(client, g_frame, n));
    live_tick();

    TEST_ASSERT_EQUAL_UINT32(2u, protocore_bus_host_count());
    transfer_is(0u, PROTOCORE_BUS_HOST_UART, 0u, 2u, 0u);
    transfer_is(1u, PROTOCORE_BUS_HOST_UART, 0u, 0u, 3u);
    const embed_u8 want[3] = {0x42u, 0x00u, 0x00u};
    reply_is(want, 3u);
    live_end();
}

// A frame waits until each of its bytes is in the receive ring. Then the handler runs it.
void test_a_partial_frame_waits_for_its_bytes(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_I2C, I2C_PART, 0u);
    const int client = live_open(&t);

    const embed_u8 cmd[2] = {0x33u, 0x44u};
    const embed_word n = frame_put(0u, 2u, 0u, cmd);
    TEST_ASSERT_EQUAL_size_t(2u, host_peer_send(client, g_frame, 2u)); // part of the header
    live_tick();
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_bus_host_count());
    TEST_ASSERT_EQUAL_size_t(3u, host_peer_send(client, &g_frame[2], 3u)); // the header and one write byte
    live_tick();
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_bus_host_count());
    TEST_ASSERT_EQUAL_size_t(n - 5u, host_peer_send(client, &g_frame[5], n - 5u));
    live_tick();
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_bus_host_count());
    transfer_is(0u, PROTOCORE_BUS_HOST_I2C, I2C_PART, 2u, 0u);
    live_end();
}

// A frame with a length past PROTOCORE_BRIDGE_TXN_MAX is a protocol error. The handler closes the connection and does
// not touch the bus.
void test_a_frame_past_the_cap_closes_the_connection(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_I2C, I2C_PART, 0u);
    const int client = live_open(&t);

    const embed_word n = frame_put(0u, 0u, (embed_u16)(PROTOCORE_BRIDGE_TXN_MAX + 1u), EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(client, g_frame, n));
    live_tick();
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_bus_host_count());
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    live_end();
}

// A bus fault closes the connection. The UART write here gets no acknowledgment.
void test_a_bus_fault_closes_the_connection(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_UART, 0u, 0u);
    const int client = live_open(&t);

    const embed_u8 cmd = 0x01u;
    protocore_bus_host_fail_next(1u);
    const embed_word n = frame_put(0u, 1u, 1u, &cmd);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(client, g_frame, n));
    live_tick();
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    live_end();
}

// A STREAM target pipes the bytes of the connection to the UART. A poll pipes the bytes of the UART to the
// connection. A poll with nothing in the UART ring sends nothing.
void test_a_stream_target_pipes_both_ways(void)
{
    live_begin();
    const BridgeTarget t = uart_target(9600u);
    const int client = live_open(&t);

    TEST_ASSERT_EQUAL_size_t(3u, host_peer_send(client, "ABC", 3u));
    live_tick();
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_bus_host_count());
    transfer_is(0u, PROTOCORE_BUS_HOST_UART, 0u, 3u, 0u);
    embed_u32 wlen = 0u;
    TEST_ASSERT_EQUAL_UINT8_ARRAY("ABC", protocore_bus_host_txn_bytes(0u, &wlen), 3u);

    bridge_on_poll(CLIENT_SLOT);
    host_peer_pump();
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());

    protocore_bus_host_preload((const embed_u8 *)"xyz", 3u);
    bridge_on_poll(CLIENT_SLOT);
    host_peer_pump();
    reply_is((const embed_u8 *)"xyz", 3u);

    // A read that fails moves nothing, and the bytes stay in the UART ring.
    tcp_capture_reset();
    protocore_bus_host_preload((const embed_u8 *)"q", 1u);
    protocore_bus_host_fail_next(1u);
    bridge_on_poll(CLIENT_SLOT);
    host_peer_pump();
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    live_end();
}

// A listener with no published rule closes each connection that it accepts. Data and a poll on that connection do
// nothing to a bus.
void test_a_listener_with_no_rule_closes_the_connection(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_I2C, I2C_PART, 0u);
    live_publish(3u, &t); // another listener index
    protocore_bus_host_reset();
    const int client = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, client);
    live_tick();
    TEST_ASSERT_TRUE(host_peer_fin_seen(client));
    bridge_on_data(CLIENT_SLOT);
    bridge_on_poll(CLIENT_SLOT);
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_bus_host_count());
    live_end();
}

// The close of the peer ends the connection. The handler holds no state for it. Thus a new connection gets the rule.
void test_a_closed_connection_leaves_the_rule_in_place(void)
{
    live_begin();
    const BridgeTarget t = txn_target(BRIDGE_BUS_I2C, I2C_PART, 0u);
    const int first = live_open(&t);
    host_peer_close(first);
    live_tick();
    TEST_ASSERT_NOT_NULL(IFACE_BRIDGE_HW_CTX(work)->binds[0].rule);

    const int second = host_peer_connect(FRONT_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, second);
    live_tick();
    const embed_u8 answer = 0x77u;
    protocore_bus_host_preload(&answer, 1u);
    tcp_capture_reset();
    const embed_word n = frame_put(0u, 0u, 1u, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(second, g_frame, n));
    live_tick();
    reply_is(&answer, 1u);
    live_end();
}
