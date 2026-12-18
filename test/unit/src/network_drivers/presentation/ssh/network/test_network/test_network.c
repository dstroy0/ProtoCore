// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// network/network.c (RFC 4253 sec 4): the binding between an SSH entry and the byte stream under it.
//
// "SSH works over any 8-bit clean, binary-transparent transport." Nothing here is one of the three
// components of RFC 4251 sec 1 - this is the stream they run on. The two roles get their streams
// from different places. Thus a handle alone does not say which pool it indexes, and every outbound
// path has to ask before it writes.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "test/core_setup/hal/host/host_peer.h"
#include <stdint.h>

#include <unity.h>

// The SSH slot-to-stream binding, reached through its namespace: set the members a call takes,
// invoke it, read the outcome off the same handle.
static uint8_t net_slot_free(void)
{
    SshNetwork.slot_free(protocore_ssh_network_span());
    return SshNetworkV.u8;
}

static int net_claim(uint8_t ssh_slot, int handle, SshStreamKind kind)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.handle = handle;
    SshNetworkV.stream.kind = kind;
    SshNetwork.claim(protocore_ssh_network_span());
    return SshNetworkV.i32;
}

static void net_release(uint8_t ssh_slot)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetwork.release(protocore_ssh_network_span());
}

static embed_bool net_owns(uint8_t ssh_slot, uint8_t conn_slot)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.conn_slot = conn_slot;
    SshNetwork.owns(protocore_ssh_network_span());
    return SshNetworkV.ok;
}

static int net_write_msg(uint8_t ssh_slot, const uint8_t *msg, size_t len)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.msg.payload = msg;
    SshNetworkV.msg.len = len;
    SshNetwork.write_msg(protocore_ssh_network_span());
    return SshNetworkV.i32;
}

static int net_write_msg_at(uint8_t ssh_slot, size_t plen)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.msg.plen = plen;
    SshNetwork.write_msg_at(protocore_ssh_network_span());
    return SshNetworkV.i32;
}

static uint8_t *net_payload_region(uint8_t ssh_slot, size_t *cap)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetwork.payload_region(protocore_ssh_network_span());
    if (cap)
    {
        *cap = SshNetworkV.read_args.cap;
    }
    return SshNetworkV.region;
}

void setUp(void)
{
    for (uint8_t i = 0; i < MAX_SSH_CONNS; i++)
    {
        net_release(i);
    }
}
void tearDown(void)
{
    for (uint8_t i = 0; i < MAX_SSH_CONNS; i++)
    {
        net_release(i);
    }
}

// ---------------------------------------------------------------------------
// claiming a slot for a stream
// ---------------------------------------------------------------------------

// A free pool hands out the lowest slot, and keeps handing out the next one as they are taken.
void test_free_slots_are_handed_out_lowest_first(void)
{
    TEST_ASSERT_EQUAL_UINT8(0u, net_slot_free());
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 3, SSH_STREAM_ACCEPTED));
    if (MAX_SSH_CONNS > 1)
    {
        TEST_ASSERT_EQUAL_UINT8(1u, net_slot_free());
    }
}

// A full pool has no slot to give, and says so and not returning one in use.
void test_a_full_pool_reports_no_free_slot(void)
{
    for (uint8_t i = 0; i < MAX_SSH_CONNS; i++)
    {
        TEST_ASSERT_EQUAL_INT(0, net_claim(i, (int)(i + 1), SSH_STREAM_ACCEPTED));
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, net_slot_free());
}

// Releasing puts the slot back.
void test_release_returns_the_slot_to_the_pool(void)
{
    for (uint8_t i = 0; i < MAX_SSH_CONNS; i++)
    {
        TEST_ASSERT_EQUAL_INT(0, net_claim(i, (int)(i + 1), SSH_STREAM_ACCEPTED));
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, net_slot_free());
    net_release(0);
    TEST_ASSERT_EQUAL_UINT8(0u, net_slot_free());
}

// A slot already bound is not re-bound underneath the connection using it.
void test_a_bound_slot_cannot_be_claimed_again(void)
{
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 3, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_EQUAL_INT(-1, net_claim(0, 4, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_TRUE(net_owns(0, 3)); // still the first stream
}

// 0xFF is the free marker. Thus a handle that would collide with it cannot be bound.
void test_the_free_marker_is_not_a_usable_handle(void)
{
    TEST_ASSERT_EQUAL_INT(-1, net_claim(0, 0xFF, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_EQUAL_INT(-1, net_claim(0, 0x100, SSH_STREAM_ACCEPTED));
}

// A negative handle is not a stream.
void test_a_negative_handle_is_refused(void)
{
    TEST_ASSERT_EQUAL_INT(-1, net_claim(0, -1, SSH_STREAM_ACCEPTED));
}

// A slot outside the pool binds nothing.
void test_slot_past_the_pool_is_refused(void)
{
    TEST_ASSERT_EQUAL_INT(-1, net_claim(MAX_SSH_CONNS, 3, SSH_STREAM_ACCEPTED));
    net_release(MAX_SSH_CONNS); // inert
}

// ---------------------------------------------------------------------------
// which stream a slot is bound to
// ---------------------------------------------------------------------------

void test_owns_answers_only_for_the_bound_stream(void)
{
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 7, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_TRUE(net_owns(0, 7));
    TEST_ASSERT_FALSE(net_owns(0, 8));
}

void test_owns_is_false_for_an_unbound_slot(void)
{
    TEST_ASSERT_FALSE(net_owns(0, 7));
}

void test_owns_is_false_past_the_pool(void)
{
    TEST_ASSERT_FALSE(net_owns(MAX_SSH_CONNS, 7));
}

// Bindings are per slot: two connections on two streams do not answer for each other.
void test_bindings_are_per_slot(void)
{
    if (MAX_SSH_CONNS < 2)
    {
        TEST_IGNORE_MESSAGE("needs a second slot");
        return;
    }
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 5, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_EQUAL_INT(0, net_claim(1, 6, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_TRUE(net_owns(0, 5));
    TEST_ASSERT_TRUE(net_owns(1, 6));
    TEST_ASSERT_FALSE(net_owns(0, 6));
    TEST_ASSERT_FALSE(net_owns(1, 5));
}

// The same handle number means different streams in the two pools. Thus releasing one binding does
// not disturb another slot's.
void test_release_disturbs_only_its_own_slot(void)
{
    if (MAX_SSH_CONNS < 2)
    {
        TEST_IGNORE_MESSAGE("needs a second slot");
        return;
    }
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 5, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_EQUAL_INT(0, net_claim(1, 6, SSH_STREAM_ACCEPTED));
    net_release(0);
    TEST_ASSERT_FALSE(net_owns(0, 5));
    TEST_ASSERT_TRUE(net_owns(1, 6));
}

// A released slot can be bound again, which is what makes the pool a pool.
void test_a_released_slot_can_be_rebound(void)
{
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 5, SSH_STREAM_ACCEPTED));
    net_release(0);
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 9, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_TRUE(net_owns(0, 9));
    TEST_ASSERT_FALSE(net_owns(0, 5));
}

// ---------------------------------------------------------------------------
// nothing is written to a stream that is not there
// ---------------------------------------------------------------------------
// Every outbound path asks first: a slot with no stream bound has nowhere to put bytes, and a
// packet counted but never sent would desynchronize the peer's MAC for the rest of the connection
// (sec 6.4).

void test_no_payload_region_without_a_stream(void)
{
    size_t cap = 0xFFFFu;
    TEST_ASSERT_NULL(net_payload_region(0, &cap));
}

void test_no_write_without_a_stream(void)
{
    const uint8_t msg[] = {1, 2, 3, 4, 5};
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg(0, msg, sizeof(msg)));
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg_at(0, sizeof(msg)));
}

void test_no_write_past_the_pool(void)
{
    const uint8_t msg[] = {1, 2, 3, 4, 5};
    size_t cap = 0;
    TEST_ASSERT_NULL(net_payload_region(MAX_SSH_CONNS, &cap));
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg(MAX_SSH_CONNS, msg, sizeof(msg)));
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg_at(MAX_SSH_CONNS, sizeof(msg)));
}

// A null capacity pointer is refused and not written through.
void test_payload_region_requires_somewhere_to_report_the_capacity(void)
{
    TEST_ASSERT_NULL(net_payload_region(0, NULL));
}

// ---------------------------------------------------------------------------
// the slot's own storage
// ---------------------------------------------------------------------------

// The wire a slot frames into is its own span. Thus two slots never share one.
void test_each_slot_has_its_own_storage(void)
{
    if (MAX_SSH_CONNS < 2)
    {
        TEST_IGNORE_MESSAGE("needs a second slot");
        return;
    }
    uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), 0);
    uint8_t *a = ssh_ptr;
    ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), 1);
    uint8_t *b = ssh_ptr;
    TEST_ASSERT_NOT_NULL(a);
    TEST_ASSERT_NOT_NULL(b);
    TEST_ASSERT_TRUE(a != b);
}

void test_storage_past_the_pool_is_null(void)
{
    uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), MAX_SSH_CONNS);
    TEST_ASSERT_NULL(ssh_ptr);
}

// ---------------------------------------------------------------------------
// the order of the packets on the wire
// ---------------------------------------------------------------------------

// The offset of @p needle in the first @p len octets of @p hay, or -1.
static long find_octets(const uint8_t *hay, size_t len, const char *needle)
{
    const size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = needle, .cap = 64u);
    for (size_t at = 0u; at + n <= len; at++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = hay + at, .other = needle, .bytes = n) == 0)
        {
            return (long)at;
        }
    }
    return -1;
}

// RFC 4253 sec 6.4: the peer reads the packets in the order of their sequence numbers. A packet that emit framed into
// the wire waits there for the drain. A direct write frames into the same wire. Thus the waiting packet goes out
// first, whole, and the direct write follows it.
void test_a_direct_write_sends_the_packet_that_waits_in_the_wire_first(void)
{
    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect(2222u));
    ConnPoolV.slot = 0;
    ConnPool.active(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    ssh_pkt_init(0);
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 0, SSH_STREAM_ACCEPTED));

    tcp_capture_reset();
    static const uint8_t waiting[] = {SSH_MSG_IGNORE, 'w', 'a', 'i', 't', 's'};
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.msg.payload = waiting;
    SshNetworkV.msg.len = sizeof(waiting);
    SshNetwork.emit(protocore_ssh_network_span());
    static const uint8_t direct[] = {SSH_MSG_IGNORE, 'd', 'i', 'r', 'e', 'c', 't'};
    TEST_ASSERT_EQUAL_INT(0, net_write_msg(0, direct, sizeof(direct)));
    SshNetworkV.conn_slot = 0;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.tx_drain(protocore_ssh_network_span());
    host_peer_pump();

    size_t len = 0u;
    const uint8_t *const sent = protocore_net_host_sent(&len);
    const long first = find_octets(sent, len, "waits");
    const long second = find_octets(sent, len, "direct");
    TEST_ASSERT_TRUE_MESSAGE(first >= 0, "the packet that waited in the wire never went out");
    TEST_ASSERT_TRUE_MESSAGE(second > first, "the direct write went out before the packet that waited");
    TEST_ASSERT_EQUAL_INT(-1, find_octets(sent + second + 6, len - (size_t)second - 6u, "direct"));
}
