// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

// Each helper sets the operands of one call of the namespace, makes the call, and gives its result.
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
// the claim of an entry for a stream
// ---------------------------------------------------------------------------

// A free pool gives the lowest entry. After a claim of that entry, it gives the next one.
void test_free_slots_are_handed_out_lowest_first(void)
{
    TEST_ASSERT_EQUAL_UINT8(0u, net_slot_free());
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 3, SSH_STREAM_ACCEPTED));
    if (MAX_SSH_CONNS > 1)
    {
        TEST_ASSERT_EQUAL_UINT8(1u, net_slot_free());
    }
}

// A full pool reports that it has no free entry. It never gives an entry that a connection uses.
void test_a_full_pool_reports_no_free_slot(void)
{
    for (uint8_t i = 0; i < MAX_SSH_CONNS; i++)
    {
        TEST_ASSERT_EQUAL_INT(0, net_claim(i, (int)(i + 1), SSH_STREAM_ACCEPTED));
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, net_slot_free());
}

// A release puts the entry back.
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

// A second claim of a bound entry fails, and the entry keeps its first stream.
void test_a_bound_slot_cannot_be_claimed_again(void)
{
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 3, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_EQUAL_INT(-1, net_claim(0, 4, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_TRUE(net_owns(0, 3)); // still the first stream
}

// 0xFF is the free marker. Thus no claim takes a handle that would collide with it.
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

// An entry outside the pool binds nothing.
void test_slot_past_the_pool_is_refused(void)
{
    TEST_ASSERT_EQUAL_INT(-1, net_claim(MAX_SSH_CONNS, 3, SSH_STREAM_ACCEPTED));
    net_release(MAX_SSH_CONNS); // inert
}

// ---------------------------------------------------------------------------
// the stream of an entry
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

// Each entry has its own binding. Two connections on two streams do not answer for each other.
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

// The same handle number means different streams in the two pools. Thus the release of one binding does not change the
// binding of another entry.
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

// A claim can take an entry again after its release.
void test_a_released_slot_can_be_rebound(void)
{
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 5, SSH_STREAM_ACCEPTED));
    net_release(0);
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 9, SSH_STREAM_ACCEPTED));
    TEST_ASSERT_TRUE(net_owns(0, 9));
    TEST_ASSERT_FALSE(net_owns(0, 5));
}

// ---------------------------------------------------------------------------
// an entry with no stream
// ---------------------------------------------------------------------------

// RFC 4253 sec 6.4: the MAC covers the sequence number. A packet that this end counts and does not send breaks each
// later MAC of the connection. Thus each outbound path asks for a stream first.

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

// ---------------------------------------------------------------------------
// the storage of an entry
// ---------------------------------------------------------------------------

// Each entry frames its packets into a span of its own. Thus two entries never share one.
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

// protocore_ssh_span() gives NULL when a connection has no storage. No connection then has storage, and the claim
// refuses each of them.
void test_no_connection_has_storage_without_the_span(void)
{
    TEST_ASSERT_NULL(Ssh.conn_slot(NULL, 0));
    TEST_ASSERT_NULL(Ssh.conn_slot(NULL, MAX_SSH_CONNS));
}

// ---------------------------------------------------------------------------
// the socket of a channel
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_TCP_CLIENT
// Each call of the channel family on the pair of @p ssh_slot and @p channel, which has no socket.
static void channel_has_no_socket(uint8_t ssh_slot, uint32_t channel)
{
    static const uint8_t OCTETS[] = {1u, 2u, 3u};
    uint8_t into[4];
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.stream.channel = channel;
    SshNetworkV.msg.payload = OCTETS;
    SshNetworkV.msg.len = sizeof(OCTETS);
    SshNetwork.chan_write(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, SshNetworkV.i32, "a write with no socket succeeded");
    SshNetworkV.n = 9u;
    SshNetwork.chan_room(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_size_t(0u, SshNetworkV.n);
    TEST_ASSERT_FALSE(SshNetworkV.ok);
    SshNetworkV.read_args.out = into;
    SshNetworkV.read_args.cap = sizeof(into);
    SshNetworkV.n = 9u;
    SshNetwork.chan_read(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_size_t(0u, SshNetworkV.n);
    SshNetworkV.n = 9u;
    SshNetwork.chan_avail(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_size_t(0u, SshNetworkV.n);
    SshNetwork.chan_drained(protocore_ssh_network_span());
    TEST_ASSERT_TRUE_MESSAGE(SshNetworkV.ok, "a channel with no socket still has octets");
    SshNetwork.chan_close(protocore_ssh_network_span());
}
#endif

// A channel number comes from the peer. A number or an entry past the tables names no socket, and each call then
// changes nothing.
void test_a_channel_with_no_socket_reads_and_writes_nothing(void)
{
#if PROTOCORE_ENABLE_TCP_CLIENT
    channel_has_no_socket(0u, 0u);
    channel_has_no_socket(0u, PROTOCORE_SSH_MAX_CHANNELS);
    channel_has_no_socket(MAX_SSH_CONNS, 0u);
    SshNetworkV.ssh_slot = MAX_SSH_CONNS;
    SshNetwork.chan_close_all(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no TCP client");
#endif
}

// The table keeps a socket for a channel of the pool only, and the search gives the pair back.
void test_a_channel_takes_only_a_valid_socket(void)
{
#if PROTOCORE_ENABLE_TCP_CLIENT
    static const struct
    {
        uint8_t ssh_slot;
        uint32_t channel;
        int cid;
    } REFUSED[] = {{MAX_SSH_CONNS, 0u, 0}, {0u, PROTOCORE_SSH_MAX_CHANNELS, 0}, {0u, 0u, -1}};
    for (size_t k = 0u; k < sizeof(REFUSED) / sizeof(REFUSED[0]); k++)
    {
        SshNetworkV.ssh_slot = REFUSED[k].ssh_slot;
        SshNetworkV.stream.channel = REFUSED[k].channel;
        SshNetworkV.dial.cid = REFUSED[k].cid;
        SshNetwork.chan_adopt(protocore_ssh_network_span());
        TEST_ASSERT_EQUAL_INT(-1, SshNetworkV.i32);
    }
    // PROTOCORE_CLIENT_CONNS is past each socket of the client. Thus the last close of the case closes no socket.
    const uint8_t last = MAX_SSH_CONNS - 1u;
    SshNetworkV.ssh_slot = last;
    SshNetworkV.stream.channel = PROTOCORE_SSH_MAX_CHANNELS - 1u;
    SshNetworkV.dial.cid = PROTOCORE_CLIENT_CONNS;
    SshNetwork.chan_adopt(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);
    SshNetworkV.ssh_slot = 0xFFu;
    SshNetworkV.stream.channel = 0xFFu;
    SshNetwork.chan_by_cid(protocore_ssh_network_span());
    TEST_ASSERT_TRUE(SshNetworkV.ok);
    TEST_ASSERT_EQUAL_UINT8(last, SshNetworkV.ssh_slot);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_MAX_CHANNELS - 1u, SshNetworkV.stream.channel);
    SshNetwork.chan_close(protocore_ssh_network_span());
    SshNetwork.chan_by_cid(protocore_ssh_network_span());
    TEST_ASSERT_FALSE_MESSAGE(SshNetworkV.ok, "a closed channel still has its socket");
    SshNetworkV.dial.cid = -1;
    SshNetwork.chan_by_cid(protocore_ssh_network_span());
    TEST_ASSERT_FALSE(SshNetworkV.ok);
#else
    TEST_IGNORE_MESSAGE("the build has no TCP client");
#endif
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

// Open a connection of the host peer, and claim SSH entry 0 for it. The call gives the connection of the peer.
static int stream_open(void)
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
    const int conn = host_peer_connect(2222u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    ConnPoolV.slot = 0;
    ConnPool.active(protocore_conn_pool_span());
    TEST_ASSERT_TRUE(ConnPoolV.ok);
    ssh_pkt_init(0);
    TEST_ASSERT_EQUAL_INT(0, net_claim(0, 0, SSH_STREAM_ACCEPTED));
    tcp_capture_reset();
    return conn;
}

// The control block of the socket under SSH entry 0.
static protocore_pcb *stream_pcb(void)
{
    ConnPoolV.slot = 0;
    ConnPool.pcb_of(protocore_conn_pool_span());
    return ConnPoolV.pcb;
}

static embed_bool wire_is_busy(uint8_t ssh_slot)
{
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetwork.wire_busy(protocore_ssh_network_span());
    return SshNetworkV.ok;
}

// The socket has no room for the packet @p first. The packet waits in the wire, and each later message fails until it
// goes out. The peer then takes the two packets in their order, and each one time.
static void a_full_socket_keeps_the_packet(int conn)
{
    static const uint8_t FIRST[] = {SSH_MSG_IGNORE, 'f', 'i', 'r', 's', 't'};
    static const uint8_t AFTER[] = {SSH_MSG_IGNORE, 'a', 'f', 't', 'e', 'r'};
    size_t cap = 0u;
    TEST_ASSERT_EQUAL_INT(0, net_write_msg(0, FIRST, sizeof(FIRST)));
    TEST_ASSERT_TRUE_MESSAGE(ssh_pkt[0].tx_ready, "the packet is lost");
    const uint32_t seq = ssh_pkt[0].seq_no_send;
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg(0, AFTER, sizeof(AFTER)));
    TEST_ASSERT_NULL(net_payload_region(0, &cap));
    TEST_ASSERT_TRUE(wire_is_busy(0));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(seq, ssh_pkt[0].seq_no_send, "a refused message took a sequence number");

    host_peer_hold(conn, EMBED_FALSE);
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT(0, net_write_msg(0, AFTER, sizeof(AFTER)));
    TEST_ASSERT_FALSE(wire_is_busy(0));
    host_peer_pump();
    size_t len = 0u;
    const uint8_t *const sent = protocore_net_host_sent(&len);
    const long first = find_octets(sent, len, "first");
    const long after = find_octets(sent, len, "after");
    TEST_ASSERT_TRUE_MESSAGE(first >= 0, "the packet that waited never went out");
    TEST_ASSERT_TRUE_MESSAGE(after > first, "the later packet went out first");
    TEST_ASSERT_EQUAL_INT(-1, find_octets(sent + first + 5, len - (size_t)first - 5u, "first"));
}

// RFC 4253 sec 6.4: the sequence number counts a packet that this end framed. With a short send window, the packet
// waits, and it is never lost.
void test_a_packet_waits_for_the_send_window(void)
{
    const int conn = stream_open();
    TEST_ASSERT_TRUE(host_peer_room(stream_pcb(), 4u));
    a_full_socket_keeps_the_packet(conn);
}

// The window can have room while the stack has no segment left. The stack then refuses the write, and the packet waits.
void test_a_packet_waits_for_a_segment_of_the_stack(void)
{
    const int conn = stream_open();
    TEST_ASSERT_TRUE(host_peer_segments(stream_pcb(), 0u));
    a_full_socket_keeps_the_packet(conn);
}

// The drain sends the part of a packet that the window takes, and the rest on a later pass.
void test_the_drain_sends_a_packet_in_parts(void)
{
    static const uint8_t PARTS[] = {SSH_MSG_IGNORE, 'p', 'a', 'r', 't', 's'};
    const int conn = stream_open();
    TEST_ASSERT_TRUE(host_peer_room(stream_pcb(), 4u));
    TEST_ASSERT_EQUAL_INT(0, net_write_msg(0, PARTS, sizeof(PARTS)));
    SshNetworkV.conn_slot = 0;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.tx_drain(protocore_ssh_network_span());
    TEST_ASSERT_TRUE(ssh_pkt[0].tx_ready);
    TEST_ASSERT_EQUAL_size_t(4u, ssh_pkt[0].tx_off);
    host_peer_hold(conn, EMBED_FALSE);
    host_peer_pump();
    SshNetworkV.conn_slot = 0;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.tx_drain(protocore_ssh_network_span());
    TEST_ASSERT_FALSE(ssh_pkt[0].tx_ready);
    host_peer_pump();
    size_t len = 0u;
    const uint8_t *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_TRUE(find_octets(sent, len, "parts") >= 0);
}

// A message that is larger than the wire does not go out, and it takes no sequence number.
void test_a_message_past_the_wire_is_not_sent(void)
{
    static uint8_t large[SSH_WIRE_CAP];
    large[0] = SSH_MSG_IGNORE;
    (void)stream_open();
    const uint32_t seq = ssh_pkt[0].seq_no_send;
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg(0, large, sizeof(large)));
    TEST_ASSERT_EQUAL_INT(-1, net_write_msg_at(0, SSH_WIRE_CAP));
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    TEST_ASSERT_FALSE_MESSAGE(wire_is_busy(MAX_SSH_CONNS), "an entry with no stream is busy");
}

// RFC 4253 sec 6.4: the peer reads the packets in the order of their sequence numbers. A packet that emit framed into
// the wire waits there for the drain. A direct write frames into the same wire. Thus the queued packet goes out
// first, whole, and the direct write follows it.
void test_a_direct_write_sends_the_packet_that_waits_in_the_wire_first(void)
{
    (void)stream_open();
    static const uint8_t queued[] = {SSH_MSG_IGNORE, 'w', 'a', 'i', 't', 's'};
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.msg.payload = queued;
    SshNetworkV.msg.len = sizeof(queued);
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
