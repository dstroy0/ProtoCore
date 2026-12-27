// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IPv4 send path of the idemIP adapter (src/ports/idemip/idemip_net.c): the source address, the next
// hop, and ARP. The peer of test/core_setup/hal/host plays the other hosts on the link and the gateway.
//
// RFC 1122 sec 3.2.1.3 keeps the address 0.0.0.0 out of the source of a datagram after initialization. Sec 3.3.1 sends
// a datagram for another network to the gateway. Sec 2.3.2.1 limits the ARP REQUESTs for one address.

#include "ports/idemip/idemip_net.h" // protocore_net_set_addr4
#include "protocore_net_host.h"
#include "src/idemip.h" // the ICMP names and the rate limit of idemIP

#include <unity.h>

/** @brief The local port of the datagrams of this suite. */
#define IP4_TEST_PORT 5402u

/** @brief An address of the network of the stack that holds no ARP row in the stack. */
#define IP4_UNRESOLVED (HOST_PEER_STACK_IP + 10u)

static protocore_udp_pcb *s_pcb;

void setUp(void)
{
    host_peer_begin();
    s_pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(s_pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(s_pcb, PROTOCORE_NET_ADDR_ANY, IP4_TEST_PORT));
    protocore_net_host_udp_reset();
}

void tearDown(void)
{
    protocore_net_udp_remove(s_pcb);
    s_pcb = EMBED_NULL;
}

// One datagram of four octets to @p dst, port 9. The result of the send.
static protocore_net_err send_to(embed_u32 dst)
{
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = "ping", .bytes = 4u);
    protocore_net_ip to;
    // Explicit casts take one octet each out of the word
    protocore_net_ip4_set(&to, (embed_u8)(dst >> 24), (embed_u8)(dst >> 16), (embed_u8)(dst >> 8), (embed_u8)dst);
    const protocore_net_err sent = protocore_net_udp_sendto(s_pcb, b, &to, 9u);
    protocore_net_pbuf_free(b);
    return sent;
}

// The datagram of this suite that the peer took, or EMBED_NULL where none came.
static const protocore_net_host_dgram *taken(void)
{
    host_peer_pump();
    for (embed_word i = 0u; i < protocore_net_host_dgram_n; i++)
    {
        if (protocore_net_host_dgrams[i].src_port == IP4_TEST_PORT)
        {
            return &protocore_net_host_dgrams[i];
        }
    }
    return EMBED_NULL;
}

// RFC 1122 sec 3.2.1.3 (a): the address 0.0.0.0 is a source only while the host learns its own address. Thus the
// stack refuses a send of an application while the interface has no address. The limited
// broadcast address needs no route. Thus only the refusal keeps the datagram off the link.
void test_a_datagram_with_no_address_is_refused(void)
{
    TEST_ASSERT_TRUE(protocore_net_set_addr4(0u, 0u, 0u));
    TEST_ASSERT_NOT_EQUAL_INT(PROTOCORE_NET_OK, send_to(0xFFFFFFFFu));
    TEST_ASSERT_NULL(taken());
}

// RFC 1122 sec 3.3.1.1: a mask of 32 bits puts no other host on the network of the interface. Thus a datagram to the
// peer goes to the gateway, and not to the Ethernet broadcast address.
void test_a_host_mask_sends_through_the_gateway(void)
{
    TEST_ASSERT_TRUE(protocore_net_set_addr4(HOST_PEER_STACK_IP, 0xFFFFFFFFu, HOST_PEER_GATEWAY));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_to(HOST_PEER_IP));
    const protocore_net_host_dgram *const d = taken();
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_FALSE(d->link_broadcast);
}

// RFC 1122 sec 3.3.1.1: a directed broadcast for another network is an address of that network. Thus it goes to the
// gateway, and not to the Ethernet broadcast address of this link.
void test_an_off_net_directed_broadcast_goes_through_the_gateway(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_to(0xC63364FFu));
    const protocore_net_host_dgram *const d = taken();
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_FALSE(d->link_broadcast);
}

// RFC 1122 sec 3.3.6: the directed broadcast of the network of the interface goes to the Ethernet broadcast address.
void test_the_directed_broadcast_of_the_network_goes_to_each_host(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_to((HOST_PEER_STACK_IP & HOST_PEER_MASK) | ~HOST_PEER_MASK));
    const protocore_net_host_dgram *const d = taken();
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_TRUE(d->link_broadcast);
}

// What the socket of this suite received last: its octets, its count, and the port of its source.
static embed_u8 s_heard[8];
static embed_u16 s_heard_len;
static embed_u16 s_heard_port;

static void hear(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *b, const protocore_net_ip *from, embed_u16 port)
{
    (void)arg;
    (void)pcb;
    (void)from;
    s_heard_len = protocore_net_pbuf_copy(b, s_heard, (embed_u16)EMBED_SIZEOF(s_heard), 0u);
    s_heard_port = port;
    protocore_net_pbuf_free(b);
}

// One datagram of four octets to @p dst, at the port of this suite. The result of the send.
static protocore_net_err send_to_self(embed_u32 dst)
{
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = "loop", .bytes = 4u);
    protocore_net_ip to;
    // Explicit casts take one octet each out of the word
    protocore_net_ip4_set(&to, (embed_u8)(dst >> 24), (embed_u8)(dst >> 16), (embed_u8)(dst >> 8), (embed_u8)dst);
    const protocore_net_err sent = protocore_net_udp_sendto(s_pcb, b, &to, IP4_TEST_PORT);
    protocore_net_pbuf_free(b);
    return sent;
}

// RFC 1122 sec 3.2.1.3 (g): a datagram to 127/8 MUST NOT leave the host. The stack gives it to its loopback
// interface. Thus the socket of the host receives it on the next pass, and the peer on the link takes nothing.
void test_a_datagram_to_the_loopback_address_stays_in_the_host(void)
{
    s_heard_len = 0u;
    s_heard_port = 0u;
    protocore_net_udp_recv(s_pcb, hear, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_to_self(0x7F000001u));
    TEST_ASSERT_NULL_MESSAGE(taken(), "a datagram to 127.0.0.1 went onto the link");
    TEST_ASSERT_EQUAL_UINT16(4u, s_heard_len);
    TEST_ASSERT_EQUAL_MEMORY("loop", s_heard, 4u);
    TEST_ASSERT_EQUAL_UINT16(IP4_TEST_PORT, s_heard_port);
}

// RFC 1122 sec 3.2.1.3 (g) gives the host each address of { 127, <any> }. Thus a datagram to 127.0.0.2 also stays in
// the host, and the socket that the wildcard address binds receives it.
void test_each_address_of_the_loopback_network_stays_in_the_host(void)
{
    s_heard_len = 0u;
    protocore_net_udp_recv(s_pcb, hear, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_to_self(0x7F000002u));
    TEST_ASSERT_NULL_MESSAGE(taken(), "a datagram to 127.0.0.2 went onto the link");
    TEST_ASSERT_EQUAL_UINT16(4u, s_heard_len);
    TEST_ASSERT_EQUAL_MEMORY("loop", s_heard, 4u);
}

// RFC 1122 sec 2.3.2.1: the host MUST NOT flood ARP REQUESTs for one address, at most one each second. Five sends to
// an unresolved address before the REPLY comes thus draw one REQUEST. The last datagram goes out after the REPLY.
void test_an_unresolved_hop_draws_one_request(void)
{
    for (unsigned i = 0u; i < 5u; i++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_to(IP4_UNRESOLVED));
    }
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_arp_requests());
    host_peer_advance(100u);
    TEST_ASSERT_NOT_NULL(taken());
}

// RFC 6274 sec 3.13.2.3: a host drops a datagram that has a source route by default. The route of this case ends at the
// stack, and thus only the drop keeps the datagram from the socket. Sec 3.1 of RFC 791 gives the other options no such
// effect. A datagram with them arrives.
void test_rfc6274_a_datagram_with_a_source_route_is_dropped(void)
{
    static const embed_u8 NO_OPERATION[4] = {1u, 1u, 1u, 0u};
    static const embed_u8 ROUTES[2][8] = {{0x83u, 7u, 8u, 192u, 0u, 2u, 1u, 0u}, {0x89u, 7u, 8u, 192u, 0u, 2u, 1u, 0u}};
    protocore_net_udp_recv(s_pcb, hear, EMBED_NULL);
    s_heard_len = 0u;
    host_peer_ip4_options_send(IP4_TEST_PORT, NO_OPERATION, EMBED_SIZEOF(NO_OPERATION));
    TEST_ASSERT_EQUAL_UINT16(4u, s_heard_len);
    for (embed_word i = 0u; i < 2u; i++)
    {
        s_heard_len = 0u;
        host_peer_ip4_options_send(IP4_TEST_PORT, ROUTES[i], EMBED_SIZEOF(ROUTES[i]));
        TEST_ASSERT_EQUAL_UINT16(0u, s_heard_len);
    }
}

/** @brief A port that no socket of this suite binds. */
#define IP4_CLOSED_PORT 5403u

// RFC 1812 sec 4.3.2.5: an Echo Reply has the precedence and the TOS of its request. RFC 3168 sec 5: the two low bits
// are the ECN field, and the reply does not use ECN.
void test_rfc1812_an_echo_reply_has_the_tos_of_the_request(void)
{
    host_peer_ping(0xB9u, 40u);
    const HostPeerIcmp4 reply = host_peer_icmp4();
    TEST_ASSERT_EQUAL_UINT(1u, reply.count);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_IP, reply.dst);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, reply.type);
    TEST_ASSERT_EQUAL_UINT(40u, reply.len);
    TEST_ASSERT_EQUAL_HEX8(0xB8u, reply.tos);
}

// RFC 1122 sec 4.1.3.1: a datagram to a port with no binding draws Port Unreachable. RFC 1812 sec 4.3.2.3 and 4.3.2.5:
// the message quotes the whole of a short datagram, and it has the precedence INTERNETWORK CONTROL.
void test_a_datagram_to_a_closed_port_draws_port_unreachable(void)
{
    static const embed_u8 TEXT[32] = {0u};
    host_peer_udp_send(9u, IP4_CLOSED_PORT, TEXT, EMBED_SIZEOF(TEXT));
    const HostPeerIcmp4 error = host_peer_icmp4();
    TEST_ASSERT_EQUAL_UINT(1u, error.count);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_IP, error.dst);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, error.type);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DU_PORT, error.code);
    TEST_ASSERT_EQUAL_UINT(8u + 20u + 8u + EMBED_SIZEOF(TEXT), error.len);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, error.tos);
}

// RFC 1812 sec 4.3.2.8: the stack limits the rate of its errors. Thus a flood of datagrams to closed ports does not
// draw a flood of errors.
void test_the_rate_of_port_unreachable_has_a_limit(void)
{
    for (unsigned i = 0u; i < 3u * IDEMIP_ICMP4_ERR_BUCKET; i++)
    {
        host_peer_udp_send(9u, IP4_CLOSED_PORT, "x", 1u);
    }
    const unsigned sent = host_peer_icmp4().count;
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(IDEMIP_ICMP4_ERR_BUCKET, sent);
    TEST_ASSERT_LESS_THAN_UINT(2u * IDEMIP_ICMP4_ERR_BUCKET, sent);
    host_peer_advance(1000u);
    host_peer_udp_send(9u, IP4_CLOSED_PORT, "x", 1u);
    TEST_ASSERT_EQUAL_UINT(sent + 1u, host_peer_icmp4().count);
}

// A receive callback that takes the octets, and gives no window back for them.
static protocore_net_err take_text(void *arg, protocore_pcb *pcb, protocore_pbuf *p, protocore_net_err err)
{
    (void)arg;
    (void)pcb;
    (void)err;
    protocore_net_pbuf_free(p);
    return PROTOCORE_NET_OK;
}

// RFC 9293 sec 3.9.1.9 MUST-48: the application names the TOS of the segments of a connection. The transport writes it
// and the TTL into the block of the connection at any time. The acknowledgment, the window update and the reset have
// them, as the segments with data do.
void test_a_segment_with_no_data_has_the_marks_of_its_connection(void)
{
    // RFC 9293 sec 3.8.6.2.2: a window update needs half of the buffer. Thus the peer sends more octets than that.
    static embed_u8 text[600];
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    protocore_net_on_recv(pcb, take_text);
    pcb->tos = 0xB8u;
    pcb->ttl = 33u;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(text), host_peer_send(host_peer_conn_of(pcb), text, EMBED_SIZEOF(text)));
    // RFC 9293 sec 3.8.6.3 SHLD-18: the acknowledgment of one short segment has a delay.
    host_peer_advance(IDEMIP_TCP_DELACK_MS);
    TEST_ASSERT_EQUAL_UINT32(0u, host_peer_unacked(host_peer_conn_of(pcb)));
    HostPeerMarks marks = host_peer_control_marks();
    TEST_ASSERT_EQUAL_HEX8(0xB8u, marks.tos);
    TEST_ASSERT_EQUAL_UINT8(33u, marks.ttl);

    // A TTL of 0 names no value. Thus the segment has the default of the stack.
    pcb->tos = 0x28u;
    pcb->ttl = 0u;
    protocore_net_recved(pcb, EMBED_SIZEOF(text));
    marks = host_peer_control_marks();
    TEST_ASSERT_EQUAL_HEX8(0x28u, marks.tos);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, marks.ttl);

    pcb->tos = 0x48u;
    pcb->ttl = 9u;
    protocore_net_abort(pcb);
    marks = host_peer_control_marks();
    TEST_ASSERT_EQUAL_HEX8(0x48u, marks.tos);
    TEST_ASSERT_EQUAL_UINT8(9u, marks.ttl);
}
