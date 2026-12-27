// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "network_drivers/transport/udp/client/client.h"
#include "network_drivers/transport/udp/server/server.h"
#include "shared/ip/ip.h"

#include "ports/idemip/idemip_net.h" // PROTOCORE_NET_PBUFS, protocore_net_udp_find
#include "protocore_net_pcap.h"
#include "test/core_setup/hal/host/host_link.h" // protocore_host_link_set_up

#include "memoria_operor/memoria_operor.h"

#include <unity.h>

static embed_u8 ip_work[16]; // the borrow an entry takes; Ip never reads it

static const protocore_ip *addr(const char *s)
{
    static protocore_ip a;
    a = (protocore_ip){PROTOCORE_IP_NONE, {0}};
    IpV.args.text = s;
    IpV.args.out = &a;
    Ip.parse(ip_work);
    return &a;
}

#define PORT 5353

static int g_calls;
static embed_u8 g_buf[8][64];
static embed_word g_len[8];
static embed_u16 g_peer_port[8];
static char g_peer_ip[8][48];

static embed_u8 g_pcap[16384];

void setUp()
{
    protocore_net_host_udp_reset();
    g_calls = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_len), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_len)));
}
void tearDown()
{
    host_peer_udp6_zero_cksum(EMBED_FALSE);
}

static void on_dgram(const embed_u8 *d, embed_word n, const struct protocore_udp_peer *peer, void *ctx)
{
    (void)ctx;
    if (g_calls < 8)
    {
        embed_word c = n < EMBED_SIZEOF(g_buf[0]) ? n : EMBED_SIZEOF(g_buf[0]);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_buf[g_calls]), .src = (d), .bytes = (c));
        g_len[g_calls] = n;
        UdpListenerV.peer_args.peer = peer;
        UdpListenerV.peer_args.ip_out = g_peer_ip[g_calls];
        UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(g_peer_ip[0]);
        UdpListenerV.peer_args.port_out = &g_peer_port[g_calls];
        UdpListener.peer_addr(protocore_udp_listener_span());
    }
    g_calls++;
}

static void ensure_listening(void)
{
    static int open = 0;
    if (!open)
    {
        UdpListenerV.port = PORT;
        UdpListenerV.bind.handler = on_dgram;
        UdpListenerV.bind.handler_ctx = EMBED_NULL;
        UdpListener.listen(protocore_udp_listener_span());
        TEST_ASSERT_TRUE(UdpListenerV.ok);
        open = 1;
    }
}

static void deliver(const char *src_ip, embed_u16 src_port, const embed_u8 *data, embed_u16 len)
{
    TEST_ASSERT_TRUE(protocore_net_host_udp_deliver(PORT, src_ip, src_port, (void *)(embed_address)data, len));
}

void test_listener_delivers_in_order_with_boundaries()
{
    ensure_listening();
    const embed_u8 a[] = {1, 2, 3};
    const embed_u8 b[] = {9, 8, 7, 6, 5};
    deliver("10.0.0.5", 1234, a, EMBED_SIZEOF(a));
    deliver("10.0.0.6", 4321, b, EMBED_SIZEOF(b));
    UdpListener.poll(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_INT(2, g_calls);
    TEST_ASSERT_EQUAL_UINT(3, g_len[0]);
    TEST_ASSERT_EQUAL_MEMORY(a, g_buf[0], 3);
    TEST_ASSERT_EQUAL_UINT(5, g_len[1]);
    TEST_ASSERT_EQUAL_MEMORY(b, g_buf[1], 5);
    TEST_ASSERT_EQUAL_UINT16(1234, g_peer_port[0]);
    TEST_ASSERT_EQUAL_UINT16(4321, g_peer_port[1]);
    TEST_ASSERT_EQUAL_STRING("10.0.0.5", g_peer_ip[0]);
    TEST_ASSERT_EQUAL_STRING("10.0.0.6", g_peer_ip[1]);

    g_calls = 0;
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_INT(0, g_calls);
}

// A datagram over IPv6 reaches the binding of the port, and carries its source.
void test_listener_peer_carries_v6()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    ensure_listening();
    const embed_u8 d[] = {0xEE};
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(PORT, "2001:db8::dead:beef", 7777, d, EMBED_SIZEOF(d)));
    UdpListener.poll(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_UINT16(7777, g_peer_port[0]);
    TEST_ASSERT_EQUAL_STRING("2001:db8::dead:beef", g_peer_ip[0]);
}

// RFC 4443 sec 3.1: a datagram over IPv6 to a port with no binding draws Destination Unreachable, code 4.
void test_a_v6_datagram_to_no_binding_draws_port_unreachable()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    const embed_u8 d[] = {0x01};
    TEST_ASSERT_EQUAL_INT(0, protocore_net_host_udp_deliver(39999, "2001:db8::dead:beef", 7777, d, EMBED_SIZEOF(d)));
}

// RFC 6936 sec 4 item 5: "The default IPv6 node receiver behavior MUST be to discard all IPv6 packets carrying
// datagrams with a zero UDP checksum." No binding of the stack enables the mode, and so the listener gets nothing.
void test_a_v6_datagram_with_a_zero_checksum_reaches_no_binding()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    ensure_listening();
    host_peer_udp6_zero_cksum(EMBED_TRUE);
    const embed_u8 d[] = {0x5A};
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(PORT, "2001:db8::dead:beef", 7777, d, EMBED_SIZEOF(d)));
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_INT(0, g_calls);
}

// RFC 6936 sec 4 item 5 discards the datagram before the port matters. The stack never verified it. Thus a port with
// no binding draws no Destination Unreachable.
void test_a_v6_datagram_with_a_zero_checksum_to_no_binding_draws_no_unreachable()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_udp6_zero_cksum(EMBED_TRUE);
    const embed_u8 d[] = {0x01};
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(39999, "2001:db8::dead:beef", 7777, d, EMBED_SIZEOF(d)));
}

void test_listener_sends_from_a_bound_port()
{
    ensure_listening();

    embed_u8 pay[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(pay)));

    for (embed_word i = 1; i <= 8; i++)
    {
        UdpListenerV.port = PORT;
        UdpListenerV.send_args.dst = addr("10.0.0.9");
        UdpListenerV.send_args.dst_port = 99;
        UdpListenerV.send_args.data = pay;
        UdpListenerV.send_args.len = EMBED_SIZEOF(pay);
        UdpListener.sendto(protocore_udp_listener_span());
        TEST_ASSERT_TRUE(UdpListenerV.ok);
        TEST_ASSERT_EQUAL_UINT(i, protocore_net_host_udp_sent());
    }

    UdpListenerV.port = PORT + 1;
    UdpListenerV.send_args.dst = addr("10.0.0.9");
    UdpListenerV.send_args.dst_port = 99;
    UdpListenerV.send_args.data = pay;
    UdpListenerV.send_args.len = EMBED_SIZEOF(pay);
    UdpListener.sendto(protocore_udp_listener_span());
    TEST_ASSERT_FALSE(UdpListenerV.ok);
    TEST_ASSERT_EQUAL_UINT(8, protocore_net_host_udp_sent());
}

void test_client_refuses_a_malformed_address_without_sending()
{
    embed_u8 pay[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x11), .bytes = (EMBED_SIZEOF(pay)));
    protocore_ip none = {PROTOCORE_IP_NONE, {0}};
    UdpClientV.dst = &none;
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE(UdpClientV.ok);
    UdpClientV.dst = EMBED_NULL;
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(0, protocore_net_host_udp_sent());
}

void test_client_sends_both_families()
{
    embed_u8 pay[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0xBB), .bytes = (EMBED_SIZEOF(pay)));

    UdpClientV.dst = addr("10.0.0.9");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE(UdpClientV.ok);
    // The router of the link gives the prefix of 2001:db8::1, and the stack forms its global address from it.
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    UdpClientV.dst = addr("2001:db8::1");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(2, protocore_net_host_udp_count());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_TYPE_V4, protocore_net_host_udp_at(0)->type);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_TYPE_V6, protocore_net_host_udp_at(1)->type);
}

// RFC 4191 sec 3.2: a destination off the link goes to the router of the longest route that matches it. The router
// of the link is no default router here, and its advertisement gives a route to 2001:db8:77::/48. Thus a datagram
// into that prefix goes, and a datagram to a destination that no route matches does not.
void test_a_route_information_option_gives_the_next_hop_off_the_link(void)
{
    static const embed_u8 route[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x77u};
    embed_u8 pay[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x44), .bytes = (EMBED_SIZEOF(pay)));
    host_peer_ra_route_send(route, 48u);
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    UdpClientV.dst = addr("2001:db8:77::9");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE_MESSAGE(UdpClientV.ok, "the route gave no next hop");
    UdpClientV.dst = addr("2001:db8:99::9");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE_MESSAGE(UdpClientV.ok, "a destination that no route matches went out");
    TEST_ASSERT_EQUAL_UINT(1, protocore_net_host_udp_count());
}

// RFC 1112 sec 6.1: where the sender names no TTL, a datagram to a host group goes out with a TTL of 1. RFC 3493 sec
// 5.2 gives IPv6 the same default hop limit. A datagram to one host keeps the default TTL.
void test_a_datagram_to_a_group_goes_out_with_a_ttl_of_one()
{
    embed_u8 pay[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x22), .bytes = (EMBED_SIZEOF(pay)));
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    static const char *const destinations[] = {"239.1.2.3", "ff0e::1:3", "10.0.0.9"};
    static const embed_u8 expected_ttl[] = {1u, 1u, 255u};
    for (embed_word index = 0u; index < EMBED_SIZEOF(expected_ttl); index++)
    {
        UdpClientV.dst = addr(destinations[index]);
        UdpClientV.dst_port = 99;
        UdpClientV.data = pay;
        UdpClientV.len = EMBED_SIZEOF(pay);
        UdpClient.sendto(protocore_udp_client_span());
        TEST_ASSERT_TRUE(UdpClientV.ok);
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(expected_ttl), protocore_net_host_udp_count());
    for (embed_word index = 0u; index < EMBED_SIZEOF(expected_ttl); index++)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(expected_ttl[index], protocore_net_host_udp_at(index)->ttl,
                                        destinations[index]);
    }
}

// A group bind that names a TTL sends to its group with that TTL, as an mDNS responder asks for 255 (RFC 6762 sec 11).
void test_a_group_bind_sends_with_the_ttl_that_it_names()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    static const char *const groups[] = {"224.0.0.251", "ff02::fb"};
    for (embed_word index = 0u; index < 2u; index++)
    {
        UdpListenerV.port = 5400;
        UdpListenerV.bind.handler = on_dgram;
        UdpListenerV.bind.handler_ctx = EMBED_NULL;
        UdpListenerV.bind.group_ip = groups[index];
        UdpListenerV.bind.multicast_ttl = 255u;
        UdpListener.listen_multicast(protocore_udp_listener_span());
        TEST_ASSERT_TRUE_MESSAGE(UdpListenerV.ok, groups[index]);
        const embed_u8 pay[] = {0x33};
        UdpListenerV.port = 5400;
        UdpListenerV.send_args.dst = addr(groups[index]);
        UdpListenerV.send_args.dst_port = 5400;
        UdpListenerV.send_args.data = pay;
        UdpListenerV.send_args.len = EMBED_SIZEOF(pay);
        UdpListener.sendto(protocore_udp_listener_span());
        TEST_ASSERT_TRUE_MESSAGE(UdpListenerV.ok, groups[index]);
        TEST_ASSERT_EQUAL_UINT(index + 1u, protocore_net_host_udp_count());
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(255u, protocore_net_host_udp_at(index)->ttl, groups[index]);
        UdpListenerV.port = 5400;
        UdpListener.close(protocore_udp_listener_span());
        TEST_ASSERT_TRUE(UdpListenerV.ok);
    }
    UdpListenerV.bind.group_ip = EMBED_NULL;
    UdpListenerV.bind.multicast_ttl = 0u;
}

// RFC 3376 sec 5.1: a join of a group sends a State-Change Report with a CHANGE_TO_EXCLUDE_MODE record, and the leave
// sends one with a CHANGE_TO_INCLUDE_MODE record. Each Report goes to 224.0.0.22 with a TTL of 1, the Type of Service
// 0xc0 and the Router Alert option (sec 4).
void test_a_group_bind_and_close_send_igmpv3_state_change_reports(void)
{
    UdpListenerV.port = 5401;
    UdpListenerV.bind.handler = on_dgram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = "239.1.2.3";
    UdpListener.listen_multicast(protocore_udp_listener_span());
    TEST_ASSERT_TRUE(UdpListenerV.ok);
    embed_u32 group = 0u;
    TEST_ASSERT_TRUE_MESSAGE(host_peer_igmp_reports() >= 1u, "the join sent no IGMPv3 Report");
    TEST_ASSERT_EQUAL_UINT8(4u, host_peer_igmp_record(&group));
    TEST_ASSERT_EQUAL_HEX32(0xEF010203u, group);
    const unsigned joined = host_peer_igmp_reports();
    UdpListenerV.port = 5401;
    UdpListener.close(protocore_udp_listener_span());
    TEST_ASSERT_TRUE(UdpListenerV.ok);
    TEST_ASSERT_TRUE_MESSAGE(host_peer_igmp_reports() > joined, "the leave sent no IGMPv3 Report");
    TEST_ASSERT_EQUAL_UINT8(3u, host_peer_igmp_record(&group));
    TEST_ASSERT_EQUAL_HEX32(0xEF010203u, group);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_igmp_malformed());
    UdpListenerV.bind.group_ip = EMBED_NULL;
}

// RFC 3376 sec 5.2: a General Query draws a Current-State Report within its Max Resp Time. The record of a group that
// the host joined is MODE_IS_EXCLUDE with no sources.
void test_a_general_query_draws_an_igmpv3_current_state_report(void)
{
    UdpListenerV.port = 5402;
    UdpListenerV.bind.handler = on_dgram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = "239.1.2.4";
    UdpListener.listen_multicast(protocore_udp_listener_span());
    TEST_ASSERT_TRUE(UdpListenerV.ok);
    // RFC 3376 sec 8.11: the retransmissions of the State-Change Report end within the Unsolicited Report Interval
    // times the Robustness Variable.
    host_peer_advance(3000u);
    const unsigned before = host_peer_igmp_reports();
    host_peer_igmp_query();
    host_peer_advance(1500u);
    TEST_ASSERT_TRUE_MESSAGE(host_peer_igmp_reports() > before, "the query drew no IGMPv3 Report");
    embed_u32 group = 0u;
    TEST_ASSERT_EQUAL_UINT8(2u, host_peer_igmp_record(&group));
    TEST_ASSERT_EQUAL_HEX32(0xEF010204u, group);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_igmp_malformed());
    UdpListenerV.port = 5402;
    UdpListener.close(protocore_udp_listener_span());
    UdpListenerV.bind.group_ip = EMBED_NULL;
}

void test_a_spent_pbuf_pool_drops_the_datagram()
{
    embed_u8 pay[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x22), .bytes = (EMBED_SIZEOF(pay)));

    // Each buffer of the pool is out, and the send finds none.
    protocore_pbuf *held[PROTOCORE_NET_PBUFS];
    for (embed_word i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        held[i] = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 8, PROTOCORE_NET_PBUF_RAM);
        TEST_ASSERT_NOT_NULL(held[i]);
    }
    UdpClientV.dst = addr("10.0.0.9");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(0, protocore_net_host_udp_sent());
    for (embed_word i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        protocore_net_pbuf_free(held[i]);
    }

    UdpClientV.dst = addr("10.0.0.9");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(1, protocore_net_host_udp_sent());
}

void test_every_send_returns_its_pbuf()
{
    embed_u8 pay[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x33), .bytes = (EMBED_SIZEOF(pay)));
    for (int i = 0; i < PROTOCORE_NET_PBUFS * 3; i++)
    {
        UdpClientV.dst = addr("10.0.0.9");
        UdpClientV.dst_port = 99;
        UdpClientV.data = pay;
        UdpClientV.len = EMBED_SIZEOF(pay);
        UdpClient.sendto(protocore_udp_client_span());
        TEST_ASSERT_TRUE(UdpClientV.ok);
    }
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_NET_PBUFS * 3, protocore_net_host_udp_sent());

    TEST_ASSERT_NOT_NULL(protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 8, PROTOCORE_NET_PBUF_RAM));
}

void test_capture_renders_a_v4_datagram()
{
    embed_u8 pay[64];
    for (int i = 0; i < 64; i++)
    {
        pay[i] = (embed_u8)(0x40 + i);
    }
    UdpClientV.dst = addr("10.0.0.9");
    UdpClientV.dst_port = 9999;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(1, protocore_net_host_udp_count());

    embed_word n = protocore_net_pcap_render(g_pcap, EMBED_SIZEOF(g_pcap));
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_PCAP_GLOBAL_HDR_LEN + PROTOCORE_PCAP_REC_HDR_LEN + 20 + 8 + 64, n);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DLT_RAW, g_pcap[20]);

    const embed_u8 *ip = g_pcap + PROTOCORE_PCAP_GLOBAL_HDR_LEN + PROTOCORE_PCAP_REC_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8(0x45, ip[0]);
    TEST_ASSERT_EQUAL_UINT16(20 + 8 + 64, (ip[2] << 8) | ip[3]);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_NET_PCAP_TTL, ip[8]);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_NET_PCAP_PROTO_UDP, ip[9]);
    TEST_ASSERT_EQUAL_HEX8(10, ip[16]);
    TEST_ASSERT_EQUAL_HEX8(9, ip[19]);

    TEST_ASSERT_EQUAL_HEX16(0, protocore_net_pcap_fold(protocore_net_pcap_sum(0, ip, 20)));

    const embed_u8 *udp = ip + 20;
    TEST_ASSERT_EQUAL_UINT16(9999, (udp[2] << 8) | udp[3]);
    TEST_ASSERT_EQUAL_UINT16(8 + 64, (udp[4] << 8) | udp[5]);
    TEST_ASSERT_EQUAL_MEMORY(pay, udp + 8, 64);
}

void test_capture_renders_a_v6_datagram()
{
    embed_u8 pay[17];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(pay)));
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    UdpClientV.dst = addr("2001:db8::1");
    UdpClientV.dst_port = 5353;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE(UdpClientV.ok);

    embed_word n = protocore_net_pcap_render(g_pcap, EMBED_SIZEOF(g_pcap));
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_PCAP_GLOBAL_HDR_LEN + PROTOCORE_PCAP_REC_HDR_LEN + 40 + 8 + 17, n);

    const embed_u8 *ip = g_pcap + PROTOCORE_PCAP_GLOBAL_HDR_LEN + PROTOCORE_PCAP_REC_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8(0x60, ip[0] & 0xF0);
    TEST_ASSERT_EQUAL_UINT16(8 + 17, (ip[4] << 8) | ip[5]);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_NET_PCAP_PROTO_UDP, ip[6]);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_NET_PCAP_TTL, ip[7]);
    TEST_ASSERT_EQUAL_HEX8(0x20, ip[24]);
    TEST_ASSERT_EQUAL_HEX8(0x01, ip[24 + 15]);

    const embed_u8 *udp = ip + 40;
    TEST_ASSERT_EQUAL_UINT16(5353, (udp[2] << 8) | udp[3]);
    TEST_ASSERT_TRUE(((udp[6] << 8) | udp[7]) != 0);
    TEST_ASSERT_EQUAL_MEMORY(pay, udp + 8, 17);
}

void test_capture_refuses_a_buffer_that_cannot_hold_it()
{
    embed_u8 pay[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pay), .val = (embed_u8)(0x44), .bytes = (EMBED_SIZEOF(pay)));
    UdpClientV.dst = addr("10.0.0.9");
    UdpClientV.dst_port = 99;
    UdpClientV.data = pay;
    UdpClientV.len = EMBED_SIZEOF(pay);
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_TRUE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(0, protocore_net_pcap_render(g_pcap, PROTOCORE_PCAP_GLOBAL_HDR_LEN));
    TEST_ASSERT_EQUAL_UINT(0, protocore_net_pcap_render(g_pcap, 8));
}

// ---------------------------------------------------------------------------
// Neighbor Discovery validity (RFC 4861 sec 7.1.1, sec 7.1.2)
// ---------------------------------------------------------------------------

// The Solicited and Override flags of a Neighbor Advertisement (RFC 4861 sec 4.4).
#define NA_FLAG_S 0x40u
#define NA_FLAG_O 0x20u

// The all-nodes group (RFC 4291 sec 2.7.1).
static const embed_u8 ALL_NODES[16] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u};

// An address of the stack in the state @p state: its link-local one when @p link_local is true, and a global one when
// it is false. EMBED_FALSE where the stack holds none. Ip.classify reads the scope of each address.
static embed_bool stack_addr6(embed_bool link_local, embed_u8 state, embed_u8 out[16])
{
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip held_address;
        embed_u8 held_state = 0u;
        const embed_bool held = protocore_net_get_addr6(slot, &held_address, &held_state);
        if (!held || held_state != state)
        {
            continue;
        }
        IpV.args.ip = &held_address;
        Ip.classify(ip_work);
        if ((embed_bool)(IpV.scope == PROTOCORE_IP_SCOPE_LINK_LOCAL) == link_local)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = held_address.bytes, .bytes = 16u);
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 4291 sec 2.7.1: the solicited-node group of @p addr, FF02::1:FF00:0/104 and the low 24 bits of @p addr.
static void solicited_node(const embed_u8 addr[16], embed_u8 out[16])
{
    static const embed_u8 prefix[13] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u, 0xFFu};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = prefix, .bytes = EMBED_SIZEOF(prefix));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 13u, .src = addr + 13u, .bytes = 3u);
}

// Sec 7.2.4: a valid solicitation for an address of the stack draws an advertisement. A unicast one from the peer, and
// one of Duplicate Address Detection from the unspecified address to the solicited-node group with no option. The
// target is the global address, which is in the PREFERRED state when host_peer_ipv6_up returns. The link-local
// address can still be tentative then, in the random delay of RFC 4862 sec 5.4.2.
void test_a_valid_neighbor_solicitation_draws_an_advertisement(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    embed_u8 own[16];
    embed_u8 group[16];
    TEST_ASSERT_TRUE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_PREFERRED, own));
    solicited_node(own, group);
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_ns_answers(own, own, EMBED_FALSE, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_ns_answers(own, group, EMBED_TRUE, EMBED_FALSE));
}

// Sec 7.1.1: an NS from the unspecified address must go to a solicited-node multicast address, and must carry no
// Source Link-Layer Address option. A node MUST silently discard each other one.
void test_an_invalid_dad_solicitation_draws_no_advertisement(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    embed_u8 own[16];
    embed_u8 group[16];
    TEST_ASSERT_TRUE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_PREFERRED, own));
    solicited_node(own, group);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, host_peer_ns_answers(own, group, EMBED_TRUE, EMBED_TRUE),
                                   "a DAD solicitation with a source link-layer option drew an advertisement");
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, host_peer_ns_answers(own, own, EMBED_TRUE, EMBED_FALSE),
                                   "a DAD solicitation to a unicast address drew an advertisement");
}

// RFC 4861 sec 7.1.2: "If the IP Destination Address is a multicast address the Solicited flag is zero." A node MUST
// silently discard each other one. Thus a multicast advertisement with S set, for the tentative address of the stack,
// is no duplicate (RFC 4862 sec 5.4.4), and the address becomes preferred.
void test_a_multicast_solicited_advertisement_is_discarded(void)
{
    // A fresh stack holds no address. Thus the advertisement gives a new tentative one.
    host_peer_begin();
    host_peer_ra_send(0u);
    embed_u8 tentative[16];
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_TENTATIVE, tentative),
                             "the advertised prefix gave no tentative address");
    host_peer_na_inject(tentative, ALL_NODES, (embed_u8)(NA_FLAG_S | NA_FLAG_O));
    protocore_net_ip global;
    TEST_ASSERT_TRUE_MESSAGE(host_peer_ipv6_up(&global), "the address did not become preferred");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(tentative, global.bytes, 16u);
}

// RFC 4861 sec 6.3.4: a host SHOULD copy a non-zero Retrans Timer field into RetransTimer.
// RFC 4862 sec 5.4 waits RetransTimer after the last solicitation of Duplicate Address Detection. Thus an advertisement
// of 4000 ms keeps the address that it forms tentative past the default of 1000 ms (RFC 4861 sec 10).
void test_dad_waits_the_retrans_timer_of_the_advertisement(void)
{
    host_peer_begin();
    host_peer_ra_send(4000u);
    embed_u8 address[16];
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_TENTATIVE, address),
                             "the advertised prefix gave no tentative address");
    host_peer_advance(2000u);
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_TENTATIVE, address),
                             "Duplicate Address Detection ended on the default RetransTimer");
    host_peer_advance(3000u);
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_PREFERRED, address),
                             "the address did not become preferred after the advertised RetransTimer");
}

// A reset takes the stack back to the defaults of RFC 4861 sec 10. Thus the RetransTimer of an earlier advertisement
// does not outlast the reset, and a later advertisement with an unspecified Retrans Timer keeps RETRANS_TIMER.
//
// RFC 4862 sec 5.4.2: the first solicitation has a random delay of at max MAX_RTR_SOLICITATION_DELAY, 1000 ms. Thus the
// address becomes preferred after 2000 ms at the latest. With the RetransTimer of 4000 ms it is still tentative then.
void test_a_reset_returns_retrans_timer_to_the_default(void)
{
    host_peer_begin();
    host_peer_ra_send(4000u);
    host_peer_begin();
    host_peer_ra_send(0u);
    embed_u8 address[16];
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_TENTATIVE, address),
                             "the advertised prefix gave no tentative address");
    host_peer_advance(2200u);
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_FALSE, PROTOCORE_NET_ADDR6_PREFERRED, address),
                             "Duplicate Address Detection kept the RetransTimer from before the reset");
}

// ---------------------------------------------------------------------------
// MLD source addresses (RFC 2710 sec 3, RFC 3590 sec 4)
// ---------------------------------------------------------------------------

// RFC 2710 sec 3: each MLD message goes from a link-local IPv6 source address. Thus a Report for a group of global
// scope goes from the link-local address, and not from the global one. The link-local address leaves Duplicate Address
// Detection after the random delay of RFC 4862 sec 5.4.2 and RetransTimer.
void test_an_mld_report_for_a_global_group_goes_from_the_link_local_address(void)
{
    host_peer_begin();
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_advance(3000u);
    embed_u8 link_local[16];
    TEST_ASSERT_TRUE_MESSAGE(stack_addr6(EMBED_TRUE, PROTOCORE_NET_ADDR6_PREFERRED, link_local),
                             "the link-local address is not preferred");
    const protocore_ip *const group = addr("ff0e::1:3");
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_mld6_join(EMBED_NULL, group));
    embed_u8 source[16];
    TEST_ASSERT_TRUE_MESSAGE(host_peer_mld_report_source(group->bytes, source), "the join sent no report");
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(link_local, source, 16u, "the report did not go from the link-local address");
}

// RFC 3810 sec 5.2.13: where the interface has no valid link-local address, a Report goes from the unspecified
// address (::). Thus a leave while the link-local address is still tentative sends its TO_IN({}) record from ::. RFC
// 4862 sec 5.4 runs Duplicate Address Detection again when the link comes back up, and the address is tentative until
// it ends.
void test_an_mld_leave_goes_from_the_unspecified_address_before_a_link_local_one(void)
{
    host_peer_begin();
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_pump();
    protocore_host_link_set_up(EMBED_TRUE);
    host_peer_pump();
    const protocore_ip *const group = addr("ff02::1:3");
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_mld6_join(EMBED_NULL, group));
    embed_u8 link_local[16];
    TEST_ASSERT_FALSE_MESSAGE(stack_addr6(EMBED_TRUE, PROTOCORE_NET_ADDR6_PREFERRED, link_local),
                              "the link-local address is already preferred");
    const unsigned before = host_peer_mld_leaves();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_mld6_leave(EMBED_NULL, group));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(before + 1u, host_peer_mld_leaves(), "the leave sent no report");
}
