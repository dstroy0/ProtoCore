// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/udp/client/client.h"
#include "network_drivers/transport/udp/server/server.h"
#include "network_drivers/transport/udp/udp.h"
#include "ports/idemip/idemip_net.h" // PROTOCORE_NET_PBUFS and the control blocks of the stack
#include "shared/ip/ip.h"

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

static int g_calls = 0;
static char g_last[64];
static embed_word g_last_len = 0;
static embed_word g_whole_len = 0; // the length of the datagram, also where g_last has a part of it
static char g_src_ip[16];
static embed_u16 g_src_port = 0;
static void *g_ctx_seen = EMBED_NULL;

static void on_datagram(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    g_calls++;
    g_ctx_seen = ctx;
    g_whole_len = len;
    g_last_len = (len < EMBED_SIZEOF(g_last)) ? len : EMBED_SIZEOF(g_last) - 1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_last), .src = (data), .bytes = (g_last_len));
    g_last[g_last_len] = '\0';
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = g_src_ip;
    UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(g_src_ip);
    UdpListenerV.peer_args.port_out = &g_src_port;
    UdpListener.peer_addr(protocore_udp_listener_span());
}

static void inject(embed_u16 port, const char *src_ip, embed_u16 src_port, const embed_u8 *data, embed_word len)
{
    protocore_net_host_udp_deliver(port, src_ip, src_port, (void *)(embed_address)data, (embed_u16)len);
    UdpListener.poll(protocore_udp_listener_span());
}

static embed_word sent_len(void)
{
    embed_word n = protocore_net_host_udp_count();
    return n ? protocore_net_host_udp_at(n - 1)->len : 0;
}

static const embed_u8 *sent_bytes(void)
{
    embed_word n = protocore_net_host_udp_count();
    return n ? protocore_net_host_udp_at(n - 1)->data : EMBED_NULL;
}

static void close_all_ports(void)
{
    static const embed_u16 ports[] = {1111, 1900, 2222, 3333, 4000, 5000, 5353,
                                      5683, 6000, 6100, 7000, 7001, 7002, 9999};
    for (embed_word i = 0; i < EMBED_SIZEOF(ports) / EMBED_SIZEOF(ports[0]); i++)
    {
        UdpListenerV.port = ports[i];
        UdpListener.close(protocore_udp_listener_span());

        (void)UdpListenerV.ok;
    }
}

void setUp(void)
{
    close_all_ports();
    protocore_net_host_udp_reset();
    g_calls = 0;
    g_last_len = 0;
    g_last[0] = '\0';
    g_src_ip[0] = '\0';
    g_src_port = 0;
    g_ctx_seen = EMBED_NULL;
}
void tearDown(void)
{
}

// Takes each free control block of the stack. Returns the count of them.
#define BLOCKS_MAX 32
static protocore_udp_pcb *s_block[BLOCKS_MAX];
static embed_word take_each_block(void)
{
    embed_word count = 0u;
    s_block[count] = protocore_net_udp_new();
    while (s_block[count] != EMBED_NULL)
    {
        count++;
        TEST_ASSERT_TRUE(count < BLOCKS_MAX);
        s_block[count] = protocore_net_udp_new();
    }
    return count;
}

static void give_each_block(embed_word count)
{
    for (embed_word i = 0u; i < count; i++)
    {
        protocore_net_udp_remove(s_block[i]);
    }
}

static embed_bool client_send(const protocore_ip *dst)
{
    UdpClientV.dst = dst;
    UdpClientV.dst_port = 99u;
    UdpClientV.data = (const embed_u8 *)"x";
    UdpClientV.len = 1u;
    UdpClient.sendto(protocore_udp_client_span());
    return UdpClientV.ok;
}

static embed_bool listen_on(embed_u16 port, protocore_udp_handler handler)
{
    UdpListenerV.port = port;
    UdpListenerV.bind.handler = handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    return UdpListenerV.ok;
}

static embed_bool join_on(embed_u16 port, const char *group)
{
    UdpListenerV.port = port;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = group;
    UdpListener.listen_multicast(protocore_udp_listener_span());
    return UdpListenerV.ok;
}

// The client takes its control block with its first send, and keeps it. Thus this case comes before each other send of
// the client. A stack with no free block refuses a send, a bind and a join.
void test_a_stack_with_no_free_block_refuses()
{
    const embed_word count = take_each_block();
    TEST_ASSERT_FALSE(client_send(addr("192.168.1.20")));
    TEST_ASSERT_FALSE(listen_on(4000, on_datagram));
    TEST_ASSERT_FALSE(join_on(5353, "224.0.0.251"));
    give_each_block(count);
    TEST_ASSERT_TRUE(client_send(addr("192.168.1.20")));
    TEST_ASSERT_TRUE(listen_on(4000, on_datagram));
    TEST_ASSERT_TRUE(join_on(5353, "224.0.0.251"));
}

void test_join_records_the_group()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.251";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_STRING("224.0.0.251", UdpListenerV.text);
    UdpListenerV.port = 1900;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_NULL(UdpListenerV.text);
}

void test_group_datagram_reaches_the_handler()
{
    int marker = 42;
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.251";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = &marker;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    const char *pkt = "\x00\x00\x84\x00mdns-announce";
    inject(5353, "192.168.1.77", 5353, (const embed_u8 *)pkt, 17);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_UINT(17, (unsigned)g_last_len);
    TEST_ASSERT_EQUAL_PTR(&marker, g_ctx_seen);
    TEST_ASSERT_EQUAL_STRING("192.168.1.77", g_src_ip);
    TEST_ASSERT_EQUAL_UINT16(5353, g_src_port);
}

void test_counts_repeated_announcements()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.251";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    for (int i = 0; i < 12; i++)
    {
        inject(5353, "192.168.1.5", 5353, (const embed_u8 *)"x", 1);
    }
    TEST_ASSERT_EQUAL_INT(12, g_calls);
}

// An IPv6 group joins through MLD. The stack reports its membership (RFC 3810 sec 6.1), and a datagram to the group
// reaches the handler. The group of Multicast DNS is ff02::fb (RFC 6762 sec 3).
void test_an_ipv6_group_is_joined_and_its_datagram_reaches_the_handler()
{
    static const embed_u8 group[16] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xFBu};
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "ff02::fb";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());
    TEST_ASSERT_TRUE(UdpListenerV.ok);
    TEST_ASSERT_TRUE(host_peer_mld_reported(group));

    host_peer_udp6_send(group, 5353, 5353, "q", 1u);
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_STRING("q", g_last);

    UdpListenerV.port = 5353;
    UdpListener.leave_multicast(protocore_udp_listener_span());
    TEST_ASSERT_TRUE(UdpListenerV.ok);
}

void test_rejects_non_multicast_group()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "192.168.1.10";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "223.255.255.255";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "240.0.0.1";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_NULL(UdpListenerV.text);
}

void test_accepts_group_range_edges()
{
    UdpListenerV.port = 5000;
    UdpListenerV.bind.group_ip = "224.0.0.1";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5000;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListenerV.bind.group_ip = "239.255.255.250";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_STRING("239.255.255.250", UdpListenerV.text);
}

void test_rejects_malformed_group()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = EMBED_NULL;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.1.2";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.256";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0..1";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.abc";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_NULL(UdpListenerV.text);
}

void test_leave_releases_the_slot()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.251";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_NULL(UdpListenerV.text);
    UdpListenerV.port = 5353;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 9999;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);

    inject(5353, "192.168.1.5", 5353, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_INT(0, g_calls);
}

void test_leave_ignores_a_plain_listener()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    inject(5353, "192.168.1.5", 5353, (const embed_u8 *)"y", 1);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
}

void test_listen_rebinds_existing_port()
{
    int marker1 = 1, marker2 = 2;
    UdpListenerV.port = 5353;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = &marker1;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = &marker2;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(5353, "10.0.0.1", 1234, (const embed_u8 *)"z", 1);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_PTR(&marker2, g_ctx_seen);
    UdpListenerV.port = 9999;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
}

void test_listen_refuses_a_third_port_when_the_pool_is_full()
{
    UdpListenerV.port = 1111;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 2222;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 3333;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);

    inject(1111, "10.0.0.1", 1, (const embed_u8 *)"a", 1);
    inject(2222, "10.0.0.1", 1, (const embed_u8 *)"b", 1);
    TEST_ASSERT_EQUAL_INT(2, g_calls);
    inject(3333, "10.0.0.1", 1, (const embed_u8 *)"c", 1);
    TEST_ASSERT_EQUAL_INT(2, g_calls);
}

void test_multicast_group_too_long_for_buffer_rejected()
{
    char group[64];
    embed_word n = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (group + n), .src = ("224."), .bytes = (4));
    n += 4;
    for (int i = 0; i < 20; i++)
    {
        group[n++] = '0';
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (group + n), .src = (".0.0"), .bytes = (4));
    n += 4;
    group[n] = '\0';
    TEST_ASSERT_TRUE(n >= 16);
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = group;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_NULL(UdpListenerV.text);
}

void test_multicast_join_finds_slot_past_an_unrelated_listener()
{
    UdpListenerV.port = 4000;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListenerV.bind.group_ip = "239.255.255.250";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_STRING("239.255.255.250", UdpListenerV.text);
}

void test_multicast_rejoin_scans_past_a_freed_lower_slot()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.251";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListenerV.bind.group_ip = "239.255.255.250";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 5353;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListenerV.bind.group_ip = "239.255.255.250";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_STRING("239.255.255.250", UdpListenerV.text);
}

void test_peer_addr_rejects_null_peer()
{
    char ip[16];
    embed_u16 port = 0;
    UdpListenerV.peer_args.peer = EMBED_NULL;
    UdpListenerV.peer_args.ip_out = ip;
    UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(ip);
    UdpListenerV.peer_args.port_out = &port;
    UdpListener.peer_addr(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
}

void test_peer_addr_copies_and_tolerates_null_outparams()
{
    int marker = 7;
    UdpListenerV.port = 6000;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = &marker;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(6000, "203.0.113.9", 4242, (const embed_u8 *)"q", 1);
    TEST_ASSERT_EQUAL_STRING("203.0.113.9", g_src_ip);
    TEST_ASSERT_EQUAL_UINT16(4242, g_src_port);
}

static void reply_handler(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    (void)data;
    (void)len;
    (void)ctx;
    g_calls++;
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.send_args.data = (const embed_u8 *)"reply";
    UdpListenerV.send_args.len = 5;
    UdpListener.reply(protocore_udp_listener_span());
}

void test_send_paths_are_captured()
{
    UdpListenerV.port = 5683;
    UdpListenerV.bind.handler = reply_handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(5683, "192.168.1.30", 5683, (const embed_u8 *)"q", 1);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_UINT(5, (unsigned)sent_len());
    TEST_ASSERT_EQUAL_INT(
        0, ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = ("reply"), .other = (sent_bytes()), .bytes = (5))));

    TEST_ASSERT_EQUAL_UINT16(5683, protocore_net_host_udp_at(protocore_net_host_udp_count() - 1)->dst_port);

    protocore_net_host_udp_reset();
    UdpClientV.dst = addr("192.168.1.10");
    UdpClientV.dst_port = 514;
    UdpClientV.data = (const embed_u8 *)"syslog!";
    UdpClientV.len = 7;
    UdpClient.sendto(protocore_udp_client_span());

    TEST_ASSERT_TRUE(UdpClientV.ok);
    TEST_ASSERT_EQUAL_UINT(7, (unsigned)sent_len());
    TEST_ASSERT_EQUAL_UINT16(514, protocore_net_host_udp_at(protocore_net_host_udp_count() - 1)->dst_port);

    protocore_net_host_udp_reset();
    UdpListenerV.port = 5683;
    UdpListenerV.send_args.dst = addr("192.168.1.20");
    UdpListenerV.send_args.dst_port = 5683;
    UdpListenerV.send_args.data = (const embed_u8 *)"notify";
    UdpListenerV.send_args.len = 6;
    UdpListener.sendto(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    TEST_ASSERT_EQUAL_UINT(6, (unsigned)sent_len());
    TEST_ASSERT_EQUAL_INT(
        0, ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = ("notify"), .other = (sent_bytes()), .bytes = (6))));
}

void test_a_refused_send_reports_the_refusal()
{
    UdpListenerV.port = 5683;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    // The link is down, and the stack refuses the send.
    host_peer_link_set(EMBED_FALSE);
    UdpListenerV.port = 5683;
    UdpListenerV.send_args.dst = addr("192.168.1.20");
    UdpListenerV.send_args.dst_port = 5683;
    UdpListenerV.send_args.data = (const embed_u8 *)"x";
    UdpListenerV.send_args.len = 1;
    UdpListener.sendto(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    TEST_ASSERT_EQUAL_size_t(0, protocore_net_host_udp_count());

    host_peer_link_set(EMBED_TRUE);
    UdpListenerV.port = 5683;
    UdpListenerV.send_args.dst = addr("192.168.1.20");
    UdpListenerV.send_args.dst_port = 5683;
    UdpListenerV.send_args.data = (const embed_u8 *)"y";
    UdpListenerV.send_args.len = 1;
    UdpListener.sendto(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    TEST_ASSERT_EQUAL_UINT(1, (unsigned)sent_len());
    TEST_ASSERT_EQUAL_UINT8('y', sent_bytes()[0]);
}

void test_send_rejects_null_zero_and_oversized_payload()
{
    UdpListenerV.port = 6100;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 6100;
    UdpListenerV.send_args.dst = addr("192.168.1.20");
    UdpListenerV.send_args.dst_port = 6100;
    UdpListenerV.send_args.data = EMBED_NULL;
    UdpListenerV.send_args.len = 5;
    UdpListener.sendto(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.port = 6100;
    UdpListenerV.send_args.dst = addr("192.168.1.20");
    UdpListenerV.send_args.dst_port = 6100;
    UdpListenerV.send_args.data = (const embed_u8 *)"x";
    UdpListenerV.send_args.len = 0;
    UdpListener.sendto(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    static embed_u8 big[3000] = {0};
    UdpListenerV.port = 6100;
    UdpListenerV.send_args.dst = addr("192.168.1.20");
    UdpListenerV.send_args.dst_port = 6100;
    UdpListenerV.send_args.data = big;
    UdpListenerV.send_args.len = EMBED_SIZEOF(big);
    UdpListener.sendto(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    UdpListenerV.peer_args.peer = EMBED_NULL;
    UdpListenerV.send_args.data = (const embed_u8 *)"x";
    UdpListenerV.send_args.len = 1;
    UdpListener.reply(protocore_udp_listener_span());

    TEST_ASSERT_FALSE(UdpListenerV.ok);
    TEST_ASSERT_EQUAL_size_t(0, protocore_net_host_udp_count());
}

void test_inject_skips_a_listener_with_no_handler()
{
    UdpListenerV.port = 7000;
    UdpListenerV.bind.handler = EMBED_NULL;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(7000, "10.0.0.1", 1, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_INT(0, g_calls);
}

// The text of an IPv6 source that fits the buffer of the caller is the source (RFC 5952 sec 4).
void test_an_ipv6_source_address_is_its_text()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    UdpListenerV.port = 7001;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(7001, "2001:db8::1", 1, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_STRING("2001:db8::1", g_src_ip);
}

// A source whose text is longer than the buffer of the caller carries no address: the datagram still arrives, and
// the text is empty. The buffer here is 16 octets, and the text of this source is 17 characters.
void test_a_source_longer_than_the_buffer_carries_no_address()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    UdpListenerV.port = 7001;
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(7001, "2001:db8::1:2:3:4", 1, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_STRING("", g_src_ip);
}

void test_multicast_lookup_skips_a_different_multicast_group()
{
    UdpListenerV.port = 5353;
    UdpListenerV.bind.group_ip = "224.0.0.251";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListenerV.bind.group_ip = "239.255.255.250";
    UdpListenerV.bind.handler = on_datagram;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_STRING("239.255.255.250", UdpListenerV.text);
    UdpListenerV.port = 1900;
    UdpListener.leave_multicast(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    UdpListenerV.port = 1900;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_NULL(UdpListenerV.text);
    UdpListenerV.port = 5353;
    UdpListener.joined_group(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_STRING("224.0.0.251", UdpListenerV.text);
}

static char g_edge_ip[16];
static embed_bool g_edge_had_ip_out = EMBED_FALSE;
static embed_bool g_edge_had_port_out = EMBED_FALSE;

static void on_datagram_edge_cases(const embed_u8 *, embed_word, const struct protocore_udp_peer *peer, void *)
{
    embed_u16 port_tmp = 0;
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = EMBED_NULL;
    UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(g_edge_ip);
    UdpListenerV.peer_args.port_out = &port_tmp;
    UdpListener.peer_addr(protocore_udp_listener_span());
    g_edge_had_ip_out = UdpListenerV.ok;

    if (!g_edge_had_ip_out)
    {
        UdpListenerV.peer_args.peer = peer;
        UdpListenerV.peer_args.ip_out = g_edge_ip;
        UdpListenerV.peer_args.ip_cap = 0;
        UdpListenerV.peer_args.port_out = &port_tmp;
        UdpListener.peer_addr(protocore_udp_listener_span());
        g_edge_had_ip_out = UdpListenerV.ok;
    }

    if (!g_edge_had_ip_out)
    {
        UdpListenerV.peer_args.peer = peer;
        UdpListenerV.peer_args.ip_out = g_edge_ip;
        UdpListenerV.peer_args.ip_cap = 4;
        UdpListenerV.peer_args.port_out = &port_tmp;
        UdpListener.peer_addr(protocore_udp_listener_span());
        g_edge_had_ip_out = UdpListenerV.ok;
    }

    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = g_edge_ip;
    UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(g_edge_ip);
    UdpListenerV.peer_args.port_out = EMBED_NULL;
    UdpListener.peer_addr(protocore_udp_listener_span());
    g_edge_had_port_out = UdpListenerV.ok;
}

void test_peer_addr_refuses_a_buffer_it_cannot_fill_and_allows_a_null_port_out()
{
    g_edge_had_ip_out = EMBED_TRUE;
    g_edge_had_port_out = EMBED_FALSE;
    UdpListenerV.port = 7002;
    UdpListenerV.bind.handler = on_datagram_edge_cases;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    TEST_ASSERT_TRUE(UdpListenerV.ok);
    inject(7002, "198.51.100.5", 9, (const embed_u8 *)"e", 1);
    TEST_ASSERT_FALSE(g_edge_had_ip_out);
    TEST_ASSERT_TRUE(g_edge_had_port_out);
    TEST_ASSERT_EQUAL_STRING("198.51.100.5", g_edge_ip);
}

// A handler gets a whole datagram. One octet more than the buffer of the port is a drop, and the port still works.
void test_a_datagram_longer_than_the_buffer_is_dropped()
{
    static embed_u8 data[PROTOCORE_UDP_RX_BUF_SIZE + 1];
    TEST_ASSERT_TRUE(listen_on(4000, on_datagram));
    inject(4000, "10.0.0.1", 1, data, EMBED_SIZEOF(data));
    TEST_ASSERT_EQUAL_INT(0, g_calls);
    inject(4000, "10.0.0.1", 1, data, EMBED_SIZEOF(data) - 1u);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_UINT((unsigned)PROTOCORE_UDP_RX_BUF_SIZE, (unsigned)g_whole_len);
}

// A port that no poll drains keeps the datagrams that fit its ring, and drops each later one.
void test_a_full_ring_drops_the_datagram()
{
    static embed_u8 data[PROTOCORE_UDP_RX_BUF_SIZE];
    const int more = (int)(PROTOCORE_UDP_RX_RING / EMBED_SIZEOF(data)) + 1;
    TEST_ASSERT_TRUE(listen_on(4000, on_datagram));
    for (int i = 0; i < more; i++)
    {
        (void)protocore_net_host_udp_deliver(4000, "10.0.0.1", 1, data, (embed_u16)EMBED_SIZEOF(data));
    }
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_TRUE(g_calls > 0 && g_calls < more);
    g_calls = 0;
    inject(4000, "10.0.0.1", 1, data, EMBED_SIZEOF(data));
    TEST_ASSERT_EQUAL_INT(1, g_calls);
}

// Another control block has the port. The bind and the join of the port fail, and take nothing.
void test_a_port_that_another_block_has_is_refused()
{
    protocore_udp_pcb *const other = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(other);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(other, PROTOCORE_NET_ADDR_ANY, 5000));
    TEST_ASSERT_FALSE(listen_on(5000, on_datagram));
    TEST_ASSERT_FALSE(join_on(5000, "239.1.2.3"));
    TEST_ASSERT_FALSE(join_on(5000, "ff02::fb"));
    protocore_net_udp_remove(other);
    TEST_ASSERT_TRUE(listen_on(5000, on_datagram));
}

// Both entries of the pool have a port. A join finds none.
void test_a_join_with_a_full_pool_is_refused()
{
    TEST_ASSERT_TRUE(listen_on(1111, on_datagram));
    TEST_ASSERT_TRUE(listen_on(2222, on_datagram));
    TEST_ASSERT_FALSE(join_on(5353, "224.0.0.251"));
}

// The table of the groups is full, and the join of one more fails. The row of a group stays until its leave reports are
// out. Thus this case joins a group that no other case has.
void test_a_join_that_the_stack_refuses_takes_no_port()
{
    protocore_net_ip group = *addr("239.9.9.0");
    embed_u8 joined = 0u;
    group.bytes[3] = joined;
    while (protocore_net_igmp_join(PROTOCORE_NET_ADDR_ANY4_P, &group) == PROTOCORE_NET_OK)
    {
        joined++;
        TEST_ASSERT_TRUE(joined < 200u);
        group.bytes[3] = joined;
    }
    TEST_ASSERT_FALSE(join_on(5353, "239.7.7.7"));
    for (embed_u8 i = 0u; i < joined; i++)
    {
        group.bytes[3] = i;
        (void)protocore_net_igmp_leave(PROTOCORE_NET_ADDR_ANY4_P, &group);
    }
    TEST_ASSERT_TRUE(join_on(5353, "239.9.9.0"));
}

// The same for the table of the IPv6 groups.
void test_an_ipv6_join_that_the_stack_refuses_takes_no_port()
{
    protocore_net_ip group = *addr("ff02::9:0");
    embed_u8 joined = 0u;
    while (protocore_net_mld6_join(PROTOCORE_NET_ADDR_ANY, &group) == PROTOCORE_NET_OK)
    {
        joined++;
        TEST_ASSERT_TRUE(joined < 200u);
        group.bytes[15] = joined;
    }
    TEST_ASSERT_FALSE(join_on(5353, "ff02::7:7"));
    for (embed_u8 i = 0u; i < joined; i++)
    {
        group.bytes[15] = i;
        (void)protocore_net_mld6_leave(PROTOCORE_NET_ADDR_ANY, &group);
    }
}

static embed_bool g_replied;

// Closes the port of the datagram, and then answers the peer of it.
static void close_then_reply(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    on_datagram(data, len, peer, ctx);
    UdpListenerV.port = 6000;
    UdpListener.close(protocore_udp_listener_span());
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.send_args.data = (const embed_u8 *)"x";
    UdpListenerV.send_args.len = 1u;
    UdpListener.reply(protocore_udp_listener_span());
    g_replied = UdpListenerV.ok;
}

// A handler can close the port of its datagram. The answer then has no port to go from.
void test_an_answer_from_a_closed_port_is_refused()
{
    TEST_ASSERT_TRUE(listen_on(6000, close_then_reply));
    g_replied = EMBED_TRUE;
    inject(6000, "192.168.1.20", 1, (const embed_u8 *)"x", 1);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_FALSE(g_replied);
    TEST_ASSERT_EQUAL_size_t(0, protocore_net_host_udp_count());
}

// Polls again from inside the handler.
static void poll_again(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    on_datagram(data, len, peer, ctx);
    if (g_calls == 1)
    {
        UdpListener.poll(protocore_udp_listener_span());
        TEST_ASSERT_EQUAL_INT(1, g_calls);
    }
}

// The payload stage has one datagram. Thus a poll from inside a handler returns at once, and the outer poll gives the
// next datagram.
void test_a_poll_inside_a_handler_returns()
{
    TEST_ASSERT_TRUE(listen_on(6000, poll_again));
    (void)protocore_net_host_udp_deliver(6000, "10.0.0.1", 1, "a", 1u);
    (void)protocore_net_host_udp_deliver(6000, "10.0.0.1", 1, "b", 1u);
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_INT(2, g_calls);
}

static embed_bool listener_send(const protocore_ip *dst)
{
    UdpListenerV.port = 6100;
    UdpListenerV.send_args.dst = dst;
    UdpListenerV.send_args.dst_port = 99u;
    UdpListenerV.send_args.data = (const embed_u8 *)"x";
    UdpListenerV.send_args.len = 1u;
    UdpListener.sendto(protocore_udp_listener_span());
    return UdpListenerV.ok;
}

// Both sides refuse a send with no destination, or to a family that the stack does not have. A stack with no free
// buffer refuses it too.
void test_a_send_that_cannot_go_is_refused()
{
    static const protocore_ip none = {PROTOCORE_IP_NONE, {0}};
    protocore_ip strange = *addr("192.168.1.20");
    strange.family = 99;
    TEST_ASSERT_TRUE(listen_on(6100, on_datagram));
    const protocore_ip *const BAD[] = {EMBED_NULL, &none, &strange};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE(listener_send(BAD[i]));
        TEST_ASSERT_FALSE(client_send(BAD[i]));
    }

    protocore_pbuf *held[PROTOCORE_NET_PBUFS];
    for (embed_word i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        held[i] = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 8, PROTOCORE_NET_PBUF_RAM);
        TEST_ASSERT_NOT_NULL(held[i]);
    }
    const protocore_ip *const dst = addr("192.168.1.20");
    TEST_ASSERT_FALSE(listener_send(dst));
    TEST_ASSERT_FALSE(client_send(dst));
    for (embed_word i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        protocore_net_pbuf_free(held[i]);
    }
    TEST_ASSERT_TRUE(listener_send(dst));
    TEST_ASSERT_TRUE(client_send(dst));
    UdpClientV.data = EMBED_NULL;
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE(UdpClientV.ok);
    UdpClientV.data = (const embed_u8 *)"x";
    UdpClientV.len = 0u;
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE(UdpClientV.ok);
    UdpClientV.len = PROTOCORE_UDP_RX_BUF_SIZE + 1u;
    UdpClient.sendto(protocore_udp_client_span());
    TEST_ASSERT_FALSE(UdpClientV.ok);
}

// A port with no entry, and a port with no group, have no group text.
void test_a_port_with_no_group_has_no_group_text()
{
    TEST_ASSERT_TRUE(listen_on(6100, on_datagram));
    UdpListener.joined_group(protocore_udp_listener_span());
    TEST_ASSERT_NULL(UdpListenerV.text);
    UdpListenerV.port = 9999;
    UdpListener.joined_group(protocore_udp_listener_span());
    TEST_ASSERT_NULL(UdpListenerV.text);
}
