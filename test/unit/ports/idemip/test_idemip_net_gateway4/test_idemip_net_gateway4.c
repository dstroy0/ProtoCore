// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IPv4 gateways of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the gateway, and each other host on the link.
//
// RFC 1122 sec 3.2.2.2: a host obeys an ICMP Redirect from the first hop of a destination, and from no other host. Sec
// 3.3.1.4: a host detects a dead gateway. It asks a gateway for a sign of life only when nothing else gives one. Sec
// 3.3.1.5: a host then takes another gateway.

#include "ports/idemip/idemip_net.h" // protocore_net_set_addr4
#include "protocore_net_host.h"
#include "src/idemip.h" // the times and the counts of the gateway detection

#include <unity.h>

/** @brief The local port of the datagrams of this suite. */
#define GATEWAY4_PORT 5404u

/** @brief A host on another network. */
#define GATEWAY4_FAR 0xC6336401u

/** @brief Another gateway on the link, with no ARP row in the stack. */
#define GATEWAY4_OTHER (HOST_PEER_STACK_IP + 20u)

/**
 * @brief A time past the claim of the address.
 *
 * The peer sets the clock back after the claim. The routes have a later time stamp until the clock comes to it again.
 */
#define GATEWAY4_CLAIM_MS 12000u

static protocore_udp_pcb *s_pcb;

void setUp(void)
{
    host_peer_begin();
    host_peer_advance(GATEWAY4_CLAIM_MS);
    s_pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(s_pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(s_pcb, PROTOCORE_NET_ADDR_ANY, GATEWAY4_PORT));
    protocore_net_host_udp_reset();
}

void tearDown(void)
{
    protocore_net_udp_remove(s_pcb);
    s_pcb = NULL;
}

// Sends one datagram to @p dst. True when the peer took it.
static embed_bool reaches(uint32_t dst)
{
    protocore_net_host_udp_reset();
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = "ping", .bytes = 4u);
    protocore_net_ip to;
    // Explicit casts take one octet each out of the word
    protocore_net_ip4_set(&to, (uint8_t)(dst >> 24), (uint8_t)(dst >> 16), (uint8_t)(dst >> 8), (uint8_t)dst);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_sendto(s_pcb, b, &to, 9u));
    protocore_net_pbuf_free(b);
    host_peer_pump();
    return (embed_bool)(protocore_net_host_dgram_n > 0u);
}

static unsigned probes(void)
{
    uint32_t target = 0u;
    return host_peer_echo_requests(&target);
}

// RFC 1122 sec 3.2.2.2: a datagram to the destination of the Redirect goes to the new gateway. Another destination
// keeps the default gateway.
void test_a_redirect_changes_the_first_hop_of_one_destination(void)
{
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
    const uint32_t before = host_peer_arp_target();
    TEST_ASSERT_NOT_EQUAL_HEX32(GATEWAY4_OTHER, before);
    host_peer_redirect(HOST_PEER_GATEWAY, GATEWAY4_FAR, GATEWAY4_OTHER);
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR + 1u));
    TEST_ASSERT_EQUAL_HEX32(before, host_peer_arp_target());
    (void)reaches(GATEWAY4_FAR);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY4_OTHER, host_peer_arp_target());
}

// Sec 3.2.2.2: "the source of the Redirect is not the current first-hop gateway" makes a host drop the message. A new
// gateway off the network of the interface does so too.
void test_a_redirect_of_another_host_changes_nothing(void)
{
    host_peer_redirect(HOST_PEER_IP, GATEWAY4_FAR, GATEWAY4_OTHER);
    host_peer_redirect(HOST_PEER_GATEWAY, GATEWAY4_FAR, GATEWAY4_FAR + 5u);
    host_peer_redirect(HOST_PEER_GATEWAY, 0u, GATEWAY4_OTHER);
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
    TEST_ASSERT_NOT_EQUAL_HEX32(GATEWAY4_OTHER, host_peer_arp_target());
}

// The table has a bounded number of rows. A Redirect takes the row of the Redirect before it. Thus each new one has
// effect, however many came.
void test_each_later_redirect_has_a_row(void)
{
    for (uint32_t i = 0u; i < 3u * IDEMIP_IP4_ROUTES; i++)
    {
        host_peer_redirect(HOST_PEER_GATEWAY, GATEWAY4_FAR + i, GATEWAY4_OTHER + (i % 100u));
        (void)reaches(GATEWAY4_FAR + i);
        TEST_ASSERT_EQUAL_HEX32(GATEWAY4_OTHER + (i % 100u), host_peer_arp_target());
    }
    // The one before the last lost its row, and it goes to the default gateway again.
    host_peer_redirect(HOST_PEER_GATEWAY, GATEWAY4_FAR, GATEWAY4_OTHER + 120u);
    host_peer_redirect(HOST_PEER_GATEWAY, GATEWAY4_FAR + 1u, GATEWAY4_OTHER + 121u);
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
    TEST_ASSERT_NOT_EQUAL_HEX32(GATEWAY4_OTHER + 120u, host_peer_arp_target());
}

// Sec 3.3.1.4: a host does not probe a gateway without a cause. After a time with no sign of life, a datagram through
// the gateway draws one Echo Request to it. The answer ends the probes.
void test_a_silent_gateway_gets_one_probe(void)
{
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
    TEST_ASSERT_EQUAL_UINT(0u, probes());
    host_peer_advance(IDEMIP_IP4_GATEWAY_REROUTE_MS + 1000u);
    TEST_ASSERT_EQUAL_UINT(0u, probes()); // the host sends nothing through the gateway
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
    host_peer_advance(10u);
    uint32_t target = 0u;
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_echo_requests(&target));
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_GATEWAY, target);
    for (unsigned i = 0u; i < 5u; i++)
    {
        host_peer_advance(IDEMIP_IP4_GATEWAY_PROBE_MS + 100u);
        TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
    }
    TEST_ASSERT_EQUAL_UINT(1u, probes());
}

// Sec 3.3.1.4: "ACKs of new data" show that the gateway works. Thus a connection that sends data draws no probe.
void test_a_connection_through_the_gateway_draws_no_probe(void)
{
    // With a mask of 32 bits, the peer is on another network.
    TEST_ASSERT_TRUE(protocore_net_set_addr4(HOST_PEER_STACK_IP, 0xFFFFFFFFu, HOST_PEER_GATEWAY));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    for (unsigned i = 0u; i < 6u; i++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, "x", 1u, 0u));
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
        host_peer_advance(IDEMIP_IP4_GATEWAY_REROUTE_MS / 3u);
    }
    TEST_ASSERT_EQUAL_UINT(0u, probes());
}

// Sec 3.3.1.5: the gateway of the Redirect does not answer. No ARP REPLY comes, and no Echo Reply. The host marks it as
// dead, and the datagrams go through the default gateway.
void test_a_dead_gateway_gives_way_to_the_other_one(void)
{
    host_peer_arp_mute(GATEWAY4_OTHER);
    host_peer_redirect(HOST_PEER_GATEWAY, GATEWAY4_FAR, GATEWAY4_OTHER);
    TEST_ASSERT_FALSE(reaches(GATEWAY4_FAR));
    embed_bool arrived = EMBED_FALSE;
    for (unsigned i = 0u; i < 20u && !arrived; i++)
    {
        host_peer_advance(IDEMIP_ARP_MAXPENDING_S * 1000u);
        arrived = reaches(GATEWAY4_FAR);
    }
    TEST_ASSERT_TRUE(arrived);
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
}

// RFC 1812 sec 5.3.12.3: the routes of an interface are in use again when its link comes back.
void test_the_routes_come_back_with_the_link(void)
{
    host_peer_link_set(EMBED_FALSE);
    host_peer_advance(100u);
    host_peer_link_set(EMBED_TRUE);
    host_peer_advance(100u);
    TEST_ASSERT_TRUE(reaches(GATEWAY4_FAR));
}
