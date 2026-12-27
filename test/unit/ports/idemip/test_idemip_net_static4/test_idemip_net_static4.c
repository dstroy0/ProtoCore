// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the static IPv4 address of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the other hosts on the link.
//
// RFC 5227 sec 2.1 probes each address before the host uses it, and the address can come from manual configuration.
// Sec 2.3 puts the address in use at the first announcement, and sec 2.4 defends it.

#include "ports/idemip/idemip_net.h" // protocore_net_set_addr4, protocore_net_get_addr4
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_ACD_PROBE_NUM

#include <unity.h>

/** @brief RFC 5227 sec 2.1.1 and sec 2.3: past the longest wait from a claim to its first announcement. */
#define STATIC4_CLAIM_MS 9000u

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
}

// The address that interface 0 holds, or 0 where it holds none.
static embed_u32 held_address(void)
{
    embed_u32 address = 0u;
    if (!protocore_net_get_addr4(&address, EMBED_NULL, EMBED_NULL))
    {
        return 0u;
    }
    return address;
}

// RFC 5227 sec 2.1: the host sends PROBE_NUM ARP Probes before it uses the address. The call returns at once, and the
// interface takes the address at the first announcement.
void test_a_static_address_is_probed_before_the_interface_takes_it(void)
{
    TEST_ASSERT_TRUE(protocore_net_set_addr4(0u, 0u, 0u));
    TEST_ASSERT_TRUE(protocore_net_set_addr4(HOST_PEER_STACK_IP, HOST_PEER_MASK, HOST_PEER_GATEWAY));
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
    host_peer_advance(STATIC4_CLAIM_MS);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, host_peer_arp_probes());
    TEST_ASSERT_TRUE(host_peer_arp_announcements() >= 1u);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
}

// RFC 5227 sec 2.1.1: a reply to a probe shows that another host holds the address, and the host MUST NOT use it. The
// peer answers for each address of the network but HOST_PEER_STACK_IP. Thus it answers the probes.
void test_a_probe_conflict_keeps_the_static_address_off(void)
{
    TEST_ASSERT_TRUE(protocore_net_set_addr4(HOST_PEER_STACK_IP + 1u, HOST_PEER_MASK, HOST_PEER_GATEWAY));
    host_peer_advance(STATIC4_CLAIM_MS);
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_arp_announcements());
}

// RFC 5227 sec 2.4 (b): the first conflict draws one defensive announcement, and the address stays. A second conflict
// in DEFEND_INTERVAL ends the use of the address.
void test_a_second_conflict_takes_the_static_address_away(void)
{
    host_peer_arp_announce(HOST_PEER_STACK_IP);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_arp_announcements());
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
    host_peer_arp_announce(HOST_PEER_STACK_IP);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
}

// An address that holds its claim stays on the interface when the caller sets it again, and draws no new probe.
void test_the_same_address_again_keeps_its_claim(void)
{
    TEST_ASSERT_TRUE(protocore_net_set_addr4(HOST_PEER_STACK_IP, HOST_PEER_MASK, HOST_PEER_GATEWAY));
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_arp_probes());
}
