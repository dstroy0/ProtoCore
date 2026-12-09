// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Host tests for the DHCPv4 client of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the DHCP server and the other hosts.
//
// RFC 2131 sec 4.4.1 checks an acked address before the client uses it, and sends a DHCPDECLINE when another host
// holds it. RFC 5227 sec 2.1 makes that check ARP Probes, sec 2.3 announces the address, and sec 2.4 defends it.
// RFC 2131 Figure 5 restarts the configuration after a DHCPNAK.

#include "ports/idemip/idemip_net.h" // protocore_net_set_addr4, protocore_net_get_addr4
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_ACD_PROBE_NUM, IDEMIP_ACD_ANNOUNCE_NUM

#include <unity.h>

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
}

// The address that interface 0 holds, or 0 where it holds none.
static uint32_t held_address(void)
{
    uint32_t address = 0u;
    if (!protocore_net_get_addr4(&address, NULL, NULL))
    {
        return 0u;
    }
    return address;
}

// RFC 5227 sec 2.1: the host sends PROBE_NUM ARP Probes before it uses the address. Sec 2.3 then announces it
// ANNOUNCE_NUM times. The interface takes the address at the first announcement and not before.
void test_a_lease_is_probed_before_the_interface_takes_it(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, host_peer_arp_probes());
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_arp_announcements());
    host_peer_advance(3000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_ANNOUNCE_NUM, host_peer_arp_announcements());
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_dhcp_declines());
}

// RFC 2131 sec 4.4.1: where the check finds the address in use, the client MUST send a DHCPDECLINE, and does not use
// the address. The peer answers for each address of the network but HOST_PEER_STACK_IP. Thus it answers the probes.
void test_a_probe_conflict_declines_the_lease(void)
{
    const uint32_t taken = HOST_PEER_STACK_IP + 1u;
    TEST_ASSERT_FALSE(host_peer_dhcp_lease(taken, 0u));
    TEST_ASSERT_TRUE(host_peer_dhcp_declines() >= 1u);
    TEST_ASSERT_NOT_EQUAL_UINT32(taken, held_address());
}

// RFC 5227 sec 2.4 (b): the first conflict draws one defensive announcement, and the address stays. A second conflict
// in DEFEND_INTERVAL ends the use of the address. RFC 2131 sec 4.4.1 then declines it to the server.
void test_a_second_conflict_gives_the_lease_up(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    host_peer_advance(3000u);
    const unsigned announced = host_peer_arp_announcements();
    host_peer_arp_announce(HOST_PEER_STACK_IP);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_UINT(announced + 1u, host_peer_arp_announcements());
    TEST_ASSERT_EQUAL_UINT32(HOST_PEER_STACK_IP, held_address());
    host_peer_arp_announce(HOST_PEER_STACK_IP);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_UINT32(0u, held_address());
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_dhcp_declines());
}

// RFC 2131 Figure 5 and sec 3.1: a DHCPNAK takes the client back to INIT, and it restarts the configuration. Thus the
// next exchange gets the lease.
void test_a_dhcpnak_restarts_the_configuration(void)
{
    host_peer_dhcp_nak(1u);
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
}
