// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DHCPv4 client of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the DHCP server and the other hosts.
//
// RFC 2131 sec 4.4.1 checks an acked address before the client uses it, and sends a DHCPDECLINE when another host
// holds it. RFC 5227 sec 2.1 makes that check ARP Probes, sec 2.3 announces the address, and sec 2.4 defends it.
// RFC 2131 Figure 5 restarts the configuration after a DHCPNAK.

#include "ports/idemip/idemip_net.h" // protocore_net_set_addr4, protocore_net_get_addr4
#include "protocore_net_host.h"
#include "src/idemip.h"                         // IDEMIP_ACD_PROBE_NUM, IDEMIP_ACD_ANNOUNCE_NUM
#include "test/core_setup/hal/host/host_link.h" // protocore_host_link_mac, protocore_host_link_set_up

#include <unity.h>

// Past T1 of the lease of the peer, which is half of its 3600 seconds and a random part (RFC 2131 sec 4.4.5).
#define DHCP_T1_MS 1900000u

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

// The four octets at @p bytes as one word in host order.
static embed_u32 net_word(const embed_u8 *bytes)
{
    return ((embed_u32)bytes[0] << 24) | ((embed_u32)bytes[1] << 16) | ((embed_u32)bytes[2] << 8) | (embed_u32)bytes[3];
}

// Sends one datagram to 198.51.100.9, which is not on the link. The stack then resolves the next hop of its route.
static void send_off_link(void)
{
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = "ping", .bytes = 4u);
    protocore_net_ip to;
    protocore_net_ip4_set(&to, 198u, 51u, 100u, 9u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_sendto(pcb, b, &to, 9u));
    protocore_net_pbuf_free(b);
    protocore_net_udp_remove(pcb);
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
    const embed_u32 taken = HOST_PEER_STACK_IP + 1u;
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

// RFC 2132 sec 8.3: option 42 lists the NTP servers in order of preference. The first one is the time server of the
// lease.
void test_option_42_gives_the_time_server(void)
{
    host_peer_dhcp_options(HOST_PEER_IP, 0u, 0u, 0u);
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_ntp_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&server));
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_IP, net_word(server.bytes));
}

// RFC 3442: a datagram into the subnet of an option 121 route goes to the router of that route, and not to the
// default gateway. The router is an address that the stack has not resolved. Thus the stack resolves it.
void test_an_option_121_route_gives_the_next_hop(void)
{
    const embed_u32 router = 0xC000024Du;
    host_peer_dhcp_options(0u, 0xC6336400u, 24u, router);
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    send_off_link();
    TEST_ASSERT_EQUAL_HEX32(router, host_peer_arp_target());
}

// RFC 2131 sec 4.4.5: the client renews its lease at T1, which is half of the 3600 seconds of the lease here. The
// DHCPACK carries the parameters of the network again. A new mask and a new router take the place of the old ones,
// and the address stays in use with no new probe.
void test_a_renewal_changes_the_mask_and_the_router(void)
{
    const embed_u32 router = HOST_PEER_IP;
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    const unsigned probes = host_peer_arp_probes();
    host_peer_dhcp_network(0xFFFF0000u, router);
    host_peer_advance(DHCP_T1_MS);
    embed_u32 address = 0u;
    embed_u32 mask = 0u;
    embed_u32 gateway = 0u;
    TEST_ASSERT_TRUE(protocore_net_get_addr4(&address, &mask, &gateway));
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, address);
    TEST_ASSERT_EQUAL_HEX32(0xFFFF0000u, mask);
    TEST_ASSERT_EQUAL_HEX32(router, gateway);
    TEST_ASSERT_EQUAL_UINT(probes, host_peer_arp_probes());
}

// RFC 3442: the routes of the DHCPACK of a renewal replace the routes of the last one.
void test_a_renewal_changes_the_routes(void)
{
    const embed_u32 router = 0xC000024Du;
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    host_peer_dhcp_options(0u, 0xC6336400u, 24u, router);
    host_peer_advance(DHCP_T1_MS);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
    send_off_link();
    TEST_ASSERT_EQUAL_HEX32(router, host_peer_arp_target());
}

// RFC 2131 sec 4.4.5: a client that gets no answer up to the end of its lease stops its use of the address.
void test_the_end_of_a_lease_takes_the_address_away(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    host_peer_dhcp_off();
    host_peer_advance(DHCP_T1_MS);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
    host_peer_advance(DHCP_T1_MS);
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
}

// RFC 4361 sec 6.1: each message carries option 61 of type 255, then the IAID, then the DUID. The DUID is the DUID-LL
// of RFC 8415 sec 11.4, which the DHCPv6 client sends too. The IAID is the last four octets of the link-layer address.
void test_each_message_carries_the_rfc_4361_client_identifier(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    const embed_u8 *const mac = protocore_host_link_mac();
    embed_u8 expected[1u + 4u + 4u + IDEMIP_MAC_LEN] = {IDEMIP_DHCP4_CLIENT_ID_TYPE_DUID};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = expected + 1u, .src = mac + IDEMIP_MAC_LEN - 4u, .bytes = 4u);
    expected[6] = 3u;
    expected[8] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = expected + 9u, .src = mac, .bytes = IDEMIP_MAC_LEN);
    embed_u8 sent[255];
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(expected), host_peer_dhcp_client_id(sent, EMBED_SIZEOF(sent)));
    TEST_ASSERT_EQUAL_MEMORY(expected, sent, EMBED_SIZEOF(expected));
}

// RFC 3442: a client that gets option 121 ignores the router of option 3. The route of width 0 gives the default
// router.
void test_the_default_route_of_option_121_goes_before_option_3(void)
{
    const embed_u32 router = 0xC000024Du;
    host_peer_dhcp_options(0u, 0u, HOST_PEER_ROUTE_DEFAULT, router);
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    embed_u32 gateway = 0u;
    TEST_ASSERT_TRUE(protocore_net_get_addr4(EMBED_NULL, EMBED_NULL, &gateway));
    TEST_ASSERT_EQUAL_HEX32(router, gateway);
    send_off_link();
    TEST_ASSERT_EQUAL_HEX32(router, host_peer_arp_target());
}

// RFC 3442: a route with a router of 0.0.0.0 is a subnet on the link. The stack then resolves the destination itself.
void test_an_option_121_route_with_no_router_is_on_the_link(void)
{
    host_peer_dhcp_options(0u, 0xC6336400u, 24u, 0u);
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    send_off_link();
    TEST_ASSERT_EQUAL_HEX32(0xC6336409u, host_peer_arp_target());
}

// RFC 2131 sec 4.4.5: a server can answer a renewal with a new address. The old address goes away. Another host holds
// the new one here, and the client declines it (sec 4.4.1).
void test_a_renewal_with_a_new_address_ends_the_old_one(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    host_peer_dhcp_serve(HOST_PEER_STACK_IP + 1u);
    host_peer_advance(DHCP_T1_MS);
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
    TEST_ASSERT_TRUE(host_peer_dhcp_declines() >= 1u);
}

// RFC 5227 sec 2.4 (b): two conflicts end the use of the address while the client renews its lease also. The client
// starts again from INIT, and the next exchange gives it an address (RFC 2131 Figure 5).
void test_a_conflict_in_a_renewal_starts_the_client_again(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    host_peer_dhcp_off();
    host_peer_advance(DHCP_T1_MS);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
    host_peer_arp_announce(HOST_PEER_STACK_IP);
    host_peer_advance(500u);
    host_peer_arp_announce(HOST_PEER_STACK_IP);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
    host_peer_dhcp_serve(HOST_PEER_STACK_IP);
    host_peer_advance(90000u);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
}

// A link that goes down ends the use of the address. The next link can be another network, and the client starts again
// there (RFC 2131 sec 3.7).
void test_a_new_link_starts_the_client_again(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    const unsigned probes = host_peer_arp_probes();
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_HEX32(0u, held_address());
    protocore_host_link_set_up(EMBED_TRUE);
    host_peer_advance(40000u);
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, held_address());
    TEST_ASSERT_EQUAL_UINT(probes + IDEMIP_ACD_PROBE_NUM, host_peer_arp_probes());
}
