// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DHCPv6 client of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the router and the DHCPv6 server of the link.
//
// RFC 4861 sec 4.2: the M flag of a Router Advertisement says that addresses come from DHCPv6. The O flag says that
// other configuration does. RFC 8415 sec 18.2.1 takes an address by Solicit and Request. Sec 18.2.6 takes the other
// configuration alone by Information-request. Sec 18.2.8 declines an address that Duplicate Address Detection finds in
// use.

#include "host_link.h"                     // protocore_host_link_set_up
#include "memoria_operor/memoria_operor.h" // memor.cmp
#include "ports/idemip/idemip_net.h"       // protocore_net_get_addr6
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_ICMP6_RA_FLAG_M, IDEMIP_ICMP6_RA_FLAG_O

#include <unity.h>

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
}

// The address of each IA_NA of the server, inside the prefix of the peer.
static const embed_u8 s_assigned[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xD6u};

// The name server and the time server of each Reply.
static const embed_u8 s_dns[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x53u};
static const embed_u8 s_ntp[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x7Bu};

// The state of @p address on interface 0, 0 where the interface does not hold it.
static embed_u8 held_state(const embed_u8 *address)
{
    for (embed_u8 slot = 0u; slot < 16u; slot++)
    {
        protocore_net_ip entry;
        embed_u8 state = 0u;
        if (protocore_net_get_addr6(slot, &entry, &state) && protocore_net_ip_is_v6(&entry) &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = entry.bytes, .other = address, .bytes = 16u) == 0)
        {
            return state;
        }
    }
    return 0u;
}

// RFC 8415 sec 18.2.1: an M flag starts the client with a Solicit. The Advertise of the peer has a Preference of 255.
// Thus the Request goes at once. Sec 18.2.10.1 gives the address of the IA_NA to the interface through Duplicate
// Address Detection. The Reply also gives the name server and the time server.
void test_an_m_flag_takes_the_address_of_the_ia_na(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(s_assigned, s_dns, s_ntp);
    host_peer_ra_flags_send(IDEMIP_ICMP6_RA_FLAG_M);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_dhcp6_requests());
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_dhcp6_info_requests());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, held_state(s_assigned));
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v6(&server));
    TEST_ASSERT_EQUAL_MEMORY(s_dns, server.bytes, 16u);
    TEST_ASSERT_TRUE(protocore_net_ntp_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v6(&server));
    TEST_ASSERT_EQUAL_MEMORY(s_ntp, server.bytes, 16u);
}

// RFC 8415 sec 18.2.6: an O flag without M starts the client with an Information-request. It takes no address, and
// the Reply gives the time server.
void test_an_o_flag_alone_takes_the_servers_and_no_address(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(EMBED_NULL, s_dns, s_ntp);
    host_peer_ra_flags_send(IDEMIP_ICMP6_RA_FLAG_O);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_dhcp6_info_requests());
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_dhcp6_requests());
    TEST_ASSERT_EQUAL_UINT8(0u, held_state(s_assigned));
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_ntp_server_get(&server));
    TEST_ASSERT_EQUAL_MEMORY(s_ntp, server.bytes, 16u);
}

// An advertisement with neither flag starts no client (RFC 4861 sec 4.2).
void test_no_flag_starts_no_client(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(s_assigned, s_dns, s_ntp);
    host_peer_ra_flags_send(0u);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_dhcp6_requests());
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_dhcp6_info_requests());
}

// RFC 8415 sec 18.2.8: the server gives the address of the peer itself. The peer answers the solicitation of
// Duplicate Address Detection. Thus the client declines the address, and the interface does not use it.
void test_an_address_in_use_draws_a_decline(void)
{
    static const embed_u8 taken[16] = HOST_PEER_IP6;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(taken, s_dns, s_ntp);
    host_peer_ra_flags_send(IDEMIP_ICMP6_RA_FLAG_M);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_dhcp6_declines());
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_NET_ADDR6_PREFERRED, held_state(taken));
}

// The client holds an address and both servers. Then the server stops the two options, and the client renews at T1.
// The peer gives a preferred lifetime of 3600 s, and T1 is half of it (RFC 9915 sec 21.4).
static void bind_then_renew_with_no_server(void)
{
    host_peer_dhcp6_server(s_assigned, EMBED_NULL, EMBED_NULL);
    host_peer_advance(1900u * 1000u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, held_state(s_assigned));
}

static void bind_with_both_servers(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(s_assigned, s_dns, s_ntp);
    host_peer_ra_flags_send(IDEMIP_ICMP6_RA_FLAG_M);
    host_peer_advance(5000u);
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_ntp_server_get(&server));
    TEST_ASSERT_EQUAL_MEMORY(s_ntp, server.bytes, 16u);
}

// RFC 9915 sec 18.2.10.5: a Reply with no option 23 and no option 56 revokes the servers of the last one. The client
// "MUST stop using the configured NTP server address".
void test_rfc9915_s18_2_10_5_a_reply_with_no_server_revokes_the_last_ones(void)
{
    bind_with_both_servers();
    bind_then_renew_with_no_server();
    protocore_net_ip server;
    TEST_ASSERT_FALSE(protocore_net_ntp_server_get(&server));
    TEST_ASSERT_FALSE(protocore_net_dns_server_get(&server));
}

// The application gave the name server. Thus no Reply revokes it.
void test_a_reply_revokes_no_server_of_the_application(void)
{
    bind_with_both_servers();
    protocore_net_ip mine;
    protocore_net_ip4_set(&mine, 192u, 0u, 2u, 53u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_dns_server_set(&mine));
    bind_then_renew_with_no_server();
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&server));
    TEST_ASSERT_EQUAL_MEMORY(mine.bytes, server.bytes, 4u);
}

// A DHCPv4 lease gave both servers ahead of DHCPv6. They come back when the Reply revokes those of DHCPv6.
void test_a_revoked_server_gives_way_to_the_one_of_the_dhcpv4_lease(void)
{
    static const embed_u32 DNS4 = 0xC0000235u; // 192.0.2.53
    static const embed_u32 NTP4 = 0xC000027Bu; // 192.0.2.123
    host_peer_dhcp_options(NTP4, 0u, 0u, 0u);
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, DNS4));
    host_peer_dhcp_off(); // thus no renewal of the lease gives the servers again
    bind_with_both_servers();
    bind_then_renew_with_no_server();
    static const embed_u8 DNS4_OCTETS[4] = {192u, 0u, 2u, 53u};
    static const embed_u8 NTP4_OCTETS[4] = {192u, 0u, 2u, 123u};
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&server));
    TEST_ASSERT_EQUAL_MEMORY(DNS4_OCTETS, server.bytes, 4u);
    TEST_ASSERT_TRUE(protocore_net_ntp_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&server));
    TEST_ASSERT_EQUAL_MEMORY(NTP4_OCTETS, server.bytes, 4u);
}

// RFC 8106 sec 5.3.1: a name server of DHCP goes before one of a Router Advertisement. The one of the router comes back
// when a Reply revokes that of DHCPv6.
void test_the_name_server_of_dhcpv6_goes_before_that_of_the_router(void)
{
    static const embed_u8 router_dns[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                            0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x0Au};
    host_peer_ra_dns_send(router_dns, 0xFFFFFFFFu);
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_EQUAL_MEMORY(router_dns, server.bytes, 16u);
    bind_with_both_servers();
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_EQUAL_MEMORY(s_dns, server.bytes, 16u);
    bind_then_renew_with_no_server();
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_EQUAL_MEMORY(router_dns, server.bytes, 16u);
}

// RFC 8415 sec 18.2.10.1 and RFC 4862 sec 5.5.4: the address has the lifetimes of the Reply that gave it. The peer
// gives a preferred lifetime of 3600 s and a valid lifetime of 7200 s, and then it answers nothing.
void test_the_address_has_the_lifetimes_of_the_lease(void)
{
    bind_with_both_servers();
    host_peer_dhcp6_off();
    host_peer_advance(3550u * 1000u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, held_state(s_assigned));
    host_peer_advance(100u * 1000u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_DEPRECATED, held_state(s_assigned));
    host_peer_advance(3600u * 1000u);
    TEST_ASSERT_EQUAL_UINT8(0u, held_state(s_assigned));
}

// RFC 8415 sec 18.2.10.1: the Reply to a Renew gives the two lifetimes again. The renewal at 1800 s keeps the address
// preferred past the first 3600 s.
void test_a_renewal_gives_new_lifetimes(void)
{
    bind_with_both_servers();
    host_peer_advance(1900u * 1000u);
    host_peer_dhcp6_off();
    host_peer_advance(2000u * 1000u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, held_state(s_assigned));
}

// RFC 8415 sec 18.2.12: a link that comes up can be another link. The client gives its address up, and then it asks the
// servers of the new link.
void test_a_new_link_starts_the_client_again(void)
{
    bind_with_both_servers();
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_UINT8(0u, held_state(s_assigned));
    protocore_host_link_set_up(EMBED_TRUE);
    host_peer_advance(10000u);
    TEST_ASSERT_EQUAL_UINT(2u, host_peer_dhcp6_requests());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, held_state(s_assigned));
}

// RFC 8415 sec 18.2.8: a duplicate of another address of the interface draws no Decline.
void test_a_duplicate_of_another_address_draws_no_decline(void)
{
    bind_with_both_servers();
    host_peer_dad_contend(1u);
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_MEDIUM);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_dhcp6_declines());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, held_state(s_assigned));
}

// RFC 9915 sec 16: "Clients SHOULD NOT accept multicast messages." A Reply to All_Nodes gives the client nothing.
void test_rfc9915_s16_a_reply_to_a_multicast_address_is_discarded(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(EMBED_NULL, s_dns, s_ntp);
    host_peer_dhcp6_reply_multicast(EMBED_TRUE);
    host_peer_ra_flags_send(IDEMIP_ICMP6_RA_FLAG_O);
    host_peer_advance(5000u);
    TEST_ASSERT_NOT_EQUAL(0u, host_peer_dhcp6_info_requests());
    protocore_net_ip server;
    TEST_ASSERT_FALSE(protocore_net_ntp_server_get(&server));
    // The control: the same Reply to the address of the client gives the server
    host_peer_dhcp6_reply_multicast(EMBED_FALSE);
    host_peer_advance(10000u);
    TEST_ASSERT_TRUE(protocore_net_ntp_server_get(&server));
}
