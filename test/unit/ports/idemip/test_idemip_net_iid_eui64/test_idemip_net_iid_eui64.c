// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the idemIP adapter (src/ports/idemip/idemip_net.c) built with PROTOCORE_NET_IID_EUI64=1. The peer of
// test/core_setup/hal/host plays the router of the link.
//
// RFC 2464 sec 4 forms each interface identifier from the MAC. A duplicate link-local address says that another node of
// the link has the same MAC. RFC 4862 sec 5.4.5 then turns IPv6 off on the interface.

#include "host_link.h" // protocore_host_link_set_up
#include "ports/idemip/idemip_net.h"
#include "protocore_net_host.h"
#include "src/idemip.h"

#include "memoria_operor/memoria_operor.h"

#include <unity.h>

_Static_assert(PROTOCORE_NET_IID_EUI64 == 1, "this suite tests the EUI-64 identifiers");

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
}

// The link-local address of interface 0 into @p out. Its state, a PROTOCORE_NET_ADDR6_* value, or 0 where it has none.
static embed_u8 link_local_of(protocore_net_ip *out)
{
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        embed_u8 held = 0u;
        if (protocore_net_get_addr6(slot, out, &held) && idemip_ip6_addr_type(out->bytes) == IDEMIP_IP6_TYPE_LINK_LOCAL)
        {
            return held;
        }
    }
    return 0u;
}

// The count of IPv6 addresses of interface 0 in the state @p state, a PROTOCORE_NET_ADDR6_* value.
static unsigned addresses_in(embed_u8 state)
{
    unsigned count = 0u;
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip entry;
        embed_u8 held = 0u;
        if (protocore_net_get_addr6(slot, &entry, &held) && held == state)
        {
            count++;
        }
    }
    return count;
}

/** @brief The RFC 2464 sec 4 identifier of the MAC 02:00:00:00:00:01 of the host link, its U/L bit inverted. */
static const embed_u8 s_eui64[IDEMIP_IID_LEN] = {0x00u, 0x00u, 0x00u, 0xFFu, 0xFEu, 0x00u, 0x00u, 0x01u};

// The link goes down and comes up again. RFC 4862 sec 5.3: each address forms again at the new link, and DAD runs on
// it. The peer answers the next @p contends solicitations of DAD with one of its own.
static void relink(unsigned contends)
{
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_advance(500u);
    host_peer_dad_contend(contends);
    protocore_host_link_set_up(EMBED_TRUE);
    host_peer_advance(10000u);
}

// RFC 2464 sec 4: the link-local address and the global address both end in the EUI-64 of the MAC.
void test_each_identifier_is_the_eui64(void)
{
    protocore_net_ip global;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global));
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(s_eui64, link_local.bytes + 8, IDEMIP_IID_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(s_eui64, global.bytes + 8, IDEMIP_IID_LEN);
}

// RFC 4862 sec 5.4.5: a duplicate link-local address with the hardware address in it turns IPv6 off on the interface.
// No address stays, and a later advertisement forms none. A new link starts IPv6 again (sec 5.3).
void test_a_duplicate_turns_ipv6_off_until_the_next_link(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    relink(2u);
    host_peer_ra_send(0u);
    host_peer_advance(10000u);
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_TENTATIVE));
    relink(0u);
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(2u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
}

// RFC 4862 sec 5.4.5: with IPv6 off, the DHCPv6 client of the new link stops too, and it takes no address.
void test_a_duplicate_stops_the_dhcpv6_client(void)
{
    static const embed_u8 assigned[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                          0u,    0u,    0u,    0u,    0u, 0u, 0u, 0xD6u};
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dhcp6_server(assigned, EMBED_NULL, EMBED_NULL);
    host_peer_ra_flags_send(IDEMIP_ICMP6_RA_FLAG_M);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(3u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    relink(2u);
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_dhcp6_requests());
}
