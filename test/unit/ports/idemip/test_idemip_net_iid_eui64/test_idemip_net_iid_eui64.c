// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the idemIP adapter (src/ports/idemip/idemip_net.c) built with PROTOCORE_NET_IID_EUI64=1. The peer of
// test/core_setup/hal/host plays the router of the link.
//
// RFC 2464 sec 4 forms each interface identifier from the MAC. RFC 4862 sec 5.4.5 keeps a duplicate address in the
// duplicate state.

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
static uint8_t link_local_of(protocore_net_ip *out)
{
    for (uint8_t slot = 0u; slot < (uint8_t)IDEMIP_IP6_ADDRESSES; slot++)
    {
        uint8_t held = 0u;
        if (protocore_net_get_addr6(slot, out, &held) && idemip_ip6_addr_type(out->bytes) == IDEMIP_IP6_TYPE_LINK_LOCAL)
        {
            return held;
        }
    }
    return 0u;
}

// The count of IPv6 addresses of interface 0 in the state @p state, a PROTOCORE_NET_ADDR6_* value.
static unsigned addresses_in(uint8_t state)
{
    unsigned count = 0u;
    for (uint8_t slot = 0u; slot < (uint8_t)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip entry;
        uint8_t held = 0u;
        if (protocore_net_get_addr6(slot, &entry, &held) && held == state)
        {
            count++;
        }
    }
    return count;
}

/** @brief The RFC 2464 sec 4 identifier of the MAC 02:00:00:00:00:01 of the host link, its U/L bit inverted. */
static const uint8_t s_eui64[IDEMIP_IID_LEN] = {0x00u, 0x00u, 0x00u, 0xFFu, 0xFEu, 0x00u, 0x00u, 0x01u};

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

// RFC 4862 sec 5.4.5: a duplicate address stays in the duplicate state. No other address forms in its place.
void test_a_duplicate_stays(void)
{
    host_peer_dad_contend(1u);
    TEST_ASSERT_FALSE(host_peer_ipv6_up(NULL));
    host_peer_advance(10000u);
    TEST_ASSERT_EQUAL_UINT(1u, addresses_in(PROTOCORE_NET_ADDR6_DUPLICATE));
}
