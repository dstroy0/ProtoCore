// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Neighbor Discovery of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the router of the link.
//
// RFC 4861 sec 6.3.7: a host sends Router Solicitations until a router answers. RFC 7559 sec 2 sets the time between
// them, and doubles it after each one. RFC 9131 sec 6.1.2: a host announces a new global address to the routers. RFC
// 7048 sec 3 keeps a neighbor that does not answer, in the UNREACHABLE state.

#include "ports/idemip/idemip_net.h" // the UDP calls of the adapter
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT

#include "memoria_operor/memoria_operor.h"

#include <unity.h>

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
}

/** @brief The local port of the datagrams of this suite. */
#define ND6_TEST_PORT 5406u

// One datagram of four octets from @p pcb to the global address of the peer, port 9. True where the peer took it.
static embed_bool send_to_peer(const protocore_udp_pcb *pcb)
{
    protocore_net_host_udp_reset();
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = "ping", .bytes = 4u);
    const protocore_net_ip to = {PROTOCORE_NET_TYPE_V6, HOST_PEER_IP6};
    const protocore_net_err sent = protocore_net_udp_sendto(pcb, b, &to, 9u);
    protocore_net_pbuf_free(b);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, sent);
    host_peer_advance(100u);
    for (size_t i = 0u; i < protocore_net_host_dgram_n; i++)
    {
        if (protocore_net_host_dgrams[i].src_port == ND6_TEST_PORT)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 7559 sec 2: each time between two Router Solicitations is the time before it doubled, with a random factor of
// 0.1 at most either way. Thus each one is 1.9 to 2.1 times the one before. The clock moves in steps of 0.1 s. Thus
// each bound has 0.1 s more. The start of the case runs the clock and sets it back. Thus the case measures only the
// Solicitations that go after the start.
void test_router_solicitations_back_off(void)
{
    const unsigned first = host_peer_router_solicits();
    host_peer_advance(100000u);
    const unsigned last = host_peer_router_solicits();
    TEST_ASSERT_TRUE_MESSAGE(last >= first + 3u && last <= HOST_PEER_RS_LOG, "too few Router Solicitations to measure");
    for (unsigned index = first + 2u; index < last; index++)
    {
        const uint32_t before = host_peer_router_solicit_ms(index - 1u) - host_peer_router_solicit_ms(index - 2u);
        const uint32_t after = host_peer_router_solicit_ms(index) - host_peer_router_solicit_ms(index - 1u);
        TEST_ASSERT_TRUE_MESSAGE(after * 10u >= before * 19u - 10u * 100u, "a time between two did not double");
        TEST_ASSERT_TRUE_MESSAGE(after * 10u <= before * 21u + 10u * 100u, "a time between two grew past double");
    }
}

// RFC 4861 sec 6.3.7: an advertisement with a Router Lifetime that is not 0 stops the Router Solicitations.
void test_a_router_advertisement_stops_the_solicitations(void)
{
    host_peer_advance(2500u);
    const unsigned sent = host_peer_router_solicits();
    host_peer_ra_send(0u);
    host_peer_advance(60000u);
    TEST_ASSERT_EQUAL_UINT(sent, host_peer_router_solicits());
}

// RFC 9131 sec 6.1.2: a new global address draws an unsolicited Neighbor Advertisement to the all-routers group, then
// one more each RetransTimer, MAX_NEIGHBOR_ADVERTISEMENT in all. The host is no router, and the address is in
// the preferred state. Thus the R, S and O flags are clear. A link-local address draws none.
void test_a_new_global_address_is_announced_to_the_routers(void)
{
    uint8_t flags = 0xFFu;
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_unsolicited_nas(&flags));
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT, host_peer_unsolicited_nas(&flags));
    TEST_ASSERT_EQUAL_HEX8(0u, flags);
    host_peer_advance(10000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT, host_peer_unsolicited_nas(&flags));
}

// RFC 7048 sec 3: an entry in PROBE that gets no answer goes UNREACHABLE. It keeps its link-layer address, and the
// frames go on to that address. While the entry is in use, the solicitations go to the solicited-node group. The
// time between two grows by BACKOFF_MULTIPLE each time. Thus each time is more than the time before it.
void test_an_unanswered_neighbor_goes_unreachable(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, ND6_TEST_PORT));
    TEST_ASSERT_TRUE(send_to_peer(pcb));
    host_peer_ns_silent(EMBED_TRUE);
    // ReachableTime runs out, and the entry goes STALE. A frame moves it to DELAY, then to PROBE, and the probes go
    // without an answer.
    host_peer_advance(60000u);
    TEST_ASSERT_TRUE(send_to_peer(pcb));
    host_peer_advance(10000u);
    const unsigned first = host_peer_ns_multicasts();
    for (unsigned second = 0u; second < 40u; second++)
    {
        TEST_ASSERT_TRUE_MESSAGE(send_to_peer(pcb), "a frame to an UNREACHABLE neighbor did not go");
        host_peer_advance(1000u);
    }
    const unsigned last = host_peer_ns_multicasts();
    TEST_ASSERT_TRUE_MESSAGE(last >= first + 3u && last <= HOST_PEER_NS_LOG, "too few multicast solicitations");
    for (unsigned index = first + 2u; index < last; index++)
    {
        const uint32_t before = host_peer_ns_multicast_ms(index - 1u) - host_peer_ns_multicast_ms(index - 2u);
        const uint32_t after = host_peer_ns_multicast_ms(index) - host_peer_ns_multicast_ms(index - 1u);
        TEST_ASSERT_TRUE_MESSAGE(after > before, "a time between two solicitations did not grow");
    }
    protocore_net_udp_remove(pcb);
}
