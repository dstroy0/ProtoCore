// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Neighbor Discovery of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the router of the link.
//
// RFC 4861 sec 6.3.7: a host sends Router Solicitations until a router answers. RFC 7559 sec 2 sets the time between
// them, and doubles it after each one. RFC 9131 sec 6.1.2: a host announces a new global address to the routers. RFC
// 7048 sec 3 keeps a neighbor that does not answer, in the UNREACHABLE state.

#include "host_link.h"               // protocore_host_link_set_up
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
    for (embed_word i = 0u; i < protocore_net_host_dgram_n; i++)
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
        const embed_u32 before = host_peer_router_solicit_ms(index - 1u) - host_peer_router_solicit_ms(index - 2u);
        const embed_u32 after = host_peer_router_solicit_ms(index) - host_peer_router_solicit_ms(index - 1u);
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
    embed_u8 flags = 0xFFu;
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_unsolicited_nas(&flags));
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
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
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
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
        const embed_u32 before = host_peer_ns_multicast_ms(index - 1u) - host_peer_ns_multicast_ms(index - 2u);
        const embed_u32 after = host_peer_ns_multicast_ms(index) - host_peer_ns_multicast_ms(index - 1u);
        TEST_ASSERT_TRUE_MESSAGE(after > before, "a time between two solicitations did not grow");
    }
    protocore_net_udp_remove(pcb);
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

// RFC 7527 sec 4.1: each solicitation of Duplicate Address Detection carries a random nonce in a Nonce option.
void test_each_dad_solicitation_carries_a_nonce(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    embed_u8 nonce[IDEMIP_DAD_NONCE_LEN];
    unsigned with_nonce = 0u;
    const unsigned sent = host_peer_dad_solicits(nonce, &with_nonce);
    TEST_ASSERT_TRUE(sent >= 1u);
    TEST_ASSERT_EQUAL_UINT(sent, with_nonce);
}

// RFC 7527 sec 4.2: a solicitation with a nonce of this node is its own, come back on a link that loops. The node
// drops it, and the address is no duplicate. The come back starts another round of MAX_MULTICAST_SOLICIT probes.
void test_an_own_solicitation_come_back_is_no_duplicate(void)
{
    host_peer_dad_echo(1u);
    (void)host_peer_ipv6_up(EMBED_NULL);
    host_peer_advance(10000u);
    embed_u8 nonce[IDEMIP_DAD_NONCE_LEN];
    unsigned with_nonce = 0u;
    TEST_ASSERT_TRUE(host_peer_dad_solicits(nonce, &with_nonce) >= 1u + IDEMIP_ND6_MAX_MULTICAST_SOLICIT);
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_DUPLICATE));
    TEST_ASSERT_TRUE(addresses_in(PROTOCORE_NET_ADDR6_PREFERRED) >= 2u);
}

// RFC 4862 sec 5.4.3: a solicitation of another node for a tentative address, with a nonce that this node did not
// send, makes the address a duplicate. RFC 7217 sec 6 forms the next address, which has a test of its own. Thus three
// solicitations go out for the two addresses. test_idemip_net_iid covers the identifiers.
void test_another_nodes_solicitation_makes_a_duplicate(void)
{
    host_peer_dad_contend(1u);
    (void)host_peer_ipv6_up(EMBED_NULL);
    host_peer_advance(10000u);
    embed_u8 nonce[IDEMIP_DAD_NONCE_LEN];
    unsigned with_nonce = 0u;
    TEST_ASSERT_EQUAL_UINT(3u, host_peer_dad_solicits(nonce, &with_nonce));
    TEST_ASSERT_EQUAL_UINT(2u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_TENTATIVE));
}

// RFC 4862 sec 5.3: a link that comes up can be another link. Thus no address stays on the interface past its link.
void test_no_address_stays_past_its_link(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(2u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_advance(500u);
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
}

/** @brief The name server of the router: 2001:db8::a. */
static const embed_u8 s_router_dns[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                           0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x0Au};

// RFC 8106 sec 5.1: the name server of a Router Advertisement serves the resolver. A Lifetime of 0 says that hosts must
// not use the server any more.
void test_the_name_server_of_a_router_serves_the_resolver(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_net_ip server;
    TEST_ASSERT_FALSE(protocore_net_dns_server_get(&server));
    host_peer_ra_dns_send(s_router_dns, 600u);
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v6(&server));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(s_router_dns, server.bytes, IDEMIP_IP6_ADDR_LEN);
    host_peer_ra_dns_send(s_router_dns, 0u);
    TEST_ASSERT_FALSE(protocore_net_dns_server_get(&server));
}

// RFC 8106 sec 5.1: the server goes away at the end of its Lifetime.
void test_the_name_server_of_a_router_ends_with_its_lifetime(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_ra_dns_send(s_router_dns, 600u);
    host_peer_advance(590u * 1000u);
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    host_peer_advance(20u * 1000u);
    TEST_ASSERT_FALSE(protocore_net_dns_server_get(&server));
}

// The application gave the name server. Thus no advertisement takes its place, and none revokes it.
void test_the_name_server_of_a_router_takes_no_place_of_another(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_net_ip mine;
    protocore_net_ip4_set(&mine, 192u, 0u, 2u, 53u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_dns_server_set(&mine));
    host_peer_ra_dns_send(s_router_dns, 600u);
    host_peer_ra_dns_send(s_router_dns, 0u);
    protocore_net_ip server;
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&server));
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&server));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mine.bytes, server.bytes, 4u);
}

/** @brief An address that neither prefix of the link covers: 2001:db8:ff::1. */
static const embed_u8 s_off_link[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0xFFu, 0u, 0u,
                                                         0u,    0u,    0u,    0u,    0u, 0u,    0u, 0x01u};

// One datagram of four octets from @p pcb to @p dst. The source of it goes into @p src. True where it went to the
// second router of the link.
static embed_bool send_to_address(const protocore_udp_pcb *pcb, const embed_u8 *dst, embed_u8 *src)
{
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = "ping", .bytes = 4u);
    protocore_net_ip to = {PROTOCORE_NET_TYPE_V6, {0}};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to.bytes, .src = dst, .bytes = IDEMIP_IP6_ADDR_LEN);
    const protocore_net_err sent = protocore_net_udp_sendto(pcb, b, &to, 9u);
    protocore_net_pbuf_free(b);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, sent);
    host_peer_advance(100u);
    return host_peer_udp6_last(src);
}

// One datagram to s_off_link, with @p host as the last octet of the address, as send_to_address() sends it.
static embed_bool send_off_link_to(const protocore_udp_pcb *pcb, embed_u8 host, embed_u8 *src)
{
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = s_off_link, .bytes = IDEMIP_IP6_ADDR_LEN);
    dst[IDEMIP_IP6_ADDR_LEN - 1u] = host;
    return send_to_address(pcb, dst, src);
}

// One datagram to s_off_link itself, as send_off_link_to() sends it.
static embed_bool send_off_link(const protocore_udp_pcb *pcb, embed_u8 *src)
{
    return send_off_link_to(pcb, s_off_link[IDEMIP_IP6_ADDR_LEN - 1u], src);
}

// The preferred address of interface 0 in the 64-bit prefix @p prefix, into @p out. False where it holds none.
static embed_bool address_of(const embed_u8 *prefix, protocore_net_ip *out)
{
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        embed_u8 held = 0u;
        if (protocore_net_get_addr6(slot, out, &held) && held == PROTOCORE_NET_ADDR6_PREFERRED &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = out->bytes, .other = prefix, .bytes = 8u) == 0)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 8028 sec 3: a packet goes to the router that advertised the prefix of its source. That router goes before a
// router of a higher preference. The second router has the High preference, and each source still goes to its own.
void test_each_source_goes_to_the_router_of_its_prefix(void)
{
    static const embed_u8 first_prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_PREFIX6;
    static const embed_u8 second_prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_ROUTER2_PREFIX6;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_HIGH);
    host_peer_advance(5000u);
    protocore_net_ip first;
    protocore_net_ip second;
    TEST_ASSERT_TRUE(address_of(first_prefix, &first));
    TEST_ASSERT_TRUE(address_of(second_prefix, &second));
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, &first, ND6_TEST_PORT));
    TEST_ASSERT_FALSE_MESSAGE(send_off_link(pcb, src), "the first prefix went to the second router");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(first.bytes, src, IDEMIP_IP6_ADDR_LEN);
    protocore_net_udp_remove(pcb);
    protocore_udp_pcb *const other = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(other);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(other, &second, ND6_TEST_PORT));
    TEST_ASSERT_TRUE_MESSAGE(send_off_link(other, src), "the second prefix did not go to the second router");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(second.bytes, src, IDEMIP_IP6_ADDR_LEN);
    protocore_net_udp_remove(other);
}

// RFC 8028 erratum 6035: a prefix that one router withdraws stays while another router still advertises it. The address
// in it stays preferred. When the last router withdraws the prefix, the address does not stay preferred.
void test_a_prefix_stays_while_one_router_advertises_it(void)
{
    static const embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_PREFIX6;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_advance(5000u);
    protocore_net_ip address;
    TEST_ASSERT_TRUE(address_of(prefix, &address));
    host_peer_prefix_withdraw(EMBED_TRUE);
    host_peer_advance(2000u);
    TEST_ASSERT_TRUE_MESSAGE(address_of(prefix, &address), "the second router took the prefix of the first one");
    host_peer_prefix_withdraw(EMBED_FALSE);
    host_peer_advance(2000u);
    TEST_ASSERT_FALSE_MESSAGE(address_of(prefix, &address), "the prefix stayed with no router");
    TEST_ASSERT_EQUAL_UINT(1u, addresses_in(PROTOCORE_NET_ADDR6_DEPRECATED));
    // RFC 4862 sec 5.5.3 (e): a new preferred lifetime makes the address preferred again.
    host_peer_ra_flags_send(0u);
    host_peer_advance(2000u);
    TEST_ASSERT_TRUE_MESSAGE(address_of(prefix, &address), "the address stayed deprecated");
}

/** @brief The destinations of the next case. One router gets all of them in 2 of 2^32 draws of the key. */
#define ND6_TEST_DESTINATIONS 32u

// RFC 4311 sec 2: two routers of one preference divide the destinations. Each destination keeps its router.
void test_equal_routers_divide_the_destinations(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_MEDIUM);
    host_peer_advance(5000u);
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, ND6_TEST_PORT));
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    unsigned to_second = 0u;
    for (embed_u8 host = 1u; host <= ND6_TEST_DESTINATIONS; host++)
    {
        const embed_bool second = send_off_link_to(pcb, host, src);
        TEST_ASSERT_EQUAL_MESSAGE(second, send_off_link_to(pcb, host, src), "a destination changed its router");
        to_second += second ? 1u : 0u;
    }
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, to_second, "the second router took no destination");
    TEST_ASSERT_NOT_EQUAL_MESSAGE(ND6_TEST_DESTINATIONS, to_second, "the first router took no destination");
    protocore_net_udp_remove(pcb);
}

// RFC 4193: a unique local prefix of this site, and a host in another prefix of the same site.
static const embed_u8 s_local_prefix[IDEMIP_IP6_ADDR_LEN] = {0xFDu, 0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0u, 0x01u};
static const embed_u8 s_local_host[IDEMIP_IP6_ADDR_LEN] = {0xFDu, 0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0u, 0x02u,
                                                           0u,    0u,    0u,    0u,    0u,    0u,    0u, 0x01u};

// RFC 6724 sec 5 Rule 6: the source has the label of the destination. The host has a unique local address and a global
// one, both from the next hop. A destination on the internet gets the global one: no router there has a way back to a
// unique local address (RFC 4193 sec 4.1). A destination in the site gets the unique local one. The order in which the
// host formed them does not count.
static void source_has_the_label_of_the_destination(embed_bool local_first)
{
    static const embed_u8 global_prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_PREFIX6;
    if (local_first)
    {
        host_peer_ra_prefix_send(s_local_prefix);
    }
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    if (!local_first)
    {
        host_peer_ra_prefix_send(s_local_prefix);
    }
    host_peer_advance(5000u);
    protocore_net_ip global;
    protocore_net_ip local;
    TEST_ASSERT_TRUE(address_of(global_prefix, &global));
    TEST_ASSERT_TRUE(address_of(s_local_prefix, &local));
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, ND6_TEST_PORT));
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    (void)send_off_link(pcb, src);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(global.bytes, src, IDEMIP_IP6_ADDR_LEN, "to the internet");
    (void)send_to_address(pcb, s_local_host, src);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(local.bytes, src, IDEMIP_IP6_ADDR_LEN, "to the site");
    protocore_net_udp_remove(pcb);
}

void test_the_label_picks_the_source_with_the_unique_local_address_first(void)
{
    source_has_the_label_of_the_destination(EMBED_TRUE);
}

void test_the_label_picks_the_source_with_the_global_address_first(void)
{
    source_has_the_label_of_the_destination(EMBED_FALSE);
}

// RFC 6724 sec 5 Rule 5.5, which RFC 8028 sec 3 makes a SHOULD. With no source bound, the host takes the address in a
// prefix that the next hop advertised. The second router has the High preference, and thus is the next hop.
void test_the_source_is_in_a_prefix_of_the_next_hop(void)
{
    static const embed_u8 second_prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_ROUTER2_PREFIX6;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_HIGH);
    host_peer_advance(5000u);
    protocore_net_ip second;
    TEST_ASSERT_TRUE(address_of(second_prefix, &second));
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, ND6_TEST_PORT));
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    TEST_ASSERT_TRUE_MESSAGE(send_off_link(pcb, src), "the datagram did not go to the next hop");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(second.bytes, src, IDEMIP_IP6_ADDR_LEN);
    protocore_net_udp_remove(pcb);
}

/** @brief The MTU of the path behind the router: more than the 1280 octets of RFC 8200 sec 5, and less than the link.
 */
#define ND6_PATH_MTU 1300u

/** @brief The octets of one write: one segment on the link, and too long for the path. */
#define ND6_PATH_WRITE 1400u

// One write of ND6_PATH_WRITE octets over IPv6, on a path of ND6_PATH_MTU octets. Each Packet Too Big adds
// @p quote_shift to the sequence number that it quotes. The peer then runs for @p run_ms.
static void write_on_a_narrow_path(embed_u32 quote_shift, embed_u32 run_ms)
{
    static const embed_u8 text[ND6_PATH_WRITE];
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_pcb *const pcb = host_peer_test_open6();
    TEST_ASSERT_NOT_NULL(pcb);
    host_peer_path_mtu((embed_u16)ND6_PATH_MTU, quote_shift);
    tcp_capture_reset();
    (void)host_peer_tcp_text_max();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, text, (embed_u16)ND6_PATH_WRITE, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
    host_peer_advance(run_ms);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
}

// RFC 8201 sec 4: a Packet Too Big lowers the path MTU, and TCP sends the dropped octets again in segments that fit.
void test_a_packet_too_big_lowers_the_segment_size(void)
{
    write_on_a_narrow_path(0u, 5000u);
    host_peer_path_mtu(0u, 0u);
    TEST_ASSERT_EQUAL_UINT(ND6_PATH_WRITE, tcp_captured_len());
    TEST_ASSERT_TRUE(host_peer_tcp_text_max() <= ND6_PATH_MTU - IDEMIP_IPV6_HDR_LEN - IDEMIP_TCP_HDR_LEN);
}

// RFC 5927 sec 4.1: a message that quotes a sequence number out of the window has no effect. Thus no segment gets
// shorter, and the write reaches the peer when the path has no limit. The path is narrow for less than one
// retransmission time, because RFC 4821 sec 7.7 makes the segments shorter after more losses.
void test_a_packet_too_big_that_quotes_no_sent_octet_is_ignored(void)
{
    write_on_a_narrow_path(0x40000000u, 500u);
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
    host_peer_path_mtu(0u, 0u);
    host_peer_advance(20000u);
    TEST_ASSERT_EQUAL_UINT(ND6_PATH_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(ND6_PATH_WRITE, host_peer_tcp_text_max());
}

// The TTL of a block names IPv4 alone. An IPv6 acknowledgment has the TOS of the block as its Traffic Class, and
// CurHopLimit (RFC 4861 sec 6.3.2) as its Hop Limit.
void test_an_acknowledgment_has_the_traffic_class_of_its_connection(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_pcb *const pcb = host_peer_test_open6();
    TEST_ASSERT_NOT_NULL(pcb);
    pcb->tos = 0xB8u;
    pcb->ttl = 33u;
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_send(host_peer_conn_of(pcb), "x", 1u));
    // RFC 9293 sec 3.8.6.3 SHLD-18: the acknowledgment of one short segment has a delay.
    host_peer_advance(IDEMIP_TCP_DELACK_MS);
    TEST_ASSERT_EQUAL_UINT32(0u, host_peer_unacked(host_peer_conn_of(pcb)));
    const HostPeerMarks marks = host_peer_control_marks();
    TEST_ASSERT_EQUAL_HEX8(0xB8u, marks.tos);
    TEST_ASSERT_EQUAL_UINT8(64u, marks.ttl);
}
