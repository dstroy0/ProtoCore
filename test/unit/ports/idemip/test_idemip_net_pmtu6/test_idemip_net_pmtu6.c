// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for Path MTU Discovery over IPv6 in the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the router, and a path behind it with a smaller MTU.
//
// RFC 8201 sec 4: a Packet Too Big lowers the estimate of the path, and sec 5.3 raises the estimate again after ten
// minutes. RFC 5927 sec 4.1 ignores a message that quotes no sequence number in flight. RFC 4861 sec 6.3.4: the MTU
// option of a Router Advertisement is the MTU of the link.

#include "ports/idemip/idemip_net.h" // protocore_net_connect, protocore_net_write
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_PMTU6_PROBE_MS, IDEMIP_IPV6_MIN_MTU

#include <unity.h>

/** @brief The MTU of the path behind the router: the IPv6 minimum, below the 1500 octets of the link. */
#define PMTU6_PATH_MTU IDEMIP_IPV6_MIN_MTU

/** @brief The longest TCP text that fits the path: its MTU less the IPv6 and TCP headers. */
#define PMTU6_TEXT_MAX (PMTU6_PATH_MTU - IDEMIP_IPV6_HDR_LEN - IDEMIP_TCP_HDR_LEN)

/** @brief The octets of one write, which go out as one segment on the link and do not fit the path. */
#define PMTU6_WRITE 1400u

/** @brief The port of the peer that each case connects to. */
#define PMTU6_PEER_PORT 7002u

/** @brief The local port of the datagrams of this suite. */
#define PMTU6_UDP_PORT 5407u

static const uint8_t s_text[PMTU6_WRITE];

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
    host_peer_path_mtu(0u, 0u);
}

// An open connection to the global address of the peer.
static protocore_pcb *connect6(void)
{
    protocore_pcb *const pcb = protocore_net_new(PROTOCORE_NET_TYPE_V6);
    TEST_ASSERT_NOT_NULL(pcb);
    const protocore_net_ip to = {PROTOCORE_NET_TYPE_V6, HOST_PEER_IP6};
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_connect(pcb, &to, (uint16_t)PMTU6_PEER_PORT, NULL));
    host_peer_advance(500u);
    TEST_ASSERT_TRUE(host_peer_conn_to((uint16_t)PMTU6_PEER_PORT) >= 0);
    return pcb;
}

// One write of PMTU6_WRITE octets on @p pcb, sent at once.
static void write_text(protocore_pcb *pcb)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, s_text, (uint16_t)PMTU6_WRITE, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
}

// RFC 8201 sec 4 and sec 5.4: a Packet Too Big lowers the estimate, and the octets that the router dropped go again in
// segments that fit. Two writes are in flight. Thus each octet of both reaches the peer.
void test_a_too_big_lowers_the_segment_size(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    protocore_pcb *const pcb = connect6();
    host_peer_path_mtu((uint16_t)PMTU6_PATH_MTU, 0u);
    tcp_capture_reset();
    (void)host_peer_tcp_text_max();
    write_text(pcb);
    write_text(pcb);
    host_peer_advance(10000u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    TEST_ASSERT_EQUAL_UINT(2u * PMTU6_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU6_TEXT_MAX, host_peer_tcp_text_max());
    protocore_net_abort(pcb);
}

// RFC 5927 sec 4.1: a Packet Too Big that quotes no octet in flight is a forged one. The segments keep the size of the
// link.
void test_a_forged_too_big_is_ignored(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    protocore_pcb *const pcb = connect6();
    host_peer_path_mtu((uint16_t)PMTU6_PATH_MTU, 0x40000000u);
    tcp_capture_reset();
    write_text(pcb);
    host_peer_advance(500u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    host_peer_path_mtu(0u, 0u);
    (void)host_peer_tcp_text_max();
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(PMTU6_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU6_WRITE, host_peer_tcp_text_max());
    protocore_net_abort(pcb);
}

// RFC 8201 sec 5.3: an estimate that no message lowers for ten minutes goes back to the MTU of the link.
void test_the_estimate_returns_to_the_link_after_the_timeout(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    protocore_pcb *const pcb = connect6();
    host_peer_path_mtu((uint16_t)PMTU6_PATH_MTU, 0u);
    write_text(pcb);
    host_peer_advance(5000u);
    host_peer_path_mtu(0u, 0u);
    (void)host_peer_tcp_text_max();
    write_text(pcb);
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_UINT(PMTU6_TEXT_MAX, host_peer_tcp_text_max());
    host_peer_advance(IDEMIP_PMTU6_PROBE_MS);
    write_text(pcb);
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_UINT(PMTU6_WRITE, host_peer_tcp_text_max());
    protocore_net_abort(pcb);
}

// RFC 4861 sec 6.3.4: a Router Advertisement gives the MTU of the link. TCP then sends no longer segment, and no
// router has to drop one first.
void test_the_mtu_of_an_advertisement_bounds_a_segment(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    host_peer_ra_mtu_send(PMTU6_PATH_MTU);
    protocore_pcb *const pcb = connect6();
    host_peer_path_mtu((uint16_t)PMTU6_PATH_MTU, 0u);
    tcp_capture_reset();
    (void)host_peer_tcp_text_max();
    write_text(pcb);
    host_peer_advance(2000u);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_too_bigs());
    TEST_ASSERT_EQUAL_UINT(PMTU6_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU6_TEXT_MAX, host_peer_tcp_text_max());
    protocore_net_abort(pcb);
}

// RFC 8200 sec 5: the adapter sends no fragments. Thus it refuses a datagram that passes the MTU of the link, and
// sends one that has exactly this MTU.
void test_the_mtu_of_an_advertisement_bounds_a_datagram(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(NULL));
    host_peer_ra_mtu_send(PMTU6_PATH_MTU);
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, PMTU6_UDP_PORT));
    const protocore_net_ip to = {PROTOCORE_NET_TYPE_V6, HOST_PEER_IP6};
    // Explicit cast narrows the length, which is below 65536
    const uint16_t fits = (uint16_t)(PMTU6_PATH_MTU - IDEMIP_IPV6_HDR_LEN - IDEMIP_UDP_HDR_LEN);
    for (uint16_t past = 0u; past <= 1u; past++)
    {
        // Explicit cast narrows the sum, which is below 65536
        const uint16_t len = (uint16_t)(fits + past);
        protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, len, PROTOCORE_NET_PBUF_RAM);
        TEST_ASSERT_NOT_NULL(b);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = s_text, .bytes = len);
        const protocore_net_err sent = protocore_net_udp_sendto(pcb, b, &to, 9u);
        protocore_net_pbuf_free(b);
        TEST_ASSERT_EQUAL_INT(past == 0u ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_CONN, sent);
    }
    protocore_net_udp_remove(pcb);
}
