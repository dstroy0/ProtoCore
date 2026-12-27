// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for Path MTU Discovery over IPv4 in the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the gateway, and a path behind it with a smaller MTU.
//
// RFC 1191 sec 3: TCP sends with DF set, and a Datagram Too Big lowers the estimate of the path. Sec 6.4 then keeps
// each segment inside it, and sec 6.3 raises the estimate again after ten minutes. RFC 5927 sec 7.2 ignores a message
// that quotes no sequence number in flight. UDP and ICMP go without DF, each with its own Identification (RFC 6864
// sec 4.1), so that a gateway fragments them.

#include "ports/idemip/idemip_net.h" // protocore_net_write
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS, IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS

#include <unity.h>

/** @brief The MTU of the path behind the gateway, below the 1500 octets of the link. */
#define PMTU4_PATH_MTU 1000u

/** @brief The longest TCP text that fits the path: its MTU less the IPv4 and TCP headers (RFC 1191 sec 6.4). */
#define PMTU4_TEXT_MAX (PMTU4_PATH_MTU - IDEMIP_IPV4_HDR_LEN - IDEMIP_TCP_HDR_LEN)

/** @brief The octets of one write, which go out as one segment on the link and do not fit the path. */
#define PMTU4_WRITE 1400u

/** @brief The local port of the datagrams of this suite. */
#define PMTU4_UDP_PORT 5403u

/** @brief The values of the 16-bit Identification. A source that takes each of them within one MDL holds back. */
#define PMTU4_IDENTS 65536u

/** @brief The octets of a datagram that fits the link and not the path behind the gateway. */
#define PMTU4_LONG 1200u

static const embed_u8 s_text[PMTU4_WRITE];

// Each connection comes from HOST_PEER_FAR_IP. RFC 1191 sec 6.2: the estimate is on the row of a destination that a
// gateway leads to.
void setUp(void)
{
    host_peer_begin();
    host_peer_far(EMBED_TRUE);
}

void tearDown(void)
{
    host_peer_path_mtu(0u, 0u);
}

// One write of PMTU4_WRITE octets on @p pcb, sent at once.
static void write_text(protocore_pcb *pcb)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, s_text, (embed_u16)PMTU4_WRITE, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
}

// One datagram of @p len octets from PMTU4_UDP_PORT to HOST_PEER_FAR_IP. The result of the send.
static protocore_net_err send_octets(protocore_udp_pcb *pcb, embed_u16 len)
{
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, len, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(b);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->payload, .src = s_text, .bytes = len);
    protocore_net_ip to;
    // Explicit casts take one octet each out of the word
    protocore_net_ip4_set(&to, (embed_u8)(HOST_PEER_FAR_IP >> 24), (embed_u8)(HOST_PEER_FAR_IP >> 16),
                          (embed_u8)(HOST_PEER_FAR_IP >> 8), (embed_u8)HOST_PEER_FAR_IP);
    const protocore_net_err sent = protocore_net_udp_sendto(pcb, b, &to, 9u);
    protocore_net_pbuf_free(b);
    return sent;
}

// One datagram of four octets from PMTU4_UDP_PORT to the peer. The result of the send.
static protocore_net_err send_datagram(protocore_udp_pcb *pcb)
{
    return send_octets(pcb, 4u);
}

// A binding of PMTU4_UDP_PORT.
static protocore_udp_pcb *bound(void)
{
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, PMTU4_UDP_PORT));
    return pcb;
}

// PMTU4_IDENTS datagrams on @p pcb, with no step of the clock. The source then has no value left for one MDL.
static void spend_idents(protocore_udp_pcb *pcb)
{
    for (embed_u32 sent = 0u; sent < PMTU4_IDENTS; sent++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_datagram(pcb));
        host_peer_pump();
    }
}

// The one datagram that the peer took since the last reset.
static const protocore_net_host_dgram *only_datagram(void)
{
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT(1u, protocore_net_host_dgram_n);
    return &protocore_net_host_dgrams[0];
}

// RFC 1191 sec 3: a host that runs Path MTU Discovery sends each TCP segment with DF set.
void test_a_tcp_segment_goes_with_df(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    write_text(pcb);
    TEST_ASSERT_TRUE(host_peer_tcp_df());
}

// RFC 791 sec 3.1: a datagram without DF goes on in fragments. RFC 6864 sec 4.1 then gives each one its own
// Identification, so that the receiver does not join the fragments of two datagrams.
void test_a_udp_datagram_goes_without_df_and_with_its_own_id(void)
{
    protocore_udp_pcb *const pcb = bound();
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_datagram(pcb));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_datagram(pcb));
    host_peer_pump();
    protocore_net_udp_remove(pcb);
    TEST_ASSERT_EQUAL_UINT(2u, protocore_net_host_dgram_n);
    TEST_ASSERT_FALSE(protocore_net_host_dgrams[0].df);
    TEST_ASSERT_FALSE(protocore_net_host_dgrams[1].df);
    TEST_ASSERT_NOT_EQUAL_UINT16(protocore_net_host_dgrams[0].ip_id, protocore_net_host_dgrams[1].ip_id);
}

// RFC 1191 sec 3: a Datagram Too Big lowers the estimate of the path. Sec 6.4: TCP then sends no segment past it, and
// the octets that the gateway dropped go again in segments that fit. Thus each octet reaches the peer.
void test_a_too_big_lowers_the_segment_size(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0u);
    tcp_capture_reset();
    (void)host_peer_tcp_text_max();
    write_text(pcb);
    host_peer_advance(5000u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, tcp_captured_len());
    TEST_ASSERT_TRUE(host_peer_tcp_text_max() <= PMTU4_TEXT_MAX);
}

// RFC 5927 sec 7.2: TCP acts on a Datagram Too Big only where the quoted sequence number lies from SND.UNA to SND.NXT.
// A message that quotes another one changes nothing. Thus the segments keep the size of the link.
void test_a_too_big_that_quotes_no_sent_octet_is_ignored(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0x40000000u);
    tcp_capture_reset();
    write_text(pcb);
    host_peer_advance(500u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    host_peer_path_mtu(0u, 0u);
    (void)host_peer_tcp_text_max();
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, host_peer_tcp_text_max());
}

// RFC 1191 sec 6.3: an estimate that no Datagram Too Big lowered for about ten minutes goes back to the MTU of the
// first hop. Thus the segments of a later connection have the size of the link again. The first connection has its own
// search, and it goes up in steps (RFC 4821 sec 7.3).
void test_the_estimate_returns_to_the_link_after_the_timeout(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0u);
    write_text(pcb);
    host_peer_advance(5000u);
    host_peer_path_mtu(0u, 0u);
    host_peer_advance(IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS + IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS);
    protocore_pcb *const later = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(later);
    (void)host_peer_tcp_text_max();
    tcp_capture_reset();
    write_text(later);
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, host_peer_tcp_text_max());
}

// RFC 1191 sec 6.2: the estimate of a path is on the per-host row of its destination, and each connection to that
// destination uses it. Thus the first segment of a later connection fits the path, and draws no Datagram Too Big.
void test_the_next_connection_starts_at_the_estimate(void)
{
    protocore_pcb *const first = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(first);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0u);
    write_text(first);
    host_peer_advance(5000u);
    host_peer_reset(host_peer_conn_of(first));
    host_peer_advance(100u);
    protocore_pcb *const second = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(second);
    (void)host_peer_tcp_text_max();
    tcp_capture_reset();
    const unsigned too_bigs = host_peer_too_bigs();
    write_text(second);
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU4_TEXT_MAX, host_peer_tcp_text_max());
    TEST_ASSERT_EQUAL_UINT(too_bigs, host_peer_too_bigs());
}

// RFC 4884 sec 4: a Datagram Too Big can carry an ICMP Extension Structure behind the "original datagram" field. The
// length attribute bounds the field, and the stack reads the quote inside it. Thus the estimate goes down as for the
// plain form.
void test_a_too_big_with_an_extension_structure_lowers_the_segment_size(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    host_peer_too_big_form(HOST_PEER_TOO_BIG_EXTENSION);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0u);
    tcp_capture_reset();
    (void)host_peer_tcp_text_max();
    write_text(pcb);
    host_peer_advance(5000u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, tcp_captured_len());
    TEST_ASSERT_TRUE(host_peer_tcp_text_max() <= PMTU4_TEXT_MAX);
}

// RFC 4884 sec 9: "Improperly specified length attributes and other syntax problems may result in buffer overruns."
// The stack discards a message whose length attribute passes its end. Thus the segments keep the size of the link.
void test_a_too_big_with_a_length_past_its_end_is_discarded(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    host_peer_too_big_form(HOST_PEER_TOO_BIG_PAST_END);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0u);
    tcp_capture_reset();
    write_text(pcb);
    host_peer_advance(500u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    host_peer_path_mtu(0u, 0u);
    (void)host_peer_tcp_text_max();
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT(PMTU4_WRITE, host_peer_tcp_text_max());
}

// RFC 6864 sec 5.2: a source that used each Identification within one MDL holds back. A datagram that fits the path
// then goes with DF set, as an atomic datagram that takes no value (sec 4.1). After one MDL, a datagram takes a value
// again, and goes without DF.
void test_a_held_back_datagram_that_fits_the_path_goes_atomic(void)
{
    protocore_udp_pcb *const pcb = bound();
    spend_idents(pcb);
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_datagram(pcb));
    TEST_ASSERT_TRUE_MESSAGE(only_datagram()->df, "a held-back datagram went without DF");
    host_peer_advance(IDEMIP_IP4_IDENT_MDL_MS);
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_datagram(pcb));
    TEST_ASSERT_FALSE_MESSAGE(only_datagram()->df, "a datagram after one MDL took no value");
    protocore_net_udp_remove(pcb);
}

// RFC 6864 sec 5.2 with RFC 1191 sec 6.2: while the source holds back, a datagram that does not fit the estimate of
// its path cannot go atomic. The send refuses it, and the caller can send it again later. A short datagram to the same
// host still goes.
void test_a_held_back_datagram_past_the_path_is_refused(void)
{
    protocore_pcb *const tcp = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(tcp);
    host_peer_path_mtu(PMTU4_PATH_MTU, 0u);
    write_text(tcp);
    host_peer_advance(5000u);
    TEST_ASSERT_TRUE(host_peer_too_bigs() >= 1u);
    host_peer_path_mtu(0u, 0u);
    protocore_udp_pcb *const pcb = bound();
    spend_idents(pcb);
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_CONN, send_octets(pcb, (embed_u16)PMTU4_LONG));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, send_datagram(pcb));
    TEST_ASSERT_TRUE(only_datagram()->df);
    protocore_net_udp_remove(pcb);
}
