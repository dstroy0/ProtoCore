// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the fragments that the idemIP adapter takes (src/ports/idemip/idemip_net.c).
//
// The RFC anchors:
//
// ```
//   RFC 1122 sec 3.3.2  "The IP layer MUST implement reassembly of IP datagrams." A timeout discards the fragments, and
//                       an ICMP Time Exceeded goes to the source where fragment zero came.
//   RFC 8200 sec 4.5    A node must accept a fragmented packet of 1500 octets. The Fragment header goes.
//   RFC 3168 sec 5.3    "Reassembly of a fragmented packet MUST NOT lose indications of congestion."
//   RFC 4443 sec 2.4    (f) "an IPv6 node MUST limit the rate of ICMPv6 error messages it originates."
// ```

#include "memoria_operor/memoria_operor.h"
#include "ports/idemip/idemip_net.h"
#include "protocore_net_host.h"

#include <unity.h>

#define FRAGMENT_PORT 5420u
#define CLOSED_PORT 5421u

// The octets of a UDP datagram that fills a packet of 1500 octets
#define FULL4 1480u
#define FULL6 1460u

// The codepoints of RFC 3168 sec 5
#define ECT0 2u
#define CE 3u

// The time that a reassembler holds the row of a datagram (RFC 1122 sec 3.3.2, RFC 8200 sec 4.5)
#define KEPT_MS 60000u

// More datagrams than a reassembler has rows
#define DATAGRAMS 16u

// The last, the first and the last fragment of a datagram that fills a packet. Two of them in a row are the datagram:
// from BACKWARD the last fragment comes first, and from FORWARD the first one does.
#define BACKWARD 0u
#define FORWARD 1u
static const HostPeerFragment HALVES4[3] = {
    {800u, FULL4 - 800u, EMBED_FALSE, 0u}, {0u, 800u, EMBED_TRUE, 0u}, {800u, FULL4 - 800u, EMBED_FALSE, 0u}};
static const HostPeerFragment HALVES6[3] = {
    {800u, FULL6 - 800u, EMBED_FALSE, 0u}, {0u, 800u, EMBED_TRUE, 0u}, {800u, FULL6 - 800u, EMBED_FALSE, 0u}};

static embed_u8 s_sent[HOST_PEER_FRAGMENTS_MAX];
static embed_u8 s_got[HOST_PEER_FRAGMENTS_MAX];
static embed_word s_got_len;
static unsigned s_heard;
static protocore_udp_pcb *s_pcb;
static protocore_net_ip s_own6;

static void hear(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *p, const protocore_net_ip *addr, embed_u16 port)
{
    (void)arg;
    (void)pcb;
    (void)addr;
    (void)port;
    s_heard++;
    s_got_len = p->tot_len;
    TEST_ASSERT_LESS_OR_EQUAL_UINT(EMBED_SIZEOF(s_got), s_got_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_got, .src = p->payload, .bytes = s_got_len);
    protocore_net_pbuf_free(p);
}

void setUp(void)
{
    host_peer_begin();
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&s_own6));
    s_pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(s_pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(s_pcb, PROTOCORE_NET_ADDR_ANY, FRAGMENT_PORT));
    protocore_net_udp_recv(s_pcb, hear, EMBED_NULL);
    s_heard = 0u;
    s_got_len = 0u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(s_sent); i++)
    {
        s_sent[i] = (embed_u8)(i * 7u + (i >> 8)); // explicit cast: a pattern that does not repeat in a fragment
    }
}

void tearDown(void)
{
    protocore_net_udp_remove(s_pcb);
}

// Sends the UDP datagram of @p len octets, its header included, to @p port in the @p count fragments of @p parts.
static void send_parts(const embed_u8 *dst, embed_u16 port, embed_u16 len, const HostPeerFragment *parts,
                       embed_word count)
{
    const HostPeerFragments datagram = {
        .dst = dst, .port = port, .data = s_sent, .len = (embed_u16)(len - 8u), .parts = parts, .count = count};
    host_peer_fragments_send(&datagram);
}

// The socket got one more datagram, with each octet of the UDP datagram of @p len octets.
static void arrived(unsigned heard, embed_u16 len)
{
    TEST_ASSERT_EQUAL_UINT(heard, s_heard);
    TEST_ASSERT_EQUAL_UINT(len - 8u, s_got_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_sent, s_got, len - 8u);
}

void test_an_ipv4_datagram_arrives_whole_in_each_order_of_its_fragments(void)
{
    static const HostPeerFragment MIDDLE_LAST[3] = {
        {0u, 24u, EMBED_TRUE, 0u}, {48u, 52u, EMBED_FALSE, 0u}, {24u, 24u, EMBED_TRUE, 0u}};
    send_parts(EMBED_NULL, FRAGMENT_PORT, FULL4, &HALVES4[FORWARD], 2u);
    arrived(1u, FULL4);
    send_parts(EMBED_NULL, FRAGMENT_PORT, FULL4, &HALVES4[BACKWARD], 2u);
    arrived(2u, FULL4);
    if (IDEMIP_IP4_REASS_FRAGS >= 3u)
    {
        send_parts(EMBED_NULL, FRAGMENT_PORT, 100u, MIDDLE_LAST, 3u);
        arrived(3u, 100u);
    }
}

void test_an_ipv6_packet_arrives_whole_in_each_order_of_its_fragments(void)
{
    static const HostPeerFragment ATOMIC[1] = {{0u, 100u, EMBED_FALSE, 0u}};
    send_parts(s_own6.bytes, FRAGMENT_PORT, FULL6, &HALVES6[FORWARD], 2u);
    arrived(1u, FULL6);
    send_parts(s_own6.bytes, FRAGMENT_PORT, FULL6, &HALVES6[BACKWARD], 2u);
    arrived(2u, FULL6);
    // RFC 6946: a packet with a Fragment header can have one fragment alone.
    send_parts(s_own6.bytes, FRAGMENT_PORT, 100u, ATOMIC, 1u);
    arrived(3u, 100u);
}

// RFC 8200 sec 4.5: the extension headers before the Fragment header are in each fragment. The Next Header of the last
// one names the upper layer after the Fragment header goes.
void test_the_extension_headers_before_the_fragment_header_stay(void)
{
    const HostPeerFragments datagram = {
        .dst = s_own6.bytes,
        .port = FRAGMENT_PORT,
        .data = s_sent,
        .len = 1000u,
        .parts = (const HostPeerFragment[2]){{0u, 800u, EMBED_TRUE, 0u}, {800u, 208u, EMBED_FALSE, 0u}},
        .count = 2u,
        .options = EMBED_TRUE};
    host_peer_fragments_send(&datagram);
    arrived(1u, 1008u);
}

// Each datagram gives its row and its receive buffers back. Thus many of them arrive, and then a frame of its own.
void test_each_datagram_gives_its_buffers_back(void)
{
    for (unsigned i = 0u; i < DATAGRAMS; i++)
    {
        send_parts(EMBED_NULL, FRAGMENT_PORT, FULL4, &HALVES4[FORWARD], 2u);
        arrived(2u * i + 1u, FULL4);
        send_parts(s_own6.bytes, FRAGMENT_PORT, FULL6, &HALVES6[FORWARD], 2u);
        arrived(2u * i + 2u, FULL6);
    }
    host_peer_udp_send(40000u, FRAGMENT_PORT, s_sent, 4u);
    arrived(2u * DATAGRAMS + 1u, 12u);
}

// A datagram that passes a frame goes to no socket. It gives its receive buffers back immediately. Its row goes back at
// the timeout, because a later fragment of it must open no new row.
void test_a_datagram_longer_than_a_frame_goes_to_no_socket(void)
{
    static const HostPeerFragment LONG[2] = {{0u, 1000u, EMBED_TRUE, 0u}, {1000u, 1000u, EMBED_FALSE, 0u}};
    for (unsigned i = 0u; i < DATAGRAMS; i++)
    {
        send_parts(EMBED_NULL, FRAGMENT_PORT, 2000u, LONG, 2u);
        send_parts(s_own6.bytes, FRAGMENT_PORT, 2000u, LONG, 2u);
    }
    TEST_ASSERT_EQUAL_UINT(0u, s_heard);
    host_peer_udp_send(40000u, FRAGMENT_PORT, s_sent, 4u);
    arrived(1u, 12u);
    host_peer_advance(KEPT_MS + 1000u);
    send_parts(EMBED_NULL, FRAGMENT_PORT, FULL4, &HALVES4[FORWARD], 2u);
    arrived(2u, FULL4);
    send_parts(s_own6.bytes, FRAGMENT_PORT, FULL6, &HALVES6[FORWARD], 2u);
    arrived(3u, FULL6);
}

// The Port Unreachable of a closed port quotes the header of the whole datagram. Thus it shows the length of the
// datagram, and the CE that a router put on the second fragment alone. A datagram with CE and Not-ECT goes to no port.
void test_the_whole_datagram_keeps_the_congestion_mark(void)
{
    static const HostPeerFragment MARKED[2] = {{0u, 800u, EMBED_TRUE, ECT0}, {800u, 208u, EMBED_FALSE, CE}};
    static const HostPeerFragment MIXED[2] = {{0u, 800u, EMBED_TRUE, 0u}, {800u, 208u, EMBED_FALSE, CE}};
    const embed_u8 *const both[2] = {EMBED_NULL, s_own6.bytes};
    const embed_u16 header[2] = {20u, 40u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        const unsigned before = host_peer_ip_error().count;
        send_parts(both[i], CLOSED_PORT, 1008u, MARKED, 2u);
        const HostPeerIpError error = host_peer_ip_error();
        TEST_ASSERT_EQUAL_UINT(before + 1u, error.count);
        TEST_ASSERT_EQUAL_UINT8(CE, error.quoted_traffic);
        TEST_ASSERT_EQUAL_UINT16(header[i] + 1008u, error.quoted_len);
        send_parts(both[i], CLOSED_PORT, 1008u, MIXED, 2u);
        TEST_ASSERT_EQUAL_UINT(before + 1u, host_peer_ip_error().count);
    }
}

// Time Exceeded has the type 11 and the code 1 (RFC 792), and the type 3 and the code 1 over IPv6 (RFC 4443 sec 3.3).
void test_a_timeout_answers_the_source_of_the_first_fragment(void)
{
    const embed_u8 *const both[2] = {EMBED_NULL, s_own6.bytes};
    const embed_u8 type[2] = {11u, 3u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        const unsigned before = host_peer_ip_error().count;
        send_parts(both[i], FRAGMENT_PORT, 1008u, &HALVES4[BACKWARD], 1u);
        host_peer_advance(KEPT_MS + 1000u);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(before, host_peer_ip_error().count, "no first fragment came");
        send_parts(both[i], FRAGMENT_PORT, 1008u, &HALVES4[FORWARD], 1u);
        host_peer_advance(KEPT_MS + 1000u);
        const HostPeerIpError error = host_peer_ip_error();
        TEST_ASSERT_EQUAL_UINT(before + 1u, error.count);
        TEST_ASSERT_EQUAL_UINT8(type[i], error.type);
        TEST_ASSERT_EQUAL_UINT8(1u, error.code);
    }
    TEST_ASSERT_EQUAL_UINT(0u, s_heard);
}

// The errors of both versions have a rate limit. A flood of datagrams to a closed port gets few answers, and one second
// later the port answers again.
void test_the_errors_have_a_rate_limit(void)
{
    static const HostPeerFragment ONE[1] = {{0u, 16u, EMBED_FALSE, 0u}};
    const embed_u8 *const both[2] = {EMBED_NULL, s_own6.bytes};
    for (unsigned i = 0u; i < 2u; i++)
    {
        const unsigned before = host_peer_ip_error().count;
        for (unsigned sent = 0u; sent < 64u; sent++)
        {
            send_parts(both[i], CLOSED_PORT, 16u, ONE, 1u);
        }
        const unsigned answered = host_peer_ip_error().count - before;
        TEST_ASSERT_NOT_EQUAL_UINT(0u, answered);
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(64u, answered, "each datagram drew an error");
        host_peer_advance(1000u);
        send_parts(both[i], CLOSED_PORT, 16u, ONE, 1u);
        TEST_ASSERT_EQUAL_UINT(before + answered + 1u, host_peer_ip_error().count);
    }
}
