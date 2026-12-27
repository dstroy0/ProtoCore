// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DNS resolver (network_drivers/application/dns/dns_resolver.h) over the DNS client of the stack.
// The peer is the name server. Thus each case reads the question that the stack put on the wire, and writes the answer.
//
// RFC 1035 has the format. Sec 4.1.1 is the header, sec 4.1.2 the question, and sec 4.1.3 a resource record. Sec
// 4.1.4 is the pointer that compresses a name, and sec 3.4.1 the A RDATA of four octets. Sec 4.2.1 has the server port,
// and sec 4.2.2 the length field of a message over TCP. RFC 5452 sec 9.1 lists what an answer must match. The classes
// of an address come from the IPv4 Special-Purpose Address Registry (RFC 6890 sec 2.2.2) and the host group range (RFC
// 1112 sec 4).
//
// Sec 4.1.4 prints the octets of the name F.ISI.ARPA. test_rfc1035_published_qname compares the QNAME on the wire with
// them. Thus the expected value comes from the RFC.

#include "host_link.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"
#include "ports/idemip/idemip_net.h"
#include "protocore_net_host.h"

#include <unity.h>

#define IPV4(a, b, c, d) (((embed_u32)(a) << 24) | ((embed_u32)(b) << 16) | ((embed_u32)(c) << 8) | (embed_u32)(d))

/** @brief RFC 1035 sec 4.1.1: a response with RD and RA, and RCODE 0. */
#define FLAGS_ANSWER 0x8180u
/** @brief The same response with TC (RFC 2181 sec 9). */
#define FLAGS_TRUNCATED 0x8380u
#define TYPE_A 1u
#define TYPE_CNAME 5u
#define CLASS_IN 1u
/** @brief The offset of the QNAME, which each owner name of a simple answer points to. */
#define QUESTION_AT 12u
/** @brief The questions that the stack has at one time. */
#define QUESTIONS 4u

static const embed_u8 s_address[4] = {192u, 0u, 2u, 42u};
static const embed_u8 s_other[4] = {203u, 0u, 113u, 9u};

// --- the calls, each as one helper -----------------------------------------------------------

static protocore_ip_class classify(embed_u32 ip)
{
    ResolverV.addr.ip = ip;
    Resolver.classify(protocore_dns_resolver_span());
    return ResolverV.cls;
}

static embed_bool verify(embed_u32 ip)
{
    ResolverV.addr.ip = ip;
    Resolver.verify(protocore_dns_resolver_span());
    return ResolverV.ok;
}

static protocore_dns_state resolve(const char *host)
{
    ResolverV.query.host = host;
    Resolver.resolve(protocore_dns_resolver_span());
    return ResolverV.state;
}

static protocore_dns_state resolve_verified(const char *host)
{
    ResolverV.query.host = host;
    Resolver.resolve_verified(protocore_dns_resolver_span());
    return ResolverV.state;
}

static embed_bool busy(void)
{
    Resolver.busy(protocore_dns_resolver_span());
    return ResolverV.ok;
}

static embed_bool set_server(const char *ip)
{
    ResolverV.server.ip = ip;
    Resolver.set_server(protocore_dns_resolver_span());
    return ResolverV.ok;
}

void setUp(void)
{
    protocore_net_host_reset();
    TEST_ASSERT_TRUE(set_server("9.9.9.9"));
}

void tearDown(void)
{
}

// --- a response, as a server writes one ------------------------------------------------------

static embed_word put16(embed_u8 *o, embed_word n, embed_u16 value)
{
    o[n] = (embed_u8)(value >> 8);
    o[n + 1u] = (embed_u8)value;
    return n + 2u;
}

// RFC 1035 sec 4.1.2: a QNAME is a list of labels, each with its length in front, and a zero octet ends it.
static embed_word put_name(embed_u8 *o, embed_word n, const char *dotted)
{
    embed_word i = 0;
    while (dotted[i] != '\0')
    {
        const embed_word s = i;
        while (dotted[i] != '\0' && dotted[i] != '.')
        {
            i++;
        }
        o[n++] = (embed_u8)(i - s);
        for (embed_word k = s; k < i; k++)
        {
            o[n++] = (embed_u8)dotted[k];
        }
        if (dotted[i] == '.')
        {
            i++;
        }
    }
    o[n++] = 0;
    return n;
}

// RFC 1035 sec 4.1.3: NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA. The owner is a pointer of sec 4.1.4 to the name at
// offset
// @p owner of the message.
static embed_word put_rr(embed_u8 *o, embed_word n, embed_u16 owner, embed_u16 type, embed_u16 ttl_s,
                         const embed_u8 *rd, embed_u16 rdlen)
{
    n = put16(o, n, (embed_u16)(0xC000u | owner));
    n = put16(o, n, type);
    n = put16(o, n, CLASS_IN);
    n = put16(o, n, 0u);
    n = put16(o, n, ttl_s);
    n = put16(o, n, rdlen);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (o + n), .src = (rd), .bytes = (rdlen));
    return n + rdlen;
}

// RFC 1035 sec 4.1.1 header, then the echoed question (sec 4.1.2), QTYPE A, QCLASS IN.
static embed_word put_head(embed_u8 *o, embed_u16 id, embed_u16 flags, embed_u16 ancount, const char *host)
{
    embed_word n = put16(o, 0u, id);
    n = put16(o, n, flags);
    n = put16(o, n, 1u);
    n = put16(o, n, ancount);
    n = put16(o, n, 0u);
    n = put16(o, n, 0u);
    n = put_name(o, n, host);
    n = put16(o, n, TYPE_A);
    return put16(o, n, CLASS_IN);
}

// A whole answer: one A record @p address of @p host.
static embed_word put_answer(embed_u8 *o, embed_u16 id, const char *host, embed_u16 ttl_s, const embed_u8 *address)
{
    const embed_word n = put_head(o, id, FLAGS_ANSWER, 1u, host);
    return put_rr(o, n, QUESTION_AT, TYPE_A, ttl_s, address, 4u);
}

// --- the question on the wire ----------------------------------------------------------------

static const protocore_net_host_dgram *question(embed_word index)
{
    const protocore_net_host_dgram *const d = protocore_net_host_udp_at(index);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT16(53u, d->dst_port);
    return d;
}

static embed_u16 id_of(const protocore_net_host_dgram *d)
{
    return (embed_u16)(((embed_u16)d->data[0] << 8) | d->data[1]);
}

// The address that question @p index of the case went to, host order.
static embed_u32 asked_server(embed_word index)
{
    const protocore_net_host_dgram *const d = question(index);
    return IPV4(d->addr[0], d->addr[1], d->addr[2], d->addr[3]);
}

// Answers question @p index of the case from the name server.
static void answer(embed_word index, const embed_u8 *message, embed_word len)
{
    const protocore_net_host_dgram *const d = question(index);
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(d->src_port, "9.9.9.9", 53u, message, (embed_u16)len));
}

// RFC 1035 sec 4.1.4 shows the octets of the domain name F.ISI.ARPA:
//
//     1 'F'  3 'I' 'S' 'I'  4 'A' 'R' 'P' 'A'  0
//
// Sec 4.1.1: the header has RD, and QDCOUNT 1. Sec 4.1.2 puts QTYPE and QCLASS behind the name. A is 1 (sec 3.2.2), and
// IN is 1 (sec 3.2.4). RFC 6891 sec 6.1.2: the OPT record of the additional section has the root as its owner, and the
// TYPE 41.
void test_rfc1035_published_qname(void)
{
    static const embed_u8 QNAME[12] = {1, 'F', 3, 'I', 'S', 'I', 4, 'A', 'R', 'P', 'A', 0};
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("F.ISI.ARPA"));
    const embed_u8 *const q = question(0u)->data;
    TEST_ASSERT_EQUAL_HEX8(0x01u, q[2]);  // RD, and QR/Opcode/AA/TC clear
    TEST_ASSERT_EQUAL_HEX8(0x00u, q[3]);  // RA, Z and RCODE clear
    TEST_ASSERT_EQUAL_HEX8(0x01u, q[5]);  // QDCOUNT 1
    TEST_ASSERT_EQUAL_HEX8(0x00u, q[7]);  // ANCOUNT 0
    TEST_ASSERT_EQUAL_HEX8(0x00u, q[9]);  // NSCOUNT 0
    TEST_ASSERT_EQUAL_HEX8(0x01u, q[11]); // ARCOUNT 1
    TEST_ASSERT_EQUAL_UINT8_ARRAY(QNAME, &q[QUESTION_AT], EMBED_SIZEOF(QNAME));
    TEST_ASSERT_EQUAL_HEX8(TYPE_A, q[25]);
    TEST_ASSERT_EQUAL_HEX8(CLASS_IN, q[27]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, q[28]);
    TEST_ASSERT_EQUAL_HEX8(41u, q[30]);
}

// RFC 1035 sec 4.2.1: the question goes to port 53 of the name server.
void test_a_name_puts_one_question_on_the_wire(void)
{
    TEST_ASSERT_TRUE(set_server("192.0.2.53"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_TRUE(busy());
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 53), asked_server(0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
}

// RFC 5452 sec 9.2: a question has an unpredictable ID and an unpredictable source port, and the port is 1024 or above.
void test_each_question_has_an_id_and_a_port_of_its_own(void)
{
    static const char *const HOST[QUESTIONS] = {"a.example", "b.example", "c.example", "d.example"};
    embed_bool ids_differ = EMBED_FALSE;
    embed_bool ports_differ = EMBED_FALSE;
    for (embed_word i = 0u; i < QUESTIONS; i++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve(HOST[i]));
        TEST_ASSERT_GREATER_OR_EQUAL_UINT16(1024u, question(i)->src_port);
        ids_differ = (embed_bool)(ids_differ || id_of(question(i)) != id_of(question(0u)));
        ports_differ = (embed_bool)(ports_differ || question(i)->src_port != question(0u)->src_port);
    }
    TEST_ASSERT_TRUE(ids_differ);
    TEST_ASSERT_TRUE(ports_differ);
}

// --- the answer --------------------------------------------------------------------------------

// RFC 1035 sec 3.4.1: "ADDRESS  A 32 bit Internet address". Sec 7.4: the answer serves each lookup for its TTL.
void test_the_answer_completes_the_resolve_for_its_ttl(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    answer(0u, p, put_answer(p, id_of(question(0u)), "example.com", 60u, s_address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(s_address, ResolverV.ip, 4u);
    TEST_ASSERT_FALSE(busy());

    host_peer_advance(59u * 1000u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    host_peer_advance(2u * 1000u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
}

// RFC 1035 sec 4.1.3: a TTL of zero is for the transaction in progress only.
void test_an_answer_with_no_ttl_serves_one_resolve(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    answer(0u, p, put_answer(p, id_of(question(0u)), "example.com", 0u, s_address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
}

// Two hosts are out at one time. Each one gets the address of its own answer.
void test_two_hosts_get_their_own_addresses(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("one.example"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("two.example"));
    answer(0u, p, put_answer(p, id_of(question(0u)), "one.example", 60u, s_address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("two.example"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("one.example"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
    answer(1u, p, put_answer(p, id_of(question(1u)), "two.example", 60u, s_other));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("two.example"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(203, 0, 113, 9), ResolverV.u32);
}

// RFC 1034 sec 3.6.2: the answer for an alias has the CNAME first, and the address of the canonical name behind it.
void test_the_address_of_an_alias(void)
{
    embed_u8 p[256];
    embed_u8 cname[32];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    embed_word n = put_head(p, id_of(question(0u)), FLAGS_ANSWER, 2u, "example.com");
    const embed_word cname_len = put_name(cname, 0u, "cdn.example.net");
    n = put_rr(p, n, QUESTION_AT, TYPE_CNAME, 60u, cname, (embed_u16)cname_len);
    n = put_rr(p, n, (embed_u16)(n - cname_len), TYPE_A, 60u, s_address, 4u);
    answer(0u, p, n);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
}

// RFC 5452 sec 9.1: an answer matches the server address, the server port, the ID and the question. Each one that does
// not is invalid, and the question stays out for the right one.
void test_an_answer_that_does_not_match_the_question_changes_nothing(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const embed_u16 port = question(0u)->src_port;
    const embed_u16 id = id_of(question(0u));

    embed_u16 len = (embed_u16)put_answer(p, id, "example.com", 60u, s_other);
    (void)protocore_net_host_udp_deliver(port, "203.0.113.9", 53u, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    (void)protocore_net_host_udp_deliver(port, "9.9.9.9", 5353u, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    len = (embed_u16)put_answer(p, (embed_u16)(id ^ 0xFFFFu), "example.com", 60u, s_other);
    answer(0u, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    len = (embed_u16)put_answer(p, id, "example.net", 60u, s_other);
    answer(0u, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));

    answer(0u, p, put_answer(p, id, "example.com", 60u, s_address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
}

// RFC 1035 sec 4.1.1: RCODE 3 is "Name Error". RFC 1123 sec 6.1.3.3 (4): the resolver holds that result, and does not
// ask for the name again at once.
void test_a_name_that_does_not_exist_fails(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("no.example"));
    answer(0u, p, put_head(p, id_of(question(0u)), FLAGS_ANSWER | 3u, 0u, "no.example"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("no.example"));
    TEST_ASSERT_EQUAL_HEX32(0u, ResolverV.u32);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("no.example"));
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
}

// The name exists and has no A record. Thus the resolve fails, and a later one asks again.
void test_a_name_with_no_address_fails(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    answer(0u, p, put_head(p, id_of(question(0u)), FLAGS_ANSWER, 0u, "example.com"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
}

// RFC 1035 sec 4.1.1: RCODE 2 is "Server failure". The question goes again at once, and it ends after its tries.
void test_a_server_failure_asks_again_up_to_the_tries(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    for (embed_word i = 0u; i < PROTOCORE_DNS_TRIES; i++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
        TEST_ASSERT_EQUAL_size_t(i + 1u, protocore_net_host_udp_count());
        answer(i, p, put_head(p, id_of(question(i)), FLAGS_ANSWER | 2u, 0u, "example.com"));
    }
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_DNS_TRIES, protocore_net_host_udp_count());
}

// RFC 1123 sec 6.1.3.3: the question goes again after 2 seconds and after 4 seconds more, and the resolver gives up 8
// seconds after that. RFC 9520 sec 3.2: the failure stays in the cache. Thus a resolve in that time fails with no
// question, and a later one asks again.
void test_a_silent_server_ends_the_question_after_its_tries(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    host_peer_advance(1900u);
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    host_peer_advance(200u);
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
    host_peer_advance(4000u);
    TEST_ASSERT_EQUAL_size_t(3u, protocore_net_host_udp_count());
    host_peer_advance(7500u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    TEST_ASSERT_FALSE(busy());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(3u, protocore_net_host_udp_count());
    host_peer_advance(6000u); // the first failure of a name stays for 5 seconds
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(4u, protocore_net_host_udp_count());
}

// Each question of the stack is in use. The next host is busy with nothing on the wire, and it asks when one ends.
void test_one_host_more_than_the_questions_asks_later(void)
{
    static const char *const HOST[QUESTIONS] = {"a.example", "b.example", "c.example", "d.example"};
    embed_u8 p[256];
    for (embed_word i = 0u; i < QUESTIONS; i++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve(HOST[i]));
    }
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("e.example"));
    TEST_ASSERT_EQUAL_size_t(QUESTIONS, protocore_net_host_udp_count());
    answer(0u, p, put_answer(p, id_of(question(0u)), HOST[0], 60u, s_address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve(HOST[0]));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("e.example"));
    TEST_ASSERT_EQUAL_size_t(QUESTIONS + 1u, protocore_net_host_udp_count());
}

// The caller went away. The question gives its place and its source port back.
void test_a_question_that_nobody_reads_goes_away(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const embed_u16 port = question(0u)->src_port;
    TEST_ASSERT_TRUE(host_peer_udp_bound(port));
    host_peer_advance(31u * 1000u);
    TEST_ASSERT_FALSE(host_peer_udp_bound(port));
}

// Each UDP block of the stack is in use. Thus the question has no source port, and the resolve fails.
void test_a_question_with_no_udp_block_fails(void)
{
    for (embed_word i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        (void)protocore_net_udp_new();
    }
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
}

// The interface has no address. No question goes out, and the resolve fails after the tries.
void test_a_question_with_no_address_fails(void)
{
    TEST_ASSERT_TRUE(protocore_net_set_addr4(0u, 0u, 0u));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    host_peer_advance(14100u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    for (embed_word i = 0u; i < protocore_net_host_udp_count(); i++)
    {
        TEST_ASSERT_NOT_EQUAL_UINT16(53u, protocore_net_host_udp_at(i)->dst_port);
    }
}

// The link is down at the first try. The next try goes over the link that came back.
void test_a_question_over_a_link_that_comes_back(void)
{
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_advance(100u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
    protocore_host_link_set_up(EMBED_TRUE);
    host_peer_advance(2100u);
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    (void)question(0u);
}

// --- a truncated answer: the question goes again over TCP --------------------------------------

/** @brief The name server of the cases over TCP: the peer itself. */
#define TCP_SERVER "192.0.2.2"

// Asks for example.com, and answers with TC set. The question of the stack on its connection goes into @p id.
static int truncated(embed_u16 *id)
{
    embed_u8 p[256];
    TEST_ASSERT_TRUE(set_server(TCP_SERVER));
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const protocore_net_host_dgram *const d = question(0u);
    *id = id_of(d);
    const embed_word len = put_head(p, *id, FLAGS_TRUNCATED, 0u, "example.com");
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(d->src_port, TCP_SERVER, 53u, p, (embed_u16)len));
    return host_peer_conn_to(53u);
}

// Writes the answer of example.com for a connection: RFC 1035 sec 4.2.2 puts a length field of two octets in front.
static embed_word put_tcp_answer(embed_u8 *o, embed_u16 id)
{
    const embed_word len = put_answer(&o[2], id, "example.com", 60u, s_address);
    (void)put16(o, 0u, (embed_u16)len);
    return len + 2u;
}

// RFC 7766 sec 5 and RFC 2181 sec 9: the question goes again over TCP, behind its length field. The answer can come in
// any pieces, and the first piece here ends inside the length field.
void test_a_truncated_answer_goes_on_over_tcp(void)
{
    embed_u8 p[256];
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    embed_word sent = 0u;
    const embed_u8 *const asked = protocore_net_host_sent(&sent);
    TEST_ASSERT_GREATER_THAN_size_t(2u, sent);
    TEST_ASSERT_EQUAL_size_t(sent - 2u, ((embed_word)asked[0] << 8) | asked[1]);
    TEST_ASSERT_EQUAL_HEX16(id, ((embed_u16)asked[2] << 8) | asked[3]);

    const embed_word len = put_tcp_answer(p, id);
    (void)host_peer_send(conn, p, 1u);
    (void)host_peer_send(conn, &p[1], 20u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    (void)host_peer_send(conn, &p[21], len - 21u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
}

// The octets behind the message on the connection answer no question of the stack.
void test_the_octets_behind_the_message_go(void)
{
    embed_u8 p[256];
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    const embed_word len = put_tcp_answer(p, id);
    p[len] = 0xFFu;
    (void)host_peer_send(conn, p, len + 1u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
}

// A message on the connection that answers another question: the connection goes, and the question goes again over a
// new one at its deadline.
void test_a_wrong_message_over_tcp_ends_its_connection(void)
{
    embed_u8 p[256];
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    embed_word len = put_tcp_answer(p, (embed_u16)(id ^ 0xFFFFu));
    (void)host_peer_send(conn, p, len);
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    host_peer_close(conn);
    host_peer_advance(2100u);
    const int again = host_peer_conn_to(53u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, again);
    len = put_tcp_answer(p, id);
    (void)host_peer_send(again, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
}

// RFC 1035 sec 4.2.1: a server that sets TC over TCP is at fault. The question goes again on a new connection.
void test_a_truncated_answer_over_tcp_asks_again(void)
{
    embed_u8 p[256];
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    const embed_word asked = tcp_captured_len();
    const embed_word len = put_head(&p[2], id, FLAGS_TRUNCATED, 0u, "example.com");
    (void)put16(p, 0u, (embed_u16)len);
    (void)host_peer_send(conn, p, len + 2u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(2u * asked, tcp_captured_len());
    const embed_word whole = put_tcp_answer(p, id);
    (void)host_peer_send(host_peer_conn_to(53u), p, whole);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
}

// The server ends the connection inside the message, with a FIN and then with a reset. The question goes again at each
// deadline, and it ends after its tries.
void test_a_connection_that_ends_early_asks_again(void)
{
    embed_u8 p[256];
    embed_u16 id = 0u;
    int conn = truncated(&id);
    (void)put_tcp_answer(p, id);
    (void)host_peer_send(conn, p, 10u);
    host_peer_close(conn);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    host_peer_advance(2100u);
    conn = host_peer_conn_to(53u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    (void)host_peer_send(conn, p, 10u);
    host_peer_reset(conn);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    host_peer_advance(4100u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_conn_to(53u));
    host_peer_advance(8100u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
}

// A start of the stack in the middle of a message takes the question and its octets away.
void test_a_start_of_the_stack_drops_the_question(void)
{
    embed_u8 p[256];
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    (void)put_tcp_answer(p, id);
    (void)host_peer_send(conn, p, 10u);
    protocore_net_host_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
}

// The pool has no room for a message of 65535 octets. The connection goes, and the question ends after its tries.
void test_a_message_past_the_pool_ends_its_connection(void)
{
    static const embed_u8 LONG_MESSAGE[3] = {0xFFu, 0xFFu, 0u};
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    (void)host_peer_send(conn, LONG_MESSAGE, EMBED_SIZEOF(LONG_MESSAGE));
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
}

// No TCP block is free. Each try over TCP then sends nothing, and the question ends after its tries.
void test_a_truncated_answer_with_no_tcp_block_fails(void)
{
    for (embed_word i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        (void)protocore_net_new(PROTOCORE_NET_TYPE_V4);
    }
    embed_u16 id = 0u;
    TEST_ASSERT_EQUAL_INT(-1, truncated(&id));
    host_peer_advance(14u * 1000u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
}

// The link goes down before the truncated answer goes on over TCP. The connect has no path, and its block goes back.
void test_a_connect_with_no_path_asks_again(void)
{
    embed_u16 id = 0u;
    const int conn = truncated(&id);
    host_peer_close(conn);
    TEST_ASSERT_TRUE(protocore_net_set_addr4(0u, 0u, 0u));
    host_peer_advance(2100u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
}

// --- the classifier ----------------------------------------------------------------------------

// RFC 6890 sec 2.2.2 registry entries, and RFC 1112 sec 4: "host group addresses range from
// 224.0.0.0 to 239.255.255.255".
void test_classify_matches_the_registry(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_UNSPECIFIED, classify(0u));                  // 0.0.0.0/8
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_BROADCAST, classify(0xFFFFFFFFu));           // 255.255.255.255/32
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_LOOPBACK, classify(IPV4(127, 0, 0, 1)));     // 127.0.0.0/8
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(10, 0, 0, 1)));       // 10.0.0.0/8
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(172, 16, 0, 0)));     // 172.16.0.0/12, first
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(172, 31, 255, 255))); // 172.16.0.0/12, last
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(172, 15, 255, 255)));  // one below the /12
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(172, 32, 0, 0)));      // one above it
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(192, 168, 0, 1)));    // 192.168.0.0/16
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(192, 0, 2, 1)));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_LINKLOCAL, classify(IPV4(169, 254, 1, 1))); // 169.254.0.0/16
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(169, 1, 1, 1)));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_MULTICAST, classify(IPV4(224, 0, 0, 0)));       // host group, first
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_MULTICAST, classify(IPV4(239, 255, 255, 255))); // host group, last
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(223, 255, 255, 255)));    // one below the range
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(240, 0, 0, 1)));          // one above it
}

// The verified resolve takes no address of this host, of a group, or of 0.0.0.0/8. It takes a private address and a
// link-local address, because a name of a local host has one.
void test_verify_refuses_what_cannot_be_a_remote_host(void)
{
    TEST_ASSERT_FALSE(verify(0u));
    TEST_ASSERT_FALSE(verify(0xFFFFFFFFu));
    TEST_ASSERT_FALSE(verify(IPV4(127, 0, 0, 1)));
    TEST_ASSERT_FALSE(verify(IPV4(224, 0, 0, 251)));
    TEST_ASSERT_TRUE(verify(IPV4(10, 0, 0, 1)));
    TEST_ASSERT_TRUE(verify(IPV4(169, 254, 1, 1)));
    TEST_ASSERT_TRUE(verify(IPV4(192, 0, 2, 42)));
}

// The verified resolve gives the answer to the classifier. Thus it reports no address of this host or of a group.
void test_resolve_verified_refuses_an_implausible_answer(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve_verified("127.0.0.1"));
    TEST_ASSERT_EQUAL_HEX32(0u, ResolverV.u32);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve_verified("224.0.0.251"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve_verified("192.0.2.42"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve_verified("example.com"));
}

// --- the text of an address, and a text that is no name ----------------------------------------

// The text of an IPv4 address is the answer. Thus the stack sends no question.
void test_a_literal_answers_itself(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("192.168.4.7"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 168, 4, 7), ResolverV.u32);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
    TEST_ASSERT_FALSE(busy());
}

// The module reports IPv4 addresses. Thus the text of an IPv6 address has none, and it is no name to ask for.
void test_an_ipv6_literal_fails(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("2001:db8::1"));
    TEST_ASSERT_EQUAL_HEX32(0u, ResolverV.u32);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
}

// RFC 1035 sec 2.3.4: a label is 63 octets or less. No question goes out for a text that is no name.
void test_resolve_refuses_what_is_no_name(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve(""));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED,
                          resolve("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
    protocore_net_ip address;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_dns_lookup(EMBED_NULL, &address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_dns_lookup("example.com", EMBED_NULL));
}

// --- the name server ---------------------------------------------------------------------------

// A name server is an address. A text that is no address does not change the server.
void test_set_server_takes_only_an_address(void)
{
    TEST_ASSERT_FALSE(set_server(EMBED_NULL));
    TEST_ASSERT_FALSE(set_server("not-an-address"));
    TEST_ASSERT_FALSE(set_server("999.1.1.1"));
    TEST_ASSERT_TRUE(set_server("192.0.2.53"));
    TEST_ASSERT_FALSE(set_server("256.0.0.1")); // the server above stays
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 53), asked_server(0u));
}

// Each answer in the cache came from the last server. Thus a new server gets the question for a name again.
void test_a_new_server_gets_the_question_again(void)
{
    embed_u8 p[256];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    answer(0u, p, put_answer(p, id_of(question(0u)), "example.com", 600u, s_address));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_TRUE(set_server("192.0.2.53"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 53), asked_server(1u));
}

// The server changes while a question is out. The next try goes to the new one.
void test_a_question_goes_on_at_a_new_server(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_TRUE(set_server("192.0.2.53"));
    host_peer_advance(2100u);
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 53), asked_server(1u));
}

// RFC 2132 sec 3.8: option 6 lists the name servers "in order of preference". The first server of the DHCPACK takes the
// place of the one that set_server gave.
void test_the_lease_names_the_server_the_resolver_asks(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, IPV4(192, 0, 2, 53)));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 53), asked_server(0u));
}

// The server that set_server gives after the lease takes the place of the server of the lease.
void test_set_server_after_the_lease_takes_its_place(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, IPV4(192, 0, 2, 53)));
    TEST_ASSERT_TRUE(set_server("198.51.100.53"));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(198, 51, 100, 53), asked_server(0u));
}

// A lease with no option 6 names no server. Thus the server that set_server gave stands.
void test_a_lease_with_no_server_leaves_the_server_standing(void)
{
    TEST_ASSERT_TRUE(set_server("198.51.100.53"));
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(198, 51, 100, 53), asked_server(0u));
}

// A stack that holds no server, from a lease or from set_server, asks PROTOCORE_DNS_SERVER.
void test_with_no_server_the_resolver_asks_the_default(void)
{
    TEST_ASSERT_TRUE(set_server("198.51.100.53"));
    protocore_net_host_reset();
    protocore_net_ip fallback;
    TEST_ASSERT_TRUE(protocore_net_ip_parse(PROTOCORE_DNS_SERVER, &fallback));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(fallback.bytes[0], fallback.bytes[1], fallback.bytes[2], fallback.bytes[3]),
                            asked_server(0u));
}

// A name server with an IPv6 address. RFC 5452 sec 9.1: the destination of the answer is the source of the question.
// Thus the same answer to the link-local address of the stack is invalid.
void test_a_name_server_over_ipv6(void)
{
    embed_u8 p[256];
    protocore_net_ip global;
    protocore_net_ip local;
    embed_u8 state = 0u;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global));
    TEST_ASSERT_TRUE(protocore_net_get_addr6(0u, &local, &state));
    TEST_ASSERT_EQUAL_HEX8(0xFEu, local.bytes[0]);
    TEST_ASSERT_TRUE(set_server("2001:db8::1"));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const protocore_net_host_dgram *const d = question(0u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_TYPE_V6, d->type);
    embed_word len = put_answer(p, id_of(d), "example.com", 60u, s_other);
    host_peer_udp6_send(local.bytes, 53u, d->src_port, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    len = put_answer(p, id_of(d), "example.com", 60u, s_address);
    host_peer_udp6_send(global.bytes, 53u, d->src_port, p, len);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
}

// The name server has an IPv6 address, and the stack has none. No question goes out, and the resolve fails after the
// tries.
void test_a_name_server_over_ipv6_with_no_ipv6_address(void)
{
    TEST_ASSERT_TRUE(set_server("2001:db8::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
    host_peer_advance(14100u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
}
