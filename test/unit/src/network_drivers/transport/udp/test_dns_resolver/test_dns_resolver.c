// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DNS resolver (network_drivers/application/dns/dns_resolver.h).
//
// RFC 1035 has the format. Sec 4.1.1 is the header, sec 4.1.2 the question, and sec 4.1.3 a resource record. Sec
// 4.1.4 is the pointer that compresses a name, sec 3.4.1 the A RDATA of four octets, and sec 4.2.1 the server port.
// RFC 5452 sec 9.1: the ID of a response matches the ID of the question. The classes of an address come from the
// IPv4 Special-Purpose Address Registry (RFC 6890 sec 2.2.2) and the host group range (RFC 1112 sec 4).
//
// Sec 4.1.4 prints the octets of the name F.ISI.ARPA. test_rfc1035_published_qname compares the QNAME of the builder
// with them. Thus the expected value comes from the RFC.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"
#include "network_drivers/transport/udp/server/server.h"
#include "protocore_net_host.h"
#include "server/core/worker/worker.h"

#include <unity.h>

#define IPV4(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

void setUp(void)
{
    protocore_net_host_reset();
    set_millis(0);
    ResolverV.server.ip = "9.9.9.9";
    Resolver.set_server(protocore_dns_resolver_span());
}

// The module keeps one query across calls. Thus this moves the clock past the deadline of a query that a case left.
// The next case then starts with no query.
void tearDown(void)
{
    Resolver.busy(protocore_dns_resolver_span());
    if (ResolverV.ok)
    {
        set_millis(millis() + PROTOCORE_DNS_TIMEOUT_MS);
        ResolverV.query.host = "release.example";
        Resolver.resolve(protocore_dns_resolver_span());
    }
    UdpListenerV.port = PROTOCORE_DNS_CLIENT_PORT;
    UdpListener.close(protocore_udp_listener_span());
}

// --- the calls, each as one helper -----------------------------------------------------------

static size_t query_build(uint8_t *out, size_t cap, uint16_t id, const char *host)
{
    ResolverV.query.host = host;
    ResolverV.query.id = id;
    ResolverV.query.out = out;
    ResolverV.query.cap = cap;
    Resolver.query_build(protocore_dns_resolver_span());
    return ResolverV.n;
}

static embed_bool answer_parse(const uint8_t *pkt, size_t len, uint16_t id, uint32_t *out)
{
    ResolverV.query.id = id;
    ResolverV.answer.pkt = pkt;
    ResolverV.answer.len = len;
    Resolver.answer_parse(protocore_dns_resolver_span());
    *out = ResolverV.u32;
    return ResolverV.ok;
}

static protocore_ip_class classify(uint32_t ip)
{
    ResolverV.addr.ip = ip;
    Resolver.classify(protocore_dns_resolver_span());
    return ResolverV.cls;
}

static embed_bool verify(uint32_t ip)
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

// --- a response, as a server writes one ------------------------------------------------------

// RFC 1035 sec 4.1.2: a QNAME is a list of labels, each with its length in front, and a zero octet ends it.
static size_t put_name(uint8_t *o, size_t n, const char *dotted)
{
    size_t i = 0;
    while (dotted[i] != '\0')
    {
        size_t s = i;
        while (dotted[i] != '\0' && dotted[i] != '.')
        {
            i++;
        }
        o[n++] = (uint8_t)(i - s);
        for (size_t k = s; k < i; k++)
        {
            o[n++] = (uint8_t)dotted[k];
        }
        if (dotted[i] == '.')
        {
            i++;
        }
    }
    o[n++] = 0;
    return n;
}

// RFC 1035 sec 4.1.3: NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA. The owner is the pointer of sec 4.1.4 to the question
// at offset 12, as a server writes it.
static size_t put_rr(uint8_t *o, size_t n, uint16_t type, uint16_t cls, const uint8_t *rd, uint16_t rdlen)
{
    o[n++] = 0xC0;
    o[n++] = 0x0C;
    o[n++] = (uint8_t)(type >> 8);
    o[n++] = (uint8_t)type;
    o[n++] = (uint8_t)(cls >> 8);
    o[n++] = (uint8_t)cls;
    o[n++] = 0;
    o[n++] = 0;
    o[n++] = 0;
    o[n++] = 60; // TTL
    o[n++] = (uint8_t)(rdlen >> 8);
    o[n++] = (uint8_t)rdlen;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (o + n), .src = (rd), .bytes = (rdlen));
    return n + rdlen;
}

// RFC 1035 sec 4.1.1 header, then the echoed question (sec 4.1.2), QTYPE A, QCLASS IN.
static size_t put_response_head(uint8_t *o, uint16_t id, uint16_t flags, uint16_t ancount)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (o), .val = (uint8_t)(0), .bytes = (12));
    o[0] = (uint8_t)(id >> 8);
    o[1] = (uint8_t)id;
    o[2] = (uint8_t)(flags >> 8);
    o[3] = (uint8_t)flags;
    o[5] = 1;
    o[6] = (uint8_t)(ancount >> 8);
    o[7] = (uint8_t)ancount;
    size_t n = put_name(o, 12, "example.com");
    o[n++] = 0;
    o[n++] = 1; // QTYPE A
    o[n++] = 0;
    o[n++] = 1; // QCLASS IN
    return n;
}

// --- the question ------------------------------------------------------------------------------

// RFC 1035 sec 4.1.4 shows the octets of the domain name F.ISI.ARPA:
//
//     1 'F'  3 'I' 'S' 'I'  4 'A' 'R' 'P' 'A'  0
//
// Sec 4.1.1: the header has the ID of the question, RD, and QDCOUNT 1. Each other count is 0. Sec 4.1.2 puts QTYPE
// and QCLASS behind the name. A is 1 (sec 3.2.2), and IN is 1 (sec 3.2.4).
void test_rfc1035_published_qname(void)
{
    uint8_t q[128];
    size_t n = query_build(q, sizeof(q), 0xBEEF, "F.ISI.ARPA");

    static const uint8_t QNAME[12] = {1, 'F', 3, 'I', 'S', 'I', 4, 'A', 'R', 'P', 'A', 0};
    TEST_ASSERT_EQUAL_size_t(12u + sizeof(QNAME) + 4u, n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(QNAME, q + 12, sizeof(QNAME));

    TEST_ASSERT_EQUAL_HEX8(0xBE, q[0]);
    TEST_ASSERT_EQUAL_HEX8(0xEF, q[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01, q[2]); // RD, and QR/Opcode/AA/TC clear
    TEST_ASSERT_EQUAL_HEX8(0x00, q[3]); // RA, Z and RCODE clear
    TEST_ASSERT_EQUAL_HEX8(0x00, q[4]);
    TEST_ASSERT_EQUAL_HEX8(0x01, q[5]); // QDCOUNT 1
    TEST_ASSERT_EQUAL_HEX8(0x00, q[6]);
    TEST_ASSERT_EQUAL_HEX8(0x00, q[7]); // ANCOUNT 0
    TEST_ASSERT_EQUAL_HEX8(0x00, q[8]);
    TEST_ASSERT_EQUAL_HEX8(0x00, q[9]); // NSCOUNT 0
    TEST_ASSERT_EQUAL_HEX8(0x00, q[10]);
    TEST_ASSERT_EQUAL_HEX8(0x00, q[11]); // ARCOUNT 0

    TEST_ASSERT_EQUAL_HEX8(0x00, q[n - 4]);
    TEST_ASSERT_EQUAL_HEX8(0x01, q[n - 3]); // QTYPE A
    TEST_ASSERT_EQUAL_HEX8(0x00, q[n - 2]);
    TEST_ASSERT_EQUAL_HEX8(0x01, q[n - 1]); // QCLASS IN
}

// The builder gives 0 for a question that does not fit. Thus the caller has nothing to send.
void test_query_build_refuses_what_does_not_fit(void)
{
    uint8_t q[128];
    TEST_ASSERT_EQUAL_size_t(0u, query_build(NULL, sizeof(q), 1, "a.com"));
    TEST_ASSERT_EQUAL_size_t(0u, query_build(q, sizeof(q), 1, NULL));
    TEST_ASSERT_EQUAL_size_t(0u, query_build(q, 8, 1, "a.com"));  // shorter than the header
    TEST_ASSERT_EQUAL_size_t(0u, query_build(q, 16, 1, "a.com")); // header fits, the name does not
    TEST_ASSERT_EQUAL_size_t(0u, query_build(q, 19, 1, "a.com")); // name fits, QTYPE + QCLASS do not
}

// --- the answer --------------------------------------------------------------------------------

// RFC 1035 sec 3.4.1: "ADDRESS  A 32 bit Internet address", in an RDATA of four octets.
void test_answer_parse_reads_the_a_record(void)
{
    uint8_t p[256];
    size_t n = put_response_head(p, 0x1234, 0x8180, 1);
    const uint8_t addr[4] = {192, 0, 2, 42}; // RFC 5737 documentation block
    n = put_rr(p, n, 1, 1, addr, 4);

    uint32_t ip = 0;
    TEST_ASSERT_TRUE(answer_parse(p, n, 0x1234, &ip));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ip);
}

// The answer for an alias has the CNAME first and the address behind it. Thus the parser reads past the first record.
void test_answer_parse_walks_past_other_types(void)
{
    uint8_t p[256];
    size_t n = put_response_head(p, 0x1234, 0x8180, 2);
    uint8_t cname[32];
    size_t cl = put_name(cname, 0, "cdn.example.net");
    n = put_rr(p, n, 5, 1, cname, (uint16_t)cl); // TYPE CNAME
    const uint8_t addr[4] = {192, 0, 2, 7};
    n = put_rr(p, n, 1, 1, addr, 4);

    uint32_t ip = 0;
    TEST_ASSERT_TRUE(answer_parse(p, n, 0x1234, &ip));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 7), ip);
}

// RFC 5452 sec 9.1: the ID of a response matches the ID of the question. The parser takes no address from a message
// with another ID.
void test_answer_parse_requires_the_id_to_match(void)
{
    uint8_t p[256];
    size_t n = put_response_head(p, 0x1234, 0x8180, 1);
    const uint8_t addr[4] = {192, 0, 2, 1};
    n = put_rr(p, n, 1, 1, addr, 4);

    uint32_t ip = 1;
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x9999, &ip));
    TEST_ASSERT_EQUAL_HEX32(0u, ip); // no address
    TEST_ASSERT_TRUE(answer_parse(p, n, 0x1234, &ip));
}

// RFC 1035 sec 4.1.1: QR "specifies whether this message is a query (0), or a response (1)", and
// RCODE 0 is "No error condition"; 3 is "Name Error".
void test_answer_parse_requires_a_response_with_rcode_zero(void)
{
    uint8_t p[256];
    const uint8_t addr[4] = {192, 0, 2, 1};
    uint32_t ip = 0;

    size_t n = put_response_head(p, 0x1234, 0x0100, 1); // QR clear: still a query
    n = put_rr(p, n, 1, 1, addr, 4);
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x1234, &ip));

    n = put_response_head(p, 0x1234, 0x8183, 1); // RCODE 3, Name Error
    n = put_rr(p, n, 1, 1, addr, 4);
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x1234, &ip));
}

// The address comes from a record of TYPE A and CLASS IN with four octets of RDATA. No other record has one.
void test_answer_parse_requires_an_a_record_in_class_in(void)
{
    uint8_t p[256];
    uint32_t ip = 0;

    size_t n = put_response_head(p, 0x1234, 0x8180, 0); // ANCOUNT 0
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x1234, &ip));

    uint8_t cname[32];
    size_t cl = put_name(cname, 0, "cdn.example.net");
    n = put_response_head(p, 0x1234, 0x8180, 1);
    n = put_rr(p, n, 5, 1, cname, (uint16_t)cl); // a CNAME alone
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x1234, &ip));

    const uint8_t addr[4] = {192, 0, 2, 1};
    n = put_response_head(p, 0x1234, 0x8180, 1);
    n = put_rr(p, n, 1, 3, addr, 4); // CLASS CH, not IN
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x1234, &ip));

    const uint8_t wide[16] = {0};
    n = put_response_head(p, 0x1234, 0x8180, 1);
    n = put_rr(p, n, 1, 1, wide, 16); // TYPE A with a AAAA-sized RDATA
    TEST_ASSERT_FALSE(answer_parse(p, n, 0x1234, &ip));
}

// The parser does not read past the end of the datagram for a record that says it is longer.
void test_answer_parse_refuses_a_truncated_message(void)
{
    uint8_t p[256];
    size_t n = put_response_head(p, 0x1234, 0x8180, 1);
    const uint8_t addr[4] = {192, 0, 2, 1};
    n = put_rr(p, n, 1, 1, addr, 4);

    uint32_t ip = 0;
    TEST_ASSERT_FALSE(answer_parse(p, n - 2, 0x1234, &ip));
    TEST_ASSERT_FALSE(answer_parse(p, 8, 0x1234, &ip)); // shorter than the header
    TEST_ASSERT_FALSE(answer_parse(NULL, n, 0x1234, &ip));
}

// --- the classifier ----------------------------------------------------------------------------

// RFC 6890 sec 2.2.2 registry entries, and RFC 1112 sec 4: "host group addresses range from
// 224.0.0.0 to 239.255.255.255".
void test_classify_matches_the_registry(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_UNSPECIFIED, classify(0u));                     // 0.0.0.0/8
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_BROADCAST, classify(0xFFFFFFFFu));              // 255.255.255.255/32
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_LOOPBACK, classify(IPV4(127, 0, 0, 1)));        // 127.0.0.0/8
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(10, 0, 0, 1)));          // 10.0.0.0/8
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(172, 16, 0, 0)));        // 172.16.0.0/12, first
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(172, 31, 255, 255)));    // 172.16.0.0/12, last
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(172, 15, 255, 255)));     // one below the /12
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PUBLIC, classify(IPV4(172, 32, 0, 0)));         // one above it
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_PRIVATE, classify(IPV4(192, 168, 0, 1)));       // 192.168.0.0/16
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_LINKLOCAL, classify(IPV4(169, 254, 1, 1)));     // 169.254.0.0/16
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

// --- the resolve -------------------------------------------------------------------------------

// A dotted quad is an address. Thus the module sends no question and binds no port.
void test_a_literal_answers_itself(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("192.168.4.7"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 168, 4, 7), ResolverV.u32);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
    TEST_ASSERT_FALSE(host_peer_udp_bound(PROTOCORE_DNS_CLIENT_PORT));
    TEST_ASSERT_FALSE(busy());
}

void test_resolve_refuses_a_null_host(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve(NULL));
}

// RFC 1035 sec 4.2.1: the query goes to port 53 at the configured server, and it is the question
// this module builds.
void test_a_name_puts_one_question_on_the_wire(void)
{
    TEST_ASSERT_TRUE(set_server("192.0.2.53"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_TRUE(busy());

    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_EQUAL_UINT16(53, d->dst_port);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_DNS_CLIENT_PORT, d->src_port);
    TEST_ASSERT_EQUAL_UINT8(192, d->addr[0]);
    TEST_ASSERT_EQUAL_UINT8(0, d->addr[1]);
    TEST_ASSERT_EQUAL_UINT8(2, d->addr[2]);
    TEST_ASSERT_EQUAL_UINT8(53, d->addr[3]);
    TEST_ASSERT_EQUAL_HEX8(0x01, d->data[2]); // RD set
    TEST_ASSERT_EQUAL_HEX8(0x01, d->data[5]); // one question

    // A second name asked while that query is out does not put a second question on the wire.
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("elsewhere.example"));
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
}

// The listener takes the answer in its own drain, and the next call reports it.
void test_the_answer_completes_the_resolve(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    const uint16_t id = (uint16_t)(((uint16_t)d->data[0] << 8) | d->data[1]);

    uint8_t p[256];
    size_t n = put_response_head(p, id, 0x8180, 1);
    const uint8_t addr[4] = {192, 0, 2, 42};
    n = put_rr(p, n, 1, 1, addr, 4);
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(PROTOCORE_DNS_CLIENT_PORT, "9.9.9.9", 53, p, (uint16_t)n));
    UdpListenerV.port = PROTOCORE_DNS_CLIENT_PORT;
    UdpListener.poll(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
    TEST_ASSERT_FALSE(busy());
}

// A client that blocks has no server loop behind it. Thus the step of the resolver takes the answer out of the ring.
void test_a_step_takes_the_answer_with_no_server_loop(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com")); // no answer is there yet
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    const uint16_t id = (uint16_t)(((uint16_t)d->data[0] << 8) | d->data[1]);

    uint8_t p[256];
    size_t n = put_response_head(p, id, 0x8180, 1);
    const uint8_t addr[4] = {192, 0, 2, 43};
    n = put_rr(p, n, 1, 1, addr, 4);
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(PROTOCORE_DNS_CLIENT_PORT, "9.9.9.9", 53, p, (uint16_t)n));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 43), ResolverV.u32);
}

// Worker 0 drains the rings where the workers run. Thus another task leaves the answer there. A step on worker 0 itself
// takes the answer, because the client that blocks there stops the tick.
void test_beside_the_workers_only_worker_zero_drains(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    const uint16_t id = (uint16_t)(((uint16_t)d->data[0] << 8) | d->data[1]);
    uint8_t p[256];
    size_t n = put_response_head(p, id, 0x8180, 1);
    const uint8_t addr[4] = {192, 0, 2, 44};
    n = put_rr(p, n, 1, 1, addr, 4);
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(PROTOCORE_DNS_CLIENT_PORT, "9.9.9.9", 53, p, (uint16_t)n));

    WorkersV.pump = NULL;
    Workers.start(protocore_worker_span());
    TEST_ASSERT_FALSE(protocore_worker_is_bound(0)); // this task has no binding
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    protocore_worker_set_self(1);
    TEST_ASSERT_FALSE(protocore_worker_is_bound(0));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    protocore_worker_set_self(0);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 44), ResolverV.u32);
    Workers.stop(protocore_worker_span());
}

// A response with another ID does not end the query. The query stays until its answer or its deadline.
void test_a_foreign_response_does_not_end_the_query(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    const uint16_t id = (uint16_t)(((uint16_t)d->data[0] << 8) | d->data[1]);

    uint8_t p[256];
    size_t n = put_response_head(p, (uint16_t)(id ^ 0xFFFFu), 0x8180, 1);
    const uint8_t addr[4] = {203, 0, 113, 9};
    n = put_rr(p, n, 1, 1, addr, 4);
    (void)protocore_net_host_udp_deliver(PROTOCORE_DNS_CLIENT_PORT, "203.0.113.9", 53, p, (uint16_t)n);
    UdpListenerV.port = PROTOCORE_DNS_CLIENT_PORT;
    UdpListener.poll(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_TRUE(busy());
}

// No answer comes. Thus the query ends at its deadline, and the module takes the next one.
void test_the_query_ends_at_its_deadline(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    set_millis(millis() + PROTOCORE_DNS_TIMEOUT_MS - 1u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com")); // one millisecond short
    set_millis(millis() + 1u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve("example.com"));
    TEST_ASSERT_FALSE(busy());
}

// A name server is an address. A text that is no address does not change the server.
void test_set_server_takes_only_an_address(void)
{
    TEST_ASSERT_FALSE(set_server(NULL));
    TEST_ASSERT_FALSE(set_server("not-an-address"));
    TEST_ASSERT_FALSE(set_server("999.1.1.1"));
    TEST_ASSERT_TRUE(set_server("192.0.2.53"));

    TEST_ASSERT_FALSE(set_server("256.0.0.1")); // the server above stays
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT8(192, d->addr[0]);
    TEST_ASSERT_EQUAL_UINT8(53, d->addr[3]);
}

// --- the nameserver of the lease ---------------------------------------------------------------

// The address that the one question of the case went to, host order.
static uint32_t asked_server(void)
{
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT16(53, d->dst_port);
    return IPV4(d->addr[0], d->addr[1], d->addr[2], d->addr[3]);
}

// RFC 2132 sec 3.8: option 6 lists the name servers "in order of preference". The first server of the DHCPACK takes the
// place of the one that set_server gave.
void test_the_lease_names_the_server_the_resolver_asks(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, IPV4(192, 0, 2, 53)));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 53), asked_server());
}

// The server that set_server gives after the lease takes the place of the server of the lease.
void test_set_server_after_the_lease_takes_its_place(void)
{
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, IPV4(192, 0, 2, 53)));
    TEST_ASSERT_TRUE(set_server("198.51.100.53"));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(198, 51, 100, 53), asked_server());
}

// A lease with no option 6 names no server. Thus the server that set_server gave stands.
void test_a_lease_with_no_server_leaves_the_server_standing(void)
{
    TEST_ASSERT_TRUE(set_server("198.51.100.53"));
    TEST_ASSERT_TRUE(host_peer_dhcp_lease(HOST_PEER_STACK_IP, 0u));
    protocore_net_host_udp_reset();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(198, 51, 100, 53), asked_server());
}

// A stack that holds no server, from a lease or from set_server, has the resolver ask PROTOCORE_DNS_SERVER.
void test_with_no_server_the_resolver_asks_the_default(void)
{
    TEST_ASSERT_TRUE(set_server("198.51.100.53"));
    protocore_net_host_reset();
    protocore_net_ip fallback;
    TEST_ASSERT_TRUE(protocore_net_ip_parse(PROTOCORE_DNS_SERVER, &fallback));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_BUSY, resolve("example.com"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(fallback.bytes[0], fallback.bytes[1], fallback.bytes[2], fallback.bytes[3]),
                            asked_server());
}

// The verified resolve gives the answer to the classifier. Thus it reports no address of this host or of a group.
void test_resolve_verified_refuses_an_implausible_answer(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve_verified("127.0.0.1"));
    TEST_ASSERT_EQUAL_HEX32(0u, ResolverV.u32);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_FAILED, resolve_verified("224.0.0.251"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DNS_READY, resolve_verified("192.0.2.42"));
    TEST_ASSERT_EQUAL_HEX32(IPV4(192, 0, 2, 42), ResolverV.u32);
}
