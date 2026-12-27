// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the portable mDNS / DNS-SD responder
// (network_drivers/application/mdns_service/mdns_service.h).
//
// RFC 6762 gives the transport and the header bits. Sec 3 puts mDNS on 224.0.0.251, UDP port 5353. Sec 18 asks for
// QR 1, AA 1 and a Query Identifier of zero in a response. Sec 6 permits no question in a response, and no answer for a
// name of another host.
//
// RFC 6763 gives the records. Sec 4.1 gives the name of an instance, and sec 9 gives the enumeration name. Sec 6.1 asks
// for one octet or more in the data of a TXT record. The numbers of the types come from the IANA registry.
//
// The header bits have a case of their own. The cases of the records pass also with a wrong header, and each client
// drops such a response.
//
// This file has its own label codec for the queries and the responses. Thus the code under test does not check itself.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/mdns_service/mdns_service.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/udp/server/server.h"
#include "protocore_net_host.h"

#include <unity.h>

#define MDNS_PORT 5353

// IANA DNS RR TYPE registry assignments.
#define T_A 1
#define T_PTR 12
#define T_TXT 16
#define T_SRV 33
#define T_ANY 255

void setUp(void)
{
    protocore_net_host_reset();
}

void tearDown(void)
{
    protocore_phy_mock_radio_down();
    UdpListenerV.port = MDNS_PORT;
    UdpListener.close(protocore_udp_listener_span());
}

// --- this file's own label codec, independent of the one under test -----------------------------

// Write "a.b.c" as length-prefixed labels ending in a root label (RFC 1035 sec 3.1).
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

// Read the name at @p off into @p out. A compression pointer leads to its target (RFC 1035 sec 4.1.4). Returns
// the offset just past the name as it appeared in the message.
static embed_word get_name(const embed_u8 *p, embed_word off, char *out)
{
    embed_word n = 0;
    embed_word after = 0;
    for (;;)
    {
        const embed_u8 b = p[off];
        if ((b & 0xC0u) == 0xC0u)
        {
            if (after == 0)
            {
                after = off + 2;
            }
            off = (embed_word)(((b & 0x3Fu) << 8) | p[off + 1]);
            continue;
        }
        off++;
        if (b == 0)
        {
            if (after == 0)
            {
                after = off;
            }
            break;
        }
        if (n != 0)
        {
            out[n++] = '.';
        }
        for (embed_u8 k = 0; k < b; k++)
        {
            out[n++] = (char)p[off++];
        }
    }
    out[n] = '\0';
    return after;
}

// A one-question query: header, QNAME, QTYPE, QCLASS IN.
static embed_word make_query(embed_u8 *o, const char *name, embed_u16 qtype)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (o), .val = (embed_u8)(0), .bytes = (12));
    o[5] = 1; // QDCOUNT
    embed_word n = put_name(o, 12, name);
    o[n++] = (embed_u8)(qtype >> 8);
    o[n++] = (embed_u8)qtype;
    o[n++] = 0;
    o[n++] = 1; // CLASS IN
    return n;
}

// Put one datagram on the group and let the listener carry any answer to the wire.
static void deliver(const void *p, embed_u16 n)
{
    protocore_net_host_udp_reset();
    TEST_ASSERT_TRUE(protocore_net_host_udp_deliver(MDNS_PORT, "192.0.2.7", MDNS_PORT, (void *)p, n));
    UdpListener.poll(protocore_udp_listener_span());
}

static void ask(const char *name, embed_u16 qtype)
{
    embed_u8 q[256];
    const embed_word n = make_query(q, name, qtype);
    deliver(q, (embed_u16)n);
}

// One answer record, walked out of the response.
typedef struct
{
    char owner[256];
    embed_u16 type;
    embed_u16 cls;
    embed_u32 ttl;
    const embed_u8 *rdata;
    embed_u16 rdlen;
} Rec;

static embed_u16 answer_count(const protocore_net_host_dgram *d)
{
    return (embed_u16)(((embed_u16)d->data[6] << 8) | d->data[7]);
}

// Decode answer @p want of the captured response; false when there is no such record.
static embed_bool answer_at(const protocore_net_host_dgram *d, int want, Rec *r)
{
    if (want >= (int)answer_count(d))
    {
        return EMBED_FALSE;
    }
    embed_word off = 12;
    for (int i = 0;; i++)
    {
        off = get_name(d->data, off, r->owner);
        r->type = (embed_u16)(((embed_u16)d->data[off] << 8) | d->data[off + 1]);
        r->cls = (embed_u16)(((embed_u16)d->data[off + 2] << 8) | d->data[off + 3]);
        r->ttl = ((embed_u32)d->data[off + 4] << 24) | ((embed_u32)d->data[off + 5] << 16) |
                 ((embed_u32)d->data[off + 6] << 8) | (embed_u32)d->data[off + 7];
        r->rdlen = (embed_u16)(((embed_u16)d->data[off + 8] << 8) | d->data[off + 9]);
        r->rdata = &d->data[off + 10];
        if (i == want)
        {
            return EMBED_TRUE;
        }
        off += (embed_word)10 + r->rdlen;
    }
}

// The one datagram the responder sent.
static const protocore_net_host_dgram *response(void)
{
    TEST_ASSERT_EQUAL_size_t(1u, protocore_net_host_udp_count());
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_NOT_NULL(d);
    return d;
}

// --- tests --------------------------------------------------------------------------------------

// RFC 6762 sec 3: mDNS runs on the IPv4 link-local multicast address 224.0.0.251, UDP port 5353.
void test_begin_joins_the_rfc6762_group(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    TEST_ASSERT_TRUE(host_peer_udp_bound(MDNS_PORT));

    UdpListenerV.port = MDNS_PORT;
    UdpListener.joined_group(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_STRING("224.0.0.251", UdpListenerV.text);
}

// RFC 6762 sec 18: ID zero (18.1), QR one (18.2), AA one (18.4), and no questions in the Question
// Section (sec 6). The answer goes to the group, not back to the asker (sec 6).
void test_a_response_carries_the_rfc6762_header_bits(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("_http._tcp.local", T_PTR);

    const protocore_net_host_dgram *d = response();
    TEST_ASSERT_EQUAL_UINT8(0, d->data[0]); // Query Identifier, both octets
    TEST_ASSERT_EQUAL_UINT8(0, d->data[1]);
    TEST_ASSERT_EQUAL_UINT8(0x80, d->data[2] & 0x80u); // QR = 1
    TEST_ASSERT_EQUAL_UINT8(0x04, d->data[2] & 0x04u); // AA = 1
    TEST_ASSERT_EQUAL_UINT8(0x00, d->data[2] & 0x78u); // OPCODE 0 (sec 18.3)
    TEST_ASSERT_EQUAL_UINT8(0x00, d->data[2] & 0x02u); // TC = 0 (sec 18.5)
    TEST_ASSERT_EQUAL_UINT8(0, d->data[4]);            // QDCOUNT, both octets
    TEST_ASSERT_EQUAL_UINT8(0, d->data[5]);
    TEST_ASSERT_TRUE(answer_count(d) >= 1u);

    TEST_ASSERT_EQUAL_UINT8(224, d->addr[0]);
    TEST_ASSERT_EQUAL_UINT8(0, d->addr[1]);
    TEST_ASSERT_EQUAL_UINT8(0, d->addr[2]);
    TEST_ASSERT_EQUAL_UINT8(251, d->addr[3]);
    TEST_ASSERT_EQUAL_UINT16(MDNS_PORT, d->dst_port);
    TEST_ASSERT_EQUAL_UINT16(MDNS_PORT, d->src_port);
}

// RFC 6762 sec 11: each response goes out with an IP TTL of 255, and not with the multicast default of 1 that RFC 1112
// sec 6.1 gives.
void test_a_response_carries_an_ip_ttl_of_255(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("_http._tcp.local", T_PTR);
    TEST_ASSERT_EQUAL_UINT8(255u, response()->ttl);
}

// RFC 6762 sec 10.2: a record whose name this host owns uniquely carries the cache-flush bit, the
// most significant bit of the rrclass. A shared record (a DNS-SD PTR) does not.
void test_the_cache_flush_bit_separates_unique_records_from_shared_ones(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);

    Rec r;
    ask("myhost._http._tcp.local", T_SRV);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(T_SRV, r.type);
    TEST_ASSERT_EQUAL_HEX16(0x8001u, r.cls); // unique: cache-flush set, class IN

    ask("myhost._http._tcp.local", T_TXT);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(T_TXT, r.type);
    TEST_ASSERT_EQUAL_HEX16(0x8001u, r.cls); // an instance's TXT is unique too

    ask("_http._tcp.local", T_PTR);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(T_PTR, r.type);
    TEST_ASSERT_EQUAL_HEX16(0x0001u, r.cls); // shared: no cache-flush bit
}

// RFC 6763 sec 9: a PTR query for the enumeration name gives the service types of this host. The call begin() adds
// _http._tcp.
void test_service_enumeration_lists_the_registered_type(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("_services._dns-sd._udp.local", T_PTR);

    Rec r;
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_STRING("_services._dns-sd._udp.local", r.owner);
    TEST_ASSERT_EQUAL_UINT16(T_PTR, r.type);
    char target[256];
    get_name(r.rdata, 0, target);
    TEST_ASSERT_EQUAL_STRING("_http._tcp.local", target);
}

// RFC 6763 sec 4.1: the service instance name is <Instance>.<Service>.<Domain>, and the service
// type's PTR names it.
void test_the_service_type_points_at_the_instance(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("_http._tcp.local", T_PTR);

    Rec r;
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_STRING("_http._tcp.local", r.owner);
    char target[256];
    get_name(r.rdata, 0, target);
    TEST_ASSERT_EQUAL_STRING("myhost._http._tcp.local", target);
}

// RFC 6763 sec 4.1 / RFC 2782: the instance's SRV carries priority, weight, port and target, in that
// order, and the target is the host's own name.
void test_the_instance_srv_carries_the_port_and_the_target(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 8080;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("myhost._http._tcp.local", T_SRV);

    Rec r;
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(T_SRV, r.type);
    TEST_ASSERT_EQUAL_HEX16(0x8001u, r.cls); // an instance's SRV is a unique record
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)((r.rdata[0] << 8) | r.rdata[1]));
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)((r.rdata[2] << 8) | r.rdata[3]));
    TEST_ASSERT_EQUAL_UINT16(8080u, (embed_u16)((r.rdata[4] << 8) | r.rdata[5]));
    char target[256];
    get_name(r.rdata + 6, 0, target);
    TEST_ASSERT_EQUAL_STRING("myhost.local", target);
}

// RFC 6763 sec 6.1: a TXT record with no data is an error. A service with no pair sends one zero octet, and that is one
// empty string.
void test_a_txt_record_is_never_zero_length(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("myhost._http._tcp.local", T_TXT);

    Rec r;
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(T_TXT, r.type);
    TEST_ASSERT_EQUAL_UINT16(1u, r.rdlen);
    TEST_ASSERT_EQUAL_UINT8(0u, r.rdata[0]);
}

// RFC 6763 sec 6.3: each key/value pair is one length-prefixed string of the form "key=value".
//   "path=/"    is 6 octets. Thus the string costs 1 + 6 = 7
//   "fw=1.2.3"  is 8 octets. Thus the string costs 1 + 8 = 9
//   the rdata is therefore 16 octets
void test_txt_pairs_are_length_prefixed_key_equals_value(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    MdnsServiceV.txt_args.key = "path";
    MdnsServiceV.txt_args.value = "/";
    MdnsService.txt(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    MdnsServiceV.txt_args.key = "fw";
    MdnsServiceV.txt_args.value = "1.2.3";
    MdnsService.txt(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("myhost._http._tcp.local", T_TXT);

    Rec r;
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(16u, r.rdlen);
    TEST_ASSERT_EQUAL_UINT8(6u, r.rdata[0]);
    TEST_ASSERT_EQUAL_MEMORY("path=/", &r.rdata[1], 6);
    TEST_ASSERT_EQUAL_UINT8(8u, r.rdata[7]);
    TEST_ASSERT_EQUAL_MEMORY("fw=1.2.3", &r.rdata[8], 8);
}

// QTYPE 255 (ANY) asks for every record at a name. Thus an instance answers with its two records.
void test_qtype_any_on_an_instance_answers_srv_and_txt(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    ask("myhost._http._tcp.local", T_ANY);

    const protocore_net_host_dgram *d = response();
    TEST_ASSERT_EQUAL_UINT16(2u, answer_count(d));
    Rec a, b;
    TEST_ASSERT_TRUE(answer_at(d, 0, &a));
    TEST_ASSERT_TRUE(answer_at(d, 1, &b));
    TEST_ASSERT_EQUAL_UINT16(T_SRV, a.type);
    TEST_ASSERT_EQUAL_UINT16(T_TXT, b.type);
}

// A second service type has its own instance name and its own port. The service of begin() stays.
void test_an_added_service_is_advertised_beside_the_first(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    MdnsServiceV.add_service_args.service_type = "_https";
    MdnsServiceV.add_service_args.proto = "_tcp";
    MdnsServiceV.add_service_args.port = 443;
    MdnsService.add_service(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);

    Rec r;
    ask("_https._tcp.local", T_PTR);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_STRING("_https._tcp.local", r.owner);
    char target[256];
    get_name(r.rdata, 0, target);
    TEST_ASSERT_EQUAL_STRING("myhost._https._tcp.local", target);

    ask("myhost._https._tcp.local", T_SRV);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(443u, (embed_u16)((r.rdata[4] << 8) | r.rdata[5]));

    // The first type still answers.
    ask("_http._tcp.local", T_PTR);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_STRING("_http._tcp.local", r.owner);
}

// RFC 6762 sec 6: a responder sends no error for a name of another host. It also sends nothing for a type that its own
// name does not have.
void test_a_name_this_host_does_not_own_draws_silence(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);

    ask("someoneelse.local", T_A);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());

    ask("myhost.local", T_SRV); // the host name owns an A record, not an SRV
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());

    // The A record is the egress address. There is none on a host with no link up. Thus the name
    // this responder does own is still answered with silence and not with 0.0.0.0.
    ask("myhost.local", T_A);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
}

// RFC 6762 sec 18.2: a datagram with QR 1 is a response. An answer to it makes each responder on the link answer each
// other one.
void test_a_response_on_the_group_is_not_answered(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);

    embed_u8 q[256];
    const embed_word n = make_query(q, "_http._tcp.local", T_PTR);
    q[2] = 0x84; // QR + AA
    deliver(q, (embed_u16)n);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
}

// The responder drops a question whose labels run past the end of the datagram. It does not read the octets behind it.
void test_a_malformed_query_is_dropped(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);

    // QDCOUNT 1, then a label of five octets that has three.
    embed_u8 q[16] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'l', 'o', 'c'};
    deliver(q, (embed_u16)EMBED_SIZEOF(q));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());

    // A header with a question count and no question at all.
    embed_u8 hdr[12] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    deliver(hdr, (embed_u16)EMBED_SIZEOF(hdr));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
}

static void starts(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
}

// Asks the same question @p times in one message. Each question after the first one has a pointer to the first name
// (RFC 1035 sec 4.1.4).
static void ask_many(const char *name, embed_u16 qtype, embed_u8 times)
{
    embed_u8 q[512];
    embed_word n = make_query(q, name, qtype);
    q[5] = times;
    for (embed_u8 i = 1; i < times; i++)
    {
        const embed_u8 again[6] = {0xC0, 12, (embed_u8)(qtype >> 8), (embed_u8)qtype, 0, 1};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = q + n, .src = again, .bytes = EMBED_SIZEOF(again));
        n += EMBED_SIZEOF(again);
    }
    deliver(q, (embed_u16)n);
}

// The A record has the address of the interface that carries the traffic (RFC 1035 sec 3.4.1).
void test_the_host_name_gives_the_address(void)
{
    starts();
    TEST_ASSERT_TRUE(init_wifi_physical("net", "key"));
    ask("MyHost.local", T_A); // RFC 1035 sec 2.3.3: a name matches in any case
    Rec r;
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_STRING("myhost.local", r.owner);
    TEST_ASSERT_EQUAL_UINT16(T_A, r.type);
    TEST_ASSERT_EQUAL_UINT16(4u, r.rdlen);
    const embed_u8 address[4] = {192, 0, 2, 10};
    TEST_ASSERT_EQUAL_MEMORY(address, r.rdata, 4);
}

// The answer holds as many whole records as the datagram has room for. The count in the header tells of those only.
void test_an_answer_ends_before_the_record_that_does_not_fit(void)
{
    starts();
    TEST_ASSERT_TRUE(init_wifi_physical("net", "key"));
    static const struct
    {
        const char *name;
        embed_u16 type;
        embed_u16 octets; // one record: its owner, 10 fixed octets and its data
    } ROWS[] = {
        {"myhost.local", T_A, 14 + 10 + 4},
        {"myhost._http._tcp.local", T_SRV, 25 + 10 + 6 + 14},
        {"myhost._http._tcp.local", T_TXT, 25 + 10 + 1},
        {"_http._tcp.local", T_PTR, 18 + 10 + 25},
        {"_services._dns-sd._udp.local", T_PTR, 30 + 10 + 18},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); i++)
    {
        ask_many(ROWS[i].name, ROWS[i].type, 40);
        const protocore_net_host_dgram *const d = response();
        const embed_u16 whole = (embed_u16)((PROTOCORE_MDNS_TX_MAX - 12) / ROWS[i].octets);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(whole, answer_count(d), ROWS[i].name);
        TEST_ASSERT_EQUAL_size_t(12u + (embed_word)whole * ROWS[i].octets, d->len);
    }
}

// --- the answer to a simple resolver (RFC 6762 sec 6.7)
// ----------------------------------------------------------------

#define LEGACY_PORT 40000u

static const protocore_net_host_dgram *legacy_answer(embed_u8 *query, embed_word length)
{
    query[0] = 0xBEu;
    query[1] = 0xEFu;
    query[2] = 0x01u; // RD
    protocore_net_host_udp_reset();
    TEST_ASSERT_TRUE(protocore_net_host_udp_deliver(MDNS_PORT, "192.0.2.7", LEGACY_PORT, query, (embed_u16)length));
    UdpListener.poll(protocore_udp_listener_span());
    return response();
}

// RFC 6762 sec 6.7: "In this case, the Multicast DNS responder MUST send a UDP response directly back to the querier,
// via unicast, to the query packet's source IP address and port."
//
// RFC 6762 sec 6.7: "This unicast response MUST be a conventional unicast response as would be generated by a
// conventional Unicast DNS server; for example, it MUST repeat the query ID and the question given in the query
// message."
void test_a_simple_resolver_gets_a_conventional_unicast_answer(void)
{
    embed_u8 q[256];
    starts();
    const embed_word n = make_query(q, "myhost._http._tcp.local", T_SRV);
    const protocore_net_host_dgram *const d = legacy_answer(q, n);
    TEST_ASSERT_EQUAL_UINT16(LEGACY_PORT, d->dst_port);
    TEST_ASSERT_EQUAL_UINT16(MDNS_PORT, d->src_port);
    static const embed_u8 QUERIER[4] = {192u, 0u, 2u, 7u};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(QUERIER, d->addr, 4u);
    TEST_ASSERT_EQUAL_HEX8(0xBEu, d->data[0]);
    TEST_ASSERT_EQUAL_HEX8(0xEFu, d->data[1]);
    TEST_ASSERT_EQUAL_HEX8(0x85u, d->data[2]); // QR, AA and the RD of the query
    TEST_ASSERT_EQUAL_HEX8(0x00u, d->data[3]);
    TEST_ASSERT_EQUAL_UINT8(1u, d->data[5]);
    TEST_ASSERT_EQUAL_UINT16(1u, answer_count(d));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(q + 12, d->data + 12, n - 12u);
}

// RFC 6762 sec 6.7: "the cache-flush bit described in Section 10.2, "Announcements to Flush Outdated Cache Entries",
// MUST NOT be set in legacy unicast responses."
void test_a_simple_resolver_gets_no_cache_flush_bit_and_a_short_ttl(void)
{
    embed_u8 q[256];
    char owner[256];
    starts();
    const protocore_net_host_dgram *const d = legacy_answer(q, make_query(q, "myhost._http._tcp.local", T_ANY));
    TEST_ASSERT_EQUAL_UINT16(2u, answer_count(d));
    embed_word off = get_name(d->data, 12u, owner) + 4u;
    for (unsigned record = 0u; record < 2u; record++)
    {
        off = get_name(d->data, off, owner);
        TEST_ASSERT_EQUAL_HEX8(0x00u, d->data[off + 2u]);
        TEST_ASSERT_EQUAL_HEX8(0x01u, d->data[off + 3u]);
        const embed_u32 ttl = ((embed_u32)d->data[off + 4u] << 24) | ((embed_u32)d->data[off + 5u] << 16) |
                              ((embed_u32)d->data[off + 6u] << 8) | d->data[off + 7u];
        TEST_ASSERT_EQUAL_UINT32(10u, ttl);
        off += 10u + (((embed_word)d->data[off + 8u] << 8) | d->data[off + 9u]);
    }
    TEST_ASSERT_EQUAL_size_t(d->len, off);
}

// An answer to the group after one to a simple resolver has its own form again.
void test_the_group_gets_its_own_form_again(void)
{
    embed_u8 q[256];
    Rec record;
    starts();
    (void)legacy_answer(q, make_query(q, "myhost._http._tcp.local", T_SRV));
    ask("myhost._http._tcp.local", T_SRV);
    const protocore_net_host_dgram *const d = response();
    TEST_ASSERT_EQUAL_UINT16(MDNS_PORT, d->dst_port);
    TEST_ASSERT_EQUAL_UINT8(224u, d->addr[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, d->data[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, d->data[5]);
    TEST_ASSERT_TRUE(answer_at(d, 0, &record));
    TEST_ASSERT_EQUAL_HEX16(0x8001u, record.cls);
    TEST_ASSERT_GREATER_THAN_UINT32(10u, record.ttl);
}

// RFC 1035 sec 4.1.1: TC tells that the answer does not have all of its records.
void test_a_cut_answer_to_a_simple_resolver_says_so(void)
{
    static embed_u8 q[PROTOCORE_MDNS_TX_MAX];
    starts();
    embed_word n = make_query(q, "_http._tcp.local", T_PTR);
    const embed_word question = n - 12u;
    embed_u8 count = 1u;
    while (n + question <= PROTOCORE_MDNS_TX_MAX - 80u && count < 40u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = q + n, .src = q + 12, .bytes = question);
        n += question;
        count++;
    }
    q[5] = count;
    const protocore_net_host_dgram *const d = legacy_answer(q, n);
    TEST_ASSERT_LESS_THAN_UINT16(count, answer_count(d));
    TEST_ASSERT_EQUAL_HEX8(0x02u, d->data[2] & 0x02u);
}

// A name of this host has no record of another type.
void test_a_shared_name_has_only_pointers(void)
{
    starts();
    ask("_http._tcp.local", T_SRV);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
    ask("_services._dns-sd._udp.local", T_A);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_sent());
}

// RFC 6762 sec 5.4: the top bit of the class is a wish for a unicast answer. A question of another class draws nothing.
void test_the_class_of_a_question(void)
{
    starts();
    static const struct
    {
        embed_u8 high;
        embed_u8 low;
        embed_word answers;
    } ROWS[] = {{0x00, 1, 1}, {0x80, 1, 1}, {0x00, 255, 1}, {0x00, 3, 0}, {0x80, 4, 0}};
    for (embed_word i = 0; i < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); i++)
    {
        embed_u8 q[256];
        const embed_word n = make_query(q, "_http._tcp.local", T_PTR);
        q[n - 2] = ROWS[i].high;
        q[n - 1] = ROWS[i].low;
        deliver(q, (embed_u16)n);
        TEST_ASSERT_EQUAL_size_t(ROWS[i].answers, protocore_net_host_udp_count());
    }
}

// A datagram shorter than a header, a message with no question, and a question with no type draw nothing.
void test_a_short_message_is_dropped(void)
{
    starts();
    embed_u8 q[256];
    const embed_word n = make_query(q, "_http._tcp.local", T_PTR);
    deliver(q, 11);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
    deliver(q, (embed_u16)(n - 1u));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
    q[5] = 0;
    deliver(q, (embed_u16)n);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
}

// A name that cannot go on the wire whole gets a refusal, and the responder goes on with the names that it has.
void test_a_name_with_no_encoding_is_refused(void)
{
    starts();
    char longest[PROTOCORE_MDNS_LABEL_MAX + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = longest, .val = 'x', .bytes = EMBED_SIZEOF(longest));
    longest[PROTOCORE_MDNS_LABEL_MAX] = '\0';
    const char *const bad[] = {longest, "", "two..dots", "end."};
    for (embed_word i = 0; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        MdnsServiceV.begin_args.hostname = bad[i];
        MdnsService.begin(protocore_mdns_service_span());
        TEST_ASSERT_FALSE_MESSAGE(MdnsServiceV.ok, bad[i]);
        MdnsServiceV.add_service_args.service_type = bad[i];
        MdnsServiceV.add_service_args.proto = "_tcp";
        MdnsServiceV.add_service_args.port = 1;
        MdnsService.add_service(protocore_mdns_service_span());
        TEST_ASSERT_FALSE_MESSAGE(MdnsServiceV.ok, bad[i]);
        MdnsServiceV.add_service_args.service_type = "_x";
        MdnsServiceV.add_service_args.proto = bad[i];
        MdnsService.add_service(protocore_mdns_service_span());
        TEST_ASSERT_FALSE_MESSAGE(MdnsServiceV.ok, bad[i]);
    }
    ask("myhost._http._tcp.local", T_SRV);
    TEST_ASSERT_EQUAL_UINT16(1u, answer_count(response()));

    longest[PROTOCORE_MDNS_LABEL_MAX - 1u] = '\0';
    MdnsServiceV.begin_args.hostname = longest;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
}

// RFC 6763 sec 6.4: a key is not empty and has no '='. A pair has 255 octets at most, and all pairs share one buffer.
void test_a_txt_pair_that_does_not_fit_is_refused(void)
{
    starts();
    char wide[PROTOCORE_MDNS_TXT_MAX + 8u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = wide, .val = 'v', .bytes = EMBED_SIZEOF(wide));
    wide[EMBED_SIZEOF(wide) - 1u] = '\0';
    const struct
    {
        const char *key;
        const char *value;
    } rows[] = {{"", "v"}, {"a=b", "v"}, {wide, wide}, {"k", wide}};
    for (embed_word i = 0; i < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); i++)
    {
        MdnsServiceV.txt_args.key = rows[i].key;
        MdnsServiceV.txt_args.value = rows[i].value;
        MdnsService.txt(protocore_mdns_service_span());
        TEST_ASSERT_FALSE(MdnsServiceV.ok);
    }
    Rec r;
    ask("myhost._http._tcp.local", T_TXT);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_UINT16(1u, r.rdlen); // no part of a refused pair is there
}

// The service table has a fixed number of entries. The call after the last one gets a refusal, and each entry stays.
void test_the_service_table_fills_and_then_refuses(void)
{
    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok); // takes the first entry
    for (embed_word i = 1; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        MdnsServiceV.add_service_args.service_type = "_svc";
        MdnsServiceV.add_service_args.proto = "_tcp";
        MdnsServiceV.add_service_args.port = (embed_u16)(1000u + i);
        MdnsService.add_service(protocore_mdns_service_span());
        TEST_ASSERT_TRUE(MdnsServiceV.ok);
    }
    MdnsServiceV.add_service_args.service_type = "_over";
    MdnsServiceV.add_service_args.proto = "_tcp";
    MdnsServiceV.add_service_args.port = 9999;
    MdnsService.add_service(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);

    // The first service still answers. Thus the refusal did not disturb the table.
    Rec r;
    ask("_http._tcp.local", T_PTR);
    TEST_ASSERT_TRUE(answer_at(response(), 0, &r));
    TEST_ASSERT_EQUAL_STRING("_http._tcp.local", r.owner);
}

// A call with no name gets a refusal. A responder with an empty host name answers for the name .local itself.
void test_a_missing_name_is_refused(void)
{
    MdnsServiceV.begin_args.hostname = EMBED_NULL;
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);
    MdnsServiceV.begin_args.hostname = "";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);

    MdnsServiceV.begin_args.hostname = "myhost";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    TEST_ASSERT_TRUE(MdnsServiceV.ok);
    MdnsServiceV.txt_args.key = EMBED_NULL;
    MdnsServiceV.txt_args.value = "v";
    MdnsService.txt(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);
    MdnsServiceV.txt_args.key = "k";
    MdnsServiceV.txt_args.value = EMBED_NULL;
    MdnsService.txt(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);
    MdnsServiceV.add_service_args.service_type = EMBED_NULL;
    MdnsServiceV.add_service_args.proto = "_tcp";
    MdnsServiceV.add_service_args.port = 1;
    MdnsService.add_service(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);
    MdnsServiceV.add_service_args.service_type = "_x";
    MdnsServiceV.add_service_args.proto = EMBED_NULL;
    MdnsServiceV.add_service_args.port = 1;
    MdnsService.add_service(protocore_mdns_service_span());
    TEST_ASSERT_FALSE(MdnsServiceV.ok);
}
