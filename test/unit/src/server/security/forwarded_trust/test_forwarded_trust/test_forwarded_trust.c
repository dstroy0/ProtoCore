// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the trusted-reverse-proxy client resolver
// (server/security/forwarded_trust/forwarded_trust.h).
//
// RFC 7239 sec 8.1 states the rule that this module enforces. The client controls the header field entirely, and an
// attacker can forge it. Thus the server may believe a forwarded client address only when the connection's own peer is
// an upstream that the operator trusts.
//
// Thus the main case is test_an_untrusted_peer_can_never_forge_a_client_address. If it fails, a direct client spoofs
// its way out of every per-address control of the server, or another address into it. The trust table keys on the CIDR
// containment of RFC 4632 sec 3.1.
//
// PROTOCORE_TRUSTED_PROXY_MAX is small. Thus the table cases below use the configured bound, and not a fixed number.

#include "server/security/forwarded_trust/forwarded_trust.h"
#include "shared/ip/ip.h"

#include <unity.h>

static embed_u8 ip_work[16]; // the borrow an entry takes; Ip never reads it

void setUp(void)
{
    ForwardedTrust.reset(protocore_forwarded_trust_span());
}
void tearDown(void)
{
}

static protocore_ip parsed(const char *text)
{
    protocore_ip ip;
    IpV.args.text = text;
    IpV.args.out = &ip;
    Ip.parse(ip_work);
    TEST_ASSERT_TRUE_MESSAGE(IpV.ok, text);
    return ip;
}

static embed_bool same(const protocore_ip *a, const protocore_ip *b)
{
    IpV.args.ip = a;
    IpV.args.b = b;
    Ip.equal(ip_work);
    return IpV.ok;
}

// An empty table trusts nothing. Thus no header is ever believed. This is the fail-safe default: a
// server with no proxy configured is a server behind no proxy.
void test_an_empty_table_trusts_nothing(void)
{
    const protocore_ip peer = parsed("10.0.0.5");
    ForwardedTrustV.contains_args.peer = &peer;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);

    protocore_ip out;
    ForwardedTrustV.effective_ip_args.peer = &peer;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "203.0.113.9";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    TEST_ASSERT_TRUE(same(&peer, &out)); // the real TCP peer was kept
}

// RFC 4632 sec 3.1 CIDR containment, at and either side of the prefix boundary.
void test_a_cidr_covers_its_block_and_nothing_else(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);

    const protocore_ip inside_low = parsed("10.0.0.0");
    const protocore_ip inside_high = parsed("10.255.255.255");
    const protocore_ip below = parsed("9.255.255.255");
    const protocore_ip above = parsed("11.0.0.0");
    ForwardedTrustV.contains_args.peer = &inside_low;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &inside_high;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &below;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &above;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}

// A bare address with no slash is a host route: exactly that address and no neighbor.
void test_a_bare_address_is_a_host_route(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "192.0.2.10";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);

    const protocore_ip exact = parsed("192.0.2.10");
    const protocore_ip neighbour = parsed("192.0.2.11");
    ForwardedTrustV.contains_args.peer = &exact;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &neighbour;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}

// A v6 CIDR covers its own block and no v4 address, whatever the octets: the families are separate.
void test_a_v6_cidr_covers_only_v6(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "2001:db8::/32";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);

    const protocore_ip inside = parsed("2001:db8:1234::1");
    const protocore_ip outside = parsed("2001:db9::1");
    ForwardedTrustV.contains_args.peer = &inside;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    const protocore_ip four = parsed("32.1.13.184"); // the same leading octets, as v4
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &outside;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &four;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}

// A /0 covers the whole family. An operator writes it to trust every upstream.
void test_a_zero_prefix_covers_the_family(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "0.0.0.0/0";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip a = parsed("8.8.8.8");
    const protocore_ip b = parsed("198.51.100.1");
    const protocore_ip six = parsed("2001:db8::1");
    ForwardedTrustV.contains_args.peer = &a;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &b;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &six;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok); // still not the other family
}

// The call refuses malformed CIDR text. After the refusal the table trusts nothing, and has no half of a rule.
void test_malformed_cidr_text_is_refused(void)
{
    static const char *const BAD[] = {
        EMBED_NULL,
        "",
        "/8",
        "10.0.0.0/",
        "10.0.0.0/33", // over the v4 width
        "10.0.0.0/999",
        "10.0.0.0/8x", // a non-digit in the prefix
        "10.0.0.0/-1",
        "999.0.0.0/8", // not an address
        "not-an-address",
        "2001:db8::/129",                                      // over the v6 width
        "1::2::3/64",                                          // two zero runs
        "0000:0000:0000:0000:0000:0000:255.255.255.2550/1",    // an address past PROTOCORE_IP_STR_MAX - 1
        "0000:0000:0000:0000:0000:0000:255.255.255.255/00001", // a whole text past its read bound
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        ForwardedTrustV.add_cidr_args.cidr = BAD[i];
        ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
        TEST_ASSERT_FALSE_MESSAGE(ForwardedTrustV.ok, BAD[i] ? BAD[i] : "(null)");
    }

    const protocore_ip peer = parsed("10.0.0.5");
    ForwardedTrustV.contains_args.peer = &peer;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}

// The call accepts the widest prefix that each family allows, and refuses one wider.
void test_the_prefix_width_bound_per_family(void)
{
    const protocore_ip four = parsed("10.0.0.1");
    const protocore_ip six = parsed("2001:db8::1");

    ForwardedTrustV.add_args.network = &four;
    ForwardedTrustV.add_args.prefix_len = 32;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.add_args.network = &four;
    ForwardedTrustV.add_args.prefix_len = 33;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);

    ForwardedTrust.reset(protocore_forwarded_trust_span());
    ForwardedTrustV.add_args.network = &six;
    ForwardedTrustV.add_args.prefix_len = 128;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.add_args.network = &six;
    ForwardedTrustV.add_args.prefix_len = 129;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);

    // an address with no family is not a network
    protocore_ip none;
    none.family = PROTOCORE_IP_NONE;
    ForwardedTrust.reset(protocore_forwarded_trust_span());
    ForwardedTrustV.add_args.network = &none;
    ForwardedTrustV.add_args.prefix_len = 0;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    ForwardedTrustV.add_args.network = EMBED_NULL;
    ForwardedTrustV.add_args.prefix_len = 8;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}

// The table has a bound. Past its capacity, the call refuses an add, and does not overwrite a rule that the operator
// already installed.
void test_the_table_is_bounded(void)
{
    for (int i = 0; i < PROTOCORE_TRUSTED_PROXY_MAX; i++)
    {
        const protocore_ip net = protocore_ip_from_v4_octets(10, (embed_u8)i, 0, 0);
        ForwardedTrustV.add_args.network = &net;
        ForwardedTrustV.add_args.prefix_len = 16;
        ForwardedTrust.add(protocore_forwarded_trust_span());
        TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    }
    const protocore_ip extra = protocore_ip_from_v4_octets(10, (embed_u8)PROTOCORE_TRUSTED_PROXY_MAX, 0, 0);
    ForwardedTrustV.add_args.network = &extra;
    ForwardedTrustV.add_args.prefix_len = 16;
    ForwardedTrust.add(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &extra;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);

    // the rules already installed do not change
    const protocore_ip first = protocore_ip_from_v4_octets(10, 0, 0, 1);
    ForwardedTrustV.contains_args.peer = &first;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
}

// Reset empties the table, and after it the same peer is no longer trusted.
void test_reset_empties_the_table(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip peer = parsed("10.1.2.3");
    ForwardedTrustV.contains_args.peer = &peer;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);

    ForwardedTrust.reset(protocore_forwarded_trust_span());
    ForwardedTrustV.contains_args.peer = &peer;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok); // room again
}

// RFC 7239 sec 8.1: the client controls the header. A peer outside every trusted CIDR is a client. Thus the server
// discards whatever it claims, and acts on its own TCP address.
void test_an_untrusted_peer_can_never_forge_a_client_address(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);

    const protocore_ip attacker = parsed("203.0.113.9");
    static const char *const CLAIMS[] = {
        "10.0.0.1",       // A claim to be the proxy itself.
        "127.0.0.1",      // A claim to be local.
        "198.51.100.7",   // A claim to be somebody else.
        "::1",            //
        "2001:db8::dead", //
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CLAIMS) / EMBED_SIZEOF(CLAIMS[0]); i++)
    {
        protocore_ip out;
        ForwardedTrustV.effective_ip_args.peer = &attacker;
        ForwardedTrustV.effective_ip_args.fwd_ip_str = CLAIMS[i];
        ForwardedTrustV.effective_ip_args.out = &out;
        ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
        TEST_ASSERT_FALSE_MESSAGE(ForwardedTrustV.ok, CLAIMS[i]);
        TEST_ASSERT_TRUE_MESSAGE(same(&attacker, &out), CLAIMS[i]);
    }
}

// The server DOES believe the forwarded client of a trusted upstream, for both families.
void test_a_trusted_upstream_is_believed(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip proxy = parsed("10.0.0.1");

    protocore_ip out;
    ForwardedTrustV.effective_ip_args.peer = &proxy;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "203.0.113.9";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip want4 = parsed("203.0.113.9");
    TEST_ASSERT_TRUE(same(&want4, &out));

    ForwardedTrustV.effective_ip_args.peer = &proxy;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "2001:db8::5";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip want6 = parsed("2001:db8::5");
    TEST_ASSERT_TRUE(same(&want6, &out));
}

// A trusted upstream that sends no forwarded client, or one that does not parse, falls back to the proxy's own address,
// and not to nothing. RFC 7239 sec 6.3 defines the obfuscated node identifier ("_hidden"). A proxy may send it in place
// of an address. That is not an address. Thus it falls back too.
void test_a_trusted_upstream_with_no_usable_client_falls_back(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip proxy = parsed("10.0.0.1");

    static const char *const UNUSABLE[] = {
        EMBED_NULL,         // no header at all
        "",                 // an empty value
        "_hidden",          // RFC 7239 sec 6.3 obfuscated identifier
        "unknown",          // RFC 7239 sec 6.3 unknown identifier
        "0.0.0.0",          // unspecified. Thus it names no client
        "::",               //
        "garbage",          //
        "1.2.3",            // truncated dotted quad
        "203.0.113.9:8080", // an address with a port is not an address
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(UNUSABLE) / EMBED_SIZEOF(UNUSABLE[0]); i++)
    {
        protocore_ip out;
        const char *what = UNUSABLE[i] ? UNUSABLE[i] : "(null)";
        ForwardedTrustV.effective_ip_args.peer = &proxy;
        ForwardedTrustV.effective_ip_args.fwd_ip_str = UNUSABLE[i];
        ForwardedTrustV.effective_ip_args.out = &out;
        ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
        TEST_ASSERT_FALSE_MESSAGE(ForwardedTrustV.ok, what);
        TEST_ASSERT_TRUE_MESSAGE(same(&proxy, &out), what);
    }
}

// The call always writes the destination, whatever the outcome. Thus a caller that ignores the return value still acts
// on a real address, and not on old bytes in the buffer.
void test_the_destination_is_always_written(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip proxy = parsed("10.0.0.1");
    const protocore_ip direct = parsed("203.0.113.9");

    protocore_ip out;
    out.family = PROTOCORE_IP_V6;
    ForwardedTrustV.effective_ip_args.peer = &proxy;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "198.51.100.4";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_V4, out.family);

    out.family = PROTOCORE_IP_V6;
    ForwardedTrustV.effective_ip_args.peer = &direct;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "198.51.100.4";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    TEST_ASSERT_TRUE(same(&direct, &out));

    // no peer at all leaves an address that names nothing, not a stale one
    out = direct;
    ForwardedTrustV.effective_ip_args.peer = EMBED_NULL;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "198.51.100.4";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_NONE, out.family);

    ForwardedTrustV.effective_ip_args.peer = &proxy;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "198.51.100.4";
    ForwardedTrustV.effective_ip_args.out = EMBED_NULL;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    // the call refuses a null destination, and does not write through it
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}

// The table can trust several upstream networks at once, and it trusts a peer in any of them.
void test_several_upstreams_are_all_trusted(void)
{
    TEST_ASSERT_TRUE(PROTOCORE_TRUSTED_PROXY_MAX >= 2);
    ForwardedTrustV.add_cidr_args.cidr = "10.0.0.0/8";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.add_cidr_args.cidr = "2001:db8::/32";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);

    const protocore_ip four = parsed("10.9.9.9");
    const protocore_ip six = parsed("2001:db8::99");
    const protocore_ip neither = parsed("198.51.100.1");
    ForwardedTrustV.contains_args.peer = &four;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &six;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = &neither;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);

    protocore_ip out;
    ForwardedTrustV.effective_ip_args.peer = &six;
    ForwardedTrustV.effective_ip_args.fwd_ip_str = "203.0.113.1";
    ForwardedTrustV.effective_ip_args.out = &out;
    ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    const protocore_ip want = parsed("203.0.113.1");
    TEST_ASSERT_TRUE(same(&want, &out));
}

// A null peer is not a trusted upstream.
void test_a_null_peer_is_not_trusted(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "0.0.0.0/0";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    ForwardedTrustV.contains_args.peer = EMBED_NULL;
    ForwardedTrust.contains(protocore_forwarded_trust_span());
    TEST_ASSERT_FALSE(ForwardedTrustV.ok);
}
