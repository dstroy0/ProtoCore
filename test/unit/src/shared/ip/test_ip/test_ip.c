// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IP address core (shared/ip/ip.h).
//
// RFC 4291 sec 2.2 gives the text forms of an IPv6 address. RFC 5952 sec 4 gives the one form that a program writes. It
// has small letters and no zero in front of a field. A "::" stands for the longest run of zero fields, and for the
// first one of two equal runs. It never stands for one field.
//
// Some callers compare addresses as text. Thus test_rfc5952_canonical_output gives each input in a form of RFC 4291,
// and its result from the rules of RFC 5952.

#include "shared/ip/ip.h"

#include <unity.h>

static embed_u8 ip_work[16]; // the borrow an entry takes; Ip never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_bool parse(const char *s, protocore_ip *out)
{
    IpV.args.text = s;
    IpV.args.out = out;
    Ip.parse(ip_work);
    return IpV.ok;
}

static const char *format(const protocore_ip *ip, char *buf, embed_word cap)
{
    IpV.args.ip = ip;
    IpV.args.buf = buf;
    IpV.args.cap = cap;
    Ip.format(ip_work);
    return buf;
}

static protocore_ip_scope scope_of(const char *s)
{
    protocore_ip ip;
    TEST_ASSERT_TRUE_MESSAGE(parse(s, &ip), s);
    IpV.args.ip = &ip;
    Ip.classify(ip_work);
    return IpV.scope;
}

// Parse then format must return the input unchanged, for text that is already canonical.
static void round_trip(const char *s)
{
    protocore_ip ip;
    char out[PROTOCORE_IP_STR_MAX];
    TEST_ASSERT_TRUE_MESSAGE(parse(s, &ip), s);
    TEST_ASSERT_EQUAL_STRING(s, format(&ip, out, EMBED_SIZEOF(out)));
}

void test_v4_round_trip(void)
{
    round_trip("0.0.0.0");
    round_trip("127.0.0.1");
    round_trip("10.0.0.1");
    round_trip("192.168.1.254");
    round_trip("255.255.255.255");
}

// RFC 5952 sec 4: lowercase, shortest field form, "::" over the longest zero run.
void test_rfc5952_canonical_output(void)
{
    struct
    {
        const char *in;
        const char *want;
    } static const CASES[] = {
        // sec 4.1: a field has no zero in front
        {"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
        // sec 4.2.1: "::" must compress a run, and sec 4.2.2 forbids it for a single field
        {"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
        // sec 4.2.3: the first one of two equal runs becomes "::"
        {"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
        // sec 4.3: hex is lowercase
        {"2001:DB8::AB", "2001:db8::ab"},
        // the all-zero address and the loopback, sec 2.2 of RFC 4291
        {"::", "::"},
        {"::1", "::1"},
        // a full-length address with nothing to compress
        {"2001:db8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6"},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        protocore_ip ip;
        char out[PROTOCORE_IP_STR_MAX];
        TEST_ASSERT_TRUE_MESSAGE(parse(CASES[i].in, &ip), CASES[i].in);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(CASES[i].want, format(&ip, out, EMBED_SIZEOF(out)), CASES[i].in);
    }
}

// RFC 5952 sec 5: the text of a mapped address ends with the IPv4 form.
void test_v4_mapped(void)
{
    protocore_ip ip;
    char out[PROTOCORE_IP_STR_MAX];
    TEST_ASSERT_TRUE(parse("::ffff:10.0.0.1", &ip));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_V6, ip.family);
    TEST_ASSERT_TRUE(protocore_ip_is_v4_mapped(&ip));
    TEST_ASSERT_EQUAL_STRING("::ffff:10.0.0.1", format(&ip, out, EMBED_SIZEOF(out)));

    // a plain v4 address is not a mapped one
    protocore_ip v4;
    TEST_ASSERT_TRUE(parse("10.0.0.1", &v4));
    TEST_ASSERT_FALSE(protocore_ip_is_v4_mapped(&v4));
}

// The parser refuses a malformed text.
void test_malformed_text_is_refused(void)
{
    static const char *const BAD[] = {
        "",         "1.2.3",      "1.2.3.4.5", "256.0.0.1",
        "1.2.3.-1", "...",        ":",         "1::2::3", // sec 2.2: one "::" at most
        "12345::",                                        // a field wider than four hex digits
        "0xg::",    "1.2.3.4:80", "unknown",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        protocore_ip ip;
        TEST_ASSERT_FALSE_MESSAGE(parse(BAD[i], &ip), BAD[i]);
    }
}

// RFC 4291 sec 2.2: an address has eight fields of one to four hex digits. One "::" stands for one or more of them. The
// last two fields can have the form of an IPv4 address.
void test_a_wrong_count_of_fields_is_refused(void)
{
    static const char *const BAD[] = {
        ":1",
        "1:",
        "1:2:",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:9",
        "::1:2:3:4:5:6:7:8",
        "1:2:3:4::5:6:7:8",
        "::1.2.3",
        "::1.2.3.4:5",
        "1:2:3:4:5:6:7:1.2.3.4",
        "1:2:3:4:5:1.2.3.4",
        "::g",
        "::G",
        "::/",
        "::@",
        "::`",
        "1.2.3.",
        "1..2.3",
        "1.2.3./",
        "1.2.3.x",
        "1234.1.1.1",
        "1.2.3.4.",
        "0000:0000:0000:0000:0000:0000:0000:0000:000000",
    };
    static const char *const GOOD[] = {"1:2:3:4:5:6:7:8", "1::", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::8"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        protocore_ip ip;
        TEST_ASSERT_FALSE_MESSAGE(parse(BAD[i], &ip), BAD[i]);
    }
    for (embed_word i = 0; i < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); i++)
    {
        protocore_ip ip;
        TEST_ASSERT_TRUE_MESSAGE(parse(GOOD[i], &ip), GOOD[i]);
    }
    protocore_ip six;
    protocore_ip dotted;
    TEST_ASSERT_TRUE(parse("1:2:3:4:5:6:102:304", &six));
    TEST_ASSERT_TRUE(parse("1:2:3:4:5:6:1.2.3.4", &dotted));
    TEST_ASSERT_TRUE(protocore_ip_equal_at(&six, &dotted));
}

// RFC 6943 sec 3.1.1: some readers take an octet with a zero in front as octal. Thus "010.0.0.1" would name two hosts.
void test_an_octet_has_no_zero_in_front(void)
{
    static const char *const BAD[] = {"010.0.0.1", "10.00.0.1", "10.0.0.01", "::ffff:1.2.3.04"};
    protocore_ip ip;
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse(BAD[i], &ip), BAD[i]);
    }
    TEST_ASSERT_TRUE(parse("10.0.0.100", &ip));
}

// A refused text changes no address. A caller can thus keep the value that it has.
void test_a_refused_text_leaves_the_address(void)
{
    static const char *const BAD[] = {"9.9.9.300", "9::x", "", "nine"};
    const protocore_ip before = protocore_ip_from_v4_octets(192, 0, 2, 1);
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        protocore_ip ip = before;
        TEST_ASSERT_FALSE_MESSAGE(parse(BAD[i], &ip), BAD[i]);
        TEST_ASSERT_TRUE_MESSAGE(protocore_ip_equal_at(&before, &ip), BAD[i]);
    }
    protocore_ip ip = before;
    TEST_ASSERT_FALSE(parse(EMBED_NULL, &ip));
    TEST_ASSERT_FALSE(parse("1.2.3.4", EMBED_NULL));
}

// An address with no family has no text, no scope above "unspecified" and no block. A EMBED_NULL address gives the
// same.
void test_an_empty_address(void)
{
    const protocore_ip none = {PROTOCORE_IP_NONE, {0}};
    const protocore_ip four = protocore_ip_from_v4_octets(192, 0, 2, 1);
    char out[PROTOCORE_IP_STR_MAX] = "x";
    (void)format(&none, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(0u, IpV.n);
    (void)format(EMBED_NULL, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(0u, IpV.n);
    (void)format(&four, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(0u, IpV.n);
    (void)format(&four, out, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, IpV.n);
    IpV.args.ip = &none;
    Ip.classify(ip_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_UNSPECIFIED, IpV.scope);
    IpV.args.ip = EMBED_NULL;
    Ip.classify(ip_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_UNSPECIFIED, IpV.scope);
    TEST_ASSERT_TRUE(protocore_ip_equal_at(&none, &none));
    TEST_ASSERT_FALSE(protocore_ip_equal_at(EMBED_NULL, &none));
    TEST_ASSERT_FALSE(protocore_ip_equal_at(&none, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_ip_unspecified_at(&none));
    TEST_ASSERT_TRUE(protocore_ip_unspecified_at(EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_ip_is_v4_mapped(EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX32(0u, protocore_ip_to_v4_be(EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_ip_prefix_match_at(EMBED_NULL, &four, 0u));
    TEST_ASSERT_FALSE(protocore_ip_prefix_match_at(&four, EMBED_NULL, 0u));
    TEST_ASSERT_FALSE(protocore_ip_prefix_match_at(&four, &none, 0u));
    TEST_ASSERT_FALSE(protocore_ip_prefix_match_at(&none, &none, 0u));
}

// The constructors build the same value the parser does.
void test_constructors_match_the_parser(void)
{
    protocore_ip built = protocore_ip_from_v4_octets(192, 168, 1, 1);
    protocore_ip parsed;
    TEST_ASSERT_TRUE(parse("192.168.1.1", &parsed));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_V4, built.family);

    IpV.args.ip = &built;
    IpV.args.b = &parsed;
    Ip.equal(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);

    static const embed_u8 SIX[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    protocore_ip v6 = protocore_ip_from_v6_bytes(SIX);
    protocore_ip p6;
    TEST_ASSERT_TRUE(parse("2001:db8::1", &p6));
    IpV.args.ip = &v6;
    IpV.args.b = &p6;
    Ip.equal(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
}

// The big-endian 32-bit form a socket API wants, for v4 and for a v4-mapped v6.
void test_to_v4_be(void)
{
    protocore_ip ip;
    TEST_ASSERT_TRUE(parse("1.2.3.4", &ip));
    TEST_ASSERT_EQUAL_HEX32(0x01020304u, protocore_ip_to_v4_be(&ip));

    TEST_ASSERT_TRUE(parse("::ffff:1.2.3.4", &ip));
    TEST_ASSERT_EQUAL_HEX32(0x01020304u, protocore_ip_to_v4_be(&ip));

    // an IPv6 address has no IPv4 form, unless it is a mapped address
    TEST_ASSERT_TRUE(parse("2001:db8::1", &ip));
    TEST_ASSERT_EQUAL_HEX32(0u, protocore_ip_to_v4_be(&ip));
}

// Addresses of different families are never equal, whatever their octets.
void test_equal_separates_families(void)
{
    protocore_ip a, b;
    TEST_ASSERT_TRUE(parse("0.0.0.0", &a));
    TEST_ASSERT_TRUE(parse("::", &b));
    IpV.args.ip = &a;
    IpV.args.b = &b;
    Ip.equal(ip_work);
    TEST_ASSERT_FALSE(IpV.ok);
}

void test_is_unspecified(void)
{
    protocore_ip ip;
    TEST_ASSERT_TRUE(parse("0.0.0.0", &ip));
    IpV.args.ip = &ip;
    Ip.is_unspecified(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);

    TEST_ASSERT_TRUE(parse("::", &ip));
    IpV.args.ip = &ip;
    Ip.is_unspecified(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);

    TEST_ASSERT_TRUE(parse("0.0.0.1", &ip));
    IpV.args.ip = &ip;
    Ip.is_unspecified(ip_work);
    TEST_ASSERT_FALSE(IpV.ok);
}

// RFC 1122 sec 3.2.1.3 loopback, RFC 1918 private, RFC 3927 link-local, RFC 5771 multicast.
void test_classify_v4(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_UNSPECIFIED, scope_of("0.0.0.0"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LOOPBACK, scope_of("127.0.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LOOPBACK, scope_of("127.255.255.254"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LINK_LOCAL, scope_of("169.254.1.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("10.0.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("172.16.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("172.31.255.254"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("192.168.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_MULTICAST, scope_of("224.0.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("8.8.8.8"));
    // 172.15 and 172.32 sit either side of the RFC 1918 /12. Thus they are global
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("172.15.255.255"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("172.32.0.0"));
    // Each block ends where its last fixed octet ends
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("169.253.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("192.167.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_MULTICAST, scope_of("239.255.255.255"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("240.0.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("0.1.0.0"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("0.0.1.0"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("0.0.0.1"));
}

// RFC 4291 sec 2.4 / RFC 4193 ULA / RFC 4291 sec 2.5.6 link-local.
void test_classify_v6(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_UNSPECIFIED, scope_of("::"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LOOPBACK, scope_of("::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LINK_LOCAL, scope_of("fe80::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("fc00::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("fd00::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_MULTICAST, scope_of("ff02::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("2001:db8::1"));
    // fe80::/10 ends at febf. A mapped address has the scope of its IPv4 address
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LINK_LOCAL, scope_of("febf::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("fec0::1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_PRIVATE, scope_of("::ffff:10.0.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_LOOPBACK, scope_of("::ffff:127.0.0.1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("::ff00:0:1"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_SCOPE_GLOBAL, scope_of("::ff:0:2"));
}

// RFC 4632 CIDR containment, at and either side of the prefix boundary.
void test_prefix_match(void)
{
    protocore_ip net, addr;
    TEST_ASSERT_TRUE(parse("192.168.1.0", &net));

    TEST_ASSERT_TRUE(parse("192.168.1.42", &addr));
    IpV.args.ip = &addr;
    IpV.args.b = &net;
    IpV.args.prefix_len = 24;
    Ip.prefix_match(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);

    TEST_ASSERT_TRUE(parse("192.168.2.42", &addr));
    IpV.args.ip = &addr;
    IpV.args.b = &net;
    IpV.args.prefix_len = 24;
    Ip.prefix_match(ip_work);
    TEST_ASSERT_FALSE(IpV.ok);

    // /0 contains everything
    TEST_ASSERT_TRUE(parse("8.8.8.8", &addr));
    IpV.args.ip = &addr;
    IpV.args.b = &net;
    IpV.args.prefix_len = 0;
    Ip.prefix_match(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
}

// The prefix can end inside an octet. RFC 4632 sec 3.1: a prefix length is 32 at most for IPv4, and RFC 4291 sec 2.3
// has 128 for IPv6.
void test_a_prefix_ends_inside_an_octet(void)
{
    static const struct
    {
        const char *address;
        const char *block;
        embed_u8 length;
        embed_bool inside;
    } ROWS[] = {{"172.31.255.255", "172.16.0.0", 12u, EMBED_TRUE}, {"172.32.0.0", "172.16.0.0", 12u, EMBED_FALSE},
                {"10.1.2.3", "10.1.2.3", 32u, EMBED_TRUE},         {"10.1.2.3", "10.1.2.2", 32u, EMBED_FALSE},
                {"10.1.2.3", "10.1.2.3", 33u, EMBED_FALSE},        {"febf::1", "fe80::", 10u, EMBED_TRUE},
                {"fec0::1", "fe80::", 10u, EMBED_FALSE},           {"2001:db8::1", "2001:db8::1", 128u, EMBED_TRUE},
                {"2001:db8::1", "2001:db8::1", 129u, EMBED_FALSE}, {"10.1.2.3", "::", 0u, EMBED_FALSE}};
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        protocore_ip address;
        protocore_ip block;
        TEST_ASSERT_TRUE(parse(ROWS[row].address, &address));
        TEST_ASSERT_TRUE(parse(ROWS[row].block, &block));
        TEST_ASSERT_EQUAL_MESSAGE(ROWS[row].inside, protocore_ip_prefix_match_at(&address, &block, ROWS[row].length),
                                  ROWS[row].address);
    }
}

// Each form of the text needs its length and one octet for the terminator. A buffer with less gets no text.
void test_format_needs_the_whole_text(void)
{
    static const char *const TEXTS[] = {"203.0.113.254", "::ffff:203.0.113.254", "2001:db8::a", "::", "1::"};
    for (embed_word row = 0u; row < EMBED_SIZEOF(TEXTS) / EMBED_SIZEOF(TEXTS[0]); row++)
    {
        protocore_ip ip;
        char out[PROTOCORE_IP_STR_MAX];
        TEST_ASSERT_TRUE(parse(TEXTS[row], &ip));
        (void)format(&ip, out, EMBED_SIZEOF(out));
        const embed_word length = IpV.n;
        TEST_ASSERT_EQUAL_STRING(TEXTS[row], out);
        (void)format(&ip, out, length + 1u);
        TEST_ASSERT_EQUAL_size_t(length, IpV.n);
        (void)format(&ip, out, length);
        TEST_ASSERT_EQUAL_size_t(0u, IpV.n);
    }
}

// A buffer that is too small for the text gets length 0.
void test_format_refuses_a_short_buffer(void)
{
    protocore_ip ip;
    char small[4];
    TEST_ASSERT_TRUE(parse("2001:db8:1:2:3:4:5:6", &ip));
    IpV.args.ip = &ip;
    IpV.args.buf = small;
    IpV.args.cap = EMBED_SIZEOF(small);
    Ip.format(ip_work);
    TEST_ASSERT_EQUAL_UINT(0u, IpV.n);
}
