// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DNS name codec (network_drivers/application/dns/dns_wire.h).
//
// RFC 1035 sec 4.1.4 prints one example message. F.ISI.ARPA is at offset 20. FOO.F.ISI.ARPA is at 40, and ends in a
// pointer to 20. ARPA is at 64, as a bare pointer to 26 (the middle of the first name). The root is a single zero octet
// at 92.
//
// That figure tests every shape of a name against octets that the standard itself publishes, with the offsets. The
// shapes are labels that end in a zero octet, labels that end in a pointer, and a pointer alone. The main case is
// test_rfc1035_worked_message, which builds it again byte for byte. A decoder that passes it cannot read OFFSET from
// the wrong bits, or continue the walk at the wrong position.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dns_wire/dns_wire.h"

#include <unity.h>

static embed_u8 dns_wire_work[16]; // the borrow an entry takes; DnsWire never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_bool decode(const embed_u8 *pkt, embed_word len, embed_word off, char *out, embed_word cap,
                         embed_bool allow_ptr)
{
    DnsWireV.msg.pkt = pkt;
    DnsWireV.msg.len = len;
    DnsWireV.msg.off = off;
    DnsWireV.msg.out = out;
    DnsWireV.msg.out_cap = cap;
    DnsWireV.msg.allow_ptr = allow_ptr;
    DnsWire.decode(dns_wire_work);
    return DnsWireV.ok;
}

static embed_word encode(const char *dotted, embed_u8 *out, embed_word cap)
{
    DnsWireV.text.dotted = dotted;
    DnsWireV.text.out = out;
    DnsWireV.text.out_cap = cap;
    DnsWire.encode(dns_wire_work);
    return DnsWireV.n;
}

static embed_bool eq(const char *a, const char *b)
{
    DnsWireV.cmp.a = a;
    DnsWireV.cmp.b = b;
    DnsWire.eq(dns_wire_work);
    return DnsWireV.ok;
}

// The figure of RFC 1035 sec 4.1.4, transcribed at the offsets that it names. Octets that it does not
// show are zero. A length octet of an unused region is also zero.
//
// ```
//   20: 1 F  3 I  S I  4 A  R P  A 0        F.ISI.ARPA, ends at 32
//   40: 3 F  O O  11|20                     FOO. then a pointer to 20, ends at 46
//   64: 11|26                               a pointer to the ARPA label at 26, ends at 66
//   92: 0                                   the root, ends at 93
// ```
static void build_rfc1035_message(embed_u8 *m, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (m), .val = (embed_u8)(0), .bytes = (cap));
    m[20] = 1;
    m[21] = 'F';
    m[22] = 3;
    m[23] = 'I';
    m[24] = 'S';
    m[25] = 'I';
    m[26] = 4;
    m[27] = 'A';
    m[28] = 'R';
    m[29] = 'P';
    m[30] = 'A';
    m[31] = 0;

    m[40] = 3;
    m[41] = 'F';
    m[42] = 'O';
    m[43] = 'O';
    m[44] = 0xC0; // 1 1 | OFFSET high six bits
    m[45] = 20;   // OFFSET low eight bits

    m[64] = 0xC0;
    m[65] = 26;

    m[92] = 0;
}

void test_rfc1035_worked_message(void)
{
    embed_u8 msg[96];
    build_rfc1035_message(msg, EMBED_SIZEOF(msg));
    char out[256];

    TEST_ASSERT_TRUE(decode(msg, EMBED_SIZEOF(msg), 20, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_STRING("F.ISI.ARPA", out);
    TEST_ASSERT_EQUAL_size_t(32, DnsWireV.next); // the zero octet at 31 ends it

    TEST_ASSERT_TRUE(decode(msg, EMBED_SIZEOF(msg), 40, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_STRING("FOO.F.ISI.ARPA", out);
    TEST_ASSERT_EQUAL_size_t(46, DnsWireV.next); // two octets past the pointer, not past what it named

    TEST_ASSERT_TRUE(decode(msg, EMBED_SIZEOF(msg), 64, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_STRING("ARPA", out);
    TEST_ASSERT_EQUAL_size_t(66, DnsWireV.next);

    TEST_ASSERT_TRUE(decode(msg, EMBED_SIZEOF(msg), 92, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_STRING("", out); // "the root domain name has no labels"
    TEST_ASSERT_EQUAL_size_t(93, DnsWireV.next);
}

// RFC 1035 sec 3.1: a domain name is a sequence of labels. Each label is a length octet, then that number of octets.
// The null label of the root terminates the name. Thus www.example.com encodes as 3 w w w 7 e x a m p l e 3 c o m 0,
// and is 17 octets long.
void test_encode_is_length_prefixed_labels_and_a_root_octet(void)
{
    embed_u8 out[64];
    static const embed_u8 WANT[17] = {3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), encode("www.example.com", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // The own note of sec 3.1: a final dot writes the same octets. The root octet is already implicit at the end of
    // every encoded name.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xFF), .bytes = (EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), encode("www.example.com.", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // The root is the null label alone, and this module writes it as the empty string.
    TEST_ASSERT_EQUAL_size_t(1, encode("", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(0, out[0]);
}

// Encode then decode must return the text unchanged, for names of every shape.
void test_encode_decode_round_trip(void)
{
    static const char *const NAMES[] = {
        "example.com", "a.b.c.d.e.f", "_http._tcp.local", "x", "0-9.example", "ExAmPlE.CoM",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(NAMES) / EMBED_SIZEOF(NAMES[0]); i++)
    {
        embed_u8 wire[300];
        char text[256];
        embed_word n = encode(NAMES[i], wire, EMBED_SIZEOF(wire));
        TEST_ASSERT_TRUE_MESSAGE(n > 0, NAMES[i]);
        TEST_ASSERT_TRUE_MESSAGE(decode(wire, n, 0, text, EMBED_SIZEOF(text), EMBED_FALSE), NAMES[i]);
        TEST_ASSERT_EQUAL_STRING(NAMES[i], text);
        TEST_ASSERT_EQUAL_size_t(n, DnsWireV.next);
    }
}

// RFC 1035 sec 2.3.4: labels are 63 octets or less. Sec 4.1.4 gives the reason why a longer one
// cannot exist. The label must begin with two zero bits, because the limit of a label is 63 octets.
// Thus 63 encodes, and 64 does not. On the wire, a length octet of 64 is 0x40. Its high bits are
// the reserved 01 type, and not a label.
void test_label_length_limit(void)
{
    char name[80];
    embed_u8 wire[128];

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (name), .val = (embed_u8)('a'), .bytes = (63));
    name[63] = '\0';
    TEST_ASSERT_EQUAL_size_t(65, encode(name, wire, EMBED_SIZEOF(wire))); // 1 length + 63 + root

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (name), .val = (embed_u8)('a'), .bytes = (64));
    name[64] = '\0';
    TEST_ASSERT_EQUAL_size_t(0, encode(name, wire, EMBED_SIZEOF(wire)));

    embed_u8 bad[80];
    char out[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bad), .val = (embed_u8)('a'), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = 64; // 0x40: the reserved 01 type, not a 64-octet label
    bad[65] = 0;
    TEST_ASSERT_FALSE(decode(bad, EMBED_SIZEOF(bad), 0, out, EMBED_SIZEOF(out), EMBED_FALSE));

    bad[0] = 63; // 0x3F: two zero bits, the longest label there is
    bad[64] = 0;
    TEST_ASSERT_TRUE(decode(bad, 65, 0, out, EMBED_SIZEOF(out), EMBED_FALSE));
    TEST_ASSERT_EQUAL_size_t(63, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
}

// RFC 1035 sec 4.1.4: two first bits of one mark a pointer, and the standard reserves the 10 and 01 combinations for
// future use. A reserved type is not a label, and not a pointer. Thus the decoder cannot decode the name.
void test_reserved_label_types_are_refused(void)
{
    char out[64];
    static const embed_u8 TEN[4] = {0x80, 'a', 'b', 0};
    static const embed_u8 OHONE[4] = {0x40, 'a', 'b', 0};
    TEST_ASSERT_FALSE(decode(TEN, EMBED_SIZEOF(TEN), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_FALSE(decode(OHONE, EMBED_SIZEOF(OHONE), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));
}

// Sec 4.1.4 lets a pointer name each prior occurrence. Thus a message can name itself. The walk has a cap. Thus a
// message that refers to itself terminates, and does not loop.
void test_pointer_loops_terminate(void)
{
    char out[64];

    // A pointer at 0 aimed at 0.
    static const embed_u8 SELF[2] = {0xC0, 0x00};
    TEST_ASSERT_FALSE(decode(SELF, EMBED_SIZEOF(SELF), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));

    // Two pointers aimed at each other.
    static const embed_u8 PAIR[4] = {0xC0, 0x02, 0xC0, 0x00};
    TEST_ASSERT_FALSE(decode(PAIR, EMBED_SIZEOF(PAIR), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_FALSE(decode(PAIR, EMBED_SIZEOF(PAIR), 2, out, EMBED_SIZEOF(out), EMBED_TRUE));

    // A pointer past the end of the message names nothing.
    static const embed_u8 OFF_END[4] = {0xC0, 0xFF, 0, 0};
    TEST_ASSERT_FALSE(decode(OFF_END, EMBED_SIZEOF(OFF_END), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));
}

// Sec 4.1.4: a pointer names a prior occurrence. Thus a pointer to a later name, and a pointer into its own labels,
// name nothing.
void test_a_pointer_goes_back(void)
{
    char out[64];
    static const embed_u8 FORWARD[5] = {0xC0, 0x02, 1, 'z', 0};
    TEST_ASSERT_FALSE(decode(FORWARD, EMBED_SIZEOF(FORWARD), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));
    static const embed_u8 OWN[4] = {1, 'a', 0xC0, 0x00};
    TEST_ASSERT_FALSE(decode(OWN, EMBED_SIZEOF(OWN), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));
    static const embed_u8 BACK[7] = {1, 'z', 0, 1, 'a', 0xC0, 0x00};
    TEST_ASSERT_TRUE(decode(BACK, EMBED_SIZEOF(BACK), 3, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_STRING("a.z", out);
}

// Sec 2.3.4: a name has 255 octets or less. Three labels of 63 and one of 61 make 255 octets, and one letter more is
// too long, in a message and in a text.
void test_a_name_has_255_octets_at_most(void)
{
    static embed_u8 msg[300];
    static char out[300];
    static embed_u8 wire[300];
    for (embed_u8 last = 61u; last <= 62u; last++)
    {
        embed_word at = 0u;
        for (embed_word k = 0u; k < 4u; k++)
        {
            const embed_u8 label = (k < 3u) ? 63u : last;
            msg[at] = label;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = msg + at + 1u, .val = 'n', .bytes = label);
            at += 1u + label;
        }
        msg[at] = 0u;
        const embed_bool fits = last == 61u;
        TEST_ASSERT_EQUAL(fits, decode(msg, at + 1u, 0, out, EMBED_SIZEOF(out), EMBED_FALSE));

        // The dotted text of the same name: a dot in place of each length octet after the first
        for (embed_word k = 1u; k < 4u; k++)
        {
            msg[k * 64u] = '.';
        }
        // Explicit cast reads the octets as text
        TEST_ASSERT_EQUAL_size_t(fits ? 255u : 0u, encode((const char *)msg + 1, wire, EMBED_SIZEOF(wire)));
    }
}

// The first name in a message has no prior occurrence to point at. Thus a caller reading a question
// clears allow_ptr and any pointer there is a decode failure and not a name.
void test_pointers_are_refused_when_not_allowed(void)
{
    embed_u8 msg[96];
    build_rfc1035_message(msg, EMBED_SIZEOF(msg));
    char out[64];

    // Offset 20 is pure labels. Thus it decodes either way.
    TEST_ASSERT_TRUE(decode(msg, EMBED_SIZEOF(msg), 20, out, EMBED_SIZEOF(out), EMBED_FALSE));
    TEST_ASSERT_EQUAL_STRING("F.ISI.ARPA", out);

    // Offsets 40 and 64 end in / are a pointer.
    TEST_ASSERT_FALSE(decode(msg, EMBED_SIZEOF(msg), 40, out, EMBED_SIZEOF(out), EMBED_FALSE));
    TEST_ASSERT_FALSE(decode(msg, EMBED_SIZEOF(msg), 64, out, EMBED_SIZEOF(out), EMBED_FALSE));
}

// A name whose labels run past the end of the message, or whose length octet is the last octet, is incomplete. The
// decoder refuses it, and does not read past the end.
void test_truncated_names_are_refused(void)
{
    char out[64];

    static const embed_u8 NO_ROOT[4] = {3, 'a', 'b', 'c'}; // Labels, but no zero octet at the end.
    TEST_ASSERT_FALSE(decode(NO_ROOT, EMBED_SIZEOF(NO_ROOT), 0, out, EMBED_SIZEOF(out), EMBED_FALSE));

    static const embed_u8 PAST_END[3] = {5, 'a', 'b'}; // claims 5 octets, carries 2
    TEST_ASSERT_FALSE(decode(PAST_END, EMBED_SIZEOF(PAST_END), 0, out, EMBED_SIZEOF(out), EMBED_FALSE));

    static const embed_u8 LONE_LEN[1] = {3};
    TEST_ASSERT_FALSE(decode(LONE_LEN, EMBED_SIZEOF(LONE_LEN), 0, out, EMBED_SIZEOF(out), EMBED_FALSE));

    static const embed_u8 HALF_PTR[1] = {0xC0}; // a pointer needs two octets
    TEST_ASSERT_FALSE(decode(HALF_PTR, EMBED_SIZEOF(HALF_PTR), 0, out, EMBED_SIZEOF(out), EMBED_TRUE));

    // The start is past the end of the message.
    static const embed_u8 OK_NAME[5] = {3, 'a', 'b', 'c', 0};
    TEST_ASSERT_FALSE(decode(OK_NAME, EMBED_SIZEOF(OK_NAME), 5, out, EMBED_SIZEOF(out), EMBED_FALSE));
}

// The decoder refuses a name that does not fit the buffer of the caller, and does not clip it. Half a domain name is a
// different domain name, and a resolver queries it.
void test_output_buffer_bounds(void)
{
    embed_u8 wire[64];
    // "abc.de" encodes as 3 a b c 2 d e 0 = 8 octets, and reads back as 6 text octets plus a NUL.
    embed_word n = encode("abc.de", wire, EMBED_SIZEOF(wire));
    TEST_ASSERT_EQUAL_size_t(8, n);

    char exact[7];
    TEST_ASSERT_TRUE(decode(wire, n, 0, exact, EMBED_SIZEOF(exact), EMBED_FALSE));
    TEST_ASSERT_EQUAL_STRING("abc.de", exact);

    char one_short[6];
    TEST_ASSERT_FALSE(decode(wire, n, 0, one_short, EMBED_SIZEOF(one_short), EMBED_FALSE));

    char none[1];
    TEST_ASSERT_FALSE(decode(wire, n, 0, none, 0, EMBED_FALSE));
    TEST_ASSERT_FALSE(decode(wire, n, 0, EMBED_NULL, EMBED_SIZEOF(none), EMBED_FALSE));
    TEST_ASSERT_FALSE(decode(EMBED_NULL, n, 0, none, EMBED_SIZEOF(none), EMBED_FALSE));
}

// The encoder needs room for every length octet, every label and the root octet. One octet short of
// that writes nothing.
void test_encode_buffer_bounds(void)
{
    embed_u8 out[32];
    // "a.b" encodes as 1 a 1 b 0 = 5 octets. Thus four octets of room is a refusal.
    TEST_ASSERT_EQUAL_size_t(0, encode("a.b", out, 4));
    TEST_ASSERT_EQUAL_size_t(5, encode("a.b", out, 5));

    TEST_ASSERT_EQUAL_size_t(0, encode("a.b", EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0, encode(EMBED_NULL, out, EMBED_SIZEOF(out)));
}

// An empty label inside a name has no encoding: a length octet of zero is the root. Thus "a..b" would
// serialize to a name that ends after "a".
//
// The lone "." has the same rule here. RFC 1035 sec 5.1 writes the root as a single dot in presentation format, and
// this encoder does not take that form. Its input form for the root is the empty string, as the own contract of the
// module says.
void test_empty_labels_inside_a_name_are_refused(void)
{
    embed_u8 out[32];
    TEST_ASSERT_EQUAL_size_t(0, encode("a..b", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0, encode(".a", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0, encode("a...", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0, encode(".", out, EMBED_SIZEOF(out)));
}

// RFC 1035 sec 2.3.3: all comparisons between domain names are case-insensitive. Thus the case of a name must not
// change what it matches.
void test_case_insensitive_comparison(void)
{
    TEST_ASSERT_TRUE(eq("example.com", "EXAMPLE.COM"));
    TEST_ASSERT_TRUE(eq("ExAmPlE.cOm", "eXaMpLe.CoM"));
    TEST_ASSERT_TRUE(eq("", ""));
    TEST_ASSERT_TRUE(eq("a", "A"));

    TEST_ASSERT_FALSE(eq("example.com", "example.org"));
    TEST_ASSERT_FALSE(eq("example.com", "example.com.")); // The final dot is an octet.
    TEST_ASSERT_FALSE(eq("example.com", "example.co"));   // a prefix is not a match
    TEST_ASSERT_FALSE(eq("example.co", "example.com"));
    TEST_ASSERT_FALSE(eq("", "a"));

    // Only A-Z folds: the octets either side of the alphabetic ranges keep their identity. Thus
    // '_' (0x5F) and 0x7F do not collide with anything.
    TEST_ASSERT_FALSE(eq("_x", "?x")); // 0x5F vs 0x3F
    TEST_ASSERT_TRUE(eq("_http._tcp", "_HTTP._TCP"));

    TEST_ASSERT_FALSE(eq(EMBED_NULL, "a"));
    TEST_ASSERT_FALSE(eq("a", EMBED_NULL));
}

// The pointer hop cap is a fixed structural bound, and a chain within it still resolves. Eight pointers end to end
// decode, and the ninth does not.
void test_pointer_hop_cap(void)
{
    TEST_ASSERT_EQUAL_UINT(8u, PROTOCORE_DNS_PTR_HOPS);
    TEST_ASSERT_EQUAL_UINT(63u, PROTOCORE_DNS_LABEL_MAX);

    // A real label, and nine pointers after it. The first pointer names the label, and each other one names the pointer
    // before it.
    embed_u8 msg[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    msg[0] = 1;
    msg[1] = 'z';
    const embed_word first = 3;
    const embed_word chain = 9;
    for (embed_word i = 0; i < chain; i++)
    {
        msg[first + i * 2] = 0xC0;
        // Explicit cast narrows an offset below 64
        msg[first + i * 2 + 1] = (embed_u8)(i == 0 ? 0 : first + (i - 1) * 2);
    }

    char out[64];
    // The eighth pointer starts a walk of eight, exactly what the cap permits.
    TEST_ASSERT_TRUE(decode(msg, EMBED_SIZEOF(msg), first + 14, out, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_STRING("z", out);
    TEST_ASSERT_EQUAL_size_t(first + 16, DnsWireV.next);

    // The ninth starts a walk of nine, one past it.
    TEST_ASSERT_FALSE(decode(msg, EMBED_SIZEOF(msg), first + 16, out, EMBED_SIZEOF(out), EMBED_TRUE));
}

// A failed decode reports next = 0, and a failed encode reports n = 0. Thus a name that the codec never read cannot
// advance a caller that walks a record by these counters.
void test_failure_reports_zero_progress(void)
{
    char out[8];
    static const embed_u8 TRUNC[3] = {5, 'a', 'b'};
    TEST_ASSERT_FALSE(decode(TRUNC, EMBED_SIZEOF(TRUNC), 0, out, EMBED_SIZEOF(out), EMBED_FALSE));
    TEST_ASSERT_EQUAL_size_t(0, DnsWireV.next);

    embed_u8 wire[4];
    TEST_ASSERT_EQUAL_size_t(0, encode("toolongforthisbuffer", wire, EMBED_SIZEOF(wire)));
    TEST_ASSERT_EQUAL_size_t(0, DnsWireV.n);
}
