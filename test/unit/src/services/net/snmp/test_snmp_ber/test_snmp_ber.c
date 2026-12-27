// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SNMP ASN.1 BER codec (services/net/snmp/snmp_ber.h).
//
// test_x690_object_identifier_first_subidentifier is the main case. ITU-T X.690 clause 8.19 folds
// the first two subidentifiers of an OBJECT IDENTIFIER into one value, 40*arc0 + arc1. It then
// encodes that value in base 128 like any other. Thus the value can span several octets.
//
// An encoder can emit arc0 and arc1 separately, or put the folded value in one octet. Its OIDs then look right
// for 1.3.6.1.* and are wrong for all others. Each managed object name that this library sends is an
// OID.
//
// The other expected octets come from the definitions of X.690 and RFC 3417, with the derivation
// beside each vector.

#include "memoria_operor/memoria_operor.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"

#include <unity.h>

static embed_u8 snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static BerEnc g_enc;
static BerDec g_dec;

static void enc_open(embed_u8 *buf, embed_word cap)
{
    SnmpBerV.enc = &g_enc;
    SnmpBerV.buf.out = buf;
    SnmpBerV.buf.cap = cap;
    SnmpBer.enc_init(snmp_ber_work);
}

static void dec_open(const embed_u8 *buf, embed_word len)
{
    SnmpBerV.dec = &g_dec;
    SnmpBerV.buf.in = buf;
    SnmpBerV.buf.cap = len;
    SnmpBer.dec_init(snmp_ber_work);
}

static void put_integer(long v)
{
    SnmpBerV.tlv.ival = v;
    SnmpBer.put_integer(snmp_ber_work);
}

static void put_uint(embed_u8 tag, embed_u64 v)
{
    SnmpBerV.tlv.tag = tag;
    SnmpBerV.tlv.uval = v;
    SnmpBer.put_uint(snmp_ber_work);
}

static void put_octet_string(embed_u8 tag, const void *p, embed_word n)
{
    SnmpBerV.tlv.tag = tag;
    SnmpBerV.tlv.bytes = (const embed_u8 *)p;
    SnmpBerV.tlv.len = n;
    SnmpBer.put_octet_string(snmp_ber_work);
}

static void put_oid(const embed_u32 *arcs, embed_word n)
{
    SnmpBerV.tlv.arcs = arcs;
    SnmpBerV.tlv.arc_count = n;
    SnmpBer.put_oid(snmp_ber_work);
}

static embed_word seq_begin(embed_u8 tag)
{
    SnmpBerV.tlv.tag = tag;
    SnmpBer.seq_begin(snmp_ber_work);
    return SnmpBerV.tlv.token;
}

static void seq_end(embed_word token)
{
    SnmpBerV.tlv.token = token;
    SnmpBer.seq_end(snmp_ber_work);
}

static embed_bool read_header(void)
{
    SnmpBer.read_header(snmp_ber_work);
    return SnmpBerV.ok;
}

static embed_bool read_integer(void)
{
    SnmpBer.read_integer(snmp_ber_work);
    return SnmpBerV.ok;
}

static embed_bool read_oid(embed_u32 *out, embed_word cap)
{
    SnmpBerV.read_args.arc_out = out;
    SnmpBerV.read_args.arc_cap = cap;
    SnmpBer.read_oid(snmp_ber_work);
    return SnmpBerV.ok;
}

static embed_bool skip(embed_word n)
{
    SnmpBerV.read_args.skip = n;
    SnmpBer.skip(snmp_ber_work);
    return SnmpBerV.ok;
}

// Encode one INTEGER on its own and compare the whole TLV.
static void check_integer(long v, const embed_u8 *want, embed_word want_len, const char *msg)
{
    embed_u8 buf[16];
    enc_open(buf, EMBED_SIZEOF(buf));
    put_integer(v);
    TEST_ASSERT_TRUE_MESSAGE(g_enc.ok, msg);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(want_len, g_enc.len, msg);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, buf, want_len, msg);
}

// X.690 8.3: an INTEGER is two's complement, big-endian, in the fewest octets such that the first
// nine bits are not all ones and not all zeros. Each vector below is that rule applied by hand.
void test_x690_integer_minimal_octets(void)
{
    // 0 needs one content octet: 8.3.1 forbids a zero-length value.
    static const embed_u8 V0[] = {0x02, 0x01, 0x00};
    check_integer(0, V0, EMBED_SIZEOF(V0), "0");
    // 127 = 0x7F, sign bit clear, one octet.
    static const embed_u8 V127[] = {0x02, 0x01, 0x7F};
    check_integer(127, V127, EMBED_SIZEOF(V127), "127");
    // 128 = 0x80: one octet would read as -128. Thus a 0x00 sign octet goes in front.
    static const embed_u8 V128[] = {0x02, 0x02, 0x00, 0x80};
    check_integer(128, V128, EMBED_SIZEOF(V128), "128");
    // 256 = 0x0100, two octets, first nine bits are not all zeros.
    static const embed_u8 V256[] = {0x02, 0x02, 0x01, 0x00};
    check_integer(256, V256, EMBED_SIZEOF(V256), "256");
    // -1 is all ones; one octet 0xFF, since 8.3.2 only forbids all-ones across the first nine bits.
    static const embed_u8 VM1[] = {0x02, 0x01, 0xFF};
    check_integer(-1, VM1, EMBED_SIZEOF(VM1), "-1");
    // -128 = 0x80 in two's complement, one octet.
    static const embed_u8 VM128[] = {0x02, 0x01, 0x80};
    check_integer(-128, VM128, EMBED_SIZEOF(VM128), "-128");
    // -256 = 0xFF00: without the 0xFF, the 0x00 reads as +0.
    static const embed_u8 VM256[] = {0x02, 0x02, 0xFF, 0x00};
    check_integer(-256, VM256, EMBED_SIZEOF(VM256), "-256");
}

// X.690 8.19.4: the first subidentifier is 40 * arc0 + arc1, and 8.19.2 encodes every subidentifier
// in base 128 with the continuation bit set on all but the last octet.
//
//   2.100.3 -> first subidentifier 40*2 + 100 = 180
//              180 = 1 * 128 + 52, two groups: 0x80|1 = 0x81, then 52 = 0x34
//              third subidentifier 3           = 0x03
//              value is 3 octets               -> 06 03 81 34 03
void test_x690_object_identifier_first_subidentifier(void)
{
    static const embed_u32 ARCS[] = {2, 100, 3};
    static const embed_u8 WANT[] = {0x06, 0x03, 0x81, 0x34, 0x03};
    embed_u8 buf[16];
    enc_open(buf, EMBED_SIZEOF(buf));
    put_oid(ARCS, 3);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    // The decoder must split the multi-octet first subidentifier back into arc0 and arc1.
    embed_u32 arcs[SNMP_MAX_OID_LEN];
    dec_open(buf, g_enc.len);
    TEST_ASSERT_TRUE(read_oid(arcs, SNMP_MAX_OID_LEN));
    TEST_ASSERT_EQUAL_size_t(3, SnmpBerV.n);
    TEST_ASSERT_EQUAL_UINT32(2u, arcs[0]);
    TEST_ASSERT_EQUAL_UINT32(100u, arcs[1]);
    TEST_ASSERT_EQUAL_UINT32(3u, arcs[2]);
}

// sysName is { system 5 } and system is { mib-2 1 } (RFC 3418 sec 2). Thus sysName.0 names
// 1.3.6.1.2.1.1.5.0.
//
//   first subidentifier 40*1 + 3 = 43 = 0x2B, then 6, 1, 2, 1, 1, 5, 0 one octet each
//   value is 8 octets -> 06 08 2B 06 01 02 01 01 05 00
void test_rfc3418_sysname_instance_oid(void)
{
    static const embed_u32 ARCS[] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
    static const embed_u8 WANT[] = {0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
    embed_u8 buf[32];
    enc_open(buf, EMBED_SIZEOF(buf));
    put_oid(ARCS, EMBED_SIZEOF(ARCS) / EMBED_SIZEOF(ARCS[0]));
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// An arc above 127 spans several base-128 groups. Enterprise 8072 (net-snmp's IANA assignment)
// under 1.3.6.1.4.1 exercises it:
//
// ```
//   8072 = 63 * 128 + 8 -> 0x80|63 = 0xBF, then 8 = 0x08
// ```
void test_x690_multi_octet_subidentifier(void)
{
    static const embed_u32 ARCS[] = {1, 3, 6, 1, 4, 1, 8072, 3, 2, 10};
    static const embed_u8 WANT[] = {0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xBF, 0x08, 0x03, 0x02, 0x0A};
    embed_u8 buf[32];
    enc_open(buf, EMBED_SIZEOF(buf));
    put_oid(ARCS, EMBED_SIZEOF(ARCS) / EMBED_SIZEOF(ARCS[0]));
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    embed_u32 arcs[SNMP_MAX_OID_LEN];
    dec_open(buf, g_enc.len);
    TEST_ASSERT_TRUE(read_oid(arcs, SNMP_MAX_OID_LEN));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(ARCS) / EMBED_SIZEOF(ARCS[0]), SnmpBerV.n);
    for (embed_word i = 0; i < EMBED_SIZEOF(ARCS) / EMBED_SIZEOF(ARCS[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT32(ARCS[i], arcs[i]);
    }
}

// RFC 2578 sec 7.1.6 through 7.1.8: Counter32, Gauge32 and TimeTicks are [APPLICATION 1], [2] and
// [3] IMPLICIT INTEGER (0..4294967295). Thus the identifier octet is 0x40|n. The value is the X.690
// 8.3 INTEGER encoding of a non-negative number. A top bit of 1 takes a 0x00 octet in front.
// Otherwise the value reads as negative.
void test_rfc2578_application_types_stay_non_negative(void)
{
    embed_u8 buf[16];

    // Counter32 0x80000000: top bit set -> 41 05 00 80 00 00 00
    static const embed_u8 C32[] = {0x41, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_uint((embed_u8)SNMP_TAG_SNMP_COUNTER32, 0x80000000u);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(C32), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(C32, buf, EMBED_SIZEOF(C32));

    // Gauge32 at its stated maximum 4294967295 = 0xFFFFFFFF -> 42 05 00 FF FF FF FF
    static const embed_u8 G32[] = {0x42, 0x05, 0x00, 0xFF, 0xFF, 0xFF, 0xFF};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_uint((embed_u8)SNMP_TAG_SNMP_GAUGE32, 4294967295u);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(G32), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(G32, buf, EMBED_SIZEOF(G32));

    // TimeTicks 0: one content octet, no sign octet -> 43 01 00
    static const embed_u8 T0[] = {0x43, 0x01, 0x00};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_uint((embed_u8)SNMP_TAG_SNMP_TIMETICKS, 0u);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(T0), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(T0, buf, EMBED_SIZEOF(T0));

    // TimeTicks 127: still one octet, sign bit clear -> 43 01 7F
    static const embed_u8 T127[] = {0x43, 0x01, 0x7F};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_uint((embed_u8)SNMP_TAG_SNMP_TIMETICKS, 127u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(T127, buf, EMBED_SIZEOF(T127));

    // Counter64 at its maximum 2^64-1 (RFC 2578 sec 7.1.10): eight octets and a sign octet -> 46 09 00 FF x8
    static const embed_u8 C64_MAX[] = {0x46, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_uint((embed_u8)SNMP_TAG_SNMP_COUNTER64, 0xFFFFFFFFFFFFFFFFull);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(C64_MAX), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(C64_MAX, buf, EMBED_SIZEOF(C64_MAX));

    // Counter64 2^32: five octets, no sign octet -> 46 05 01 00 00 00 00
    static const embed_u8 C64_2_32[] = {0x46, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_uint((embed_u8)SNMP_TAG_SNMP_COUNTER64, 0x100000000ull);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(C64_2_32), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(C64_2_32, buf, EMBED_SIZEOF(C64_2_32));
}

// X.690 8.7 OCTET STRING and 8.8 EMBED_NULL. The community "public" is 6 octets. Thus the short-form
// length is 0x06; EMBED_NULL always has a zero-length value.
void test_x690_octet_string_and_null(void)
{
    embed_u8 buf[16];
    static const embed_u8 WANT[] = {0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_octet_string((embed_u8)SNMP_TAG_BER_OCTET_STRING, "public", 6);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    static const embed_u8 NUL[] = {0x05, 0x00};
    enc_open(buf, EMBED_SIZEOF(buf));
    SnmpBer.put_null(snmp_ber_work);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NUL), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NUL, buf, EMBED_SIZEOF(NUL));
}

// X.690 8.1.3.5: a length of 128 or more takes the long form - an octet 0x80|k naming k length
// octets, then the length big-endian. 200 octets -> 0x81 0xC8.
void test_x690_long_form_length(void)
{
    embed_u8 val[200];
    embed_u8 buf[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (val), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(val)));
    enc_open(buf, EMBED_SIZEOF(buf));
    put_octet_string((embed_u8)SNMP_TAG_BER_OCTET_STRING, val, EMBED_SIZEOF(val));
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(1 + 2 + 200, g_enc.len);
    TEST_ASSERT_EQUAL_HEX8(0x81, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0xC8, buf[2]);

    dec_open(buf, g_enc.len);
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, SnmpBerV.tag);
    TEST_ASSERT_EQUAL_size_t(200, SnmpBerV.vlen);
}

// RFC 3417 sec 8 item 1 permits more length octets than the minimum. Thus a constructed type opens
// with a reserved two-octet definite-long length that the close back-patches. The whole message
// below is therefore fixed octet for octet:
//
// ```
//   INTEGER 1                        02 01 01                    3 octets
//   OCTET STRING "public"            04 06 70 75 62 6C 69 63     8 octets
//   content                                                     11 octets
//   SEQUENCE header                  30 82 00 0B                 4 octets
// ```
void test_rfc3417_definite_long_sequence(void)
{
    static const embed_u8 WANT[] = {0x30, 0x82, 0x00, 0x0B, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'};
    embed_u8 buf[64];
    enc_open(buf, EMBED_SIZEOF(buf));
    const embed_word seq = seq_begin((embed_u8)SNMP_TAG_BER_SEQUENCE);
    put_integer(1);
    put_octet_string((embed_u8)SNMP_TAG_BER_OCTET_STRING, "public", 6);
    seq_end(seq);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    // And it reads back as one SEQUENCE holding those two values.
    dec_open(buf, g_enc.len);
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
    TEST_ASSERT_EQUAL_size_t(11, SnmpBerV.vlen);
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_EQUAL_INT(1, SnmpBerV.ival);
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, SnmpBerV.tag);
    TEST_ASSERT_EQUAL_size_t(6, SnmpBerV.vlen);
    TEST_ASSERT_EQUAL_MEMORY("public", g_dec.buf + g_dec.pos, 6);
}

// Octets already encoded elsewhere append with no header of their own. Thus a message built in one
// buffer can frame a PDU built in another.
void test_put_raw_appends_verbatim(void)
{
    static const embed_u8 PRE[] = {0x02, 0x01, 0x07};
    embed_u8 buf[16];
    enc_open(buf, EMBED_SIZEOF(buf));
    SnmpBerV.tlv.bytes = PRE;
    SnmpBerV.tlv.len = EMBED_SIZEOF(PRE);
    SnmpBer.put_raw(snmp_ber_work);
    TEST_ASSERT_TRUE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PRE), g_enc.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PRE, buf, EMBED_SIZEOF(PRE));
}

// RFC 3417 sec 8 item 1: "use of the indefinite form encoding is prohibited". The indefinite form
// is the length octet 0x80, which is also the long form with a count of zero.
void test_rfc3417_indefinite_length_is_refused(void)
{
    static const embed_u8 BAD[] = {0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00};
    dec_open(BAD, EMBED_SIZEOF(BAD));
    TEST_ASSERT_FALSE(read_header());
    TEST_ASSERT_FALSE(g_dec.ok);
}

// The decoder refuses a length that names more octets than the buffer holds, and does not read
// through it. This holds for each shape of the long form.
void test_decoder_refuses_a_length_past_the_buffer(void)
{
    // short form: claims 10 content octets, 2 present
    static const embed_u8 SHORT[] = {0x04, 0x0A, 0x01, 0x02};
    dec_open(SHORT, EMBED_SIZEOF(SHORT));
    TEST_ASSERT_FALSE(read_header());

    // long form: 0x84 says four length octets follow, only two are present
    static const embed_u8 COUNT[] = {0x04, 0x84, 0x00, 0x00};
    dec_open(COUNT, EMBED_SIZEOF(COUNT));
    TEST_ASSERT_FALSE(read_header());

    // long form wider than the four octets of an embed_word length
    static const embed_u8 WIDE[] = {0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00};
    dec_open(WIDE, EMBED_SIZEOF(WIDE));
    TEST_ASSERT_FALSE(read_header());

    // long form that parses, then names 256 content octets with two present
    static const embed_u8 CONTENT[] = {0x04, 0x82, 0x01, 0x00, 0xAA, 0xBB};
    dec_open(CONTENT, EMBED_SIZEOF(CONTENT));
    TEST_ASSERT_FALSE(read_header());

    // the widest four-octet length: pos + len wraps on a 32-bit embed_word. Thus the check compares
    // against the octets left
    static const embed_u8 MAXU32[] = {0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0xAA};
    dec_open(MAXU32, EMBED_SIZEOF(MAXU32));
    TEST_ASSERT_FALSE(read_header());
}

// X.690 8.3.1 gives an INTEGER at least one content octet, and this codec reads at most eight.
// A well-formed TLV of another type is not an INTEGER either.
void test_read_integer_refuses_malformed(void)
{
    static const embed_u8 ZERO_LEN[] = {0x02, 0x00};
    dec_open(ZERO_LEN, EMBED_SIZEOF(ZERO_LEN));
    SnmpBerV.ival = 12345;
    TEST_ASSERT_FALSE(read_integer());
    TEST_ASSERT_EQUAL_INT(12345, SnmpBerV.ival); // left alone

    static const embed_u8 NINE[] = {0x02, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    dec_open(NINE, EMBED_SIZEOF(NINE));
    TEST_ASSERT_FALSE(read_integer());

    static const embed_u8 NOT_INT[] = {0x04, 0x01, 0x05};
    dec_open(NOT_INT, EMBED_SIZEOF(NOT_INT));
    TEST_ASSERT_FALSE(read_integer());
}

// X.690 8.3.3: the value is two's complement. Thus the high bit of the first content octet is the
// sign, and the decoder fills the rest of the word from it.
void test_read_integer_sign_extends(void)
{
    static const embed_u8 M1[] = {0x02, 0x01, 0xFF};
    dec_open(M1, EMBED_SIZEOF(M1));
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_EQUAL_INT(-1, SnmpBerV.ival);

    static const embed_u8 M256[] = {0x02, 0x02, 0xFF, 0x00};
    dec_open(M256, EMBED_SIZEOF(M256));
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_EQUAL_INT(-256, SnmpBerV.ival);

    // 0x00 0x80 is +128, and not -128: the sign octet separates them.
    static const embed_u8 P128[] = {0x02, 0x02, 0x00, 0x80};
    dec_open(P128, EMBED_SIZEOF(P128));
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_EQUAL_INT(128, SnmpBerV.ival);
}

// The encoder reports a full buffer, and does not write past it. It also refuses a buffer that it
// cannot use at all.
void test_encoder_fails_closed(void)
{
    embed_u8 small[3];
    enc_open(small, EMBED_SIZEOF(small));
    put_octet_string((embed_u8)SNMP_TAG_BER_OCTET_STRING, "too long", 8);
    TEST_ASSERT_FALSE(g_enc.ok);

    embed_u8 buf[8];
    enc_open(EMBED_NULL, EMBED_SIZEOF(buf));
    TEST_ASSERT_FALSE(g_enc.ok);
    SnmpBer.put_null(snmp_ber_work);
    TEST_ASSERT_FALSE(g_enc.ok);
    TEST_ASSERT_EQUAL_size_t(0, g_enc.len);

    enc_open(buf, 0);
    TEST_ASSERT_FALSE(g_enc.ok);
    put_integer(1);
    TEST_ASSERT_EQUAL_size_t(0, g_enc.len);
}

// X.690 8.19.4 needs both of the first two subidentifiers to form one octet group. Thus fewer than
// two arcs has no encoding. The encoder also refuses an OID longer than the module's own scratch.
void test_put_oid_bounds(void)
{
    embed_u8 buf[256];
    static const embed_u32 ONE[] = {1};
    enc_open(buf, EMBED_SIZEOF(buf));
    put_oid(ONE, 1);
    TEST_ASSERT_FALSE(g_enc.ok);

    embed_u32 big[SNMP_MAX_OID_LEN + 8];
    for (embed_word i = 0; i < EMBED_SIZEOF(big) / EMBED_SIZEOF(big[0]); i++)
    {
        big[i] = 0xFFFFFFFFu; // five base-128 groups each, past SNMP_MAX_OID_LEN * 5
    }
    enc_open(buf, EMBED_SIZEOF(buf));
    put_oid(big, EMBED_SIZEOF(big) / EMBED_SIZEOF(big[0]));
    TEST_ASSERT_FALSE(g_enc.ok);
}

// read_oid refuses a TLV that is not an OBJECT IDENTIFIER. It also refuses an array too small for
// the two arcs of the first subidentifier, and one too small for the arcs after them.
void test_read_oid_bounds(void)
{
    embed_u32 arcs[8];
    static const embed_u8 INT_TLV[] = {0x02, 0x01, 0x05};
    dec_open(INT_TLV, EMBED_SIZEOF(INT_TLV));
    TEST_ASSERT_FALSE(read_oid(arcs, 8));

    static const embed_u8 TRUNCATED[] = {0x06}; // tag with no length octet
    dec_open(TRUNCATED, EMBED_SIZEOF(TRUNCATED));
    TEST_ASSERT_FALSE(read_oid(arcs, 8));

    static const embed_u8 OID_1_3_6_1[] = {0x06, 0x03, 0x2B, 0x06, 0x01};
    dec_open(OID_1_3_6_1, EMBED_SIZEOF(OID_1_3_6_1));
    TEST_ASSERT_FALSE(read_oid(arcs, 1)); // cannot hold arc0 and arc1
    dec_open(OID_1_3_6_1, EMBED_SIZEOF(OID_1_3_6_1));
    TEST_ASSERT_FALSE(read_oid(arcs, 2)); // holds those two, not the two that follow
    dec_open(OID_1_3_6_1, EMBED_SIZEOF(OID_1_3_6_1));
    TEST_ASSERT_TRUE(read_oid(arcs, 4));
    TEST_ASSERT_EQUAL_size_t(4, SnmpBerV.n);
}

// A skip walks the cursor over value octets and refuses to step past the end.
void test_skip_bounds(void)
{
    static const embed_u8 DATA[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    dec_open(DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_TRUE(skip(3));
    TEST_ASSERT_EQUAL_size_t(3, g_dec.pos);
    TEST_ASSERT_TRUE(skip(5));
    TEST_ASSERT_EQUAL_size_t(8, g_dec.pos);
    TEST_ASSERT_FALSE(skip(1)); // nothing left
    TEST_ASSERT_FALSE(g_dec.ok);

    dec_open(EMBED_NULL, 0);
    TEST_ASSERT_FALSE(skip(0));

    // The cursor belongs to the caller. A cursor past the end of its buffer refuses each skip.
    dec_open(DATA, EMBED_SIZEOF(DATA));
    g_dec.pos = EMBED_SIZEOF(DATA) + 1u;
    TEST_ASSERT_FALSE(skip(0));
}

// A decoder that has already failed stays failed and leaves its cursor where it was.
void test_failed_decoder_stays_failed(void)
{
    dec_open(EMBED_NULL, 4);
    TEST_ASSERT_FALSE(g_dec.ok);
    TEST_ASSERT_FALSE(read_header());
    TEST_ASSERT_EQUAL_size_t(0, g_dec.pos);
}

// The reserved length field is two octets. Thus a constructed type holding more than 65535 octets
// has no encoding here. The close reports it, and does not patch a truncated length into place.
static embed_u8 g_filler[0x10000];
static embed_u8 g_wide[0x10010];
void test_seq_end_refuses_over_65535_octets(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_filler), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(g_filler)));
    enc_open(g_wide, EMBED_SIZEOF(g_wide));
    const embed_word seq = seq_begin((embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.tlv.bytes = g_filler;
    SnmpBerV.tlv.len = EMBED_SIZEOF(g_filler);
    SnmpBer.put_raw(snmp_ber_work);
    TEST_ASSERT_TRUE(g_enc.ok);
    seq_end(seq);
    TEST_ASSERT_FALSE(g_enc.ok);
    TEST_ASSERT_FALSE(SnmpBerV.ok);
}
