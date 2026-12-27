// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/shared/der/der.h, the ASN.1 DER reader that parses X.509.
//
// X.690 sec 10 makes DER a canonical subset of BER: one encoding per value. Most of these cases test that rule. A
// reader that also accepts the BER forms accepts two encodings of the same certificate. A signature covers only one of
// them. Thus an attacker who gets the reader to accept the second one has a certificate that verifies as something it
// is not. Each refusal below names the clause it comes from.
//
// The cases that accept come from the encodings that the RFCs print, and this file does not compose them. They are the
// Certificate SEQUENCE of RFC 5280 sec 4.1, and the times that sec 4.1.2.5 gives.

#include "memoria_operor/memoria_operor.h"
#include "shared/der/der.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// One read at @p pos over @p buf. Thus a case reads as one call.
static embed_bool read_at(const embed_u8 *buf, embed_word len, embed_word pos)
{
    DerV.read_args.buf = buf;
    DerV.read_args.len = len;
    DerV.read_args.pos = pos;
    Der.read(EMBED_NULL);
    return DerV.ok;
}

// ---------------------------------------------------------------------------
// X.690 sec 8.1: identifier and length octets
// ---------------------------------------------------------------------------

// The short form: one length octet under 128.
void test_a_short_form_value_reports_its_content_and_successor(void)
{
    const embed_u8 v[] = {0x02, 0x01, 0x2A, 0xFF}; // INTEGER 42, then a byte that is not part of it
    TEST_ASSERT_TRUE(read_at(v, EMBED_SIZEOF(v), 0));
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DER_INTEGER, DerV.tlv.tag);
    TEST_ASSERT_EQUAL_UINT(1, DerV.tlv.len);
    TEST_ASSERT_EQUAL_HEX8(0x2A, DerV.tlv.content[0]);
    TEST_ASSERT_EQUAL_UINT(3, DerV.tlv.next); // where the 0xFF begins
}

// The long form: a count octet with the high bit set, then that many length octets.
void test_a_long_form_length_is_read(void)
{
    embed_u8 v[4 + 200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    v[0] = PROTOCORE_DER_OCTET_STRING;
    v[1] = 0x81; // long form, one length octet
    v[2] = 200;
    TEST_ASSERT_TRUE(read_at(v, EMBED_SIZEOF(v), 0));
    TEST_ASSERT_EQUAL_UINT(200, DerV.tlv.len);
    TEST_ASSERT_EQUAL_UINT(203, DerV.tlv.next);
}

// X.690 sec 10.1: the length is the shortest form that fits. 200 needs the long form, but a value under 128 does not.
// The long form of such a value is a second encoding of the same value.
void test_a_long_form_that_fits_the_short_one_is_refused(void)
{
    const embed_u8 v[] = {0x02, 0x81, 0x01, 0x2A};
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0));
}

// The same clause: a long form padded with a leading zero octet.
void test_a_long_form_with_a_leading_zero_is_refused(void)
{
    const embed_u8 v[] = {0x04, 0x82, 0x00, 0x80};
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0));
}

// X.690 sec 8.1.3.6: the indefinite form is BER, and sec 10.1 forbids it in DER. To accept it, the reader would scan
// for an end-of-contents marker inside bytes from an attacker.
void test_an_indefinite_length_is_refused(void)
{
    const embed_u8 v[] = {0x30, 0x80, 0x02, 0x01, 0x2A, 0x00, 0x00};
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0));
}

// The reader refuses a length that runs past the buffer, and does not clamp it. If not, the content would be whatever
// follows the caller's bytes.
void test_a_length_past_the_buffer_is_refused(void)
{
    const embed_u8 v[] = {0x04, 0x10, 0x01, 0x02};
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0));
}

// The sum of position and length must not wrap. On a 64-bit host, a run of length octets can give a number that wraps
// the address space.
void test_a_length_that_would_wrap_is_refused(void)
{
    const embed_u8 v[] = {0x04, 0x88, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0));
}

// X.690 sec 8.1.2.4: tag number 31 introduces the multi-octet form. No X.509 field that this profile reads uses one.
// Thus the reader refuses it, and does not walk past it.
void test_a_multi_octet_tag_is_refused(void)
{
    const embed_u8 v[] = {0x1F, 0x81, 0x00, 0x01, 0x00};
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0));
}

void test_an_empty_or_truncated_buffer_is_refused(void)
{
    const embed_u8 v[] = {0x02};
    TEST_ASSERT_FALSE(read_at(v, 0, 0));
    TEST_ASSERT_FALSE(read_at(v, EMBED_SIZEOF(v), 0)); // an identifier with no length octet
    TEST_ASSERT_FALSE(read_at(EMBED_NULL, 4, 0));
}

// ---------------------------------------------------------------------------
// Stepping inside: RFC 5280 sec 4.1's Certificate SEQUENCE
// ---------------------------------------------------------------------------

// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }. An enter of it puts the reader on
// the first field, and each field's `next` walks to the field after it.
void test_entering_a_sequence_lands_on_its_first_field(void)
{
    const embed_u8 cert[] = {
        0x30, 0x09,                   // The Certificate SEQUENCE, 9 octets.
        0x30, 0x03, 0x02, 0x01, 0x02, // The tbsCertificate SEQUENCE { INTEGER 2 }.
        0x02, 0x01, 0x07,             // The signatureAlgorithm, as INTEGER 7 for the test.
        0x03, 0x01, 0x00,             // The signatureValue BIT STRING, empty.
    };
    DerV.read_args.buf = cert;
    DerV.read_args.len = EMBED_SIZEOF(cert);
    DerV.read_args.pos = 0;
    Der.enter(EMBED_NULL);
    TEST_ASSERT_TRUE(DerV.ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DER_SEQUENCE, DerV.tlv.tag); // tbsCertificate
    TEST_ASSERT_EQUAL_UINT(3, DerV.tlv.len);

    // The field after it.
    TEST_ASSERT_TRUE(read_at(cert, EMBED_SIZEOF(cert), DerV.tlv.next));
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DER_INTEGER, DerV.tlv.tag);
    TEST_ASSERT_EQUAL_HEX8(0x07, DerV.tlv.content[0]);
}

// X.690 sec 8.1.2.5: only a constructed value holds other values. Thus an enter of a primitive is a caller error, and
// not a read of the content.
void test_entering_a_primitive_is_refused(void)
{
    const embed_u8 v[] = {0x02, 0x03, 0x30, 0x01, 0x00};
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    Der.enter(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

void test_entering_an_empty_sequence_is_refused(void)
{
    const embed_u8 v[] = {0x30, 0x00};
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    Der.enter(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

// X.509 writes its optional fields with a context-specific constructed tag: version is [0] EXPLICIT, extensions are [3]
// EXPLICIT.
void test_a_context_tag_is_entered_like_any_constructed_value(void)
{
    const embed_u8 v[] = {0xA0, 0x03, 0x02, 0x01, 0x02}; // [0] EXPLICIT { INTEGER 2 } - version v3
    TEST_ASSERT_TRUE(read_at(v, EMBED_SIZEOF(v), 0));
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DER_CONTEXT_CONSTRUCTED(0), DerV.tlv.tag);

    DerV.read_args.pos = 0;
    Der.enter(EMBED_NULL);
    TEST_ASSERT_TRUE(DerV.ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DER_INTEGER, DerV.tlv.tag);
    TEST_ASSERT_EQUAL_HEX8(0x02, DerV.tlv.content[0]); // v3
}

// ---------------------------------------------------------------------------
// INTEGER (X.690 sec 8.3)
// ---------------------------------------------------------------------------

static embed_bool uint_at(const embed_u8 *buf, embed_word len)
{
    DerV.read_args.buf = buf;
    DerV.read_args.len = len;
    DerV.read_args.pos = 0;
    Der.uint(EMBED_NULL);
    return DerV.ok;
}

void test_an_integer_reports_its_value(void)
{
    const embed_u8 zero[] = {0x02, 0x01, 0x00};
    TEST_ASSERT_TRUE(uint_at(zero, EMBED_SIZEOF(zero)));
    TEST_ASSERT_EQUAL_UINT64(0, DerV.u64);

    const embed_u8 v3[] = {0x02, 0x01, 0x02};
    TEST_ASSERT_TRUE(uint_at(v3, EMBED_SIZEOF(v3)));
    TEST_ASSERT_EQUAL_UINT64(2, DerV.u64);

    const embed_u8 big[] = {0x02, 0x03, 0x01, 0x00, 0x01}; // 65537, the usual RSA exponent
    TEST_ASSERT_TRUE(uint_at(big, EMBED_SIZEOF(big)));
    TEST_ASSERT_EQUAL_UINT64(65537, DerV.u64);
}

// sec 8.3.2: a leading 0x00 is there only to keep a high-bit value positive.
void test_a_leading_zero_is_read_when_the_value_needs_it(void)
{
    const embed_u8 v[] = {0x02, 0x02, 0x00, 0x80};
    TEST_ASSERT_TRUE(uint_at(v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_UINT64(0x80, DerV.u64);
}

// And refused when it does not: that is a second encoding of the same number.
void test_a_redundant_leading_zero_is_refused(void)
{
    const embed_u8 v[] = {0x02, 0x02, 0x00, 0x7F};
    TEST_ASSERT_FALSE(uint_at(v, EMBED_SIZEOF(v)));
}

// sec 8.3.3: the encoding is two's complement. Thus a set high bit is a negative number. No X.509
// field this profile reads is one, and reading it as unsigned would turn -1 into a huge positive.
void test_a_negative_integer_is_refused(void)
{
    const embed_u8 v[] = {0x02, 0x01, 0xFF};
    TEST_ASSERT_FALSE(uint_at(v, EMBED_SIZEOF(v)));
}

// A serial number is up to 20 octets (RFC 5280 sec 4.1.2.2), which does not fit the value that this call reports. Thus
// the call refuses it, and does not truncate it to its low 8 octets.
void test_an_integer_wider_than_the_value_is_refused(void)
{
    const embed_u8 v[] = {0x02, 0x09, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    TEST_ASSERT_FALSE(uint_at(v, EMBED_SIZEOF(v)));
}

void test_an_empty_integer_is_refused(void)
{
    const embed_u8 v[] = {0x02, 0x00};
    TEST_ASSERT_FALSE(uint_at(v, EMBED_SIZEOF(v)));
}

// ---------------------------------------------------------------------------
// BIT STRING (X.690 sec 8.6)
// ---------------------------------------------------------------------------

// sec 8.6.2.2: the first content octet counts the unused bits in the last one. A key and a
// signature are whole octets. Thus the reader hands back the content past that octet.
void test_a_bit_string_yields_its_octets_past_the_unused_count(void)
{
    const embed_u8 v[] = {0x03, 0x04, 0x00, 0xDE, 0xAD, 0xBE};
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    Der.bitstring(EMBED_NULL);
    TEST_ASSERT_TRUE(DerV.ok);
    TEST_ASSERT_EQUAL_UINT(3, DerV.tlv.len);
    TEST_ASSERT_EQUAL_HEX8(0xDE, DerV.tlv.content[0]);
    TEST_ASSERT_EQUAL_HEX8(0xBE, DerV.tlv.content[2]);
}

// A non-zero count would mean that the last octet is partial. A key is not. Thus the reader refuses it. It does not
// shift the bits out and hand back something that is nearly the key.
void test_a_bit_string_with_unused_bits_is_refused(void)
{
    const embed_u8 v[] = {0x03, 0x03, 0x04, 0xDE, 0xA0};
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    Der.bitstring(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

void test_an_empty_bit_string_is_refused(void)
{
    const embed_u8 v[] = {0x03, 0x00};
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    Der.bitstring(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

// ---------------------------------------------------------------------------
// OBJECT IDENTIFIER (X.690 sec 8.19)
// ---------------------------------------------------------------------------

// id-ecPublicKey, 1.2.840.10045.2.1 (RFC 5480 sec 2.1.1).
static const embed_u8 OID_EC_PUBKEY[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
// id-Ed25519, 1.3.101.112 (RFC 8410 sec 3).
static const embed_u8 OID_ED25519[] = {0x2B, 0x65, 0x70};

void test_an_oid_matches_only_itself(void)
{
    const embed_u8 v[] = {0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    DerV.oid_args.oid = OID_EC_PUBKEY;
    DerV.oid_args.oid_len = EMBED_SIZEOF(OID_EC_PUBKEY);
    Der.oid_eq(EMBED_NULL);
    TEST_ASSERT_TRUE(DerV.ok);

    DerV.read_args.pos = 0;
    DerV.oid_args.oid = OID_ED25519;
    DerV.oid_args.oid_len = EMBED_SIZEOF(OID_ED25519);
    Der.oid_eq(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

// A prefix is not a match: an OID that begins with another names a different thing entirely.
void test_an_oid_prefix_is_not_a_match(void)
{
    const embed_u8 v[] = {0x06, 0x03, 0x2A, 0x86, 0x48}; // the first three octets of id-ecPublicKey
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    DerV.oid_args.oid = OID_EC_PUBKEY;
    DerV.oid_args.oid_len = EMBED_SIZEOF(OID_EC_PUBKEY);
    Der.oid_eq(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

void test_a_value_that_is_not_an_oid_does_not_match_one(void)
{
    const embed_u8 v[] = {0x04, 0x03, 0x2B, 0x65, 0x70}; // the Ed25519 octets, tagged OCTET STRING
    DerV.read_args.buf = v;
    DerV.read_args.len = EMBED_SIZEOF(v);
    DerV.read_args.pos = 0;
    DerV.oid_args.oid = OID_ED25519;
    DerV.oid_args.oid_len = EMBED_SIZEOF(OID_ED25519);
    Der.oid_eq(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}

// ---------------------------------------------------------------------------
// Validity times (RFC 5280 sec 4.1.2.5)
// ---------------------------------------------------------------------------

static embed_bool time_at(const embed_u8 *buf, embed_word len)
{
    DerV.read_args.buf = buf;
    DerV.read_args.len = len;
    DerV.read_args.pos = 0;
    Der.time(EMBED_NULL);
    return DerV.ok;
}

// sec 4.1.2.5.1: YYMMDDHHMMSSZ, and YY < 50 is 20YY.
void test_a_utc_time_below_the_pivot_is_this_century(void)
{
    const embed_u8 v[] = {0x17, 0x0D, '2', '6', '0', '8', '1', '8', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_TRUE(time_at(v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_UINT64(1787011200ULL, DerV.u64); // 2026-08-18T00:00:00Z
}

// And YY >= 50 is 19YY. The pivot is the main risk: a reader can get it silently wrong. Then a certificate that expired
// in 1998 would read as valid until 2098.
void test_a_utc_time_at_or_above_the_pivot_is_last_century(void)
{
    const embed_u8 v[] = {0x17, 0x0D, '9', '8', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_TRUE(time_at(v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_UINT64(883612800ULL, DerV.u64); // 1998-01-01T00:00:00Z

    // At the pivot itself: 50 is 1950, which is before the epoch of the seconds that this call reports. Thus the call
    // refuses it, and does not report it as 2050. That confusion is the whole reason for the pivot. Sec 4.1.2.5 also
    // requires GeneralizedTime for 2050 and later, and the next case tests that path. A real certificate's dates are
    // well inside the representable range: 1998 above is one.
    const embed_u8 pivot[] = {0x17, 0x0D, '5', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(pivot, EMBED_SIZEOF(pivot)));
}

// sec 4.1.2.5.2: YYYYMMDDHHMMSSZ. RFC 5280 requires GeneralizedTime for 2050 and later.
void test_a_generalized_time_carries_its_whole_year(void)
{
    const embed_u8 v[] = {0x18, 0x0F, '2', '0', '5', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_TRUE(time_at(v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_UINT64(2524608000ULL, DerV.u64); // 2050-01-01T00:00:00Z
}

// A leap day is a real date, and most leap tests get the year-2000 rule wrong.
void test_a_leap_day_is_counted(void)
{
    const embed_u8 v[] = {0x17, 0x0D, '0', '0', '0', '2', '2', '9', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_TRUE(time_at(v, EMBED_SIZEOF(v)));
    TEST_ASSERT_EQUAL_UINT64(951782400ULL, DerV.u64); // 2000-02-29T00:00:00Z
}

// Sec 4.1.2.5.1 requires seconds and Zulu. A time without them, or with a differential, is a second form, and the
// reader refuses it.
void test_a_time_missing_its_seconds_or_zone_is_refused(void)
{
    const embed_u8 no_z[] = {0x17, 0x0D, '2', '6', '0', '8', '1', '8', '0', '0', '0', '0', '0', '0', '+'};
    TEST_ASSERT_FALSE(time_at(no_z, EMBED_SIZEOF(no_z)));

    const embed_u8 no_secs[] = {0x17, 0x0B, '2', '6', '0', '8', '1', '8', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(no_secs, EMBED_SIZEOF(no_secs)));
}

void test_a_time_with_a_non_digit_or_an_impossible_field_is_refused(void)
{
    const embed_u8 letter[] = {0x17, 0x0D, '2', 'X', '0', '8', '1', '8', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(letter, EMBED_SIZEOF(letter)));

    const embed_u8 month13[] = {0x17, 0x0D, '2', '6', '1', '3', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(month13, EMBED_SIZEOF(month13)));

    const embed_u8 hour24[] = {0x17, 0x0D, '2', '6', '0', '8', '1', '8', '2', '4', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(hour24, EMBED_SIZEOF(hour24)));

    const embed_u8 day0[] = {0x17, 0x0D, '2', '6', '0', '8', '0', '0', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(day0, EMBED_SIZEOF(day0)));
}

void test_a_value_that_is_not_a_time_is_refused(void)
{
    const embed_u8 v[] = {0x04, 0x0D, '2', '6', '0', '8', '1', '8', '0', '0', '0', '0', '0', '0', 'Z'};
    TEST_ASSERT_FALSE(time_at(v, EMBED_SIZEOF(v)));
}

// RFC 5280 sec 4.1.2.5: a time is a date of the calendar. A day past the end of its month names no instant.
void test_a_time_with_one_field_out_of_range_is_refused(void)
{
    static const char *const BAD[] = {
        "x60818000000Z", "26x818000000Z", "260018000000Z", "261318000000Z", "260800000000Z", "260832000000Z",
        "26081x000000Z", "260818x00000Z", "260818240000Z", "2608180x0000Z", "260818006000Z", "26081800000xZ",
        "260818000061Z", "260431000000Z", "260229000000Z", "000230000000Z",
    };
    static const char *const LONG_FORM[] = {
        "x0500101000000Z",
        "20500101000000+",
        "21000229000000Z",
        "19691231235959Z",
    };
    embed_u8 value[17] = {0x17u, 0x0Du};
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value + 2u, .src = BAD[k], .bytes = 13u);
        TEST_ASSERT_FALSE_MESSAGE(time_at(value, 15u), BAD[k]);
    }
    value[0] = 0x18u;
    TEST_ASSERT_FALSE(time_at(value, 15u)); // a GeneralizedTime with the length of a UTCTime
    value[1] = 0x0Fu;
    for (embed_word k = 0u; k < EMBED_SIZEOF(LONG_FORM) / EMBED_SIZEOF(LONG_FORM[0]); k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value + 2u, .src = LONG_FORM[k], .bytes = 15u);
        TEST_ASSERT_FALSE_MESSAGE(time_at(value, 17u), LONG_FORM[k]);
    }
    TEST_ASSERT_FALSE(time_at(value, 1u));
}

/** @brief A time of the long form, and its seconds since the POSIX epoch. */
typedef struct
{
    const char *text;
    embed_u64 want;
} TimeCase;

void test_a_time_at_each_edge_of_the_calendar_is_read(void)
{
    static const TimeCase GOOD[] = {
        {"19700101000000Z", 0ULL},          {"20240229000000Z", 1709164800ULL}, {"20240301000000Z", 1709251200ULL},
        {"21000301000000Z", 4107542400ULL}, {"20260430000000Z", 1777507200ULL}, {"20261231235959Z", 1798761599ULL},
        {"20161231235960Z", 1483228799ULL}, {"20000301000000Z", 951868800ULL},
    };
    embed_u8 value[17] = {0x18u, 0x0Fu};
    for (embed_word k = 0u; k < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value + 2u, .src = GOOD[k].text, .bytes = 15u);
        TEST_ASSERT_TRUE_MESSAGE(time_at(value, EMBED_SIZEOF(value)), GOOD[k].text);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(GOOD[k].want, DerV.u64, GOOD[k].text);
    }
}

// Each entry reads a value first. With no whole value, it reports false.
void test_each_entry_refuses_a_value_that_is_cut(void)
{
    static const embed_u8 CUT[] = {0x02, 0x82, 0x01};
    static const embed_u8 OTHER[] = {0x05, 0x00};
    static const embed_u8 OID[] = {0x06, 0x01, 0x2A};
    // An INTEGER of nine octets, with no zero ahead of them
    static const embed_u8 WIDE[] = {0x02, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};
    void (*const entry[])(const embed_u8 *work) = {Der.read, Der.enter, Der.uint, Der.bitstring, Der.oid_eq, Der.time};
    for (embed_word k = 0u; k < EMBED_SIZEOF(entry) / EMBED_SIZEOF(entry[0]); k++)
    {
        DerV.read_args.buf = CUT;
        DerV.read_args.len = EMBED_SIZEOF(CUT);
        DerV.read_args.pos = 0u;
        entry[k](EMBED_NULL);
        TEST_ASSERT_FALSE(DerV.ok);
        if (k > 0u)
        {
            DerV.read_args.buf = OTHER;
            DerV.read_args.len = EMBED_SIZEOF(OTHER);
            entry[k](EMBED_NULL);
            TEST_ASSERT_FALSE(DerV.ok);
        }
    }
    TEST_ASSERT_FALSE(uint_at(WIDE, EMBED_SIZEOF(WIDE)));
    DerV.read_args.buf = OID;
    DerV.read_args.len = EMBED_SIZEOF(OID);
    DerV.oid_args.oid = EMBED_NULL;
    Der.oid_eq(EMBED_NULL);
    TEST_ASSERT_FALSE(DerV.ok);
}
