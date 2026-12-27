// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Network Time Security wire codec (network_drivers/application/nts/nts.h).
//
// The main case is test_ke_request_is_the_three_records_the_rfc_requires. RFC 8915 fixes every one of the sixteen
// octets. The sources are the record layout of Figure 2 (sec 4), the Critical Bit rules of sec 4.1.1 / 4.1.2, and
// Protocol ID 0 for NTPv4 from the sec 7.7 registry. The last is AEAD Numeric Identifier 15 from sec 4.1.5. The
// derivation is beside the array.
//
// The critical-bit and record-type accessors in this file are the two C expressions that RFC 8915 sec 4 prints
// verbatim: `b[0] >> 7` and `((b[0] & 0x7f) << 8) + b[1]`.
//
// test_ke_parse_refuses_a_record_after_end_of_message asserts what sec 4.1.1 requires - End of
// Message "MUST occur exactly once as the final record" - not what the parser happened to do.
//
// The extension-field lengths come from RFC 7822 sec 7.5 as updated. Length counts the whole field with its padding,
// each field pads with zeros to a four-octet word, and the maximum field length is 65532. The field types come from the
// RFC 8915 sec 7.5 IANA table.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/nts/nts.h"

#include <unity.h>

static embed_u8 nts_work[16]; // the borrow an entry takes; Nts never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u16 be16(const embed_u8 *p)
{
    return (embed_u16)((p[0] << 8) | p[1]);
}

// RFC 8915 sec 4: "the critical bit is 'b[0] >> 7' while the record type is '((b[0] & 0x7f) << 8) + b[1]'".
static embed_u16 rec_type(const embed_u8 *b)
{
    return (embed_u16)(((b[0] & 0x7f) << 8) + b[1]);
}
static int rec_critical(const embed_u8 *b)
{
    return b[0] >> 7;
}

// RFC 8915 sec 4: an NTS-KE record's length field gives just the length of the body. An NTP extension field's length
// gives the length of the entire extension field, with the type and length subfields.
//
//   KE record, 2-octet body: header 4 + body 2 = 6 written, Body Length field = 2.
//   NTP EF,    2-octet value: 4 + 2 = 6, padded to the next word (RFC 7822 sec 7.5) = 8 written,
//                             Length field = 8, and the two pad octets are zero.
void test_ke_length_counts_body_only_ef_counts_whole_field(void)
{
    static const embed_u8 VALUE[2] = {0xA5, 0x5A};
    embed_u8 rec[16];
    embed_u8 ef[16];

    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = VALUE;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = rec;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(rec);
    Nts.ke_record(nts_work);
    embed_word rn = NtsV.n;
    TEST_ASSERT_EQUAL_size_t(6, rn);
    TEST_ASSERT_EQUAL_UINT16(2, be16(rec + 2));

    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = VALUE;
    NtsV.ef_args.value_len = 2;
    NtsV.ef_args.out = ef;
    NtsV.ef_args.cap = EMBED_SIZEOF(ef);
    Nts.ef(nts_work);
    embed_word en = NtsV.n;
    TEST_ASSERT_EQUAL_size_t(8, en);
    TEST_ASSERT_EQUAL_UINT16(8, be16(ef + 2));
    TEST_ASSERT_EQUAL_HEX8(0x00, ef[6]);
    TEST_ASSERT_EQUAL_HEX8(0x00, ef[7]);
}

// RFC 8915 Figure 2: [C | Record Type : 15 bits][Body Length : 16 bits][Body]. NTS Next Protocol Negotiation is Record
// Type 1 (sec 7.6 Table 4), and its Critical Bit MUST be 1 (sec 4.1.2). Thus the first octet is 0x80 | 0x00 and the
// second is 0x01. Its body is a sequence of 16-bit Protocol IDs; one ID is two octets. Thus Body Length = 0x0002.
void test_ke_record_field_layout(void)
{
    static const embed_u8 NTPV4[2] = {0x00, 0x00};
    embed_u8 out[8];
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = NTPV4;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    embed_word n = NtsV.n;
    static const embed_u8 WANT[6] = {0x80, 0x01, 0x00, 0x02, 0x00, 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, n);
    TEST_ASSERT_EQUAL_INT(1, rec_critical(out));
    TEST_ASSERT_EQUAL_UINT16(NTS_KE_NEXT_PROTOCOL, rec_type(out));
}

// sec 4.1.5 lets the AEAD Algorithm Negotiation record carry a clear Critical Bit. Thus the two
// subfields must be independently recoverable by the RFC's own expressions. An empty body writes the
// 4-octet header alone with Body Length 0.
void test_ke_record_critical_bit_is_separable_from_the_type(void)
{
    embed_u8 out[8];
    NtsV.ke_record_args.critical = EMBED_FALSE;
    NtsV.ke_record_args.type = NTS_KE_AEAD_ALGORITHM;
    NtsV.ke_record_args.body = EMBED_NULL;
    NtsV.ke_record_args.body_len = 0;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    embed_word n = NtsV.n;
    TEST_ASSERT_EQUAL_size_t(4, n);
    TEST_ASSERT_EQUAL_INT(0, rec_critical(out));
    TEST_ASSERT_EQUAL_UINT16(NTS_KE_AEAD_ALGORITHM, rec_type(out));
    TEST_ASSERT_EQUAL_UINT16(0, be16(out + 2));
}

// Sec 4: the Record Type Number is a 15-bit integer in network byte order, and sec 7.6 bounds the registry at 0-32767
// inclusive. Thus 32767 = 0x7FFF is the largest type. It must survive both settings of the Critical Bit, and neither
// subfield may change the other.
void test_ke_record_type_is_fifteen_bits(void)
{
    embed_u8 out[8];
    NtsV.ke_record_args.critical = EMBED_FALSE;
    NtsV.ke_record_args.type = 0x7FFF;
    NtsV.ke_record_args.body = EMBED_NULL;
    NtsV.ke_record_args.body_len = 0;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(4, NtsV.n);
    TEST_ASSERT_EQUAL_INT(0, rec_critical(out));
    TEST_ASSERT_EQUAL_UINT16(0x7FFF, rec_type(out));

    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = 0x7FFF;
    NtsV.ke_record_args.body = EMBED_NULL;
    NtsV.ke_record_args.body_len = 0;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(4, NtsV.n);
    TEST_ASSERT_EQUAL_INT(1, rec_critical(out));
    TEST_ASSERT_EQUAL_UINT16(0x7FFF, rec_type(out));
}

// The whole client request, octet by octet, from RFC 8915 alone:
//
// ```
//   sec 4.1.2  Next Protocol Negotiation is type 1, Critical Bit MUST be set   -> 0x80 0x01
//              body is 16-bit Protocol IDs; Protocol ID 0 = NTPv4 (sec 7.7)    -> 0x00 0x02 0x00 0x00
//   sec 4.1.5  AEAD Algorithm Negotiation is type 4 (sec 7.6)                  -> 0x80 0x04
//              body is 16-bit AEAD Numeric Identifiers; AEAD_AES_SIV_CMAC_256
//              is Numeric Identifier 15 = 0x000F                               -> 0x00 0x02 0x00 0x0F
//   sec 4.1.1  End of Message is type 0, zero-length body, Critical Bit MUST
//              be set                                                          -> 0x80 0x00 0x00 0x00
// ```
//
//   6 + 6 + 4 = 16 octets.
void test_ke_request_is_the_three_records_the_rfc_requires(void)
{
    embed_u8 out[32];
    NtsV.ke_request_args.out = out;
    NtsV.ke_request_args.cap = EMBED_SIZEOF(out);
    Nts.ke_request(nts_work);
    embed_word n = NtsV.n;
    static const embed_u8 WANT[16] = {0x80, 0x01, 0x00, 0x02, 0x00, 0x00, 0x80, 0x04,
                                      0x00, 0x02, 0x00, 0x0F, 0x80, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, n);
}

typedef struct
{
    int count;
    embed_u16 type[8];
    embed_bool critical[8];
    embed_word body_len[8];
} Records;

static void collect(embed_bool critical, embed_u16 type, const embed_u8 *body, embed_word body_len, void *arg)
{
    (void)body;
    Records *r = (Records *)arg;
    if (r->count < 8)
    {
        r->type[r->count] = type;
        r->critical[r->count] = critical;
        r->body_len[r->count] = body_len;
        r->count++;
    }
}

// Round-trip identity: the walk must surface the builder's own three records, in order, with the Critical Bit and body
// length of each record.
void test_ke_parse_recovers_the_request_it_was_built_from(void)
{
    embed_u8 req[32];
    NtsV.ke_request_args.out = req;
    NtsV.ke_request_args.cap = EMBED_SIZEOF(req);
    Nts.ke_request(nts_work);
    embed_word n = NtsV.n;
    Records r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(r)));
    NtsV.ke_parse_args.buf = req;
    NtsV.ke_parse_args.len = n;
    NtsV.ke_parse_args.cb = collect;
    NtsV.ke_parse_args.arg = &r;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_TRUE(NtsV.ok);
    TEST_ASSERT_EQUAL_INT(3, r.count);
    TEST_ASSERT_EQUAL_UINT16(NTS_KE_NEXT_PROTOCOL, r.type[0]);
    TEST_ASSERT_EQUAL_UINT16(NTS_KE_AEAD_ALGORITHM, r.type[1]);
    TEST_ASSERT_EQUAL_UINT16(NTS_KE_END_OF_MESSAGE, r.type[2]);
    TEST_ASSERT_TRUE(r.critical[0]);
    TEST_ASSERT_TRUE(r.critical[1]);
    TEST_ASSERT_TRUE(r.critical[2]);
    TEST_ASSERT_EQUAL_size_t(2, r.body_len[0]);
    TEST_ASSERT_EQUAL_size_t(2, r.body_len[1]);
    TEST_ASSERT_EQUAL_size_t(0, r.body_len[2]);
}

// Sec 4: an End of Message record SHALL end the sequence. A Next Protocol record on its own has no end. Thus it is not
// a message. A record whose Body Length runs past the buffer is not a record at all. A lone End of Message record is
// the shortest legal message: 4 octets.
void test_ke_parse_requires_end_of_message(void)
{
    static const embed_u8 NO_END[6] = {0x80, 0x01, 0x00, 0x02, 0x00, 0x00};
    NtsV.ke_parse_args.buf = NO_END;
    NtsV.ke_parse_args.len = EMBED_SIZEOF(NO_END);
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_FALSE(NtsV.ok);

    static const embed_u8 TRUNCATED[5] = {0x80, 0x01, 0x00, 0x02, 0x00};
    NtsV.ke_parse_args.buf = TRUNCATED;
    NtsV.ke_parse_args.len = EMBED_SIZEOF(TRUNCATED);
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_FALSE(NtsV.ok);

    static const embed_u8 END_ONLY[4] = {0x80, 0x00, 0x00, 0x00};
    NtsV.ke_parse_args.buf = END_ONLY;
    NtsV.ke_parse_args.len = EMBED_SIZEOF(END_ONLY);
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_TRUE(NtsV.ok);

    NtsV.ke_parse_args.buf = END_ONLY;
    NtsV.ke_parse_args.len = 0;
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_FALSE(NtsV.ok);
}

// Sec 4.1.1: End of Message MUST occur exactly once, as the final record of every NTS-KE request and response. Sec 4
// states this again as the property that gives each NTS-KE message its own end.
//
// Thus a stream with a New Cookie record (type 5) after End of Message is not a well-formed message. A second End of
// Message tests the "exactly once" half of the same rule.
void test_ke_parse_refuses_a_record_after_end_of_message(void)
{
    static const embed_u8 TRAILING[10] = {0x80, 0x00, 0x00, 0x00, 0x80, 0x05, 0x00, 0x02, 0xDE, 0xAD};
    NtsV.ke_parse_args.buf = TRAILING;
    NtsV.ke_parse_args.len = EMBED_SIZEOF(TRAILING);
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_FALSE(NtsV.ok);

    static const embed_u8 TWO_ENDS[8] = {0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00};
    NtsV.ke_parse_args.buf = TWO_ENDS;
    NtsV.ke_parse_args.len = EMBED_SIZEOF(TWO_ENDS);
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_FALSE(NtsV.ok);

    static const embed_u8 STUB[6] = {0x80, 0x00, 0x00, 0x00, 0x80, 0x05};
    NtsV.ke_parse_args.buf = STUB;
    NtsV.ke_parse_args.len = EMBED_SIZEOF(STUB);
    NtsV.ke_parse_args.cb = EMBED_NULL;
    NtsV.ke_parse_args.arg = EMBED_NULL;
    Nts.ke_parse(nts_work);
    TEST_ASSERT_FALSE(NtsV.ok);
}

// RFC 7822 sec 7.5 as updated: the Length field is a 16-bit unsigned integer. It gives the length of the entire
// extension field in octets, with the Padding field. Each extension field pads with zeros to a word (four octets)
// boundary.
//
//   Unique Identifier, 32-octet body (RFC 8915 sec 5.3: "MUST be at least 32 octets long"):
//     4 + 32 = 36, already a multiple of 4 -> 36 written, Length = 36, no padding.
//   Cookie, 5-octet value: 4 + 5 = 9 -> next word boundary is 12. Thus three zero pad octets.
//   Cookie, empty value:   4 + 0 = 4, the bare header, Length = 4.
void test_rfc7822_length_includes_header_and_padding(void)
{
    embed_u8 out[64];

    embed_u8 uid[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (uid), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(uid)));
    NtsV.ef_unique_id_args.nonce = uid;
    NtsV.ef_unique_id_args.nonce_len = EMBED_SIZEOF(uid);
    NtsV.ef_unique_id_args.out = out;
    NtsV.ef_unique_id_args.cap = EMBED_SIZEOF(out);
    Nts.ef_unique_id(nts_work);
    TEST_ASSERT_EQUAL_size_t(36, NtsV.n);
    TEST_ASSERT_EQUAL_UINT16(36, be16(out + 2));

    static const embed_u8 FIVE[5] = {1, 2, 3, 4, 5};
    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = FIVE;
    NtsV.ef_args.value_len = EMBED_SIZEOF(FIVE);
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = EMBED_SIZEOF(out);
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(12, NtsV.n);
    TEST_ASSERT_EQUAL_UINT16(12, be16(out + 2));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FIVE, out + 4, EMBED_SIZEOF(FIVE));
    TEST_ASSERT_EQUAL_HEX8(0x00, out[9]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[10]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[11]);

    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = EMBED_NULL;
    NtsV.ef_args.value_len = 0;
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = EMBED_SIZEOF(out);
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(4, NtsV.n);
    TEST_ASSERT_EQUAL_UINT16(4, be16(out + 2));
}

// The word pad of RFC 7822 sec 7.5 holds for every value length. The emitted Length always equals the emitted octet
// count.
void test_every_extension_field_is_word_aligned(void)
{
    static const embed_u8 V[64] = {0};
    embed_u8 out[128];
    for (embed_word len = 0; len <= 64; len++)
    {
        NtsV.ef_args.field_type = NTS_EF_COOKIE;
        NtsV.ef_args.value = len ? V : EMBED_NULL;
        NtsV.ef_args.value_len = len;
        NtsV.ef_args.out = out;
        NtsV.ef_args.cap = EMBED_SIZEOF(out);
        Nts.ef(nts_work);
        embed_word n = NtsV.n;
        TEST_ASSERT_EQUAL_size_t(0, n & 3u);
        TEST_ASSERT_TRUE(n >= 4 + len);
        TEST_ASSERT_TRUE(n < 4 + len + 4);
        TEST_ASSERT_EQUAL_UINT16((embed_u16)n, be16(out + 2));
    }
}

// RFC 8915 sec 7.5, the "NTP Extension Field Types" registry entries this memo allocated:
//
// ```
//   0x0104 Unique Identifier, 0x0204 NTS Cookie, 0x0304 NTS Cookie Placeholder,
//   0x0404 NTS Authenticator and Encrypted Extension Fields.
// ```
//
// The Field Type is the first 16-bit field of the extension field (RFC 7822 Figure 14).
void test_extension_field_types_match_the_registry(void)
{
    embed_u8 out[64];
    static const embed_u8 V[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    TEST_ASSERT_EQUAL_UINT16(0x0104, NTS_EF_UNIQUE_IDENTIFIER);
    TEST_ASSERT_EQUAL_UINT16(0x0204, NTS_EF_COOKIE);
    TEST_ASSERT_EQUAL_UINT16(0x0304, NTS_EF_COOKIE_PLACEHOLDER);
    TEST_ASSERT_EQUAL_UINT16(0x0404, NTS_EF_AUTH_AND_ENCRYPTED);

    NtsV.ef_unique_id_args.nonce = V;
    NtsV.ef_unique_id_args.nonce_len = EMBED_SIZEOF(V);
    NtsV.ef_unique_id_args.out = out;
    NtsV.ef_unique_id_args.cap = EMBED_SIZEOF(out);
    Nts.ef_unique_id(nts_work);
    TEST_ASSERT_EQUAL_size_t(12, NtsV.n);
    TEST_ASSERT_EQUAL_UINT16(NTS_EF_UNIQUE_IDENTIFIER, be16(out));

    NtsV.ef_cookie_args.cookie = V;
    NtsV.ef_cookie_args.cookie_len = EMBED_SIZEOF(V);
    NtsV.ef_cookie_args.out = out;
    NtsV.ef_cookie_args.cap = EMBED_SIZEOF(out);
    Nts.ef_cookie(nts_work);
    TEST_ASSERT_EQUAL_size_t(12, NtsV.n);
    TEST_ASSERT_EQUAL_UINT16(NTS_EF_COOKIE, be16(out));
}

// RFC 8915 sec 7.3 Table 1, the TLS Exporter Labels registry entry allocated by this memo.
void test_exporter_label_is_the_registered_string(void)
{
    TEST_ASSERT_EQUAL_STRING("EXPORTER-network-time-security", NTS_EXPORTER_LABEL);
}

// RFC 8915 sec 7.6 Table 4 (Record Types 0-7), sec 7.7 Table 5 (Protocol ID 0 = NTPv4), and sec 4.1.5
// (AEAD_AES_SIV_CMAC_256 is Numeric Identifier 15). Sec 4: the Critical Bit is the most significant bit of the first
// octet, i.e. bit 15 of the first 16-bit field = 0x8000.
void test_record_type_numbers_match_the_registry(void)
{
    TEST_ASSERT_EQUAL_UINT16(0, NTS_KE_END_OF_MESSAGE);
    TEST_ASSERT_EQUAL_UINT16(1, NTS_KE_NEXT_PROTOCOL);
    TEST_ASSERT_EQUAL_UINT16(2, NTS_KE_ERROR);
    TEST_ASSERT_EQUAL_UINT16(3, NTS_KE_WARNING);
    TEST_ASSERT_EQUAL_UINT16(4, NTS_KE_AEAD_ALGORITHM);
    TEST_ASSERT_EQUAL_UINT16(5, NTS_KE_COOKIE);
    TEST_ASSERT_EQUAL_UINT16(6, NTS_KE_NTPV4_SERVER);
    TEST_ASSERT_EQUAL_UINT16(7, NTS_KE_NTPV4_PORT);
    TEST_ASSERT_EQUAL_UINT16(0x8000, NTS_KE_CRITICAL);
    TEST_ASSERT_EQUAL_UINT16(0, NTS_NEXT_PROTO_NTPV4);
    TEST_ASSERT_EQUAL_UINT16(15, NTS_AEAD_AES_SIV_CMAC_256);
}

// A record is 4 header octets plus its body. Thus 6 octets is the smallest buffer that holds a 2-octet body, and 5 is
// one short. Body Length is a 16-bit field (sec 4 Figure 2). Thus a body of 0x10000 octets has no representable length,
// and the builder cannot frame it.
void test_ke_record_fails_closed(void)
{
    static const embed_u8 BODY[2] = {0, 0};
    embed_u8 out[8];
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = BODY;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = EMBED_NULL;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = EMBED_NULL;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = BODY;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = 5;
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = BODY;
    NtsV.ke_record_args.body_len = 2;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = 6;
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(6, NtsV.n);

    NtsV.ke_record_args.critical = EMBED_TRUE;
    NtsV.ke_record_args.type = NTS_KE_NEXT_PROTOCOL;
    NtsV.ke_record_args.body = BODY;
    NtsV.ke_record_args.body_len = 0x10000;
    NtsV.ke_record_args.out = out;
    NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
    Nts.ke_record(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
}

// A partial request is not a request: the three records of sec 4 total 16 octets. Thus anything less
// writes nothing at all and not a truncated message.
void test_ke_request_needs_all_sixteen_octets(void)
{
    embed_u8 out[32];
    NtsV.ke_request_args.out = out;
    NtsV.ke_request_args.cap = 5;
    Nts.ke_request(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ke_request_args.out = out;
    NtsV.ke_request_args.cap = 11;
    Nts.ke_request(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ke_request_args.out = out;
    NtsV.ke_request_args.cap = 15;
    Nts.ke_request(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ke_request_args.out = out;
    NtsV.ke_request_args.cap = 16;
    Nts.ke_request(nts_work);
    TEST_ASSERT_EQUAL_size_t(16, NtsV.n);
}

// RFC 7822 sec 7.5 as updated: "the maximum field length cannot be longer than 65532 octets, due to
// the maximum size of the Length field."
//
// ```
//   value 65528 -> 4 + 65528 = 65532, already word-aligned, exactly the published maximum.
//   value 65529 -> 4 + 65529 = 65533 -> padded to 65536, past the maximum and past the 16-bit
//                  Length field. Thus no field can be framed.
// ```
void test_extension_field_length_bound(void)
{
    static embed_u8 big[65536];
    static embed_u8 out[65536];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));

    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = big;
    NtsV.ef_args.value_len = 65529;
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = EMBED_SIZEOF(out);
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);

    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = big;
    NtsV.ef_args.value_len = 65528;
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = EMBED_SIZEOF(out);
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(65532, NtsV.n);
    TEST_ASSERT_EQUAL_UINT16(65532, be16(out + 2));
}

// An 8-octet value pads to 12 (4 + 8 is already word-aligned). Thus 11 octets of room is one short and
// 12 is exact. A null destination or a null value with a non-zero length writes nothing.
void test_extension_field_fails_closed(void)
{
    embed_u8 out[64];
    static const embed_u8 V[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = V;
    NtsV.ef_args.value_len = EMBED_SIZEOF(V);
    NtsV.ef_args.out = EMBED_NULL;
    NtsV.ef_args.cap = EMBED_SIZEOF(out);
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = EMBED_NULL;
    NtsV.ef_args.value_len = 8;
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = EMBED_SIZEOF(out);
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = V;
    NtsV.ef_args.value_len = EMBED_SIZEOF(V);
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = 11;
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(0, NtsV.n);
    NtsV.ef_args.field_type = NTS_EF_COOKIE;
    NtsV.ef_args.value = V;
    NtsV.ef_args.value_len = EMBED_SIZEOF(V);
    NtsV.ef_args.out = out;
    NtsV.ef_args.cap = 12;
    Nts.ef(nts_work);
    TEST_ASSERT_EQUAL_size_t(12, NtsV.n);
}
