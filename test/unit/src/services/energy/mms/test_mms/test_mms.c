// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IEC 61850 MMS PDU codec (services/energy/mms/mms.h).
//
// ISO 9506 is not a free document. Thus the MMS tags and the structure of the Read PDU come from the documentation of
// the module. The encoding is BER, and ITU-T X.690 gives each length and each INTEGER of these cases. Sec 8.1.3.4 has
// the short form of a length, and sec 8.1.3.5 the long form for 128 octets and more. Sec 8.3.2 has the shortest
// two's-complement contents of an INTEGER.
//
// The case test_read_request_ber_nesting compares a whole PDU. It has seven elements, each inside the one before it.
// The length of an element counts the tag, the length and the contents of the element inside it. Thus one wrong length
// makes the server read a wrong count of octets for each element around it.

#include "memoria_operor/memoria_operor.h"
#include "services/energy/mms/mms.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// A Read request for the one-character item "A", invokeID 1. Working outward:
//
// ```
//   1A 01 41                         objectName VisibleString "A"          -> 3
//   A0 03 <3>                        objectName [0]                        -> 5
//   30 05 <5>                        SEQUENCE, one VariableSpecification   -> 7
//   A0 07 <7>                        listOfVariable [0]                    -> 9
//   A1 09 <9>                        variableAccessSpecification [1]       -> 11
//   A4 0B <11>                       confirmedServiceRequest read [4]      -> 13
//   02 01 01                         invokeID INTEGER 1                    -> 3
//   A0 10 <3 + 13>                   confirmed-RequestPDU [0]              -> 18
// ```
void test_read_request_ber_nesting(void)
{
    static const embed_u8 WANT[18] = {
        0xA0, 0x10,       //
        0x02, 0x01, 0x01, //
        0xA4, 0x0B,       //
        0xA1, 0x09,       //
        0xA0, 0x07,       //
        0x30, 0x05,       //
        0xA0, 0x03,       //
        0x1A, 0x01, 0x41, //
    };
    embed_u8 out[64];
    embed_word n = protocore_mms_read_request(1u, "A", out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}

// A Read response with one Data value that is already BER, invokeID 1:
//
// ```
//   A1 03 85 01 01                   listOfAccessResult wrapping the value -> 5
//   A4 05 <5>                        confirmedServiceResponse read [4]     -> 7
//   02 01 01                         invokeID                              -> 3
//   A1 0A <3 + 7>                    confirmed-ResponsePDU [1]             -> 12
// ```
void test_read_response_ber_nesting(void)
{
    static const embed_u8 DATA[3] = {0x85, 0x01, 0x01};
    static const embed_u8 WANT[12] = {
        0xA1, 0x0A, 0x02, 0x01, 0x01, 0xA4, 0x05, 0xA1, 0x03, 0x85, 0x01, 0x01,
    };
    embed_u8 out[64];
    embed_word n = protocore_mms_read_response(1u, DATA, EMBED_SIZEOF(DATA), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // An empty AccessResult still produces a well-formed response, two octets shorter.
    n = protocore_mms_read_response(1u, EMBED_NULL, 0u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(9u, n);
    TEST_ASSERT_EQUAL_HEX8(0xA1u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x07u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0xA1u, out[7]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[8]);
}

// X.690 sec 8.3.2: an INTEGER takes the fewest octets that keep its sign. Thus a value whose top octet
// has bit 8 set gets a leading 0x00 to stay positive.
void test_invoke_id_integer_is_minimal_and_positive(void)
{
    struct
    {
        embed_u32 id;
        embed_word len;
        embed_u8 bytes[5];
    } static const CASES[] = {
        {0u, 1, {0x00, 0, 0, 0, 0}},
        {1u, 1, {0x01, 0, 0, 0, 0}},
        {127u, 1, {0x7F, 0, 0, 0, 0}},
        {128u, 2, {0x00, 0x80, 0, 0, 0}}, // 0x80 alone would read as negative
        {0x1234u, 2, {0x12, 0x34, 0, 0, 0}},
        {0xFFFFu, 3, {0x00, 0xFF, 0xFF, 0, 0}},
        {0xFFFFFFFFu, 5, {0x00, 0xFF, 0xFF, 0xFF, 0xFF}}, // the widest Unsigned32
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 out[64];
        embed_word n = protocore_mms_read_request(CASES[i].id, "A", out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_UINT(17u + CASES[i].len, n); // the "A" request less its 1-octet invokeID
        TEST_ASSERT_EQUAL_HEX8(0x02u, out[2]);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)CASES[i].len, out[3]);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(CASES[i].bytes, out + 4, CASES[i].len);

        // The parse reads the same number back out of the wire form.
        MmsPdu p;
        TEST_ASSERT_TRUE(protocore_mms_parse(out, n, &p));
        TEST_ASSERT_EQUAL_UINT32(CASES[i].id, p.invoke_id);
    }
}

// X.690 sec 8.1.3.5: a content length of 128 or more takes the long form, 0x81 and then the length
// octet. An item name of 128 characters gives each element around it such a length.
//
//   1A 81 80 <128>   -> 131      A0 81 83 <131> -> 134     30 81 86 <134> -> 137
//   A0 81 89 <137>   -> 140      A1 81 8C <140> -> 143     A4 81 8F <143> -> 146
//   body = 3 + 146   -> 149      A0 81 95 <149> -> 152
void test_long_form_length_boundary(void)
{
    char name[129];
    embed_u8 out[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (name), .val = (embed_u8)('x'), .bytes = (128));
    name[128] = '\0';

    embed_word n = protocore_mms_read_request(1u, name, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(152u, n);
    TEST_ASSERT_EQUAL_HEX8(0xA0u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x81u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(149u, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, out[3]); // the invokeID still follows the outer length
    TEST_ASSERT_EQUAL_HEX8(0xA4u, out[6]);
    TEST_ASSERT_EQUAL_HEX8(0x81u, out[7]);
    TEST_ASSERT_EQUAL_HEX8(143u, out[8]);

    MmsPdu p;
    TEST_ASSERT_TRUE(protocore_mms_parse(out, n, &p));
    TEST_ASSERT_EQUAL_HEX8(MMS_SERVICE_READ, p.service_tag);
    TEST_ASSERT_EQUAL_UINT(143u, p.service_len);

    // The module refuses a name with one character more than its limit, and it does not cut the name.
    char over[130];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (over), .val = (embed_u8)('x'), .bytes = (129));
    over[129] = '\0';
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_request(1u, over, out, EMBED_SIZEOF(out)));
}

// The parse hands back the PDU tag, the invokeID, and a borrowed slice of the confirmedService body.
void test_parse_reports_the_pdu_header_and_borrows_the_service_body(void)
{
    embed_u8 out[64];
    MmsPdu p;

    embed_word n = protocore_mms_read_request(7u, "LD0/GGIO1$ST$Ind1$stVal", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_TRUE(protocore_mms_parse(out, n, &p));
    TEST_ASSERT_EQUAL_HEX8(MMS_PDU_CONFIRMED_REQUEST, p.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(7u, p.invoke_id);
    TEST_ASSERT_EQUAL_HEX8(MMS_SERVICE_READ, p.service_tag);
    TEST_ASSERT_NOT_NULL(p.service_body);
    TEST_ASSERT_TRUE(p.service_body > out && p.service_body < out + n); // borrowed, not copied
    TEST_ASSERT_EQUAL_UINT(n - (embed_word)(p.service_body - out), p.service_len);

    static const embed_u8 DATA[3] = {0x85, 0x01, 0x01};
    n = protocore_mms_read_response(7u, DATA, EMBED_SIZEOF(DATA), out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(protocore_mms_parse(out, n, &p));
    TEST_ASSERT_EQUAL_HEX8(MMS_PDU_CONFIRMED_RESPONSE, p.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(7u, p.invoke_id);
    TEST_ASSERT_EQUAL_HEX8(MMS_SERVICE_READ, p.service_tag);
    TEST_ASSERT_EQUAL_UINT(5u, p.service_len);
}

// A PDU with only an invokeID has no confirmedService. The parse gives tag 0 and an empty body, and it does not take
// the octets after the PDU.
void test_parse_of_a_pdu_with_no_service_element(void)
{
    static const embed_u8 BARE[5] = {0xA0, 0x03, 0x02, 0x01, 0x2A};
    MmsPdu p;
    TEST_ASSERT_TRUE(protocore_mms_parse(BARE, EMBED_SIZEOF(BARE), &p));
    TEST_ASSERT_EQUAL_HEX8(MMS_PDU_CONFIRMED_REQUEST, p.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(42u, p.invoke_id);
    TEST_ASSERT_EQUAL_HEX8(0u, p.service_tag);
    TEST_ASSERT_NULL(p.service_body);
    TEST_ASSERT_EQUAL_UINT(0u, p.service_len);

    // The confirmed-error PDU is the third top-level tag the parse accepts.
    static const embed_u8 ERR[5] = {0xA2, 0x03, 0x02, 0x01, 0x09};
    TEST_ASSERT_TRUE(protocore_mms_parse(ERR, EMBED_SIZEOF(ERR), &p));
    TEST_ASSERT_EQUAL_HEX8(MMS_PDU_CONFIRMED_ERROR, p.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(9u, p.invoke_id);
}

// The parse refuses a PDU that is no confirmed one, and a PDU with a length past the buffer. It also refuses a PDU
// whose first element is no invokeID. It reads no octet past the buffer.
void test_parse_rejects_malformed_pdus(void)
{
    MmsPdu p;
    static const embed_u8 NOT_CONFIRMED[5] = {0xA3, 0x03, 0x02, 0x01, 0x01};
    static const embed_u8 OUTER_TOO_LONG[5] = {0xA0, 0x7F, 0x02, 0x01, 0x01};
    static const embed_u8 NO_INVOKE_ID[5] = {0xA0, 0x03, 0x30, 0x01, 0x01};
    static const embed_u8 ID_TOO_WIDE[9] = {0xA0, 0x07, 0x02, 0x06, 0, 0, 0, 0, 0};
    static const embed_u8 ID_NOT_UNSIGNED32[9] = {0xA0, 0x07, 0x02, 0x05, 0x01, 0, 0, 0, 0};
    static const embed_u8 ID_EMPTY[4] = {0xA0, 0x02, 0x02, 0x00};
    static const embed_u8 ID_TRUNCATED[4] = {0xA0, 0x03, 0x02, 0x04};
    static const embed_u8 SERVICE_TOO_LONG[7] = {0xA0, 0x05, 0x02, 0x01, 0x01, 0xA4, 0x7F};

    TEST_ASSERT_FALSE(protocore_mms_parse(NOT_CONFIRMED, EMBED_SIZEOF(NOT_CONFIRMED), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(OUTER_TOO_LONG, EMBED_SIZEOF(OUTER_TOO_LONG), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(NO_INVOKE_ID, EMBED_SIZEOF(NO_INVOKE_ID), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(ID_TOO_WIDE, EMBED_SIZEOF(ID_TOO_WIDE), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(ID_NOT_UNSIGNED32, EMBED_SIZEOF(ID_NOT_UNSIGNED32), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(ID_EMPTY, EMBED_SIZEOF(ID_EMPTY), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(ID_TRUNCATED, EMBED_SIZEOF(ID_TRUNCATED), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(SERVICE_TOO_LONG, EMBED_SIZEOF(SERVICE_TOO_LONG), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(NOT_CONFIRMED, 1u, &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(EMBED_NULL, 5u, &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(NOT_CONFIRMED, EMBED_SIZEOF(NOT_CONFIRMED), EMBED_NULL));
}

// A buffer that cannot hold the PDU writes nothing and reports 0, at both ends.
void test_build_refuses_bad_arguments_and_undersized_buffers(void)
{
    embed_u8 out[64];
    static const embed_u8 DATA[3] = {0x85, 0x01, 0x01};

    TEST_ASSERT_EQUAL_UINT(18u, protocore_mms_read_request(1u, "A", out, 18u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_request(1u, "A", out, 17u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_request(1u, "A", EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_request(1u, EMBED_NULL, out, EMBED_SIZEOF(out)));

    TEST_ASSERT_EQUAL_UINT(12u, protocore_mms_read_response(1u, DATA, EMBED_SIZEOF(DATA), out, 12u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_response(1u, DATA, EMBED_SIZEOF(DATA), out, 11u));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_mms_read_response(1u, DATA, EMBED_SIZEOF(DATA), EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_response(1u, EMBED_NULL, 4u, out, EMBED_SIZEOF(out)));
}

// X.690 sec 8.1.3.5: contents of 256 octets and more take a length field of three octets. A response carries Data of
// each size up to the two octets of that field, and the parse gives the same Data back.
void test_a_response_with_each_length_form(void)
{
    static embed_u8 data[0x10000];
    static embed_u8 out[0x10010];
    static const embed_word SIZES[] = {0u, 1u, 0x7Fu, 0x80u, 0xFFu, 0x100u, 1000u, 65520u};
    MmsPdu p;
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)i;
    }
    for (embed_word k = 0; k < EMBED_SIZEOF(SIZES) / EMBED_SIZEOF(SIZES[0]); k++)
    {
        const embed_word size = SIZES[k];
        const embed_word n = protocore_mms_read_response(0xFFFFFFFFu, data, size, out, EMBED_SIZEOF(out));
        TEST_ASSERT_TRUE(n > size);
        TEST_ASSERT_TRUE(protocore_mms_parse(out, n, &p));
        TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, p.invoke_id);
        TEST_ASSERT_EQUAL_HEX8(MMS_SERVICE_READ, p.service_tag);
        TEST_ASSERT_TRUE(p.service_body + p.service_len == out + n);
        TEST_ASSERT_EQUAL_HEX8(0xA1u, p.service_body[0]);
        if (size != 0u)
        {
            TEST_ASSERT_EQUAL_MEMORY(data, out + n - size, size);
        }
        // One octet less in the buffer gives no PDU.
        TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_response(0xFFFFFFFFu, data, size, out, n - 1u));
    }
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_response(1u, data, 65521u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_mms_read_response(1u, data, PROTOCORE_WORD_MAX, out, EMBED_SIZEOF(out)));
}

// The octets behind a PDU belong to another message. An element that needs them is wrong.
void test_an_element_past_the_end_of_its_pdu_is_refused(void)
{
    MmsPdu p;
    static const embed_u8 SERVICE[9] = {0xA0, 0x05, 0x02, 0x01, 0x01, 0xA4, 0x02, 0x55, 0x55};
    static const embed_u8 SERVICE_HEAD[7] = {0xA0, 0x04, 0x02, 0x01, 0x01, 0xA4, 0x00};
    static const embed_u8 INVOKE_ID[5] = {0xA0, 0x02, 0x02, 0x01, 0x01};
    static const embed_u8 INVOKE_HEAD[5] = {0xA0, 0x01, 0x02, 0x01, 0x01};
    TEST_ASSERT_FALSE(protocore_mms_parse(SERVICE, EMBED_SIZEOF(SERVICE), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(SERVICE_HEAD, EMBED_SIZEOF(SERVICE_HEAD), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(INVOKE_ID, EMBED_SIZEOF(INVOKE_ID), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(INVOKE_HEAD, EMBED_SIZEOF(INVOKE_HEAD), &p));
}

// A definite length has one or two octets here. The indefinite form, a form of three octets and a cut form are wrong.
void test_a_length_form_that_the_codec_does_not_take(void)
{
    MmsPdu p;
    static const embed_u8 INDEFINITE[5] = {0xA0, 0x80, 0x02, 0x01, 0x01};
    static const embed_u8 THREE[8] = {0xA0, 0x83, 0x00, 0x00, 0x03, 0x02, 0x01, 0x01};
    static const embed_u8 TWO[7] = {0xA0, 0x82, 0x00, 0x03, 0x02, 0x01, 0x01};
    TEST_ASSERT_FALSE(protocore_mms_parse(INDEFINITE, EMBED_SIZEOF(INDEFINITE), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(THREE, EMBED_SIZEOF(THREE), &p));
    TEST_ASSERT_FALSE(protocore_mms_parse(TWO, 3u, &p));
    TEST_ASSERT_TRUE(protocore_mms_parse(TWO, EMBED_SIZEOF(TWO), &p));
    TEST_ASSERT_EQUAL_UINT32(1u, p.invoke_id);
}
