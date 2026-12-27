// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Protocol Buffers wire codec (services/iot/protobuf/protobuf.h).
//
// The standard is Google's Protocol Buffers "Encoding" page (https://protobuf.dev/programming-guides/encoding/), and
// not an IETF RFC. It prints the worked examples of this file verbatim. Test1 with `a = 150` is `08 96 01`, and Test2
// with `b = "testing"` is `12 07 74 65 73 74 69 6e 67`. Test3, with that Test1 inside it, is `1a 03 08 96 01`. Its
// ZigZag table maps 0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, 0x7fffffff -> 0xfffffffe and -0x80000000 -> 0xffffffff.
//
// The main case is test_encoding_document_worked_examples. Those three byte strings exercise the tag formula
// `(field_number << 3) | wire_type`, the Base 128 varint, and the LEN length prefix. They also exercise one message
// inside another. That is every mechanism of the format.

#include "memoria_operor/memoria_operor.h"
#include "services/iot/protobuf/protobuf.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_buf[128];
static embed_u8 g_inner[64];

static void writer_open(embed_u8 slot, embed_u8 *buf, embed_word cap)
{
    ProtobufV.slot = slot;
    ProtobufV.writer.buf = buf;
    ProtobufV.writer.cap = cap;
    Protobuf.writer_open(protocore_protobuf_span());
}

static embed_word writer_finish(embed_u8 slot)
{
    ProtobufV.slot = slot;
    Protobuf.writer_finish(protocore_protobuf_span());
    return ProtobufV.n;
}

static void reader_open(embed_u8 slot, const embed_u8 *buf, embed_word len, embed_word pos)
{
    ProtobufV.slot = slot;
    ProtobufV.source.buf = buf;
    ProtobufV.source.len = len;
    ProtobufV.source.pos = pos;
    Protobuf.reader_open(protocore_protobuf_span());
}

static embed_bool read_record(embed_u8 slot)
{
    ProtobufV.slot = slot;
    Protobuf.read_record(protocore_protobuf_span());
    return ProtobufV.ok;
}

// The three worked examples the "Encoding" document prints, each built and then read back.
void test_encoding_document_worked_examples(void)
{
    // "Message Structure": `message Test1 { optional int32 a = 1; }` with a = 150 is `08 96 01`.
    static const embed_u8 TEST1[3] = {0x08, 0x96, 0x01};
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.u64 = 150;
    Protobuf.write_uint64(protocore_protobuf_span());
    TEST_ASSERT_TRUE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TEST1), writer_finish(0));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(TEST1, g_buf, EMBED_SIZEOF(TEST1));

    reader_open(0, TEST1, EMBED_SIZEOF(TEST1), 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(1u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PROTOBUF_WT_VARINT, ProtobufV.record.wire_type);
    TEST_ASSERT_EQUAL_UINT64(150u, ProtobufV.record.value);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TEST1), ProtobufV.n);
    TEST_ASSERT_FALSE(read_record(0)); // the cursor is at the end

    // "Length-Delimited Records": `message Test2 { optional string b = 2; }` with b = "testing" is
    // `12 07 74 65 73 74 69 6e 67`.
    static const embed_u8 TEST2[9] = {0x12, 0x07, 0x74, 0x65, 0x73, 0x74, 0x69, 0x6e, 0x67};
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.tag.field_number = 2;
    ProtobufV.value.text = "testing";
    Protobuf.write_string(protocore_protobuf_span());
    TEST_ASSERT_TRUE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TEST2), writer_finish(0));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(TEST2, g_buf, EMBED_SIZEOF(TEST2));

    reader_open(0, TEST2, EMBED_SIZEOF(TEST2), 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(2u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PROTOBUF_WT_LEN, ProtobufV.record.wire_type);
    TEST_ASSERT_EQUAL_UINT(7u, ProtobufV.record.len);
    TEST_ASSERT_EQUAL_MEMORY("testing", ProtobufV.record.data, 7);
    // The decode points at the payload where it lies, and does not copy it out.
    TEST_ASSERT_EQUAL_PTR(TEST2 + 2, ProtobufV.record.data);

    // "Embedded Messages": `message Test3 { optional Test1 c = 3; }` with c.a = 150 is `1a 03 08 96 01`. The case
    // encodes the inner message into its own row, and adds it as a LEN payload.
    static const embed_u8 TEST3[5] = {0x1a, 0x03, 0x08, 0x96, 0x01};
    writer_open(1, g_inner, EMBED_SIZEOF(g_inner));
    ProtobufV.slot = 1;
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.u64 = 150;
    Protobuf.write_uint64(protocore_protobuf_span());
    const embed_word inner_len = writer_finish(1);
    TEST_ASSERT_EQUAL_UINT(3u, inner_len);

    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.slot = 0;
    ProtobufV.tag.field_number = 3;
    ProtobufV.value.data = g_inner;
    ProtobufV.value.len = inner_len;
    Protobuf.write_bytes(protocore_protobuf_span());
    TEST_ASSERT_TRUE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TEST3), writer_finish(0));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(TEST3, g_buf, EMBED_SIZEOF(TEST3));

    // Reading it back nests two decoder rows: the outer LEN payload is the inner message.
    reader_open(0, TEST3, EMBED_SIZEOF(TEST3), 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(3u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT(3u, ProtobufV.record.len);
    const embed_u8 *nested = ProtobufV.record.data;
    reader_open(1, nested, 3, 0);
    TEST_ASSERT_TRUE(read_record(1));
    TEST_ASSERT_EQUAL_UINT32(1u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT64(150u, ProtobufV.record.value);
}

// "Base 128 Varints": seven payload bits per octet, little-endian, the MSB the continuation bit. The
// document prints 1 as `01` and 150 as `96 01`; the rest here are that definition applied.
void test_base_128_varint(void)
{
    struct
    {
        embed_u64 v;
        embed_word len;
        embed_u8 octets[10];
    } static const CASES[] = {
        {0u, 1, {0x00}},
        {1u, 1, {0x01}},
        {127u, 1, {0x7F}},               // the widest one-octet value
        {128u, 2, {0x80, 0x01}},         // 128 = 0*1 + 1*128
        {150u, 2, {0x96, 0x01}},         // the document's own example
        {300u, 2, {0xAC, 0x02}},         // 300 = 44 + 2*128
        {16383u, 2, {0xFF, 0x7F}},       // the widest two-octet value
        {16384u, 3, {0x80, 0x80, 0x01}}, // the first three-octet value
        {0xFFFFFFFFFFFFFFFFull, 10, {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}}, // ten octets
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
        ProtobufV.value.u64 = CASES[i].v;
        Protobuf.write_varint(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_UINT(CASES[i].len, writer_finish(0));
        TEST_ASSERT_EQUAL_UINT8_ARRAY(CASES[i].octets, g_buf, CASES[i].len);

        reader_open(0, g_buf, CASES[i].len, 0);
        ProtobufV.slot = 0;
        Protobuf.read_varint(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_UINT64(CASES[i].v, ProtobufV.u64);
        TEST_ASSERT_EQUAL_UINT(CASES[i].len, ProtobufV.n);
    }
    TEST_ASSERT_EQUAL_INT(10, PROTOCORE_PROTOBUF_VARINT_MAX);
}

// The tag is a varint from the field number and the wire type, by the formula `(field_number << 3) | wire_type`. The
// wire type table gives VARINT 0, I64 1, LEN 2, SGROUP 3, EGROUP 4, I32 5.
void test_tag_formula_and_wire_type_ids(void)
{
    TEST_ASSERT_EQUAL_INT(0, PROTOCORE_PROTOBUF_WT_VARINT);
    TEST_ASSERT_EQUAL_INT(1, PROTOCORE_PROTOBUF_WT_I64);
    TEST_ASSERT_EQUAL_INT(2, PROTOCORE_PROTOBUF_WT_LEN);
    TEST_ASSERT_EQUAL_INT(3, PROTOCORE_PROTOBUF_WT_SGROUP);
    TEST_ASSERT_EQUAL_INT(4, PROTOCORE_PROTOBUF_WT_EGROUP);
    TEST_ASSERT_EQUAL_INT(5, PROTOCORE_PROTOBUF_WT_I32);

    struct
    {
        embed_u32 field;
        embed_u8 wt;
        embed_word len;
        embed_u8 octets[3];
    } static const CASES[] = {
        {1, PROTOCORE_PROTOBUF_WT_VARINT, 1, {0x08}},       // (1 << 3) | 0
        {2, PROTOCORE_PROTOBUF_WT_LEN, 1, {0x12}},          // (2 << 3) | 2
        {3, PROTOCORE_PROTOBUF_WT_LEN, 1, {0x1a}},          // (3 << 3) | 2
        {1, PROTOCORE_PROTOBUF_WT_I64, 1, {0x09}},          // (1 << 3) | 1
        {1, PROTOCORE_PROTOBUF_WT_I32, 1, {0x0d}},          // (1 << 3) | 5
        {15, PROTOCORE_PROTOBUF_WT_VARINT, 1, {0x78}},      // the widest one-octet tag
        {16, PROTOCORE_PROTOBUF_WT_VARINT, 2, {0x80, 0x01}} // (16 << 3) = 128. Thus two octets
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
        ProtobufV.tag.field_number = CASES[i].field;
        ProtobufV.tag.wire_type = CASES[i].wt;
        Protobuf.write_tag(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_UINT(CASES[i].len, writer_finish(0));
        TEST_ASSERT_EQUAL_UINT8_ARRAY(CASES[i].octets, g_buf, CASES[i].len);
    }
}

// The document's ZigZag table: 0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, 0x7fffffff -> 0xfffffffe and -0x80000000 ->
// 0xffffffff. The sint64 type follows the same rule at 64 bits.
void test_zigzag_table(void)
{
    struct
    {
        embed_i64 signed_value;
        embed_u64 encoded;
    } static const TABLE[] = {
        {0, 0u},
        {-1, 1u},
        {1, 2u},
        {-2, 3u},
        {2147483647LL, 4294967294u},  // 0x7fffffff -> 0xfffffffe
        {-2147483648LL, 4294967295u}, // -0x80000000 -> 0xffffffff
        {9223372036854775807ll, 0xFFFFFFFFFFFFFFFFull - 1u},
        {(-9223372036854775807ll - 1), 0xFFFFFFFFFFFFFFFFull},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(TABLE) / EMBED_SIZEOF(TABLE[0]); i++)
    {
        // The encoder writes the ZigZag varint behind a tag; the bare varint is what the table names.
        writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
        ProtobufV.value.u64 = TABLE[i].encoded;
        Protobuf.write_varint(protocore_protobuf_span());
        const embed_word bare = writer_finish(0);

        writer_open(0, g_inner, EMBED_SIZEOF(g_inner));
        ProtobufV.tag.field_number = 1;
        ProtobufV.value.i64 = TABLE[i].signed_value;
        Protobuf.write_sint64(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_UINT(1u + bare, writer_finish(0));
        TEST_ASSERT_EQUAL_HEX8(0x08, g_inner[0]);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(g_buf, g_inner + 1, bare);

        // And the decode maps it back.
        ProtobufV.value.u64 = TABLE[i].encoded;
        Protobuf.zigzag64(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_INT64(TABLE[i].signed_value, ProtobufV.i64);
    }

    // zigzag32 over the 32-bit rows of the same table.
    struct
    {
        embed_i32 signed_value;
        embed_u32 encoded;
    } static const TABLE32[] = {
        {0, 0u}, {-1, 1u}, {1, 2u}, {-2, 3u}, {2147483647, 4294967294u}, {-2147483647 - 1, 4294967295u},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(TABLE32) / EMBED_SIZEOF(TABLE32[0]); i++)
    {
        ProtobufV.value.u32 = TABLE32[i].encoded;
        Protobuf.zigzag32(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_INT32(TABLE32[i].signed_value, ProtobufV.i32);
    }
}

// "int32, int64 ... use variable-length encoding" and a negative int64 is its two's complement, which
// always sets the top bit. So it takes the full ten octets. This is the difference from sint64.
void test_int64_is_two_s_complement_and_sint64_is_zigzag(void)
{
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.i64 = -1;
    Protobuf.write_int64(protocore_protobuf_span());
    // -1 as a uint64 is 0xFFFFFFFFFFFFFFFF, ten varint octets behind a one-octet tag.
    TEST_ASSERT_EQUAL_UINT(11u, writer_finish(0));
    TEST_ASSERT_EQUAL_HEX8(0x08, g_buf[0]);
    static const embed_u8 MINUS_ONE[10] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(MINUS_ONE, g_buf + 1, 10);

    // The same -1 as sint64 is the ZigZag 1. Thus two octets whole.
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.i64 = -1;
    Protobuf.write_sint64(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(2u, writer_finish(0));
    TEST_ASSERT_EQUAL_HEX8(0x08, g_buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01, g_buf[1]);
}

// "bool" is a VARINT of 0 or 1; I32 and I64 payloads are little-endian fixed-width.
void test_fixed_width_and_bool_payloads(void)
{
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.flag = EMBED_TRUE;
    Protobuf.write_bool(protocore_protobuf_span());
    ProtobufV.value.flag = EMBED_FALSE;
    Protobuf.write_bool(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(4u, writer_finish(0));
    static const embed_u8 BOOLS[4] = {0x08, 0x01, 0x08, 0x00};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(BOOLS, g_buf, 4);

    // fixed32 of 0x01020304 is `0d 04 03 02 01`: tag (1<<3)|5, then four little-endian octets.
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.u32 = 0x01020304u;
    Protobuf.write_fixed32(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(5u, writer_finish(0));
    static const embed_u8 F32[5] = {0x0d, 0x04, 0x03, 0x02, 0x01};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(F32, g_buf, 5);
    reader_open(0, g_buf, 5, 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PROTOBUF_WT_I32, ProtobufV.record.wire_type);
    TEST_ASSERT_EQUAL_UINT64(0x01020304u, ProtobufV.record.value);

    // fixed64 of 0x0102030405060708 is `09` then eight little-endian octets.
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.u64 = 0x0102030405060708ull;
    Protobuf.write_fixed64(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(9u, writer_finish(0));
    static const embed_u8 F64[9] = {0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(F64, g_buf, 9);
    reader_open(0, g_buf, 9, 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PROTOBUF_WT_I64, ProtobufV.record.wire_type);
    TEST_ASSERT_EQUAL_UINT64(0x0102030405060708ull, ProtobufV.record.value);
}

// float is an I32 record of the IEEE 754 binary32 bits and double an I64 record of the binary64 bits.
// 1.0f is sign 0, exponent 127 = 0x7F, mantissa 0. Thus 0x3F800000; 1.0 is 0x3FF0000000000000.
void test_float_and_double_bit_patterns(void)
{
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.f32 = 1.0f;
    Protobuf.write_float(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(5u, writer_finish(0));
    static const embed_u8 ONE_F[5] = {0x0d, 0x00, 0x00, 0x80, 0x3F};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ONE_F, g_buf, 5);

    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.f64 = 1.0;
    Protobuf.write_double(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(9u, writer_finish(0));
    static const embed_u8 ONE_D[9] = {0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ONE_D, g_buf, 9);

    // The two bit readers name the same values back, compared as bit patterns so the check is exact.
    ProtobufV.value.u32 = 0x3F800000u;
    Protobuf.float_bits(protocore_protobuf_span());
    TEST_ASSERT_TRUE(ProtobufV.ok);
    embed_u32 f32_bits = 0;
    const float got_f = ProtobufV.f32;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (&f32_bits), .src = (&got_f), .bytes = (EMBED_SIZEOF(f32_bits)));
    TEST_ASSERT_EQUAL_HEX32(0x3F800000u, f32_bits);

    ProtobufV.value.u64 = 0x3FF0000000000000ull;
    Protobuf.double_bits(protocore_protobuf_span());
    TEST_ASSERT_TRUE(ProtobufV.ok);
    embed_u64 f64_bits = 0;
    const double got_d = ProtobufV.f64;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (&f64_bits), .src = (&got_d), .bytes = (EMBED_SIZEOF(f64_bits)));
    TEST_ASSERT_EQUAL_HEX64(0x3FF0000000000000ull, f64_bits);
}

// The encoding of packed repeated fields is a single LEN record that contains each element, one after the other. The
// three int32 values 3, 270 and 86942 pack into `22 06 03 8E 02 9E A7 05`. In it, 0x22 is (4 << 3) | 2, and 6 is the
// length of the varints together.
void test_packed_repeated_field(void)
{
    // Each element's varint, from the Base 128 definition:
    //
    // ```
    //   3     = 0x03
    //   270   = 14 + 2*128           -> 0x8E 0x02
    //   86942 = 30 + 39*128 + 5*16384 -> 0x9E 0xA7 0x05
    // ```
    writer_open(1, g_inner, EMBED_SIZEOF(g_inner));
    ProtobufV.slot = 1;
    ProtobufV.value.u64 = 3;
    Protobuf.write_varint(protocore_protobuf_span());
    ProtobufV.value.u64 = 270;
    Protobuf.write_varint(protocore_protobuf_span());
    ProtobufV.value.u64 = 86942;
    Protobuf.write_varint(protocore_protobuf_span());
    const embed_word packed = writer_finish(1);
    TEST_ASSERT_EQUAL_UINT(6u, packed);
    static const embed_u8 ELEMENTS[6] = {0x03, 0x8E, 0x02, 0x9E, 0xA7, 0x05};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ELEMENTS, g_inner, 6);

    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.slot = 0;
    ProtobufV.tag.field_number = 4;
    ProtobufV.value.data = g_inner;
    ProtobufV.value.len = packed;
    Protobuf.write_bytes(protocore_protobuf_span());
    TEST_ASSERT_EQUAL_UINT(8u, writer_finish(0));
    static const embed_u8 PACKED[8] = {0x22, 0x06, 0x03, 0x8E, 0x02, 0x9E, 0xA7, 0x05};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PACKED, g_buf, 8);

    // The unpack walks the LEN payload as bare varints on a second decoder row.
    reader_open(0, PACKED, EMBED_SIZEOF(PACKED), 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(4u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT(6u, ProtobufV.record.len);
    reader_open(1, ProtobufV.record.data, 6, 0);
    static const embed_u64 WANT[3] = {3u, 270u, 86942u};
    for (embed_word i = 0; i < 3; i++)
    {
        ProtobufV.slot = 1;
        Protobuf.read_varint(protocore_protobuf_span());
        TEST_ASSERT_TRUE(ProtobufV.ok);
        TEST_ASSERT_EQUAL_UINT64(WANT[i], ProtobufV.u64);
    }
}

// Groups are a deprecated feature that a writer must not use, and the wire type table names no 6 or 7. Thus the decoder
// refuses a record with any of the four, and does not guess to skip it.
void test_group_and_unassigned_wire_types_are_refused(void)
{
    static const embed_u8 WT[] = {PROTOCORE_PROTOBUF_WT_SGROUP, PROTOCORE_PROTOBUF_WT_EGROUP, 6, 7};
    for (embed_word i = 0; i < EMBED_SIZEOF(WT) / EMBED_SIZEOF(WT[0]); i++)
    {
        const embed_u8 rec[3] = {(embed_u8)((1u << 3) | WT[i]), 0x00, 0x00};
        reader_open(0, rec, EMBED_SIZEOF(rec), 0);
        TEST_ASSERT_FALSE(read_record(0));
    }
}

// The decoder refuses a payload that the buffer does not carry to the end. Thus a decode never points past the source.
void test_truncated_records_are_refused(void)
{
    // A LEN record that claims five octets, with three behind it.
    static const embed_u8 SHORT_LEN[5] = {0x12, 0x05, 'a', 'b', 'c'};
    reader_open(0, SHORT_LEN, EMBED_SIZEOF(SHORT_LEN), 0);
    TEST_ASSERT_FALSE(read_record(0));

    // An I64 record with four octets behind it.
    static const embed_u8 SHORT_I64[5] = {0x09, 0x01, 0x02, 0x03, 0x04};
    reader_open(0, SHORT_I64, EMBED_SIZEOF(SHORT_I64), 0);
    TEST_ASSERT_FALSE(read_record(0));

    // An I32 record with three.
    static const embed_u8 SHORT_I32[4] = {0x0d, 0x01, 0x02, 0x03};
    reader_open(0, SHORT_I32, EMBED_SIZEOF(SHORT_I32), 0);
    TEST_ASSERT_FALSE(read_record(0));

    // A varint whose continuation bit is 1 on the last buffered octet.
    static const embed_u8 OPEN_VARINT[3] = {0x08, 0x96, 0x80};
    reader_open(0, OPEN_VARINT, EMBED_SIZEOF(OPEN_VARINT), 0);
    TEST_ASSERT_FALSE(read_record(0));

    // A varint that runs past the ten-octet maximum.
    static const embed_u8 ELEVEN[11] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01};
    reader_open(0, ELEVEN, EMBED_SIZEOF(ELEVEN), 0);
    ProtobufV.slot = 0;
    Protobuf.read_varint(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);

    // A source with no octets behind it.
    reader_open(0, EMBED_NULL, 8, 0);
    TEST_ASSERT_FALSE(ProtobufV.ok);
    TEST_ASSERT_FALSE(read_record(0));
}

// The row's error flag is sticky. The first append that will not fit poisons it. The finish reports 0, and not a
// message that a peer would parse as a shorter but valid one.
void test_writer_fails_closed(void)
{
    embed_u8 small[4];
    writer_open(0, small, EMBED_SIZEOF(small));
    TEST_ASSERT_TRUE(ProtobufV.ok);
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.u64 = 150;
    Protobuf.write_uint64(protocore_protobuf_span()); // 3 octets, fits
    TEST_ASSERT_TRUE(ProtobufV.ok);
    Protobuf.write_uint64(protocore_protobuf_span()); // another 3, does not
    TEST_ASSERT_FALSE(ProtobufV.ok);
    ProtobufV.value.u64 = 0;
    Protobuf.write_varint(protocore_protobuf_span()); // one octet would fit, but the row has the poison flag
    TEST_ASSERT_FALSE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, writer_finish(0));

    // A row with no buffer starts poisoned.
    writer_open(0, EMBED_NULL, 64);
    TEST_ASSERT_FALSE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, writer_finish(0));

    // A LEN record with a length but no octets behind it, and a string with no text.
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.data = EMBED_NULL;
    ProtobufV.value.len = 4;
    Protobuf.write_bytes(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.text = EMBED_NULL;
    Protobuf.write_string(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, writer_finish(0));

    // An entry index past the pool touches nothing.
    ProtobufV.slot = PROTOCORE_PROTOBUF_SLOTS;
    ProtobufV.writer.buf = g_buf;
    ProtobufV.writer.cap = EMBED_SIZEOF(g_buf);
    Protobuf.writer_open(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
    Protobuf.reader_open(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
    ProtobufV.slot = 0;
}

// A message of several records walks record by record. Each record leaves the cursor where the next begins.
void test_a_message_walks_record_by_record(void)
{
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.tag.field_number = 1;
    ProtobufV.value.u64 = 150;
    Protobuf.write_uint64(protocore_protobuf_span());
    ProtobufV.tag.field_number = 2;
    ProtobufV.value.text = "testing";
    Protobuf.write_string(protocore_protobuf_span());
    ProtobufV.tag.field_number = 3;
    ProtobufV.value.flag = EMBED_TRUE;
    Protobuf.write_bool(protocore_protobuf_span());
    const embed_word total = writer_finish(0);
    TEST_ASSERT_EQUAL_UINT(3u + 9u + 2u, total);

    reader_open(0, g_buf, total, 0);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(1u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT64(150u, ProtobufV.record.value);
    TEST_ASSERT_EQUAL_UINT(3u, ProtobufV.n);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(2u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_MEMORY("testing", ProtobufV.record.data, 7);
    TEST_ASSERT_EQUAL_UINT(12u, ProtobufV.n);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(3u, ProtobufV.record.field_number);
    TEST_ASSERT_EQUAL_UINT64(1u, ProtobufV.record.value);
    TEST_ASSERT_EQUAL_UINT(total, ProtobufV.n);
    TEST_ASSERT_FALSE(read_record(0));

    // An open seated past the start begins at that offset, clamped to the length.
    reader_open(0, g_buf, total, 3);
    TEST_ASSERT_TRUE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(3u, ProtobufV.n);
    TEST_ASSERT_TRUE(read_record(0));
    TEST_ASSERT_EQUAL_UINT32(2u, ProtobufV.record.field_number);
    reader_open(0, g_buf, total, total + 99);
    TEST_ASSERT_EQUAL_UINT(total, ProtobufV.n);
    TEST_ASSERT_FALSE(read_record(0));
}

// The entries that append one record, with the octets that each one takes. The field number is 1, and the value is 1.
#define APPENDS 10
static void (*const APPEND[APPENDS])(embed_u8 *) = {protocore_protobuf_write_uint64,  protocore_protobuf_write_int64,
                                                    protocore_protobuf_write_sint64,  protocore_protobuf_write_bool,
                                                    protocore_protobuf_write_fixed32, protocore_protobuf_write_fixed64,
                                                    protocore_protobuf_write_float,   protocore_protobuf_write_double,
                                                    protocore_protobuf_write_bytes,   protocore_protobuf_write_string};
static const embed_word TAKES[APPENDS] = {2u, 2u, 2u, 2u, 5u, 9u, 5u, 9u, 4u, 4u};

static void one_of_each_value(void)
{
    ProtobufV.tag.field_number = 1u;
    ProtobufV.value = (ProtobufValueArgs){.u64 = 1u,
                                          .i64 = 1,
                                          .u32 = 1u,
                                          .f32 = 1.0f,
                                          .f64 = 1.0,
                                          .flag = EMBED_TRUE,
                                          .data = (const embed_u8 *)"ab",
                                          .len = 2u,
                                          .text = "ab"};
}

// Each record needs its whole length. A shorter buffer sets the error, and so does a row that is not there.
void test_each_record_needs_its_whole_length(void)
{
    one_of_each_value();
    for (embed_word k = 0u; k < APPENDS; k++)
    {
        for (embed_word cap = 0u; cap <= TAKES[k]; cap++)
        {
            writer_open(0, g_buf, cap);
            APPEND[k](protocore_protobuf_span());
            TEST_ASSERT_EQUAL(cap == TAKES[k], ProtobufV.ok);
            TEST_ASSERT_EQUAL_UINT(cap == TAKES[k] ? TAKES[k] : 0u, writer_finish(0));
        }
        ProtobufV.slot = PROTOCORE_PROTOBUF_SLOTS;
        APPEND[k](protocore_protobuf_span());
        TEST_ASSERT_FALSE(ProtobufV.ok);
    }
    TEST_ASSERT_EQUAL_UINT(0u, writer_finish(PROTOCORE_PROTOBUF_SLOTS));

    // An empty payload has only a length octet. A length near the end of embed_word does not wrap the bound.
    writer_open(0, g_buf, 2u);
    ProtobufV.value.len = 0u;
    Protobuf.write_bytes(protocore_protobuf_span());
    TEST_ASSERT_TRUE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, writer_finish(0));
    writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
    ProtobufV.value.len = PROTOCORE_WORD_MAX - 4u;
    Protobuf.write_bytes(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
}

// A field number is 1 to 536870911. The writer and the reader refuse each other number.
void test_a_field_number_out_of_its_range_is_refused(void)
{
    static const embed_u32 NUMBER[4] = {1u, 0x1FFFFFFFu, 0u, 0x20000000u};
    one_of_each_value();
    for (embed_word k = 0u; k < 4u; k++)
    {
        writer_open(0, g_buf, EMBED_SIZEOF(g_buf));
        ProtobufV.tag.field_number = NUMBER[k];
        Protobuf.write_uint64(protocore_protobuf_span());
        TEST_ASSERT_EQUAL(k < 2u, ProtobufV.ok);
        if (k < 2u)
        {
            reader_open(0, g_buf, writer_finish(0), 0u);
            TEST_ASSERT_TRUE(read_record(0));
            TEST_ASSERT_EQUAL_UINT32(NUMBER[k], ProtobufV.record.field_number);
        }
    }
    static const embed_u8 ZERO[2] = {0x00, 0x01};
    static const embed_u8 PAST[6] = {0x80, 0x80, 0x80, 0x80, 0x10, 0x01}; // the tag is 2 to the 32
    reader_open(0, ZERO, EMBED_SIZEOF(ZERO), 0u);
    TEST_ASSERT_FALSE(read_record(0));
    reader_open(0, PAST, EMBED_SIZEOF(PAST), 0u);
    TEST_ASSERT_FALSE(read_record(0));
}

// The reader refuses a record that ends inside its tag, its varint or its length. A row past the pool gives nothing.
void test_a_record_that_ends_early_is_refused(void)
{
    static const embed_u8 TAG[1] = {0x88};
    static const embed_u8 VARINT[1] = {0x08};
    static const embed_u8 LENGTH[2] = {0x12, 0x80};
    reader_open(0, TAG, EMBED_SIZEOF(TAG), 0u);
    TEST_ASSERT_FALSE(read_record(0));
    reader_open(0, VARINT, EMBED_SIZEOF(VARINT), 0u);
    TEST_ASSERT_FALSE(read_record(0));
    reader_open(0, LENGTH, EMBED_SIZEOF(LENGTH), 0u);
    TEST_ASSERT_FALSE(read_record(0));
    reader_open(0, VARINT, EMBED_SIZEOF(VARINT), 5u); // the cursor stops at the end
    TEST_ASSERT_EQUAL_UINT(1u, ProtobufV.n);
    TEST_ASSERT_FALSE(read_record(0));
    reader_open(0, EMBED_NULL, 4u, 0u); // a source with no octets
    Protobuf.read_varint(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
    TEST_ASSERT_FALSE(read_record(PROTOCORE_PROTOBUF_SLOTS));
    Protobuf.read_varint(protocore_protobuf_span());
    TEST_ASSERT_FALSE(ProtobufV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, ProtobufV.n);
    ProtobufV.slot = 0;
}
