// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SenML Pack builders and the Record resolver (services/iot/senml/senml.h).
//
// RFC 8428 governs SenML and prints the expectations used here: sec 5.1.1 and sec 5.1.2 give whole
// JSON Packs verbatim, sec 4.3 Table 1 and sec 6 Table 4 give the labels and their CBOR integer map
// keys, and sec 4.6 defines what resolving a Record means.
//
// Sec 5.1.1 prints [{"n":"urn:dev:ow:10e2073a01080063","u":"Cel","v":23.1}] as a complete Pack. The case
// test_rfc8428_section_5_1_1_example compares each character of it.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/cbor/cbor.h"
#include "services/iot/senml/senml.h"

#include <unity.h>

static embed_u8 senml_work[16]; // the borrow an entry takes; Senml never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Unity's double assertions are compiled out in this build. Thus a Number is compared by hand.
static void assert_near(double want, double got, double eps, const char *what)
{
    const double d = (want > got) ? (want - got) : (got - want);
    TEST_ASSERT_TRUE_MESSAGE(d <= eps, what);
}

static char g_json[512];
static embed_u8 g_bin[512];
static SenmlResolved g_resolved[8];

static embed_word json_build(const SenmlRecord *records, embed_word count, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_json), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_json)));
    SenmlV.pack.records = records;
    SenmlV.pack.count = count;
    SenmlV.json.buf = g_json;
    SenmlV.json.cap = cap;
    Senml.json_build(senml_work);
    return SenmlV.n;
}

static embed_word binary_build(const SenmlRecord *records, embed_word count, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_bin), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_bin)));
    SenmlV.pack.records = records;
    SenmlV.pack.count = count;
    SenmlV.binary.codec = &Cbor;
    SenmlV.binary.buf = g_bin;
    SenmlV.binary.cap = cap;
    Senml.binary_build(senml_work);
    return SenmlV.n;
}

static embed_word resolve(const SenmlRecord *records, embed_word count)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_resolved), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_resolved)));
    SenmlV.pack.records = records;
    SenmlV.pack.count = count;
    SenmlV.resolved.out = g_resolved;
    SenmlV.resolved.max = EMBED_SIZEOF(g_resolved) / EMBED_SIZEOF(g_resolved[0]);
    Senml.resolve(senml_work);
    return SenmlV.n;
}

// RFC 8428 sec 5.1.1 "Single Data Point", printed in full:
//
// ```
//   [
//     {"n":"urn:dev:ow:10e2073a01080063","u":"Cel","v":23.1}
//   ]
// ```
void test_rfc8428_section_5_1_1_example(void)
{
    static const SenmlRecord PACK[1] = {{
        .name = "urn:dev:ow:10e2073a01080063",
        .unit = "Cel",
        .value_kind = SENML_VALUE_NUMBER,
        .value = 23.1,
    }};
    static const char WANT[] = "[{\"n\":\"urn:dev:ow:10e2073a01080063\",\"u\":\"Cel\",\"v\":23.1}]";
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT) - 1, json_build(PACK, 1, EMBED_SIZEOF(g_json)));
    TEST_ASSERT_TRUE(SenmlV.ok);
    TEST_ASSERT_EQUAL_STRING(WANT, g_json);
}

// RFC 8428 sec 5.1.2 "Multiple Data Points", printed in full:
//
// ```
//   [
//     {"bn":"urn:dev:ow:10e2073a01080063:","n":"voltage","u":"V","v":120.1},
//     {"n":"current","u":"A","v":1.2}
//   ]
// ```
//
// The member order is the sec 4.1 Base Fields ahead of the sec 4.2 Regular Fields, as printed.
void test_rfc8428_section_5_1_2_example(void)
{
    static const SenmlRecord PACK[2] = {
        {
            .base_name = "urn:dev:ow:10e2073a01080063:",
            .name = "voltage",
            .unit = "V",
            .value_kind = SENML_VALUE_NUMBER,
            .value = 120.1,
        },
        {
            .name = "current",
            .unit = "A",
            .value_kind = SENML_VALUE_NUMBER,
            .value = 1.2,
        },
    };
    static const char WANT[] = "[{\"bn\":\"urn:dev:ow:10e2073a01080063:\",\"n\":\"voltage\",\"u\":\"V\",\"v\":120.1},"
                               "{\"n\":\"current\",\"u\":\"A\",\"v\":1.2}]";
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT) - 1, json_build(PACK, 2, EMBED_SIZEOF(g_json)));
    TEST_ASSERT_TRUE(SenmlV.ok);
    TEST_ASSERT_EQUAL_STRING(WANT, g_json);
}

// A Number that is integral is written as an integer. Thus a Time or a whole-numbered reading keeps
// full precision instead of being rounded into a fixed number of significant digits. RFC 8428 sec 5
// requires only that receivers handle the IEEE double-precision range, and sec 5.1.3 itself prints
// `"v":20` for a whole reading.
void test_integral_numbers_are_written_as_integers(void)
{
    static const SenmlRecord PACK[2] = {
        {.name = "a", .value_kind = SENML_VALUE_NUMBER, .value = 20.0},
        {.name = "b", .value_kind = SENML_VALUE_NUMBER, .value = -1, .has_time = EMBED_TRUE, .time = 1276020076.0},
    };
    TEST_ASSERT_TRUE(json_build(PACK, 2, EMBED_SIZEOF(g_json)) > 0);
    TEST_ASSERT_EQUAL_STRING("[{\"n\":\"a\",\"v\":20},{\"n\":\"b\",\"v\":-1,\"t\":1276020076}]", g_json);
}

// The three value fields of RFC 8428 sec 4.2 and their sec 5 JSON types: Value (v) a Number, String
// Value (vs) a String, Boolean Value (vb) a Boolean. A Record with none carries no value member.
void test_the_three_value_fields(void)
{
    static const SenmlRecord PACK[4] = {
        {.name = "s", .value_kind = SENML_VALUE_STRING, .string_value = "hi"},
        {.name = "t", .value_kind = SENML_VALUE_BOOLEAN, .boolean_value = EMBED_TRUE},
        {.name = "f", .value_kind = SENML_VALUE_BOOLEAN, .boolean_value = EMBED_FALSE},
        {.base_name = "base:", .value_kind = SENML_VALUE_NONE},
    };
    TEST_ASSERT_TRUE(json_build(PACK, 4, EMBED_SIZEOF(g_json)) > 0);
    TEST_ASSERT_EQUAL_STRING("[{\"n\":\"s\",\"vs\":\"hi\"},{\"n\":\"t\",\"vb\":true},{\"n\":\"f\",\"vb\":false},"
                             "{\"bn\":\"base:\"}]",
                             g_json);

    // An empty Pack is the empty array, which is still a well-formed sec 3 Pack.
    TEST_ASSERT_EQUAL_UINT(2u, json_build(PACK, 0, EMBED_SIZEOF(g_json)));
    TEST_ASSERT_EQUAL_STRING("[]", g_json);
}

// RFC 8428 sec 6: the CBOR representation "uses integers for the labels, as defined in Table 4",
// which gives Base Name -2, Base Time -3, Name 0, Unit 1, Value 2, String Value 3, Boolean Value 4
// and Time 6. RFC 8949 encodes -2 as 0x21 and -3 as 0x22 (major type 1 carrying -1-n) and the
// non-negative labels as themselves. The RFC 8428 sec 6 hex dump shows exactly those octets.
void test_cbor_table_4_integer_map_keys(void)
{
    static const SenmlRecord PACK[1] = {{
        .base_name = "u:",
        .has_base_time = EMBED_TRUE,
        .base_time = 1.0,
        .name = "n",
        .unit = "V",
        .value_kind = SENML_VALUE_NUMBER,
        .value = 2.0,
        .has_time = EMBED_TRUE,
        .time = 3.0,
    }};
    // array(1), map(6), then the six label / value pairs in the module's field order.
    static const embed_u8 WANT[] = {
        0x81,                 // array of one Record
        0xA6,                 // map of six entries
        0x21, 0x62, 'u', ':', // -2 (bn), text(2) "u:"
        0x22, 0x01,           // -3 (bt), unsigned 1
        0x00, 0x61, 'n',      // 0 (n), text(1) "n"
        0x01, 0x61, 'V',      // 1 (u), text(1) "V"
        0x02, 0x02,           // 2 (v), unsigned 2
        0x06, 0x03,           // 6 (t), unsigned 3
    };
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), binary_build(PACK, 1, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_TRUE(SenmlV.ok);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_bin, EMBED_SIZEOF(WANT));

    // String Value 3 and Boolean Value 4, with RFC 8949's true (0xf5) and false (0xf4).
    static const SenmlRecord VALUES[2] = {
        {.name = "s", .value_kind = SENML_VALUE_STRING, .string_value = "hi"},
        {.name = "b", .value_kind = SENML_VALUE_BOOLEAN, .boolean_value = EMBED_TRUE},
    };
    static const embed_u8 WANT_VALUES[] = {
        0x82,                  // array of two Records
        0xA2, 0x00, 0x61, 's', // map(2), 0 (n), "s"
        0x03, 0x62, 'h',  'i', // 3 (vs), text(2) "hi"
        0xA2, 0x00, 0x61, 'b', // map(2), 0 (n), "b"
        0x04, 0xF5,            // 4 (vb), true
    };
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT_VALUES), binary_build(VALUES, 2, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT_VALUES, g_bin, EMBED_SIZEOF(WANT_VALUES));
}

// A Number that is not integral is encoded as a floating-point item. RFC 8949 writes a single
// precision float as 0xfa and four big-endian octets; 23.5 is exact in binary32 as sign 0,
// exponent 4 + 127 = 131 = 0x83 and mantissa 0.46875 * 2^23 = 0x3C0000. Thus the bits are
// (131 << 23) + 0x3C0000 = 0x41800000 + 0x003C0000 = 0x41BC0000.
void test_cbor_non_integral_number_is_a_float(void)
{
    static const SenmlRecord PACK[1] = {{
        .name = "t",
        .value_kind = SENML_VALUE_NUMBER,
        .value = 23.5,
    }};
    static const embed_u8 WANT[] = {
        0x81, 0xA2, 0x00, 0x61, 't', 0x02, 0xFA, 0x41, 0xBC, 0x00, 0x00,
    };
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), binary_build(PACK, 1, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_bin, EMBED_SIZEOF(WANT));
}

// RFC 8428 sec 4.6: a resolved Record has no Base Fields and no relative Time. Thus its Name is the
// Base Name concatenated with the Name and its Time is the Base Time added to the Time. The Pack
// below is the sec 5.1.2 third example, less the Base Unit and Base Version this module does not
// carry:
//
// ```
//   {"bn":"urn:dev:ow:10e2073a0108006:","bt":1.276020076001e+09,"n":"voltage","v":120.1},
//   {"n":"current","t":-5,"v":1.2},
//   {"n":"current","t":-4,"v":1.3}
// ```
void test_resolve_folds_base_name_and_base_time(void)
{
    static const SenmlRecord PACK[3] = {
        {
            .base_name = "urn:dev:ow:10e2073a0108006:",
            .has_base_time = EMBED_TRUE,
            .base_time = 1276020076.001,
            .name = "voltage",
            .unit = "V",
            .value_kind = SENML_VALUE_NUMBER,
            .value = 120.1,
        },
        {.name = "current", .value_kind = SENML_VALUE_NUMBER, .value = 1.2, .has_time = EMBED_TRUE, .time = -5},
        {.name = "current", .value_kind = SENML_VALUE_NUMBER, .value = 1.3, .has_time = EMBED_TRUE, .time = -4},
    };
    TEST_ASSERT_EQUAL_UINT(3u, resolve(PACK, 3));
    TEST_ASSERT_TRUE(SenmlV.ok);

    TEST_ASSERT_EQUAL_STRING("urn:dev:ow:10e2073a0108006:voltage", g_resolved[0].name);
    TEST_ASSERT_TRUE(g_resolved[0].has_time);
    assert_near(1276020076.001, g_resolved[0].time, 1e-6, "g_resolved[0].time");
    TEST_ASSERT_EQUAL_STRING("V", g_resolved[0].unit);
    TEST_ASSERT_EQUAL_INT(SENML_VALUE_NUMBER, g_resolved[0].value_kind);
    assert_near(120.1, g_resolved[0].value, 1e-9, "g_resolved[0].value");

    // The Base Name and Base Time carry forward to the Records after the one that stated them.
    TEST_ASSERT_EQUAL_STRING("urn:dev:ow:10e2073a0108006:current", g_resolved[1].name);
    assert_near(1276020076.001 - 5.0, g_resolved[1].time, 1e-6, "g_resolved[1].time");
    TEST_ASSERT_EQUAL_STRING("urn:dev:ow:10e2073a0108006:current", g_resolved[2].name);
    assert_near(1276020076.001 - 4.0, g_resolved[2].time, 1e-6, "g_resolved[2].time");
}

// A later Base Name or Base Time overrides the active one from the Record that states it onward, and
// a Record with no Time at all before any Base Time carries none.
void test_resolve_overrides_and_absent_time(void)
{
    static const SenmlRecord PACK[4] = {
        {.name = "a", .value_kind = SENML_VALUE_NUMBER, .value = 1},
        {.base_name = "x/",
         .name = "b",
         .value_kind = SENML_VALUE_NUMBER,
         .value = 2,
         .has_time = EMBED_TRUE,
         .time = 5},
        {.base_name = "y/",
         .has_base_time = EMBED_TRUE,
         .base_time = 100.0,
         .name = "c",
         .value_kind = SENML_VALUE_NUMBER,
         .value = 3},
        {.name = "d", .value_kind = SENML_VALUE_NUMBER, .value = 4, .has_time = EMBED_TRUE, .time = 7},
    };
    TEST_ASSERT_EQUAL_UINT(4u, resolve(PACK, 4));
    TEST_ASSERT_EQUAL_STRING("a", g_resolved[0].name);
    TEST_ASSERT_FALSE(g_resolved[0].has_time);
    TEST_ASSERT_EQUAL_STRING("x/b", g_resolved[1].name);
    TEST_ASSERT_TRUE(g_resolved[1].has_time); // a Time of its own, with no Base Time
    assert_near(5.0, g_resolved[1].time, 1e-9, "g_resolved[1].time");
    TEST_ASSERT_EQUAL_STRING("y/c", g_resolved[2].name);
    TEST_ASSERT_TRUE(g_resolved[2].has_time);
    assert_near(100.0, g_resolved[2].time, 1e-9, "g_resolved[2].time");
    TEST_ASSERT_EQUAL_STRING("y/d", g_resolved[3].name);
    assert_near(107.0, g_resolved[3].time, 1e-9, "g_resolved[3].time");

    // A resolve stops at the room the caller lent, and reports how many Records it filled.
    SenmlV.pack.records = PACK;
    SenmlV.pack.count = 4;
    SenmlV.resolved.out = g_resolved;
    SenmlV.resolved.max = 2;
    Senml.resolve(senml_work);
    TEST_ASSERT_TRUE(SenmlV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, SenmlV.n);
}

// A resolved Name that is longer than its array fails the resolve. A cut Name is the name of another resource, and a
// Record with no Name is not valid (RFC 8428 sec 4.5.1).
void test_resolve_refuses_to_truncate_a_name(void)
{
    static char long_base[PROTOCORE_SENML_RESOLVED_NAME_MAX];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_base, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(long_base) - 1u);
    const SenmlRecord PACK[2] = {{.name = "a", .value_kind = SENML_VALUE_NUMBER, .value = 1},
                                 {.base_name = long_base, .name = "x", .value_kind = SENML_VALUE_NUMBER, .value = 1}};
    TEST_ASSERT_EQUAL_UINT(0u, resolve(PACK, 2));
    TEST_ASSERT_FALSE(SenmlV.ok);
    TEST_ASSERT_EQUAL_STRING("", g_resolved[1].name);
    long_base[EMBED_SIZEOF(long_base) - 2u] = '\0'; // one character less, and the Name fills its array
    TEST_ASSERT_EQUAL_UINT(2u, resolve(PACK, 2));
    TEST_ASSERT_TRUE(SenmlV.ok);
    TEST_ASSERT_EQUAL_CHAR('x', g_resolved[1].name[PROTOCORE_SENML_RESOLVED_NAME_MAX - 2u]);
}

// Both builders report 0 bytes when the caller's buffer will not hold the whole Pack. Thus a consumer
// never sees a Pack that ends mid-Record.
void test_builders_report_zero_on_a_short_buffer(void)
{
    static const SenmlRecord PACK[1] = {{
        .name = "urn:dev:ow:10e2073a01080063",
        .unit = "Cel",
        .value_kind = SENML_VALUE_NUMBER,
        .value = 23.1,
    }};
    const embed_word whole = json_build(PACK, 1, EMBED_SIZEOF(g_json));
    TEST_ASSERT_TRUE(whole > 0);
    for (embed_word cap = 1; cap <= whole; cap++)
    {
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, json_build(PACK, 1, cap), "a short buffer must report 0");
        TEST_ASSERT_FALSE(SenmlV.ok);
    }
    TEST_ASSERT_EQUAL_UINT(whole, json_build(PACK, 1, whole + 1));

    const embed_word bin_whole = binary_build(PACK, 1, EMBED_SIZEOF(g_bin));
    TEST_ASSERT_TRUE(bin_whole > 0);
    for (embed_word cap = 0; cap < bin_whole; cap++)
    {
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, binary_build(PACK, 1, cap), "a short buffer must report 0");
        TEST_ASSERT_FALSE(SenmlV.ok);
    }
    TEST_ASSERT_EQUAL_UINT(bin_whole, binary_build(PACK, 1, bin_whole));
}

// A call with no destination, no Records behind a nonzero count, or no codec is refused and not
// written through.
void test_missing_arguments_are_refused(void)
{
    static const SenmlRecord PACK[1] = {{.name = "a", .value_kind = SENML_VALUE_NUMBER, .value = 1}};

    SenmlV.pack.records = PACK;
    SenmlV.pack.count = 1;
    SenmlV.json.buf = EMBED_NULL;
    SenmlV.json.cap = EMBED_SIZEOF(g_json);
    Senml.json_build(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, SenmlV.n);

    SenmlV.json.buf = g_json;
    SenmlV.pack.records = EMBED_NULL;
    Senml.json_build(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);

    SenmlV.pack.records = PACK;
    SenmlV.binary.codec = EMBED_NULL;
    SenmlV.binary.buf = g_bin;
    SenmlV.binary.cap = EMBED_SIZEOF(g_bin);
    Senml.binary_build(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);

    SenmlV.binary.codec = &Cbor;
    SenmlV.binary.buf = EMBED_NULL;
    Senml.binary_build(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);

    SenmlV.pack.records = EMBED_NULL;
    SenmlV.resolved.out = g_resolved;
    SenmlV.resolved.max = 4;
    Senml.resolve(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);
    SenmlV.pack.records = PACK;
    SenmlV.resolved.out = EMBED_NULL;
    Senml.resolve(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);
}

// The third example of RFC 8428 sec 5.1.2 has the Base Time 1.276020076001e+09. Its last digit is a millisecond. The
// JSON text keeps each digit, and the CBOR item is a double, because a 32-bit float has steps of 128 seconds there.
void test_a_time_keeps_its_milliseconds(void)
{
    static const SenmlRecord PACK[1] = {{.has_base_time = EMBED_TRUE,
                                         .base_time = 1.276020076001e+09,
                                         .name = "v",
                                         .value_kind = SENML_VALUE_NUMBER,
                                         .value = 0.1,
                                         .has_time = EMBED_TRUE,
                                         .time = -0.5}};
    TEST_ASSERT_TRUE(json_build(PACK, 1, EMBED_SIZEOF(g_json)) > 0u);
    TEST_ASSERT_EQUAL_STRING("[{\"bt\":1276020076.001,\"n\":\"v\",\"v\":0.1,\"t\":-0.5}]", g_json);

    double time = PACK[0].base_time;
    embed_u64 bits;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &time, .bytes = EMBED_SIZEOF(bits));
    TEST_ASSERT_TRUE(binary_build(PACK, 1, EMBED_SIZEOF(g_bin)) > 0u);
    TEST_ASSERT_EQUAL_HEX8(0x22, g_bin[2]); // -3 (bt)
    TEST_ASSERT_EQUAL_HEX8(0xFB, g_bin[3]); // a double
    embed_u64 wire = 0u;
    for (embed_word i = 0u; i < 8u; i++)
    {
        wire = (wire << 8) | g_bin[4u + i];
    }
    TEST_ASSERT_EQUAL_HEX64(bits, wire);
}

// A value past the range of a 32-bit float is a double also.
void test_a_large_value_is_a_double(void)
{
    static const SenmlRecord PACK[1] = {{.name = "n", .value_kind = SENML_VALUE_NUMBER, .value = 1.0e+300}};
    static const embed_u8 WANT[] = {0x81, 0xA2, 0x00, 0x61, 'n',  0x02, 0xFB, 0x7E,
                                    0x37, 0xE4, 0x3C, 0x88, 0x00, 0x75, 0x9C};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), binary_build(PACK, 1, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_bin, EMBED_SIZEOF(WANT));
    static const SenmlRecord NEGATIVE[1] = {{.name = "n", .value_kind = SENML_VALUE_NUMBER, .value = -1.0e+300}};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), binary_build(NEGATIVE, 1, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_EQUAL_HEX8(0xFE, g_bin[7]);
}

// RFC 8259 sec 6: JSON has no NaN and no infinity. Each of the three number fields refuses them.
void test_a_number_that_is_not_finite_is_refused(void)
{
    const double EACH[3] = {__builtin_nan(""), __builtin_inf(), -__builtin_inf()};
    for (embed_word i = 0u; i < 3u; i++)
    {
        const SenmlRecord PACKS[3] = {
            {.name = "a", .value_kind = SENML_VALUE_NUMBER, .value = EACH[i]},
            {.name = "a", .has_base_time = EMBED_TRUE, .base_time = EACH[i]},
            {.name = "a", .has_time = EMBED_TRUE, .time = EACH[i]},
        };
        for (embed_word k = 0u; k < 3u; k++)
        {
            TEST_ASSERT_EQUAL_UINT(0u, json_build(&PACKS[k], 1, EMBED_SIZEOF(g_json)));
            TEST_ASSERT_FALSE(SenmlV.ok);
            TEST_ASSERT_EQUAL_UINT(0u, binary_build(&PACKS[k], 1, EMBED_SIZEOF(g_bin)));
            TEST_ASSERT_FALSE(SenmlV.ok);
        }
    }
    // The field is not in use here. Thus its content does not count.
    const SenmlRecord UNUSED = {
        .name = "a", .value = __builtin_nan(""), .time = __builtin_nan(""), .base_time = __builtin_nan("")};
    TEST_ASSERT_TRUE(json_build(&UNUSED, 1, EMBED_SIZEOF(g_json)) > 0u);
}

// An empty Pack is an empty array. A Record with no Name, with a string value of EMBED_NULL, or with no value has no
// pair for it, and the length of its map agrees.
void test_absent_fields_have_no_pair(void)
{
    TEST_ASSERT_EQUAL_UINT(2u, json_build(EMBED_NULL, 0, EMBED_SIZEOF(g_json)));
    TEST_ASSERT_EQUAL_STRING("[]", g_json);
    TEST_ASSERT_EQUAL_UINT(1u, binary_build(EMBED_NULL, 0, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_EQUAL_HEX8(0x80, g_bin[0]);

    static const SenmlRecord PACK[2] = {{.base_name = "b", .value_kind = SENML_VALUE_STRING},
                                        {.unit = "V", .value_kind = SENML_VALUE_NONE}};
    TEST_ASSERT_TRUE(json_build(PACK, 2, EMBED_SIZEOF(g_json)) > 0u);
    TEST_ASSERT_EQUAL_STRING("[{\"bn\":\"b\"},{\"u\":\"V\"}]", g_json);
    static const embed_u8 WANT[] = {0x82, 0xA1, 0x21, 0x61, 'b', 0xA1, 0x01, 0x61, 'V'};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), binary_build(PACK, 2, EMBED_SIZEOF(g_bin)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, g_bin, EMBED_SIZEOF(WANT));

    SenmlV.pack.count = 1u;
    SenmlV.pack.records = EMBED_NULL;
    SenmlV.binary.codec = &Cbor;
    SenmlV.binary.buf = g_bin;
    Senml.binary_build(senml_work);
    TEST_ASSERT_FALSE(SenmlV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, resolve(PACK, 2));
    TEST_ASSERT_EQUAL_STRING("b", g_resolved[0].name);
}
