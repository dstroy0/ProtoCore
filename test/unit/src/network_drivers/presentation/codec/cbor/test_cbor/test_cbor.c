// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the CBOR codec (network_drivers/presentation/codec/cbor/cbor.h).
//
// test_rfc8949_appendix_a_vectors is the most important case. RFC 8949 Appendix A Table 6 prints a diagnostic value
// beside its encoding in hex, and each expected byte string below comes from that table. The case covers each of the
// five head forms of sec 3 (immediate, 1, 2, 4 and 8 argument octets) and both integer majors. It also covers byte and
// text strings, arrays, maps and the three simple values.
//
// This encoder writes every float in the sec 3.3 single-precision form (0xfa) and the decoder reads
// single and double precision. Thus only Table 6's 0xfa rows are in scope here; the half-precision
// rows are not. Indefinite-length items (sec 3.2) and tags (major 6) are likewise outside what this
// codec carries, and the cases below check that it refuses them and not misreading them.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/cbor/cbor.h"
#include "spatium/spatium.h"

#include <unity.h>

static embed_u8 g_buf[64];
static mmgr_span g_w;

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_buf)));
    g_w = EMBED_CALL(spat.from, SpatiumCfg, .buf = g_buf, .cap = EMBED_SIZEOF(g_buf));
}

void tearDown(void)
{
}

// Everything written so far must equal @p exp, with nothing over the bound.
static void expect(const embed_u8 *exp, embed_word n)
{
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = g_w));
    TEST_ASSERT_EQUAL_size_t(n, g_w.pos);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, g_buf, n);
}

// A read-only view over the bytes just encoded.
static mmgr_cspan produced(void)
{
    return EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = g_buf, .cap = g_w.pos);
}

// RFC 8949 Appendix A Table 6, transcribed. Each expected array is the "Encoded" column for the
// "Diagnostic" value named in the comment.
void test_rfc8949_appendix_a_vectors(void)
{
    // 0 | 0x00
    static const embed_u8 V_0[] = {0x00};
    Cbor.put_uint(&g_w, 0);
    expect(V_0, EMBED_SIZEOF(V_0));

    // 23 | 0x17  (the largest immediate argument, sec 3)
    static const embed_u8 V_23[] = {0x17};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 23);
    expect(V_23, EMBED_SIZEOF(V_23));

    // 24 | 0x1818  (the first value needing a 1-octet argument)
    static const embed_u8 V_24[] = {0x18, 0x18};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 24);
    expect(V_24, EMBED_SIZEOF(V_24));

    // 100 | 0x1864
    static const embed_u8 V_100[] = {0x18, 0x64};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 100);
    expect(V_100, EMBED_SIZEOF(V_100));

    // 1000 | 0x1903e8
    static const embed_u8 V_1000[] = {0x19, 0x03, 0xe8};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 1000);
    expect(V_1000, EMBED_SIZEOF(V_1000));

    // 1000000 | 0x1a000f4240
    static const embed_u8 V_1M[] = {0x1a, 0x00, 0x0f, 0x42, 0x40};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 1000000);
    expect(V_1M, EMBED_SIZEOF(V_1M));

    // 1000000000000 | 0x1b000000e8d4a51000
    static const embed_u8 V_1T[] = {0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 1000000000000ULL);
    expect(V_1T, EMBED_SIZEOF(V_1T));

    // 18446744073709551615 | 0x1bffffffffffffffff
    static const embed_u8 V_U64MAX[] = {0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 18446744073709551615ULL);
    expect(V_U64MAX, EMBED_SIZEOF(V_U64MAX));

    // -1 | 0x20
    static const embed_u8 V_M1[] = {0x20};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_int(&g_w, -1);
    expect(V_M1, EMBED_SIZEOF(V_M1));

    // -10 | 0x29
    static const embed_u8 V_M10[] = {0x29};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_int(&g_w, -10);
    expect(V_M10, EMBED_SIZEOF(V_M10));

    // -100 | 0x3863
    static const embed_u8 V_M100[] = {0x38, 0x63};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_int(&g_w, -100);
    expect(V_M100, EMBED_SIZEOF(V_M100));

    // -1000 | 0x3903e7
    static const embed_u8 V_M1000[] = {0x39, 0x03, 0xe7};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_int(&g_w, -1000);
    expect(V_M1000, EMBED_SIZEOF(V_M1000));

    // 100000.0 | 0xfa47c35000
    static const embed_u8 V_1E5[] = {0xfa, 0x47, 0xc3, 0x50, 0x00};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_float(&g_w, 100000.0f);
    expect(V_1E5, EMBED_SIZEOF(V_1E5));

    // 3.4028234663852886e+38 | 0xfa7f7fffff
    static const embed_u8 V_FMAX[] = {0xfa, 0x7f, 0x7f, 0xff, 0xff};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_float(&g_w, 3.4028234663852886e+38f);
    expect(V_FMAX, EMBED_SIZEOF(V_FMAX));

    // 1.1 | 0xfb3ff199999999999a   1.0e+300 | 0xfb7e37e43c8800759c
    static const embed_u8 V_1P1[] = {0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_double(&g_w, 1.1);
    expect(V_1P1, EMBED_SIZEOF(V_1P1));
    static const embed_u8 V_1E300[] = {0xfb, 0x7e, 0x37, 0xe4, 0x3c, 0x88, 0x00, 0x75, 0x9c};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_double(&g_w, 1.0e+300);
    expect(V_1E300, EMBED_SIZEOF(V_1E300));

    // false | 0xf4   true | 0xf5   null | 0xf6
    static const embed_u8 V_FALSE[] = {0xf4};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bool(&g_w, EMBED_FALSE);
    expect(V_FALSE, EMBED_SIZEOF(V_FALSE));

    static const embed_u8 V_TRUE[] = {0xf5};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bool(&g_w, EMBED_TRUE);
    expect(V_TRUE, EMBED_SIZEOF(V_TRUE));

    static const embed_u8 V_NULL[] = {0xf6};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_null(&g_w);
    expect(V_NULL, EMBED_SIZEOF(V_NULL));

    // h'' | 0x40
    static const embed_u8 V_BEMPTY[] = {0x40};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bytes(&g_w, EMBED_NULL, 0);
    expect(V_BEMPTY, EMBED_SIZEOF(V_BEMPTY));

    // h'01020304' | 0x4401020304
    static const embed_u8 RAW[] = {0x01, 0x02, 0x03, 0x04};
    static const embed_u8 V_BYTES[] = {0x44, 0x01, 0x02, 0x03, 0x04};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bytes(&g_w, RAW, EMBED_SIZEOF(RAW));
    expect(V_BYTES, EMBED_SIZEOF(V_BYTES));

    // "" | 0x60
    static const embed_u8 V_SEMPTY[] = {0x60};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, "");
    expect(V_SEMPTY, EMBED_SIZEOF(V_SEMPTY));

    // "a" | 0x6161
    static const embed_u8 V_A[] = {0x61, 0x61};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, "a");
    expect(V_A, EMBED_SIZEOF(V_A));

    // "IETF" | 0x6449455446
    static const embed_u8 V_IETF[] = {0x64, 0x49, 0x45, 0x54, 0x46};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, "IETF");
    expect(V_IETF, EMBED_SIZEOF(V_IETF));

    // "\"\\" | 0x62225c
    static const embed_u8 V_QUOTE[] = {0x62, 0x22, 0x5c};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, "\"\\");
    expect(V_QUOTE, EMBED_SIZEOF(V_QUOTE));

    // "ü" | 0x62c3bc  (U+00FC as its two UTF-8 octets)
    static const char U_FC[] = {(char)0xc3, (char)0xbc, '\0'};
    static const embed_u8 V_FC[] = {0x62, 0xc3, 0xbc};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, U_FC);
    expect(V_FC, EMBED_SIZEOF(V_FC));

    // "水" | 0x63e6b0b4  (U+6C34 as its three UTF-8 octets)
    static const char U_6C34[] = {(char)0xe6, (char)0xb0, (char)0xb4, '\0'};
    static const embed_u8 V_6C34[] = {0x63, 0xe6, 0xb0, 0xb4};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, U_6C34);
    expect(V_6C34, EMBED_SIZEOF(V_6C34));

    // [] | 0x80
    static const embed_u8 V_ARR0[] = {0x80};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_array(&g_w, 0);
    expect(V_ARR0, EMBED_SIZEOF(V_ARR0));

    // [1, 2, 3] | 0x83010203
    static const embed_u8 V_ARR3[] = {0x83, 0x01, 0x02, 0x03};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_array(&g_w, 3);
    Cbor.put_uint(&g_w, 1);
    Cbor.put_uint(&g_w, 2);
    Cbor.put_uint(&g_w, 3);
    expect(V_ARR3, EMBED_SIZEOF(V_ARR3));

    // [1, [2, 3], [4, 5]] | 0x8301820203820405
    static const embed_u8 V_NEST[] = {0x83, 0x01, 0x82, 0x02, 0x03, 0x82, 0x04, 0x05};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_array(&g_w, 3);
    Cbor.put_uint(&g_w, 1);
    Cbor.put_array(&g_w, 2);
    Cbor.put_uint(&g_w, 2);
    Cbor.put_uint(&g_w, 3);
    Cbor.put_array(&g_w, 2);
    Cbor.put_uint(&g_w, 4);
    Cbor.put_uint(&g_w, 5);
    expect(V_NEST, EMBED_SIZEOF(V_NEST));

    // [1 .. 25] | 0x98190102030405060708090a0b0c0d0e0f101112131415161718181819
    // 25 items needs the 1-octet count form, and items 24 and 25 need 1-octet arguments of their own.
    static const embed_u8 V_ARR25[] = {0x98, 0x19, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                       0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12,
                                       0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x18, 0x18, 0x19};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_array(&g_w, 25);
    for (embed_u64 i = 1; i <= 25; i++)
    {
        Cbor.put_uint(&g_w, i);
    }
    expect(V_ARR25, EMBED_SIZEOF(V_ARR25));

    // {} | 0xa0
    static const embed_u8 V_MAP0[] = {0xa0};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_map(&g_w, 0);
    expect(V_MAP0, EMBED_SIZEOF(V_MAP0));

    // {1: 2, 3: 4} | 0xa201020304
    static const embed_u8 V_MAP2[] = {0xa2, 0x01, 0x02, 0x03, 0x04};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_map(&g_w, 2);
    Cbor.put_uint(&g_w, 1);
    Cbor.put_uint(&g_w, 2);
    Cbor.put_uint(&g_w, 3);
    Cbor.put_uint(&g_w, 4);
    expect(V_MAP2, EMBED_SIZEOF(V_MAP2));

    // {"a": 1, "b": [2, 3]} | 0xa26161016162820203
    static const embed_u8 V_MAPAB[] = {0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0x02, 0x03};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_map(&g_w, 2);
    Cbor.put_str(&g_w, "a");
    Cbor.put_uint(&g_w, 1);
    Cbor.put_str(&g_w, "b");
    Cbor.put_array(&g_w, 2);
    Cbor.put_uint(&g_w, 2);
    Cbor.put_uint(&g_w, 3);
    expect(V_MAPAB, EMBED_SIZEOF(V_MAPAB));

    // ["a", {"b": "c"}] | 0x826161a161626163
    static const embed_u8 V_ARRMAP[] = {0x82, 0x61, 0x61, 0xa1, 0x61, 0x62, 0x61, 0x63};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_array(&g_w, 2);
    Cbor.put_str(&g_w, "a");
    Cbor.put_map(&g_w, 1);
    Cbor.put_str(&g_w, "b");
    Cbor.put_str(&g_w, "c");
    expect(V_ARRMAP, EMBED_SIZEOF(V_ARRMAP));

    // {"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}
    //   | 0xa5616161416162614261636143616461446165614
    static const embed_u8 V_MAP5[] = {0xa5, 0x61, 0x61, 0x61, 0x41, 0x61, 0x62, 0x61, 0x42, 0x61, 0x63,
                                      0x61, 0x43, 0x61, 0x64, 0x61, 0x44, 0x61, 0x65, 0x61, 0x45};
    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_map(&g_w, 5);
    Cbor.put_str(&g_w, "a");
    Cbor.put_str(&g_w, "A");
    Cbor.put_str(&g_w, "b");
    Cbor.put_str(&g_w, "B");
    Cbor.put_str(&g_w, "c");
    Cbor.put_str(&g_w, "C");
    Cbor.put_str(&g_w, "d");
    Cbor.put_str(&g_w, "D");
    Cbor.put_str(&g_w, "e");
    Cbor.put_str(&g_w, "E");
    expect(V_MAP5, EMBED_SIZEOF(V_MAP5));
}

// put_str_n writes the length it is given and not scanning. Thus a string holding a NUL keeps its
// declared length: sec 3 major 3 counts octets, not C terminators.
void test_str_n_takes_its_length_from_the_caller(void)
{
    static const char EMBEDDED[] = {'a', '\0', 'b'};
    static const embed_u8 WANT[] = {0x63, 0x61, 0x00, 0x62};
    Cbor.put_str_n(&g_w, EMBEDDED, EMBED_SIZEOF(EMBEDDED));
    expect(WANT, EMBED_SIZEOF(WANT));
}

// A null string is the empty text item, not a fault.
void test_null_string_is_the_empty_text_item(void)
{
    static const embed_u8 WANT[] = {0x60};
    Cbor.put_str(&g_w, EMBED_NULL);
    expect(WANT, EMBED_SIZEOF(WANT));
}

// RFC 8428 Table 4 assigns the SenML base name the CBOR label -2, and sec 6 says the CBOR
// representation uses those integers where JSON uses the string. RFC 8949 major 1 encodes -1-n. Thus
// -2 is 0x21.
void test_put_label_writes_the_cbor_label_number(void)
{
    static const embed_u8 WANT[] = {0x21};
    Cbor.put_label(&g_w, "bn", -2);
    expect(WANT, EMBED_SIZEOF(WANT));
}

// Every head form round-trips through the decoder. Thus the 1/2/4/8 argument widths of sec 3 are read
// back at the same width they were written.
void test_head_forms_round_trip(void)
{
    static const embed_u64 VALUES[] = {
        0, 23, 24, 255, 256, 65535, 65536, 0xFFFFFFFFULL, 0x100000000ULL, 18446744073709551615ULL};
    for (embed_word i = 0; i < EMBED_SIZEOF(VALUES) / EMBED_SIZEOF(VALUES[0]); i++)
    {
        EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
        Cbor.put_uint(&g_w, VALUES[i]);
        TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = g_w));

        mmgr_cspan r = produced();
        TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_UINT, Cbor.peek(&r));
        embed_u64 v = 0;
        TEST_ASSERT_TRUE(Cbor.get_uint(&r, &v));
        TEST_ASSERT_EQUAL_UINT64(VALUES[i], v);
        TEST_ASSERT_TRUE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));
    }
}

// A negative integer round-trips through major 1's -1-n form at each argument width.
void test_negative_integers_round_trip(void)
{
    static const embed_i64 VALUES[] = {-1, -10, -24, -25, -100, -1000, -65536, -4294967296LL};
    for (embed_word i = 0; i < EMBED_SIZEOF(VALUES) / EMBED_SIZEOF(VALUES[0]); i++)
    {
        EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
        Cbor.put_int(&g_w, VALUES[i]);

        mmgr_cspan r = produced();
        TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INT, Cbor.peek(&r));
        embed_i64 v = 0;
        TEST_ASSERT_TRUE(Cbor.get_int(&r, &v));
        TEST_ASSERT_EQUAL_INT64(VALUES[i], v);
    }
}

// peek names the next item without consuming it, one name per major type, and reports INVALID for
// the tags of major 6 and for an unassigned simple value this codec does not carry.
void test_peek_names_every_item(void)
{
    static const embed_u8 RAW[2] = {1, 2};

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_uint(&g_w, 7);
    mmgr_cspan r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_UINT, Cbor.peek(&r));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_UINT, Cbor.peek(&r)); // peek does not consume

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_int(&g_w, -5);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INT, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bytes(&g_w, RAW, EMBED_SIZEOF(RAW));
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_BYTES, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_str(&g_w, "x");
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_STR, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_array(&g_w, 1);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_ARRAY, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_map(&g_w, 1);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_MAP, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bool(&g_w, EMBED_TRUE);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_BOOL, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_bool(&g_w, EMBED_FALSE);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_BOOL, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_null(&g_w);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_NULL, Cbor.peek(&r));

    EMBED_CALL(spat.reset, SpatiumCfg, .at = &g_w);
    Cbor.put_float(&g_w, 1.5f);
    r = produced();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_FLOAT, Cbor.peek(&r));

    // 0xc0 is tag 0 (sec 3.4), 0xe0 is an unassigned simple value: neither is an item this carries.
    static const embed_u8 TAG[] = {0xc0};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = TAG, .cap = EMBED_SIZEOF(TAG));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, Cbor.peek(&r));

    static const embed_u8 SIMPLE[] = {0xe0};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = SIMPLE, .cap = EMBED_SIZEOF(SIMPLE));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, Cbor.peek(&r));

    // Nothing left to name.
    static const embed_u8 NONE[] = {0x00};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, Cbor.peek(&r));
}

// A whole map is written and read back item by item, and the reader lands exactly at the end.
void test_map_round_trips_item_by_item(void)
{
    Cbor.put_map(&g_w, 3);
    Cbor.put_str(&g_w, "heap");
    Cbor.put_uint(&g_w, 42000);
    Cbor.put_str(&g_w, "name");
    Cbor.put_str(&g_w, "esp");
    Cbor.put_str(&g_w, "on");
    Cbor.put_bool(&g_w, EMBED_TRUE);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = g_w));

    mmgr_cspan r = produced();
    embed_word n = 0;
    TEST_ASSERT_TRUE(Cbor.get_map(&r, &n));
    TEST_ASSERT_EQUAL_size_t(3, n);

    const char *k = EMBED_NULL;
    embed_word kl = 0;
    embed_u64 u = 0;
    const char *s = EMBED_NULL;
    embed_word sl = 0;
    embed_bool b = EMBED_FALSE;

    TEST_ASSERT_TRUE(Cbor.get_str(&r, &k, &kl));
    TEST_ASSERT_EQUAL_size_t(4, kl);
    TEST_ASSERT_EQUAL_MEMORY("heap", k, 4);
    TEST_ASSERT_TRUE(Cbor.get_uint(&r, &u));
    TEST_ASSERT_EQUAL_UINT64(42000, u);

    TEST_ASSERT_TRUE(Cbor.get_str(&r, &k, &kl));
    TEST_ASSERT_EQUAL_MEMORY("name", k, 4);
    TEST_ASSERT_TRUE(Cbor.get_str(&r, &s, &sl));
    TEST_ASSERT_EQUAL_size_t(3, sl);
    TEST_ASSERT_EQUAL_MEMORY("esp", s, 3);

    TEST_ASSERT_TRUE(Cbor.get_str(&r, &k, &kl));
    TEST_ASSERT_EQUAL_MEMORY("on", k, 2);
    TEST_ASSERT_TRUE(Cbor.get_bool(&r, &b));
    TEST_ASSERT_TRUE(b);

    TEST_ASSERT_TRUE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, Cbor.peek(&r)); // everything consumed
}

// A byte string carries arbitrary octets, including the NUL a text scan would stop at.
void test_byte_string_round_trips(void)
{
    static const embed_u8 RAW[] = {0xde, 0x00, 0xad, 0xff};
    Cbor.put_bytes(&g_w, RAW, EMBED_SIZEOF(RAW));

    mmgr_cspan r = produced();
    const embed_u8 *p = EMBED_NULL;
    embed_word n = 0;
    TEST_ASSERT_TRUE(Cbor.get_bytes(&r, &p, &n));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(RAW), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RAW, p, n);
}

// sec 3.3: 0xfa carries an IEEE 754 single and 0xfb a double. A double is narrowed on the way in,
// so 2.5 (exact in both) comes back unchanged.
void test_float_forms_read_back(void)
{
    Cbor.put_float(&g_w, 3.5f);
    mmgr_cspan r = produced();
    float f = 0.0f;
    TEST_ASSERT_TRUE(Cbor.get_float(&r, &f));
    TEST_ASSERT_EQUAL_FLOAT(3.5f, f);

    // 2.5 as an IEEE 754 double: sign 0, exponent 0x400, mantissa 0x4000000000000.
    static const embed_u8 DOUBLE_2_5[] = {0xfb, 0x40, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = DOUBLE_2_5, .cap = EMBED_SIZEOF(DOUBLE_2_5));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_FLOAT, Cbor.peek(&r));
    TEST_ASSERT_TRUE(Cbor.get_float(&r, &f));
    TEST_ASSERT_EQUAL_FLOAT(2.5f, f);
}

// A write that does not fit sets the overflow flag and stops, while the cursor keeps counting what
// the payload would have needed. Thus a caller can size the buffer from one failed attempt.
void test_overflow_reports_the_size_it_needed(void)
{
    embed_u8 small[2];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = small, .cap = EMBED_SIZEOF(small));
    Cbor.put_uint(&w, 1000000); // the 5-octet form
    TEST_ASSERT_FALSE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    TEST_ASSERT_EQUAL_size_t(5, w.pos);
}

// sec 3: additional information 28 to 30 is reserved and 31 starts an indefinite-length item, and
// neither is an item this codec carries. Thus both are refused and not misread.
void test_reserved_and_indefinite_heads_are_refused(void)
{
    static const embed_u8 RESERVED[] = {0x1c}; // major 0, additional info 28
    mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = RESERVED, .cap = EMBED_SIZEOF(RESERVED));
    embed_u64 v = 0;
    TEST_ASSERT_FALSE(Cbor.get_uint(&r, &v));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    // 0x9f is the indefinite-length array head of Table 6's "[_ ]" (0x9fff).
    static const embed_u8 INDEFINITE[] = {0x9f, 0xff};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = INDEFINITE, .cap = EMBED_SIZEOF(INDEFINITE));
    embed_word n = 0;
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));
}

// Reading an item as the wrong type fails and marks the reader. Thus a decoder cannot walk on from a
// misread head.
void test_type_mismatch_fails_and_marks_the_reader(void)
{
    Cbor.put_str(&g_w, "x");
    mmgr_cspan r = produced();
    embed_u64 v = 0;
    TEST_ASSERT_FALSE(Cbor.get_uint(&r, &v));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    static const embed_u8 UINT5[] = {0x05};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = UINT5, .cap = EMBED_SIZEOF(UINT5));
    embed_word n = 0;
    TEST_ASSERT_FALSE(Cbor.get_map(&r, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = UINT5, .cap = EMBED_SIZEOF(UINT5));
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));

    static const embed_u8 TRUE_ITEM[] = {0xf5};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = TRUE_ITEM, .cap = EMBED_SIZEOF(TRUE_ITEM));
    TEST_ASSERT_FALSE(Cbor.get_null(&r));

    static const embed_u8 NULL_ITEM[] = {0xf6};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NULL_ITEM, .cap = EMBED_SIZEOF(NULL_ITEM));
    embed_bool b = EMBED_FALSE;
    TEST_ASSERT_FALSE(Cbor.get_bool(&r, &b));

    static const embed_u8 FALSE_ITEM[] = {0xf4};
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = FALSE_ITEM, .cap = EMBED_SIZEOF(FALSE_ITEM));
    float f = 0.0f;
    TEST_ASSERT_FALSE(Cbor.get_float(&r, &f));
}

// A declared string length that runs past the buffer is refused: the head is not evidence that the
// octets are there.
void test_declared_length_past_the_end_is_refused(void)
{
    static const embed_u8 TEXT5[] = {0x65, 'h', 'e', 'l', 'l'}; // text(5), four octets follow
    mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = TEXT5, .cap = EMBED_SIZEOF(TEXT5));
    const char *s = EMBED_NULL;
    embed_word n = 0;
    TEST_ASSERT_FALSE(Cbor.get_str(&r, &s, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    static const embed_u8 BYTES5[] = {0x45, 1, 2, 3}; // bytes(5), three octets follow
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = BYTES5, .cap = EMBED_SIZEOF(BYTES5));
    const embed_u8 *p = EMBED_NULL;
    TEST_ASSERT_FALSE(Cbor.get_bytes(&r, &p, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    static const embed_u8 SHORT_FLOAT[] = {0xfa, 0x00, 0x00}; // a single needs four argument octets
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = SHORT_FLOAT, .cap = EMBED_SIZEOF(SHORT_FLOAT));
    float f = 0.0f;
    TEST_ASSERT_FALSE(Cbor.get_float(&r, &f));

    static const embed_u8 SHORT_DOUBLE[] = {0xfb, 0x00, 0x00}; // a double needs eight
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = SHORT_DOUBLE, .cap = EMBED_SIZEOF(SHORT_DOUBLE));
    TEST_ASSERT_FALSE(Cbor.get_float(&r, &f));
}

// The error is sticky: once a read failed, every later read fails on that flag alone and not
// re-reading the buffer. Thus a caller that ignores one return cannot resynchronize by accident.
void test_the_read_error_is_sticky(void)
{
    static const embed_u8 RESERVED[] = {0x1c};
    mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = RESERVED, .cap = EMBED_SIZEOF(RESERVED));

    embed_u64 uv = 0;
    TEST_ASSERT_FALSE(Cbor.get_uint(&r, &uv));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    embed_i64 iv = 0;
    embed_bool bv = EMBED_FALSE;
    float fv = 0.0f;
    const char *s = EMBED_NULL;
    const embed_u8 *p = EMBED_NULL;
    embed_word n = 0;

    TEST_ASSERT_FALSE(Cbor.get_uint(&r, &uv));
    TEST_ASSERT_FALSE(Cbor.get_int(&r, &iv));
    TEST_ASSERT_FALSE(Cbor.get_bool(&r, &bv));
    TEST_ASSERT_FALSE(Cbor.get_null(&r));
    TEST_ASSERT_FALSE(Cbor.get_float(&r, &fv));
    TEST_ASSERT_FALSE(Cbor.get_str(&r, &s, &n));
    TEST_ASSERT_FALSE(Cbor.get_bytes(&r, &p, &n));
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));
    TEST_ASSERT_FALSE(Cbor.get_map(&r, &n));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, Cbor.peek(&r));
}

// A buffer that ends mid-item is refused and not completed from whatever follows it.
void test_truncated_item_is_refused(void)
{
    Cbor.put_uint(&g_w, 1000000); // five octets
    mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = g_buf, .cap = 3);
    embed_u64 v = 0;
    TEST_ASSERT_FALSE(Cbor.get_uint(&r, &v));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));
}

// Every reader on an empty region fails closed instead of reading the byte that is not there.
void test_every_reader_fails_closed_on_an_empty_region(void)
{
    static const embed_u8 NONE[] = {0x00};
    embed_u64 uv = 0;
    embed_i64 iv = 0;
    embed_bool bv = EMBED_FALSE;
    float fv = 0.0f;
    const char *s = EMBED_NULL;
    const embed_u8 *p = EMBED_NULL;
    embed_word n = 0;
    mmgr_cspan r;

    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_uint(&r, &uv));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_int(&r, &iv));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_bool(&r, &bv));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_null(&r));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_float(&r, &fv));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_str(&r, &s, &n));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_bytes(&r, &p, &n));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = NONE, .cap = 0);
    TEST_ASSERT_FALSE(Cbor.get_map(&r, &n));
}

// Bind a reader over a literal byte string. Its length is its size without the C terminator.
#define RD(lit) EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = (const embed_u8 *)(lit), .cap = EMBED_SIZEOF(lit) - 1)

// A length or a count comes from the peer, and it can have 64 bits. One that is larger than the octets behind it is
// refused. A sum of the position and such a length wraps, and it does not find the error.
void test_a_length_near_two_to_the_64_is_refused(void)
{
    const char *text = EMBED_NULL;
    const embed_u8 *bytes = EMBED_NULL;
    embed_word n = 0u;
    mmgr_cspan r = RD("\x7b\xff\xff\xff\xff\xff\xff\xff\xf8\x61");
    TEST_ASSERT_FALSE(Cbor.get_str(&r, &text, &n));
    r = RD("\x5b\xff\xff\xff\xff\xff\xff\xff\xf8\x61");
    TEST_ASSERT_FALSE(Cbor.get_bytes(&r, &bytes, &n));
    r = RD("\x9b\x00\x00\x00\x01\x00\x00\x00\x00\x61");
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));
    r = RD("\x82\x01");
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));
    r = RD("\x82\x01\x02");
    TEST_ASSERT_TRUE(Cbor.get_array(&r, &n));
    TEST_ASSERT_EQUAL_size_t(2u, n);
    r = RD("\xbb\x00\x00\x00\x01\x00\x00\x00\x00\x61");
    TEST_ASSERT_FALSE(Cbor.get_map(&r, &n));
    r = RD("\xa1\x01");
    TEST_ASSERT_FALSE(Cbor.get_map(&r, &n));
}

// RFC 8949 sec 3.1: an integer has 64 bits and a sign of its own. A value that an embed_i64 does not have is refused.
void test_an_integer_past_63_bits_is_refused(void)
{
    embed_i64 value = 0;
    mmgr_cspan r = RD("\x1b\x7f\xff\xff\xff\xff\xff\xff\xff");
    TEST_ASSERT_TRUE(Cbor.get_int(&r, &value));
    TEST_ASSERT_TRUE(value == 9223372036854775807ll);
    r = RD("\x3b\x7f\xff\xff\xff\xff\xff\xff\xff");
    TEST_ASSERT_TRUE(Cbor.get_int(&r, &value));
    TEST_ASSERT_TRUE(value == (-9223372036854775807ll - 1));
    r = RD("\x1b\x80\x00\x00\x00\x00\x00\x00\x00");
    TEST_ASSERT_FALSE(Cbor.get_int(&r, &value));
    r = RD("\x3b\x80\x00\x00\x00\x00\x00\x00\x00");
    TEST_ASSERT_FALSE(Cbor.get_int(&r, &value));
}

// Each reader refuses an item of another type, and the reader then has its error.
void test_each_reader_refuses_another_type(void)
{
    embed_i64 number = 0;
    embed_bool flag = EMBED_FALSE;
    embed_word n = 0u;
    mmgr_cspan r = RD("\x61\x61");
    TEST_ASSERT_FALSE(Cbor.get_int(&r, &number));
    TEST_ASSERT_TRUE(r.err);
    TEST_ASSERT_FALSE(Cbor.get_bool(&r, &flag));
    TEST_ASSERT_FALSE(Cbor.get_null(&r));
    r = RD("\x01");
    TEST_ASSERT_FALSE(Cbor.get_null(&r));
    const char *text = EMBED_NULL;
    r = RD("\x41\x61"); // a byte string is no text string
    TEST_ASSERT_FALSE(Cbor.get_str(&r, &text, &n));
    r = RD("\x01");
    TEST_ASSERT_FALSE(Cbor.get_array(&r, &n));
    r = RD("\x01");
    TEST_ASSERT_FALSE(Cbor.get_map(&r, &n));
    r = RD("\xf4\xf5\xf6");
    TEST_ASSERT_TRUE(Cbor.get_bool(&r, &flag));
    TEST_ASSERT_FALSE(flag);
    TEST_ASSERT_TRUE(Cbor.get_bool(&r, &flag));
    TEST_ASSERT_TRUE(flag);
    TEST_ASSERT_TRUE(Cbor.get_null(&r));
}

// RFC 8949 sec 3.1: a signed value of zero or more has the major type 0.
void test_a_signed_value_that_is_not_negative(void)
{
    static const embed_u8 WANT[] = {0x00, 0x18, 0x64};
    Cbor.put_int(&g_w, 0);
    Cbor.put_int(&g_w, 100);
    expect(WANT, EMBED_SIZEOF(WANT));
}
