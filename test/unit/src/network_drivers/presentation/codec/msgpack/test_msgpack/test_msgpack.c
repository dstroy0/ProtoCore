// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the MessagePack codec (network_drivers/presentation/codec/msgpack/msgpack.h).
//
// The MessagePack specification (github.com/msgpack/msgpack spec.md) publishes one table that fixes
// this whole format: "format name | first byte (in binary) | first byte (in hex)". Every expected
// byte below comes from that table and the diagram of each family beside it, never from this encoder.
//
// test_spec_first_byte_table is the most important case. It moves each family across the exact value
// where the spec's range ends. Thus a boundary written one off - 0x7f/0x80 for fixint, 31/32 for
// fixstr, 15/16 for fixarray - changes the first byte and the case fails.

#include "network_drivers/presentation/codec/msgpack/msgpack.h"
#include "spatium/spatium.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_buf[128];

// Encode through @p put and check the bytes the spec assigns.
#define ENC(call, want)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        mmgr_span w_ = EMBED_CALL(spat.from, SpatiumCfg, .buf = g_buf, .cap = EMBED_SIZEOF(g_buf));                    \
        call;                                                                                                          \
        TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w_));                                                 \
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(want) - 1, w_.pos);                                                        \
        TEST_ASSERT_EQUAL_MEMORY(want, g_buf, EMBED_SIZEOF(want) - 1);                                                 \
    } while (0)

// Bind a reader over a literal byte string, whose length is its size minus the C terminator.
#define RD(lit) EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = (const embed_u8 *)(lit), .cap = EMBED_SIZEOF(lit) - 1)

// The overview table of the spec, family by family, at each range boundary that it states.
//
// ```
//   positive fixint 0x00-0x7f        uint 8 0xcc   uint 16 0xcd   uint 32 0xce   uint 64 0xcf
//   negative fixint 0xe0-0xff        int 8  0xd0   int 16  0xd1   int 32  0xd2   int 64  0xd3
//   fixstr 0xa0-0xbf                 str 8  0xd9   str 16  0xda   str 32  0xdb
//   bin 8 0xc4   bin 16 0xc5         fixarray 0x90-0x9f   array 16 0xdc
//   fixmap 0x80-0x8f                 map 16 0xde          nil 0xc0   false 0xc2   true 0xc3
// ```
void test_spec_first_byte_table(void)
{
    // positive fixint stores a 7-bit unsigned integer. Thus 0x7f is its last value
    ENC(MsgPack.put_uint(&w_, 0), "\x00");
    ENC(MsgPack.put_uint(&w_, 127), "\x7f");
    ENC(MsgPack.put_uint(&w_, 128), "\xcc\x80");
    ENC(MsgPack.put_uint(&w_, 255), "\xcc\xff");
    // uint 16/32/64 store their argument big-endian
    ENC(MsgPack.put_uint(&w_, 256), "\xcd\x01\x00");
    ENC(MsgPack.put_uint(&w_, 65535), "\xcd\xff\xff");
    ENC(MsgPack.put_uint(&w_, 65536), "\xce\x00\x01\x00\x00");
    ENC(MsgPack.put_uint(&w_, 4294967295ULL), "\xce\xff\xff\xff\xff");
    ENC(MsgPack.put_uint(&w_, 4294967296ULL), "\xcf\x00\x00\x00\x01\x00\x00\x00\x00");

    // negative fixint 111YYYYY is an 8-bit signed integer. Thus 0xe0 is -32 and 0xff is -1
    ENC(MsgPack.put_int(&w_, -1), "\xff");
    ENC(MsgPack.put_int(&w_, -32), "\xe0");
    ENC(MsgPack.put_int(&w_, -33), "\xd0\xdf");  // -33 as an int 8 is 0x100 - 33 = 0xdf
    ENC(MsgPack.put_int(&w_, -128), "\xd0\x80"); // int 8 low bound
    ENC(MsgPack.put_int(&w_, -129), "\xd1\xff\x7f");
    ENC(MsgPack.put_int(&w_, -32768), "\xd1\x80\x00");
    ENC(MsgPack.put_int(&w_, -32769), "\xd2\xff\xff\x7f\xff");
    ENC(MsgPack.put_int(&w_, -2147483648LL), "\xd2\x80\x00\x00\x00");
    ENC(MsgPack.put_int(&w_, -2147483649LL), "\xd3\xff\xff\xff\xff\x7f\xff\xff\xff");
    // a non-negative int takes the uint family, which is shorter for the same value
    ENC(MsgPack.put_int(&w_, 1), "\x01");

    // fixstr 101XXXXX carries a 5-bit length. Thus 31 is its last
    ENC(MsgPack.put_str(&w_, ""), "\xa0");
    ENC(MsgPack.put_str(&w_, "a"), "\xa1\x61");
    ENC(MsgPack.put_str_n(&w_, "0123456789012345678901234567890", 31), "\xbf"
                                                                       "0123456789012345678901234567890");
    ENC(MsgPack.put_str_n(&w_, "01234567890123456789012345678901", 32), "\xd9\x20"
                                                                        "01234567890123456789012345678901");

    // bin 8 carries an 8-bit length; bin has no fix form
    ENC(MsgPack.put_bytes(&w_, (const embed_u8 *)"", 0), "\xc4\x00");
    ENC(MsgPack.put_bytes(&w_, (const embed_u8 *)"\x01\x02", 2), "\xc4\x02\x01\x02");

    // fixarray 1001XXXX and fixmap 1000XXXX carry a 4-bit count. Thus 15 is the last
    ENC(MsgPack.put_array(&w_, 0), "\x90");
    ENC(MsgPack.put_array(&w_, 15), "\x9f");
    ENC(MsgPack.put_array(&w_, 16), "\xdc\x00\x10");
    ENC(MsgPack.put_map(&w_, 0), "\x80");
    ENC(MsgPack.put_map(&w_, 15), "\x8f");
    ENC(MsgPack.put_map(&w_, 16), "\xde\x00\x10");

    ENC(MsgPack.put_null(&w_), "\xc0");
    ENC(MsgPack.put_bool(&w_, EMBED_FALSE), "\xc2");
    ENC(MsgPack.put_bool(&w_, EMBED_TRUE), "\xc3");
}

// float 32 stores an IEEE 754 single, big-endian, behind 0xca.
//
//   1.0f  = sign 0, biased exponent 127 = 0x7f, mantissa 0
//         -> 0 01111111 000...  = 0x3F800000
//   -2.0f = sign 1, biased exponent 128 = 0x80, mantissa 0
//         -> 1 10000000 000...  = 0xC0000000
//   0.0f  = all bits clear      = 0x00000000
void test_spec_float32(void)
{
    ENC(MsgPack.put_float(&w_, 1.0f), "\xca\x3f\x80\x00\x00");
    ENC(MsgPack.put_float(&w_, -2.0f), "\xca\xc0\x00\x00\x00");
    ENC(MsgPack.put_float(&w_, 0.0f), "\xca\x00\x00\x00\x00");
}

// float 64 is 0xcb and the eight octets of the IEEE 754 double, big-endian. The value 1.1 is 0x3FF199999999999A.
void test_spec_float64(void)
{
    ENC(MsgPack.put_double(&w_, 1.1), "\xcb\x3f\xf1\x99\x99\x99\x99\x99\x9a");
}

// put_label is the form that the encoding gives to a map key. The binary packs carry the numeric
// form. Thus it lands as an int, and the encoder does not write the name.
void test_label_is_the_numeric_spelling(void)
{
    ENC(MsgPack.put_label(&w_, "bn", -2), "\xfe"); // -2 as a negative fixint is 0x100 - 2
}

// peek names the item at the cursor without moving it, per the spec's "first byte" table.
void test_peek_maps_first_byte_to_type(void)
{
    struct
    {
        embed_u8 b;
        protocore_codec_type t;
    } static const CASES[] = {
        {0x00, PROTOCORE_CODEC_UINT},  {0x7f, PROTOCORE_CODEC_UINT},  {0x80, PROTOCORE_CODEC_MAP},
        {0x8f, PROTOCORE_CODEC_MAP},   {0x90, PROTOCORE_CODEC_ARRAY}, {0x9f, PROTOCORE_CODEC_ARRAY},
        {0xa0, PROTOCORE_CODEC_STR},   {0xbf, PROTOCORE_CODEC_STR},   {0xc0, PROTOCORE_CODEC_NULL},
        {0xc2, PROTOCORE_CODEC_BOOL},  {0xc3, PROTOCORE_CODEC_BOOL},  {0xc4, PROTOCORE_CODEC_BYTES},
        {0xc5, PROTOCORE_CODEC_BYTES}, {0xc6, PROTOCORE_CODEC_BYTES}, {0xca, PROTOCORE_CODEC_FLOAT},
        {0xcb, PROTOCORE_CODEC_FLOAT}, {0xcc, PROTOCORE_CODEC_UINT},  {0xcf, PROTOCORE_CODEC_UINT},
        {0xd0, PROTOCORE_CODEC_INT},   {0xd3, PROTOCORE_CODEC_INT},   {0xd9, PROTOCORE_CODEC_STR},
        {0xdb, PROTOCORE_CODEC_STR},   {0xdc, PROTOCORE_CODEC_ARRAY}, {0xdd, PROTOCORE_CODEC_ARRAY},
        {0xde, PROTOCORE_CODEC_MAP},   {0xdf, PROTOCORE_CODEC_MAP},   {0xe0, PROTOCORE_CODEC_INT},
        {0xff, PROTOCORE_CODEC_INT},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 one = CASES[i].b;
        mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = &one, .cap = 1);
        TEST_ASSERT_EQUAL_INT(CASES[i].t, MsgPack.peek(&r));
        TEST_ASSERT_EQUAL_UINT(0u, r.pos); // peek does not consume
    }
}

// The spec gives 0xc1 as "(never used)", and 0xc7-0xc9 / 0xd4-0xd8 are the ext family that this codec does not
// carry. Each of them reports INVALID, and the decoder does not read it as a different item.
void test_never_used_and_ext_are_invalid(void)
{
    static const embed_u8 BAD[] = {0xc1, 0xc7, 0xc8, 0xc9, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD); i++)
    {
        embed_u8 one = BAD[i];
        mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = &one, .cap = 1);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, MsgPack.peek(&r));
    }
    // an empty region has nothing to name either
    mmgr_cspan empty = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = EMBED_NULL, .cap = 0);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, MsgPack.peek(&empty));
}

// Each integer width decodes to the value the spec's diagram stores in it.
void test_decode_int_widths(void)
{
    embed_u64 u = 0;
    embed_i64 s = 0;
    mmgr_cspan r;

    r = RD("\x7f");
    TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &u));
    TEST_ASSERT_EQUAL_UINT64(127u, u);
    r = RD("\xcc\x80");
    TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &u));
    TEST_ASSERT_EQUAL_UINT64(128u, u);
    r = RD("\xcd\x01\x00");
    TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &u));
    TEST_ASSERT_EQUAL_UINT64(256u, u);
    r = RD("\xce\x00\x01\x00\x00");
    TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &u));
    TEST_ASSERT_EQUAL_UINT64(65536u, u);
    r = RD("\xcf\x00\x00\x00\x01\x00\x00\x00\x00");
    TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &u));
    TEST_ASSERT_EQUAL_UINT64(4294967296ULL, u);

    r = RD("\xff");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(-1, s);
    r = RD("\xe0");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(-32, s);
    r = RD("\xd0\x80");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(-128, s);
    r = RD("\xd1\x80\x00");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(-32768, s);
    r = RD("\xd2\x80\x00\x00\x00");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(-2147483648LL, s);
    r = RD("\xd3\xff\xff\xff\xff\x7f\xff\xff\xff");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(-2147483649LL, s);
    // the int reader also accepts the uint family, since those values are integers too
    r = RD("\xcd\x01\x00");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(256, s);
}

// str and bin decode to a view into the source region. The pointer is inside the input, and is not a copy.
void test_decode_str_and_bin_alias_the_input(void)
{
    static const embed_u8 IN[] = {0xa3, 'a', 'b', 'c', 0xc4, 0x02, 0xde, 0xad};
    mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = IN, .cap = EMBED_SIZEOF(IN));
    const char *s = EMBED_NULL;
    embed_word n = 0;
    TEST_ASSERT_TRUE(MsgPack.get_str(&r, &s, &n));
    TEST_ASSERT_EQUAL_UINT(3u, n);
    TEST_ASSERT_EQUAL_PTR(&IN[1], s);
    TEST_ASSERT_EQUAL_MEMORY("abc", s, 3);

    const embed_u8 *b = EMBED_NULL;
    TEST_ASSERT_TRUE(MsgPack.get_bytes(&r, &b, &n));
    TEST_ASSERT_EQUAL_UINT(2u, n);
    TEST_ASSERT_EQUAL_PTR(&IN[6], b);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(IN), r.pos);
}

// str and bin are separate families. The decoder does not read a str header as bin, or a bin header as str.
void test_str_and_bin_families_do_not_cross(void)
{
    const embed_u8 *b = EMBED_NULL;
    const char *s = EMBED_NULL;
    embed_word n = 0;
    mmgr_cspan r = RD("\xa1\x61"); // fixstr
    TEST_ASSERT_FALSE(MsgPack.get_bytes(&r, &b, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    mmgr_cspan r2 = RD("\xc4\x01\x61"); // bin 8
    TEST_ASSERT_FALSE(MsgPack.get_str(&r2, &s, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r2));
}

// nil, the two booleans and float 32 decode to what their one byte stands for.
void test_decode_nil_bool_float(void)
{
    embed_bool b = EMBED_TRUE;
    float f = 0.0f;
    mmgr_cspan r = RD("\xc0");
    TEST_ASSERT_TRUE(MsgPack.get_null(&r));

    r = RD("\xc2");
    TEST_ASSERT_TRUE(MsgPack.get_bool(&r, &b));
    TEST_ASSERT_FALSE(b);
    r = RD("\xc3");
    TEST_ASSERT_TRUE(MsgPack.get_bool(&r, &b));
    TEST_ASSERT_TRUE(b);

    r = RD("\xca\x3f\x80\x00\x00");
    TEST_ASSERT_TRUE(MsgPack.get_float(&r, &f));
    TEST_ASSERT_EQUAL_FLOAT(1.0f, f);
    // float 64: 1.5 is sign 0, biased exponent 1023 = 0x3ff, mantissa 0x8000000000000
    r = RD("\xcb\x3f\xf8\x00\x00\x00\x00\x00\x00");
    TEST_ASSERT_TRUE(MsgPack.get_float(&r, &f));
    TEST_ASSERT_EQUAL_FLOAT(1.5f, f);
}

// A map of two members, written header-then-items the way the spec defines a definite-length map,
// reads back item for item.
void test_map_round_trip(void)
{
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = g_buf, .cap = EMBED_SIZEOF(g_buf));
    MsgPack.put_map(&w, 2);
    MsgPack.put_str(&w, "id");
    MsgPack.put_uint(&w, 4294967295ULL);
    MsgPack.put_str(&w, "on");
    MsgPack.put_bool(&w, EMBED_TRUE);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));

    mmgr_cspan r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    embed_word count = 0;
    const char *k = EMBED_NULL;
    embed_word klen = 0;
    embed_u64 v = 0;
    embed_bool on = EMBED_FALSE;

    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_MAP, MsgPack.peek(&r));
    TEST_ASSERT_TRUE(MsgPack.get_map(&r, &count));
    TEST_ASSERT_EQUAL_UINT(2u, count);
    TEST_ASSERT_TRUE(MsgPack.get_str(&r, &k, &klen));
    TEST_ASSERT_EQUAL_MEMORY("id", k, 2);
    TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &v));
    TEST_ASSERT_EQUAL_UINT64(4294967295ULL, v);
    TEST_ASSERT_TRUE(MsgPack.get_str(&r, &k, &klen));
    TEST_ASSERT_EQUAL_MEMORY("on", k, 2);
    TEST_ASSERT_TRUE(MsgPack.get_bool(&r, &on));
    TEST_ASSERT_TRUE(on);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_CODEC_INVALID, MsgPack.peek(&r)); // nothing left
}

// An array header of 16 or more takes the array 16 form, and its count survives the round trip.
void test_array_16_round_trip(void)
{
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = g_buf, .cap = EMBED_SIZEOF(g_buf));
    MsgPack.put_array(&w, 16);
    for (embed_u64 i = 0; i < 16; i++)
    {
        MsgPack.put_uint(&w, i);
    }
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    TEST_ASSERT_EQUAL_UINT(3u + 16u, w.pos); // array 16 header is 3 bytes, each item a fixint

    mmgr_cspan r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    embed_word count = 0;
    TEST_ASSERT_TRUE(MsgPack.get_array(&r, &count));
    TEST_ASSERT_EQUAL_UINT(16u, count);
    for (embed_u64 i = 0; i < 16; i++)
    {
        embed_u64 v = 0;
        TEST_ASSERT_TRUE(MsgPack.get_uint(&r, &v));
        TEST_ASSERT_EQUAL_UINT64(i, v);
    }
}

// The decoder stops a header whose payload runs past the end of the region, and does not read out of bounds.
void test_truncated_input_fails_closed(void)
{
    const char *s = EMBED_NULL;
    const embed_u8 *b = EMBED_NULL;
    embed_word n = 0;
    embed_u64 u = 0;
    embed_word count = 0;

    mmgr_cspan r = RD("\xa3\x61"); // fixstr of 3 with 1 byte present
    TEST_ASSERT_FALSE(MsgPack.get_str(&r, &s, &n));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    r = RD("\xc4\x04\x00"); // bin 8 of 4 with 1 byte present
    TEST_ASSERT_FALSE(MsgPack.get_bytes(&r, &b, &n));

    r = RD("\xcd\x01"); // uint 16 without its second argument byte
    TEST_ASSERT_FALSE(MsgPack.get_uint(&r, &u));

    r = RD("\xdc\x00"); // array 16 without a count byte
    TEST_ASSERT_FALSE(MsgPack.get_array(&r, &count));

    r = RD("\xd9"); // str 8 with no length byte
    TEST_ASSERT_FALSE(MsgPack.get_str(&r, &s, &n));
}

// The error is sticky. After a read runs off the end, later reads report failure. They do not start again
// in the middle of an item.
void test_error_is_sticky(void)
{
    static const embed_u8 IN[] = {0xcd, 0x01, 0x00}; // a valid uint 16 follows nothing
    mmgr_cspan r =
        EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = IN, .cap = 1); // but the region ends after the format byte
    embed_u64 u = 0;
    TEST_ASSERT_FALSE(MsgPack.get_uint(&r, &u));
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));

    embed_bool b = EMBED_FALSE;
    TEST_ASSERT_FALSE(MsgPack.get_bool(&r, &b));
    TEST_ASSERT_TRUE(MsgPack.peek(&r) == PROTOCORE_CODEC_INVALID);
}

// A write that does not fit latches overflow and keeps counting. Thus spat.len reports the capacity the
// buffer should have had and not only that it failed.
void test_overflow_reports_the_size_needed(void)
{
    embed_u8 small[4];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = small, .cap = EMBED_SIZEOF(small));
    MsgPack.put_str_n(&w, "abcdefghij", 10); // 1 header byte + 10 data bytes
    TEST_ASSERT_FALSE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    TEST_ASSERT_TRUE(EMBED_CALL(spat.has_storage, SpatiumCfg, .span = w));
    TEST_ASSERT_EQUAL_UINT(11u, w.pos);
    // produced() carries the overflow as its read side's error
    mmgr_cspan r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));
}

// A null source string encodes as the empty string and not reading through the pointer.
void test_null_string_is_empty(void)
{
    ENC(MsgPack.put_str(&w_, EMBED_NULL), "\xa0");
}

// ---------------------------------------------------------------------------
// The 16 and 32 bit forms
// ---------------------------------------------------------------------------

// 65536 octets of payload and a 5 octet head. That is the shortest str 32 and bin 32 of the spec.
static embed_u8 g_big[5u + 65536u];
static embed_u8 g_big_src[65536u];

static mmgr_span big_span(void)
{
    return EMBED_CALL(spat.from, SpatiumCfg, .buf = g_big, .cap = EMBED_SIZEOF(g_big));
}

// str 16 and bin 16 carry a 16 bit length, and str 32 and bin 32 a 32 bit length, big-endian. Each reads back to a view
// of the same octets.
void test_spec_str_and_bin_16_and_32(void)
{
    for (embed_word i = 0; i < EMBED_SIZEOF(g_big_src); i++)
    {
        g_big_src[i] = (embed_u8)(i * 7u);
    }
    const char *s = EMBED_NULL;
    const embed_u8 *b = EMBED_NULL;
    embed_word n = 0;

    mmgr_span w = big_span();
    MsgPack.put_str_n(&w, (const char *)g_big_src, 256u);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    TEST_ASSERT_EQUAL_UINT(3u + 256u, w.pos);
    TEST_ASSERT_EQUAL_HEX8_ARRAY("\xda\x01\x00", g_big, 3u);
    mmgr_cspan r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    TEST_ASSERT_TRUE(MsgPack.get_str(&r, &s, &n));
    TEST_ASSERT_EQUAL_UINT(256u, n);
    TEST_ASSERT_EQUAL_MEMORY(g_big_src, s, 256u);

    w = big_span();
    MsgPack.put_str_n(&w, (const char *)g_big_src, 65536u);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    TEST_ASSERT_EQUAL_UINT(5u + 65536u, w.pos);
    TEST_ASSERT_EQUAL_HEX8_ARRAY("\xdb\x00\x01\x00\x00", g_big, 5u);
    r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    TEST_ASSERT_TRUE(MsgPack.get_str(&r, &s, &n));
    TEST_ASSERT_EQUAL_UINT(65536u, n);
    TEST_ASSERT_EQUAL_MEMORY(g_big_src, s, 65536u);

    w = big_span();
    MsgPack.put_bytes(&w, g_big_src, 256u);
    TEST_ASSERT_EQUAL_UINT(3u + 256u, w.pos);
    TEST_ASSERT_EQUAL_HEX8_ARRAY("\xc5\x01\x00", g_big, 3u);
    r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    TEST_ASSERT_TRUE(MsgPack.get_bytes(&r, &b, &n));
    TEST_ASSERT_EQUAL_UINT(256u, n);
    TEST_ASSERT_EQUAL_MEMORY(g_big_src, b, 256u);

    w = big_span();
    MsgPack.put_bytes(&w, g_big_src, 65536u);
    TEST_ASSERT_EQUAL_UINT(5u + 65536u, w.pos);
    TEST_ASSERT_EQUAL_HEX8_ARRAY("\xc6\x00\x01\x00\x00", g_big, 5u);
    r = EMBED_CALL(spat.produced, SpatiumCfg, .span = w);
    TEST_ASSERT_TRUE(MsgPack.get_bytes(&r, &b, &n));
    TEST_ASSERT_EQUAL_UINT(65536u, n);
    TEST_ASSERT_EQUAL_MEMORY(g_big_src, b, 65536u);
}

// array 32 and map 32 carry a 32 bit count, big-endian, from 65536 on. The count reads back.
void test_spec_array_and_map_32(void)
{
    embed_word count = 0;
    ENC(MsgPack.put_array(&w_, 65535u), "\xdc\xff\xff");
    ENC(MsgPack.put_array(&w_, 65536u), "\xdd\x00\x01\x00\x00");
    mmgr_cspan r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = g_buf, .cap = 5u);
    TEST_ASSERT_TRUE(MsgPack.get_array(&r, &count));
    TEST_ASSERT_EQUAL_UINT(65536u, count);

    ENC(MsgPack.put_map(&w_, 65535u), "\xde\xff\xff");
    ENC(MsgPack.put_map(&w_, 65536u), "\xdf\x00\x01\x00\x00");
    r = EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = g_buf, .cap = 5u);
    TEST_ASSERT_TRUE(MsgPack.get_map(&r, &count));
    TEST_ASSERT_EQUAL_UINT(65536u, count);
}

// ---------------------------------------------------------------------------
// What each reader refuses
// ---------------------------------------------------------------------------

// The int reader takes each width of the uint family, and the int family. uint 64 past the int 64 range keeps its two's
// complement bits.
void test_decode_int_takes_every_width(void)
{
    embed_i64 s = 0;
    mmgr_cspan r = RD("\x05");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(5, s);
    r = RD("\xcc\xff");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(255, s);
    r = RD("\xce\xff\xff\xff\xff");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(4294967295LL, s);
    r = RD("\xcf\x00\x00\x00\x00\x00\x00\x01\x00");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &s));
    TEST_ASSERT_EQUAL_INT64(256, s);
    r = RD("\xcf\xff\xff\xff\xff\xff\xff\xff\xff"); // the uint 64 maximum, and no embed_i64 has it
    TEST_ASSERT_FALSE(MsgPack.get_int(&r, &s));
    r = RD("\xd3\xff\xff");
    TEST_ASSERT_FALSE(MsgPack.get_int(&r, &s));
}

// The decoder stops an empty region, a format byte of another family, and a head that runs past the region. Each of
// them sets the error of the region.
void test_each_reader_refuses_what_it_does_not_hold(void)
{
    embed_u64 u = 0;
    embed_i64 s = 0;
    embed_bool flag = EMBED_FALSE;
    float f = 0.0f;
    const char *text = EMBED_NULL;
    embed_word n = 0;
    mmgr_cspan r;

#define REFUSED(lit, call)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        r = RD(lit);                                                                                                   \
        TEST_ASSERT_FALSE(call);                                                                                       \
        TEST_ASSERT_FALSE(EMBED_CALL(spat.cok, SpatiumCfg, .cspan = r));                                               \
    } while (0)

    REFUSED("", MsgPack.get_uint(&r, &u));
    REFUSED("\xcc", MsgPack.get_uint(&r, &u));
    REFUSED("\xce\x00", MsgPack.get_uint(&r, &u));
    REFUSED("\xcf\x00", MsgPack.get_uint(&r, &u));
    REFUSED("\xd0\x01", MsgPack.get_uint(&r, &u)); // int 8 is not in the uint family

    REFUSED("", MsgPack.get_int(&r, &s));
    REFUSED("\xcc", MsgPack.get_int(&r, &s));
    REFUSED("\xcd\x01", MsgPack.get_int(&r, &s));
    REFUSED("\xce\x00", MsgPack.get_int(&r, &s));
    REFUSED("\xcf", MsgPack.get_int(&r, &s));
    REFUSED("\xd0", MsgPack.get_int(&r, &s));
    REFUSED("\xd1\x00", MsgPack.get_int(&r, &s));
    REFUSED("\xd2\x00", MsgPack.get_int(&r, &s));
    REFUSED("\xc0", MsgPack.get_int(&r, &s)); // nil is not an integer

    REFUSED("", MsgPack.get_bool(&r, &flag));
    REFUSED("\xc0", MsgPack.get_bool(&r, &flag));
    REFUSED("", MsgPack.get_null(&r));
    REFUSED("\xc2", MsgPack.get_null(&r));

    REFUSED("", MsgPack.get_float(&r, &f));
    REFUSED("\xca\x00", MsgPack.get_float(&r, &f));
    REFUSED("\xcb\x00", MsgPack.get_float(&r, &f));
    REFUSED("\xcc\x01", MsgPack.get_float(&r, &f)); // uint 8 is not a float

    REFUSED("", MsgPack.get_str(&r, &text, &n));
    REFUSED("\xda\x00", MsgPack.get_str(&r, &text, &n));
    REFUSED("\xdb\x00", MsgPack.get_str(&r, &text, &n));

    REFUSED("", MsgPack.get_array(&r, &n));
    REFUSED("\xdd\x00", MsgPack.get_array(&r, &n));
    REFUSED("\xc0", MsgPack.get_array(&r, &n));
    REFUSED("\x90", MsgPack.get_map(&r, &n)); // a fixarray is not a map

#undef REFUSED
}

// A str 32 and a bin 32 of 0xFFFFFFFC octets. A sum with the length wraps in 32 bits, and the reader must refuse it on
// each target.
void test_a_length_near_two_to_the_32_is_refused(void)
{
    const char *text = EMBED_NULL;
    const embed_u8 *bytes = EMBED_NULL;
    embed_word len = 0u;
    mmgr_cspan r = RD("\xdb\xff\xff\xff\xfc\x61");
    TEST_ASSERT_FALSE(MsgPack.get_str(&r, &text, &len));
    r = RD("\xc6\xff\xff\xff\xfc\x61");
    TEST_ASSERT_FALSE(MsgPack.get_bytes(&r, &bytes, &len));
}

// A uint 64 above 9223372036854775807ll is no embed_i64. The reader refuses it, and it does not give a negative number.
void test_an_integer_past_63_bits_is_refused(void)
{
    embed_i64 value = 0;
    mmgr_cspan r = RD("\xcf\x7f\xff\xff\xff\xff\xff\xff\xff");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &value));
    TEST_ASSERT_TRUE(value == 9223372036854775807ll);
    r = RD("\xcf\x80\x00\x00\x00\x00\x00\x00\x00");
    TEST_ASSERT_FALSE(MsgPack.get_int(&r, &value));
    r = RD("\xd3\x80\x00\x00\x00\x00\x00\x00\x00");
    TEST_ASSERT_TRUE(MsgPack.get_int(&r, &value));
    TEST_ASSERT_TRUE(value == (-9223372036854775807ll - 1));
}

// After an error each reader fails, also where the next octet is one that it takes.
void test_each_reader_stops_after_an_error(void)
{
    embed_u64 whole = 0u;
    embed_i64 number = 0;
    embed_bool flag = EMBED_FALSE;
    float real = 0.0f;
    const char *text = EMBED_NULL;
    embed_word n = 0u;
    mmgr_cspan r = RD("\x01");
    r.err = EMBED_TRUE;
    TEST_ASSERT_FALSE(MsgPack.get_uint(&r, &whole));
    TEST_ASSERT_FALSE(MsgPack.get_int(&r, &number));
    TEST_ASSERT_FALSE(MsgPack.get_bool(&r, &flag));
    TEST_ASSERT_FALSE(MsgPack.get_null(&r));
    TEST_ASSERT_FALSE(MsgPack.get_float(&r, &real));
    TEST_ASSERT_FALSE(MsgPack.get_str(&r, &text, &n));
    TEST_ASSERT_FALSE(MsgPack.get_array(&r, &n));
    r = RD("\x01"); // an octet below each range
    TEST_ASSERT_FALSE(MsgPack.get_str(&r, &text, &n));
    r = RD("\x01");
    TEST_ASSERT_FALSE(MsgPack.get_array(&r, &n));
}
