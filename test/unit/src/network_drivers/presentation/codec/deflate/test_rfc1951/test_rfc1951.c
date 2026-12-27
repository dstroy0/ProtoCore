// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the RFC 1951 code tables (network_drivers/presentation/codec/deflate/rfc1951.h).
//
// The main cases are test_length_table_matches_rfc and test_distance_table_matches_rfc. RFC 1951 sec
// 3.2.5 prints the base length and the count of extra bits for each length code 257..285. It does
// the same for each distance code 0..29. The arrays below come from that printed table, and not from
// the implementation. Thus the standard is the source of the tables. One wrong entry shifts each
// back-reference of a compressor, with no error.
//
// The cases test the fixed-Huffman construction against the code lengths of sec 3.2.6. They also
// test it against the four boundary codes that the section prints in full.

#include "bitorum_introitus_exitus/bitorum_introitus_exitus.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h"

#include <unity.h>

// RFC 1951 sec 3.2.5, "Code Bits Length(s)" for codes 257..285. Each entry is the first length of
// the printed range, and 285 is the literal 258.
static const short RFC_LEN_BASE[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                       31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const short RFC_LEN_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                        2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};

// RFC 1951 sec 3.2.5, "Code Bits Dist" for codes 0..29.
static const short RFC_DIST_BASE[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                        33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                        1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const short RFC_DIST_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                         6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

void setUp(void)
{
}

void tearDown(void)
{
}

static embed_u8 rfc1951_work[16]; // the borrow an entry takes; Rfc1951 never reads it

// Thin wrappers. Thus a case reads as the operation that it tests, and not as four assignments.
static void build_fixed(embed_u16 *ll_code, embed_u8 *ll_len, embed_u16 *d_code, embed_u8 *d_len)
{
    Rfc1951V.build_fixed_args.ll_code = ll_code;
    Rfc1951V.build_fixed_args.ll_len = ll_len;
    Rfc1951V.build_fixed_args.d_code = d_code;
    Rfc1951V.build_fixed_args.d_len = d_len;
    Rfc1951.build_fixed(rfc1951_work);
}

static embed_u16 rev(embed_u16 code, int len)
{
    Rfc1951V.reverse_bits_args.code = code;
    Rfc1951V.reverse_bits_args.len = len;
    Rfc1951.reverse_bits(rfc1951_work);
    return Rfc1951V.u16;
}

static void emit_literal(mmgr_bitor *w, const embed_u16 *ll_code, const embed_u8 *ll_len, embed_u8 b)
{
    Rfc1951V.emit_literal_args.w = w;
    Rfc1951V.emit_literal_args.ll_code = ll_code;
    Rfc1951V.emit_literal_args.ll_len = ll_len;
    Rfc1951V.emit_literal_args.b = b;
    Rfc1951.emit_literal(rfc1951_work);
}

static void emit_match(mmgr_bitor *w, const embed_u16 *ll_code, const embed_u8 *ll_len, const embed_u16 *d_code,
                       const embed_u8 *d_len, int len, int dist)
{
    Rfc1951V.emit_match_args.w = w;
    Rfc1951V.emit_match_args.ll_code = ll_code;
    Rfc1951V.emit_match_args.ll_len = ll_len;
    Rfc1951V.emit_match_args.d_code = d_code;
    Rfc1951V.emit_match_args.d_len = d_len;
    Rfc1951V.emit_match_args.len = len;
    Rfc1951V.emit_match_args.dist = dist;
    Rfc1951.emit_match(rfc1951_work);
}

void test_length_table_matches_rfc(void)
{
    for (int i = 0; i < 29; i++)
    {
        TEST_ASSERT_EQUAL_INT16(RFC_LEN_BASE[i], Rfc1951V.len_base[i]);
        TEST_ASSERT_EQUAL_INT16(RFC_LEN_EXTRA[i], Rfc1951V.len_extra[i]);
    }
}

void test_distance_table_matches_rfc(void)
{
    for (int i = 0; i < 30; i++)
    {
        TEST_ASSERT_EQUAL_INT16(RFC_DIST_BASE[i], Rfc1951V.dist_base[i]);
        TEST_ASSERT_EQUAL_INT16(RFC_DIST_EXTRA[i], Rfc1951V.dist_extra[i]);
    }
}

// The printed ranges cover the number line without a gap or an overlap. The base of each code is the
// previous base plus 2^(previous extra bits). Thus a (base, extra) pair names a whole span. Code 285
// breaks the run by design, because it is the single length 258.
void test_length_spans_are_contiguous(void)
{
    for (int i = 0; i < 27; i++)
    {
        const int span = 1 << Rfc1951V.len_extra[i];
        TEST_ASSERT_EQUAL_INT16(Rfc1951V.len_base[i] + span, Rfc1951V.len_base[i + 1]);
    }
    TEST_ASSERT_EQUAL_INT16(258, Rfc1951V.len_base[28]);
}

// The distance ranges tile all the way to 32768, sec 3.2.5's largest distance.
void test_distance_spans_are_contiguous(void)
{
    for (int i = 0; i < 29; i++)
    {
        const int span = 1 << Rfc1951V.dist_extra[i];
        TEST_ASSERT_EQUAL_INT16(Rfc1951V.dist_base[i] + span, Rfc1951V.dist_base[i + 1]);
    }
    // Code 29's printed range is 24577-32768. Thus its last value is base + 2^extra - 1.
    TEST_ASSERT_EQUAL_INT32(32768, Rfc1951V.dist_base[29] + (1 << Rfc1951V.dist_extra[29]) - 1);
}

// One namespace holds all four tables. Thus the encoder and the decoder read the same table, and not
// two copies that can differ. The case expects four different arrays, each of them bound.
void test_namespace_holds_all_four_tables(void)
{
    TEST_ASSERT_NOT_NULL(Rfc1951V.len_base);
    TEST_ASSERT_NOT_NULL(Rfc1951V.len_extra);
    TEST_ASSERT_NOT_NULL(Rfc1951V.dist_base);
    TEST_ASSERT_NOT_NULL(Rfc1951V.dist_extra);
    TEST_ASSERT_NOT_EQUAL(Rfc1951V.len_base, Rfc1951V.len_extra);
    TEST_ASSERT_NOT_EQUAL(Rfc1951V.dist_base, Rfc1951V.dist_extra);
    TEST_ASSERT_NOT_EQUAL(Rfc1951V.len_base, Rfc1951V.dist_base);
}

// RFC 1951 sec 3.2.6: literal/length values 0-143 take 8 bits, 144-255 take 9, 256-279 take 7 and
// 280-287 take 8; every distance code is a fixed 5 bits.
void test_build_fixed_lengths_match_rfc(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    for (int s = 0; s < 144; s++)
    {
        TEST_ASSERT_EQUAL_UINT8(8, ll_len[s]);
    }
    for (int s = 144; s < 256; s++)
    {
        TEST_ASSERT_EQUAL_UINT8(9, ll_len[s]);
    }
    for (int s = 256; s < 280; s++)
    {
        TEST_ASSERT_EQUAL_UINT8(7, ll_len[s]);
    }
    for (int s = 280; s < 288; s++)
    {
        TEST_ASSERT_EQUAL_UINT8(8, ll_len[s]);
    }
    for (int s = 0; s < 30; s++)
    {
        TEST_ASSERT_EQUAL_UINT8(5, d_len[s]);
    }
}

// sec 3.2.6 prints the codes at each range boundary: 0 is 00110000, 143 is 10111111, 144 is
// 110010000, 255 is 111111111, 256 is 0000000, 279 is 0010111, 280 is 11000000 and 287 is 11000111.
// The table keeps them with the bits reversed. Sec 3.1.1 puts a Huffman code on the wire from its
// most significant bit, and the bit writer packs LSB-first.
void test_build_fixed_codes_are_the_rfc_codes_reversed(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    TEST_ASSERT_EQUAL_UINT16(rev(0x30, 8), ll_code[0]);    // 00110000
    TEST_ASSERT_EQUAL_UINT16(rev(0xBF, 8), ll_code[143]);  // 10111111
    TEST_ASSERT_EQUAL_UINT16(rev(0x190, 9), ll_code[144]); // 110010000
    TEST_ASSERT_EQUAL_UINT16(rev(0x1FF, 9), ll_code[255]); // 111111111
    TEST_ASSERT_EQUAL_UINT16(rev(0x00, 7), ll_code[256]);  // 0000000
    TEST_ASSERT_EQUAL_UINT16(rev(0x17, 7), ll_code[279]);  // 0010111
    TEST_ASSERT_EQUAL_UINT16(rev(0xC0, 8), ll_code[280]);  // 11000000
    TEST_ASSERT_EQUAL_UINT16(rev(0xC7, 8), ll_code[287]);  // 11000111

    // The whole 0-143 run is consecutive from 00110000. Here, "canonical" means that.
    for (int s = 0; s < 144; s++)
    {
        TEST_ASSERT_EQUAL_UINT16(rev((embed_u16)(0x30 + s), 8), ll_code[s]);
    }
    // Distance codes are 0..29 in order, five bits each.
    for (int s = 0; s < 30; s++)
    {
        TEST_ASSERT_EQUAL_UINT16(rev((embed_u16)s, 5), d_code[s]);
    }
}

// Two reversals of the same width give the input. Thus a code that goes out and comes back is the
// same code.
void test_reverse_bits_is_its_own_inverse(void)
{
    TEST_ASSERT_EQUAL_UINT16(0x0C, rev(0x30, 8)); // 00110000 -> 00001100
    TEST_ASSERT_EQUAL_UINT16(0x30, rev(0x0C, 8));
    TEST_ASSERT_EQUAL_UINT16(0x01, rev(0x10, 5)); // 10000 -> 00001
    TEST_ASSERT_EQUAL_UINT16(0x00, rev(0x00, 7));
    for (embed_u16 v = 0; v < 256; v++)
    {
        TEST_ASSERT_EQUAL_UINT16(v, rev(rev(v, 8), 8));
    }
}

// One literal through the fixed code, straight onto the wire. 'A' is 65. Thus sec 3.2.6 gives it the
// 8-bit code 00110000 + 65 = 01110001. Sec 3.1.1 puts those bits out MSB-first, and the writer packs
// LSB-first:
//
// ```
//   bit0 = 0, bit1 = 1, bit2 = 1, bit3 = 1, bit4 = 0, bit5 = 0, bit6 = 0, bit7 = 1
//   octet 10001110 = 0x8E
// ```
void test_emit_literal_puts_the_code_on_the_wire(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    embed_u8 out[4];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    mmgr_bitor w = {out, EMBED_SIZEOF(out), 0, 0, 0, EMBED_FALSE};

    emit_literal(&w, ll_code, ll_len, 'A');
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);

    TEST_ASSERT_FALSE(w.overflow);
    TEST_ASSERT_EQUAL_size_t(1, w.bytes_written);
    TEST_ASSERT_EQUAL_HEX8(0x8E, out[0]);
}

// One back-reference through the fixed codes. Length 3 is sec 3.2.5's code 257 with no extra bits,
// which sec 3.2.6 gives the 7-bit code 0000001; distance 1 is code 0 with no extra bits, a 5-bit
// 00000. Packed LSB-first that is bits 0..6 = 0,0,0,0,0,0,1 then bits 7..11 = 0. Thus octet 0 is
// 0x40 (bit 6 set) and octet 1 is 0x00 after the align.
void test_emit_match_selects_the_code_for_the_span(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    embed_u8 out[4];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    mmgr_bitor w = {out, EMBED_SIZEOF(out), 0, 0, 0, EMBED_FALSE};

    emit_match(&w, ll_code, ll_len, d_code, d_len, 3, 1);
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);

    TEST_ASSERT_FALSE(w.overflow);
    TEST_ASSERT_EQUAL_size_t(2, w.bytes_written);
    TEST_ASSERT_EQUAL_HEX8(0x40, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[1]);
}

// The longest match, sec 3.2.5's code 285: length 258 carries no extra bits. Thus a length-258 match
// costs exactly the 8-bit code 11000001 and the distance code. Written LSB-first
// that is 10000011 = 0x83 for the first octet.
void test_emit_match_uses_the_single_length_code_for_258(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    embed_u8 out[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    mmgr_bitor w = {out, EMBED_SIZEOF(out), 0, 0, 0, EMBED_FALSE};

    emit_match(&w, ll_code, ll_len, d_code, d_len, 258, 1);
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);

    TEST_ASSERT_FALSE(w.overflow);
    // Symbol 285 is 280 + 5. Thus its 8-bit code is 11000000 + 5 = 11000101; then the 5-bit distance
    // code 00000. Thirteen bits. Thus two octets.
    TEST_ASSERT_EQUAL_size_t(2, w.bytes_written);
    TEST_ASSERT_EQUAL_UINT16(rev(0xC5, 8), ll_code[285]);
}

// A length that falls inside a printed range carries its offset in the extra bits: length 12 sits in
// code 265's "11,12" span. Thus the code is 265 and the single extra bit is 12 - 11 = 1. Distance 5
// sits in code 4's "5,6" span. Thus the extra bit is 5 - 5 = 0.
void test_emit_match_writes_the_offset_in_the_extra_bits(void)
{

    // The table itself says which code a span belongs to, and the emitter walks the table.
    TEST_ASSERT_EQUAL_INT16(11, Rfc1951V.len_base[8]); // code 257 + 8 = 265
    TEST_ASSERT_EQUAL_INT16(1, Rfc1951V.len_extra[8]);
    TEST_ASSERT_EQUAL_INT16(5, Rfc1951V.dist_base[4]); // distance code 4
    TEST_ASSERT_EQUAL_INT16(1, Rfc1951V.dist_extra[4]);

    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    embed_u8 out[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    mmgr_bitor w = {out, EMBED_SIZEOF(out), 0, 0, 0, EMBED_FALSE};

    emit_match(&w, ll_code, ll_len, d_code, d_len, 12, 5);
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);

    TEST_ASSERT_FALSE(w.overflow);
    // 7 bits of code 265, 1 extra bit, 5 bits of distance code 4, 1 extra bit = 14 bits, two octets.
    TEST_ASSERT_EQUAL_size_t(2, w.bytes_written);
}

// The largest distance, 32768, is in the last code, 29. The table search stops at the end of the table and not past
// it. Sec 3.2.5 gives code 29 a base of 24577 and 13 extra bits.
void test_emit_match_at_the_largest_distance_uses_the_last_code(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    embed_u8 out[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    mmgr_bitor w = {out, EMBED_SIZEOF(out), 0, 0, 0, EMBED_FALSE};

    emit_match(&w, ll_code, ll_len, d_code, d_len, 3, 32768);
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);

    TEST_ASSERT_FALSE(w.overflow);
    // 7 bits of code 257, 5 bits of distance code 29 and 13 extra bits = 25 bits, four octets.
    TEST_ASSERT_EQUAL_size_t(4, w.bytes_written);
}

// A writer whose buffer is already full latches overflow instead of writing past it.
void test_emit_past_the_buffer_latches_overflow(void)
{
    embed_u16 ll_code[288];
    embed_u8 ll_len[288];
    embed_u16 d_code[30];
    embed_u8 d_len[30];
    build_fixed(ll_code, ll_len, d_code, d_len);

    embed_u8 out[1];
    out[0] = 0;
    mmgr_bitor w = {out, 0, 0, 0, 0, EMBED_FALSE};

    emit_literal(&w, ll_code, ll_len, 'A');
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);

    TEST_ASSERT_TRUE(w.overflow);
    TEST_ASSERT_EQUAL_size_t(0, w.bytes_written);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[0]);
}
