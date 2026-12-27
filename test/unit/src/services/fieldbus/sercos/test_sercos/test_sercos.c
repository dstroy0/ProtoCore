// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Sercos IDN and telegram codec (services/fieldbus/sercos/sercos.h).
//
// The IDN half has a published source. Two published documents agree on the 16-bit IDN bit ranges:
//
// - Phoenix Contact "sercos System Manual for I/O Devices", UM EN SERCOS SYS, order 8336_en_00.
//   See Figure 2-6 "sercos parameter model", Figure 2-7 "IDN structure" and Table 8-1 "Numbering of
//   the IDNs". Bits 11-0 are the data block number, 0-4095. Bits 14-12 are the parameter set (PS),
//   0-7. Bit 15 is the S/P parameter: 0 is standard data (S), and 1 is product-specific data (P).
// - OPC UA for SERCOS Devices, OPC 30100 v1.2 (OPC Foundation with Sercos International), sec
//   3.3.5 "Sercos Parameter (32-Bit IDN)". It publishes the symbolic notation
//   `<S/P>-<PS>-<DBN>.<SI>.<SE>`, and what each field means.
//
// The main case is test_idn_symbolic_names. Every expected word is the sum of the three published
// fields at those bit positions, and the comment shows the addition. Thus S-0-0100 is 0x0064,
// because the S bit is 0, the parameter set is 0, and 100 decimal is 0x064.
//
// The telegram half has NO published source, and asserts properties only. The document for the
// wire frame is the Sercos III Communication Specification of Sercos International (IEC 61784-2
// CP16 / IEC 61158 Type 19). Only members can get it, and this project does not have it. Thus no
// case below asserts a field offset, a header length or a telegram type number as a wire value.
//
// The cases assert these properties:
//
// - round-trip identity;
// - a frame is a fixed-size header plus its payload;
// - the cycle field carries all 65536 values, and the phase octet all 256;
// - the two defined types are different;
// - the codec refuses an undefined type in both directions;
// - the bounds refusals.
//
// The same Phoenix Contact manual has a different layout. See its Figure 3-1 "General telegram
// structure for sercos MDT and AT telegrams", and its Table 3-1 "sercos type structure". They put a
// 6-octet sercos header (MST) inside the EtherType 0x88CD frame. The manual encodes MDT versus AT as
// bit 6 of the first octet ("6 MDT or AT, 0: MDT, 1: AT"), and not as the whole octet. The file
// sercos.h documents its own reduced 4-octet [type][phase][cycle:2] header. A vendor system manual
// is not the specification that governs.
//
// Thus the cases carry the frame constants, and do not assert them against it. This comment
// records the conflict.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/sercos/sercos.h"

#include <unity.h>

static embed_u8 sercos_work[16]; // the borrow an entry takes; Sercos never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Table 8-1 of UM EN SERCOS SYS gives the numbers of the 16-bit IDN. Thus the word is
// (S/P << 15) + (PS << 12) + DBN, and each symbolic name below is this sum:
//
// ```
//   bit 15    S/P parameter, 0 = standard (S), 1 = product-specific (P)
//   bit 14-12 parameter record, 0-7
//   bit 11-0  data block number, 0-4095
//
//   S-0-0100  0 + 0      + 0x064  = 0x0064
//   S-0-0001  0 + 0      + 0x001  = 0x0001
//   S-0-0000  0 + 0      + 0x000  = 0x0000
//   P-0-0100  0x8000 + 0 + 0x064  = 0x8064
//   S-1-0100  0 + 0x1000 + 0x064  = 0x1064
//   S-7-4095  0 + 0x7000 + 0x0FFF = 0x7FFF
//   P-7-4095  0x8000 + 0x7000 + 0x0FFF = 0xFFFF
// ```
//   P-0-0000  0x8000 + 0 + 0      = 0x8000
void test_idn_symbolic_names(void)
{
    struct
    {
        embed_bool product;
        embed_u8 set;
        embed_u16 block;
        embed_u16 idn;
    } static const CASES[] = {
        {EMBED_FALSE, 0, 100, 0x0064}, {EMBED_FALSE, 0, 1, 0x0001},   {EMBED_FALSE, 0, 0, 0x0000},
        {EMBED_TRUE, 0, 100, 0x8064},  {EMBED_FALSE, 1, 100, 0x1064}, {EMBED_FALSE, 7, 4095, 0x7FFF},
        {EMBED_TRUE, 7, 4095, 0xFFFF}, {EMBED_TRUE, 0, 0, 0x8000},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        SercosV.idn_args.is_product = CASES[i].product;
        SercosV.idn_args.param_set = CASES[i].set;
        SercosV.idn_args.data_block = CASES[i].block;
        Sercos.idn(sercos_work);
        embed_u16 got = SercosV.value;
        TEST_ASSERT_EQUAL_HEX16(CASES[i].idn, got);

        embed_bool p = EMBED_FALSE;
        embed_u8 s = 0xFF;
        embed_u16 b = 0xFFFF;
        SercosV.idn_parse_args.idn = CASES[i].idn;
        SercosV.idn_parse_args.is_product = &p;
        SercosV.idn_parse_args.param_set = &s;
        SercosV.idn_parse_args.data_block = &b;
        Sercos.idn_parse(sercos_work);
        TEST_ASSERT_EQUAL_INT(CASES[i].product ? 1 : 0, p ? 1 : 0);
        TEST_ASSERT_EQUAL_UINT8(CASES[i].set, s);
        TEST_ASSERT_EQUAL_UINT16(CASES[i].block, b);
    }
}

// Each field alone, at the bit range that Table 8-1 gives it:
//
// ```
//   S/P at bit 15 alone            -> 1 << 15            = 0x8000
//   parameter set 7 at bits 14-12  -> 7 << 12            = 0x7000
//   data block 4095 at bits 11-0   -> 4095               = 0x0FFF
// ```
//
// The three are disjoint (pairwise AND is zero), and together fill the whole word (0x8000 | 0x7000 | 0x0FFF = 0xFFFF).
// Thus no field overlaps another.
void test_idn_fields_are_disjoint_and_tile_the_word(void)
{
    SercosV.idn_args.is_product = EMBED_TRUE;
    SercosV.idn_args.param_set = 0;
    SercosV.idn_args.data_block = 0;
    Sercos.idn(sercos_work);
    const embed_u16 sp = SercosV.value;
    SercosV.idn_args.is_product = EMBED_FALSE;
    SercosV.idn_args.param_set = 7;
    SercosV.idn_args.data_block = 0;
    Sercos.idn(sercos_work);
    const embed_u16 ps = SercosV.value;
    SercosV.idn_args.is_product = EMBED_FALSE;
    SercosV.idn_args.param_set = 0;
    SercosV.idn_args.data_block = 4095;
    Sercos.idn(sercos_work);
    const embed_u16 dbn = SercosV.value;

    TEST_ASSERT_EQUAL_HEX16(0x8000, sp);
    TEST_ASSERT_EQUAL_HEX16(0x7000, ps);
    TEST_ASSERT_EQUAL_HEX16(0x0FFF, dbn);

    TEST_ASSERT_EQUAL_HEX16(0x0000, sp & ps);
    TEST_ASSERT_EQUAL_HEX16(0x0000, sp & dbn);
    TEST_ASSERT_EQUAL_HEX16(0x0000, ps & dbn);
    TEST_ASSERT_EQUAL_HEX16(0xFFFF, (embed_u16)(sp | ps | dbn));
}

// An argument wider than the field from Table 8-1 cannot get into the next field. A parameter set above 7 does not
// change the S/P bit and the data block number. A data block number above 4095 does not change the S/P bit and the
// parameter set.
void test_an_over_wide_argument_stays_in_its_own_field(void)
{
    for (unsigned set = 8; set < 256; set++)
    {
        SercosV.idn_args.is_product = EMBED_FALSE;
        SercosV.idn_args.param_set = (embed_u8)set;
        SercosV.idn_args.data_block = 0x0ABC;
        Sercos.idn(sercos_work);
        const embed_u16 v = SercosV.value;
        TEST_ASSERT_EQUAL_HEX16(0x0000, (embed_u16)(v & 0x8000));
        TEST_ASSERT_EQUAL_HEX16(0x0ABC, (embed_u16)(v & 0x0FFF));
    }
    for (embed_u32 block = 0x1000; block <= 0xFFFF; block += 0x111)
    {
        SercosV.idn_args.is_product = EMBED_TRUE;
        SercosV.idn_args.param_set = 5;
        SercosV.idn_args.data_block = (embed_u16)block;
        Sercos.idn(sercos_work);
        const embed_u16 v = SercosV.value;
        TEST_ASSERT_EQUAL_HEX16(0x8000, (embed_u16)(v & 0x8000));
        TEST_ASSERT_EQUAL_HEX16(0x5000, (embed_u16)(v & 0x7000));
    }
}

// Decode then re-encode is the identity on every one of the 65536 words. Thus the three fields lose
// no bit and claim none twice.
void test_idn_round_trip_over_every_word(void)
{
    for (embed_u32 v = 0; v <= 0xFFFFu; v++)
    {
        embed_bool p = EMBED_FALSE;
        embed_u8 s = 0;
        embed_u16 b = 0;
        SercosV.idn_parse_args.idn = (embed_u16)v;
        SercosV.idn_parse_args.is_product = &p;
        SercosV.idn_parse_args.param_set = &s;
        SercosV.idn_parse_args.data_block = &b;
        Sercos.idn_parse(sercos_work);
        SercosV.idn_args.is_product = p;
        SercosV.idn_args.param_set = s;
        SercosV.idn_args.data_block = b;
        Sercos.idn(sercos_work);
        TEST_ASSERT_EQUAL_HEX16((embed_u16)v, SercosV.value);
    }
}

// sercos.h: "Decode a SERCOS IDN into its parts (any out-pointer may be null)". A null output must not change the
// others. 0x9064 is P-1-0100: 0x8000 + 0x1000 + 0x064.
void test_idn_parse_accepts_null_outputs(void)
{
    embed_u8 s = 0;
    embed_u16 b = 0;
    embed_bool p = EMBED_FALSE;

    SercosV.idn_parse_args.idn = 0x9064;
    SercosV.idn_parse_args.is_product = EMBED_NULL;
    SercosV.idn_parse_args.param_set = &s;
    SercosV.idn_parse_args.data_block = &b;
    Sercos.idn_parse(sercos_work);
    TEST_ASSERT_EQUAL_UINT8(1, s);
    TEST_ASSERT_EQUAL_UINT16(100, b);

    SercosV.idn_parse_args.idn = 0x9064;
    SercosV.idn_parse_args.is_product = &p;
    SercosV.idn_parse_args.param_set = EMBED_NULL;
    SercosV.idn_parse_args.data_block = &b;
    Sercos.idn_parse(sercos_work);
    TEST_ASSERT_TRUE(p);
    TEST_ASSERT_EQUAL_UINT16(100, b);

    SercosV.idn_parse_args.idn = 0x9064;
    SercosV.idn_parse_args.is_product = &p;
    SercosV.idn_parse_args.param_set = &s;
    SercosV.idn_parse_args.data_block = EMBED_NULL;
    Sercos.idn_parse(sercos_work);
    TEST_ASSERT_TRUE(p);
    TEST_ASSERT_EQUAL_UINT8(1, s);

    SercosV.idn_parse_args.idn = 0x9064;
    SercosV.idn_parse_args.is_product = EMBED_NULL;
    SercosV.idn_parse_args.param_set = EMBED_NULL;
    SercosV.idn_parse_args.data_block = EMBED_NULL;
    Sercos.idn_parse(sercos_work);
}

// The header is the length of an empty telegram, measured and not named. Every telegram is that header, then its
// payload. Thus the built length grows one for one with the payload. The parsed payload length is the built length less
// the header.
static embed_word header_length(void)
{
    embed_u8 out[8];
    SercosV.build_args.type = SERCOS_TEL_MDT;
    SercosV.build_args.phase = 0;
    SercosV.build_args.cycle = 0;
    SercosV.build_args.data = EMBED_NULL;
    SercosV.build_args.data_len = 0;
    SercosV.build_args.out = out;
    SercosV.build_args.cap = EMBED_SIZEOF(out);
    Sercos.build(sercos_work);
    return SercosV.n;
}

void test_a_telegram_is_a_fixed_header_plus_its_payload(void)
{
    const embed_word hdr = header_length();
    TEST_ASSERT_TRUE(hdr > 0);

    static const embed_u8 TYPES[2] = {SERCOS_TEL_MDT, SERCOS_TEL_AT};
    embed_u8 pdo[32];
    for (embed_word i = 0; i < EMBED_SIZEOF(pdo); i++)
    {
        pdo[i] = (embed_u8)(i * 11 + 5);
    }

    for (embed_word t = 0; t < 2; t++)
    {
        for (embed_word len = 0; len <= EMBED_SIZEOF(pdo); len++)
        {
            embed_u8 out[64];
            SercosV.build_args.type = TYPES[t];
            SercosV.build_args.phase = 0x04;
            SercosV.build_args.cycle = 0xBEEF;
            SercosV.build_args.data = len ? pdo : EMBED_NULL;
            SercosV.build_args.data_len = len;
            SercosV.build_args.out = out;
            SercosV.build_args.cap = EMBED_SIZEOF(out);
            Sercos.build(sercos_work);
            const embed_word n = SercosV.n;
            TEST_ASSERT_EQUAL_UINT(hdr + len, n);

            SercosTelegram s;
            SercosV.parse_args.frame = out;
            SercosV.parse_args.len = n;
            SercosV.parse_args.out = &s;
            Sercos.parse(sercos_work);
            TEST_ASSERT_TRUE(SercosV.ok);
            TEST_ASSERT_EQUAL_UINT(len, s.data_len);
        }
    }
}

// Build then parse returns every field of the builder input. That holds for both telegram types, and every payload
// length up to 32. sercos.h says that the parsed data "points into the input". Thus the payload pointer must be inside
// the frame just past the header, and not in a copy.
void test_telegram_round_trip(void)
{
    const embed_word hdr = header_length();
    static const embed_u8 TYPES[2] = {SERCOS_TEL_MDT, SERCOS_TEL_AT};
    embed_u8 pdo[32];
    for (embed_word i = 0; i < EMBED_SIZEOF(pdo); i++)
    {
        pdo[i] = (embed_u8)(i * 11 + 5);
    }

    for (embed_word t = 0; t < 2; t++)
    {
        for (embed_word len = 0; len <= EMBED_SIZEOF(pdo); len++)
        {
            embed_u8 out[64];
            SercosV.build_args.type = TYPES[t];
            SercosV.build_args.phase = 0x04;
            SercosV.build_args.cycle = 0xBEEF;
            SercosV.build_args.data = len ? pdo : EMBED_NULL;
            SercosV.build_args.data_len = len;
            SercosV.build_args.out = out;
            SercosV.build_args.cap = EMBED_SIZEOF(out);
            Sercos.build(sercos_work);
            const embed_word n = SercosV.n;

            SercosTelegram s;
            SercosV.parse_args.frame = out;
            SercosV.parse_args.len = n;
            SercosV.parse_args.out = &s;
            Sercos.parse(sercos_work);
            TEST_ASSERT_TRUE(SercosV.ok);
            TEST_ASSERT_EQUAL_HEX8(TYPES[t], s.type);
            TEST_ASSERT_EQUAL_HEX8(0x04, s.phase);
            TEST_ASSERT_EQUAL_HEX16(0xBEEF, s.cycle);
            TEST_ASSERT_EQUAL_UINT(len, s.data_len);
            if (len)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(pdo, s.data, len);
                TEST_ASSERT_EQUAL_PTR(out + hdr, s.data);
            }
            else
            {
                TEST_ASSERT_NULL(s.data);
            }
        }
    }
}

// A master telegram and a drive telegram must not encode to the same octet. If they do, a receiver cannot tell the
// direction of a frame.
void test_the_two_telegram_types_are_distinct(void)
{
    TEST_ASSERT_NOT_EQUAL_UINT8(SERCOS_TEL_MDT, SERCOS_TEL_AT);

    embed_u8 mdt[8];
    embed_u8 at[8];
    SercosV.build_args.type = SERCOS_TEL_MDT;
    SercosV.build_args.phase = 0;
    SercosV.build_args.cycle = 0;
    SercosV.build_args.data = EMBED_NULL;
    SercosV.build_args.data_len = 0;
    SercosV.build_args.out = mdt;
    SercosV.build_args.cap = EMBED_SIZEOF(mdt);
    Sercos.build(sercos_work);
    const embed_word n = SercosV.n;
    SercosV.build_args.type = SERCOS_TEL_AT;
    SercosV.build_args.phase = 0;
    SercosV.build_args.cycle = 0;
    SercosV.build_args.data = EMBED_NULL;
    SercosV.build_args.data_len = 0;
    SercosV.build_args.out = at;
    SercosV.build_args.cap = EMBED_SIZEOF(at);
    Sercos.build(sercos_work);
    TEST_ASSERT_EQUAL_UINT(n, SercosV.n);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (mdt), .other = (at), .bytes = (n))) != 0);

    SercosTelegram s;
    SercosV.parse_args.frame = mdt;
    SercosV.parse_args.len = n;
    SercosV.parse_args.out = &s;
    Sercos.parse(sercos_work);
    TEST_ASSERT_TRUE(SercosV.ok);
    TEST_ASSERT_EQUAL_HEX8(SERCOS_TEL_MDT, s.type);
    SercosV.parse_args.frame = at;
    SercosV.parse_args.len = n;
    SercosV.parse_args.out = &s;
    Sercos.parse(sercos_work);
    TEST_ASSERT_TRUE(SercosV.ok);
    TEST_ASSERT_EQUAL_HEX8(SERCOS_TEL_AT, s.type);
}

// The cycle count is a 16-bit field. Thus every value of a 16-bit field must come back unchanged, also the values that
// differ only in the high octet.
void test_cycle_count_carries_every_sixteen_bit_value(void)
{
    embed_u8 out[8];
    SercosTelegram s;
    for (embed_u32 c = 0; c <= 0xFFFFu; c++)
    {
        SercosV.build_args.type = SERCOS_TEL_MDT;
        SercosV.build_args.phase = 0;
        SercosV.build_args.cycle = (embed_u16)c;
        SercosV.build_args.data = EMBED_NULL;
        SercosV.build_args.data_len = 0;
        SercosV.build_args.out = out;
        SercosV.build_args.cap = EMBED_SIZEOF(out);
        Sercos.build(sercos_work);
        const embed_word n = SercosV.n;
        SercosV.parse_args.frame = out;
        SercosV.parse_args.len = n;
        SercosV.parse_args.out = &s;
        Sercos.parse(sercos_work);
        TEST_ASSERT_TRUE(SercosV.ok);
        TEST_ASSERT_EQUAL_HEX16((embed_u16)c, s.cycle);
    }
}

// The codec carries the phase octet whole: all 256 values come back unchanged.
void test_phase_octet_carries_every_value(void)
{
    embed_u8 out[8];
    SercosTelegram s;
    for (unsigned p = 0; p < 256; p++)
    {
        SercosV.build_args.type = SERCOS_TEL_AT;
        SercosV.build_args.phase = (embed_u8)p;
        SercosV.build_args.cycle = 1;
        SercosV.build_args.data = EMBED_NULL;
        SercosV.build_args.data_len = 0;
        SercosV.build_args.out = out;
        SercosV.build_args.cap = EMBED_SIZEOF(out);
        Sercos.build(sercos_work);
        const embed_word n = SercosV.n;
        SercosV.parse_args.frame = out;
        SercosV.parse_args.len = n;
        SercosV.parse_args.out = &s;
        Sercos.parse(sercos_work);
        TEST_ASSERT_TRUE(SercosV.ok);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)p, s.phase);
    }
}

// sercos.h: build takes "SERCOS_TEL_MDT or SERCOS_TEL_AT", and parse returns "true if len >= 4 and the type is MDT/AT".
// The codec refuses every other octet in the type position, in both directions. Thus it neither makes nor accepts an
// undefined telegram.
void test_only_the_two_defined_types_are_accepted(void)
{
    const embed_word hdr = header_length();
    embed_u8 out[8];
    SercosTelegram s;
    for (unsigned t = 0; t < 256; t++)
    {
        const embed_bool defined = (t == SERCOS_TEL_MDT || t == SERCOS_TEL_AT) ? EMBED_TRUE : EMBED_FALSE;

        SercosV.build_args.type = (embed_u8)t;
        SercosV.build_args.phase = 0;
        SercosV.build_args.cycle = 0;
        SercosV.build_args.data = EMBED_NULL;
        SercosV.build_args.data_len = 0;
        SercosV.build_args.out = out;
        SercosV.build_args.cap = EMBED_SIZEOF(out);
        Sercos.build(sercos_work);
        const embed_word n = SercosV.n;
        embed_u8 frame[8];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (frame), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(frame)));
        frame[0] = (embed_u8)t;

        if (defined)
        {
            TEST_ASSERT_EQUAL_UINT(hdr, n);
            SercosV.parse_args.frame = frame;
            SercosV.parse_args.len = hdr;
            SercosV.parse_args.out = &s;
            Sercos.parse(sercos_work);
            TEST_ASSERT_TRUE(SercosV.ok);
        }
        else
        {
            TEST_ASSERT_EQUAL_UINT(0u, n);
            SercosV.parse_args.frame = frame;
            SercosV.parse_args.len = hdr;
            SercosV.parse_args.out = &s;
            Sercos.parse(sercos_work);
            TEST_ASSERT_FALSE(SercosV.ok);
        }
    }
}

// A frame shorter than the header is not a telegram. A buffer smaller than header plus payload cannot hold one. A null
// pointer is neither.
void test_bounds_refusals(void)
{
    const embed_word hdr = header_length();
    embed_u8 out[16];
    SercosTelegram s;
    static const embed_u8 PDO[4] = {1, 2, 3, 4};

    embed_u8 frame[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frame), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(frame)));
    frame[0] = SERCOS_TEL_MDT;
    frame[1] = 0x02;
    for (embed_word n = 0; n < hdr; n++)
    {
        SercosV.parse_args.frame = frame;
        SercosV.parse_args.len = n;
        SercosV.parse_args.out = &s;
        Sercos.parse(sercos_work);
        TEST_ASSERT_FALSE(SercosV.ok);
    }
    SercosV.parse_args.frame = frame;
    SercosV.parse_args.len = hdr;
    SercosV.parse_args.out = &s;
    Sercos.parse(sercos_work);
    TEST_ASSERT_TRUE(SercosV.ok);
    SercosV.parse_args.frame = EMBED_NULL;
    SercosV.parse_args.len = hdr;
    SercosV.parse_args.out = &s;
    Sercos.parse(sercos_work);
    TEST_ASSERT_FALSE(SercosV.ok);
    SercosV.parse_args.frame = frame;
    SercosV.parse_args.len = hdr;
    SercosV.parse_args.out = EMBED_NULL;
    Sercos.parse(sercos_work);
    TEST_ASSERT_FALSE(SercosV.ok);

    for (embed_word cap = 0; cap < hdr + EMBED_SIZEOF(PDO); cap++)
    {
        SercosV.build_args.type = SERCOS_TEL_MDT;
        SercosV.build_args.phase = 0;
        SercosV.build_args.cycle = 0;
        SercosV.build_args.data = PDO;
        SercosV.build_args.data_len = EMBED_SIZEOF(PDO);
        SercosV.build_args.out = out;
        SercosV.build_args.cap = cap;
        Sercos.build(sercos_work);
        TEST_ASSERT_EQUAL_UINT(0u, SercosV.n);
    }
    SercosV.build_args.type = SERCOS_TEL_MDT;
    SercosV.build_args.phase = 0;
    SercosV.build_args.cycle = 0;
    SercosV.build_args.data = PDO;
    SercosV.build_args.data_len = EMBED_SIZEOF(PDO);
    SercosV.build_args.out = out;
    SercosV.build_args.cap = hdr + EMBED_SIZEOF(PDO);
    Sercos.build(sercos_work);
    TEST_ASSERT_EQUAL_UINT(hdr + EMBED_SIZEOF(PDO), SercosV.n);
    SercosV.build_args.type = SERCOS_TEL_MDT;
    SercosV.build_args.phase = 0;
    SercosV.build_args.cycle = 0;
    SercosV.build_args.data = EMBED_NULL;
    SercosV.build_args.data_len = 4;
    SercosV.build_args.out = out;
    SercosV.build_args.cap = EMBED_SIZEOF(out);
    Sercos.build(sercos_work);
    TEST_ASSERT_EQUAL_UINT(0u, SercosV.n);
    SercosV.build_args.type = SERCOS_TEL_MDT;
    SercosV.build_args.phase = 0;
    SercosV.build_args.cycle = 0;
    SercosV.build_args.data = EMBED_NULL;
    SercosV.build_args.data_len = 0;
    SercosV.build_args.out = EMBED_NULL;
    SercosV.build_args.cap = EMBED_SIZEOF(out);
    Sercos.build(sercos_work);
    TEST_ASSERT_EQUAL_UINT(0u, SercosV.n);
}

// One cycle of the exchange in sercos.h. The master sends a setpoint in an MDT, and the drive answers with an actual
// value in an AT. The two IDNs name the parameters that the telegrams carry. From Table 8-1, the sums are S-0-0047 =
// 0 + 0 + 0x02F = 0x002F and S-0-0051 = 0 + 0 + 0x033 = 0x0033.
void test_mdt_at_exchange(void)
{
    embed_u8 buf[32];
    SercosTelegram s;

    SercosV.idn_args.is_product = EMBED_FALSE;
    SercosV.idn_args.param_set = 0;
    SercosV.idn_args.data_block = 47;
    Sercos.idn(sercos_work);
    TEST_ASSERT_EQUAL_HEX16(0x002F, SercosV.value);
    SercosV.idn_args.is_product = EMBED_FALSE;
    SercosV.idn_args.param_set = 0;
    SercosV.idn_args.data_block = 51;
    Sercos.idn(sercos_work);
    TEST_ASSERT_EQUAL_HEX16(0x0033, SercosV.value);

    static const embed_u8 SETPOINT[4] = {0x10, 0x27, 0x00, 0x00};
    SercosV.build_args.type = SERCOS_TEL_MDT;
    SercosV.build_args.phase = 4;
    SercosV.build_args.cycle = 1;
    SercosV.build_args.data = SETPOINT;
    SercosV.build_args.data_len = EMBED_SIZEOF(SETPOINT);
    SercosV.build_args.out = buf;
    SercosV.build_args.cap = EMBED_SIZEOF(buf);
    Sercos.build(sercos_work);
    embed_word n = SercosV.n;
    SercosV.parse_args.frame = buf;
    SercosV.parse_args.len = n;
    SercosV.parse_args.out = &s;
    Sercos.parse(sercos_work);
    TEST_ASSERT_TRUE(SercosV.ok);
    TEST_ASSERT_EQUAL_HEX8(SERCOS_TEL_MDT, s.type);
    TEST_ASSERT_EQUAL_HEX8(4, s.phase);
    TEST_ASSERT_EQUAL_HEX16(1, s.cycle);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SETPOINT), s.data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SETPOINT, s.data, EMBED_SIZEOF(SETPOINT));

    static const embed_u8 FEEDBACK[4] = {0x0F, 0x27, 0x00, 0x00};
    SercosV.build_args.type = SERCOS_TEL_AT;
    SercosV.build_args.phase = 4;
    SercosV.build_args.cycle = 1;
    SercosV.build_args.data = FEEDBACK;
    SercosV.build_args.data_len = EMBED_SIZEOF(FEEDBACK);
    SercosV.build_args.out = buf;
    SercosV.build_args.cap = EMBED_SIZEOF(buf);
    Sercos.build(sercos_work);
    n = SercosV.n;
    SercosV.parse_args.frame = buf;
    SercosV.parse_args.len = n;
    SercosV.parse_args.out = &s;
    Sercos.parse(sercos_work);
    TEST_ASSERT_TRUE(SercosV.ok);
    TEST_ASSERT_EQUAL_HEX8(SERCOS_TEL_AT, s.type);
    TEST_ASSERT_EQUAL_HEX16(1, s.cycle);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FEEDBACK), s.data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FEEDBACK, s.data, EMBED_SIZEOF(FEEDBACK));
}
