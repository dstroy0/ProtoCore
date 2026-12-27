// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the PROFIBUS-DP FDL telegram codec (services/fieldbus/profibus/profibus.h).
//
// The source text is EN 50170 volume 2 / IEC 61158-4-3. PROFIBUS International sells it, and it is not
// in this tree. Thus each published value below comes from a secondary source that prints the field
// layout. The case that uses a value names its source:
//
// ```
//   [PBM]  PBMaster wiki, "profibus-fdl" - the FC octet bit table:
//          b7 Res (sender sets 0), b6 Frame Type (1 request / send-request, 0 acknowledgement /
//          response), b5 FCB, b4 FCV when b6 is 1, b3..b0 Function.
//   [FC]   felser.ch PROFIBUS Manual, "Function code" - the request function code numbers:
//          3 SDA_LOW, 4 SDN_LOW, 5 SDA_HIGH, 6 SDN_HIGH, 7 MSRD, 9 Request FDL Status,
//          12 SRD low, 13 SRD high, 14 Request Ident, 15 Request LSAP Status.
//          Beckhoff EL6731 "FDL interface" agrees, and prints SRD LOW 0x0C, SRD HIGH 0x0D.
//   [TF]   felser.ch PROFIBUS Manual, "Telegram formats" - SD1 0x10, SD2 0x68, SD3 0xA2, SD4 0xDC,
//          ED 0x16, SC 0xE5; "SC, SD1, SD2, SD3, SD4 and ED have a Hamming distance from each other
//          of 4 (HD=4)"; and the four telegram byte sequences.
//   [CS]   felser.ch PROFIBUS Manual, "Checksum" - the FCS is the "arithmetical sum of DA, SA, and
//          FC without start delimiter (SD) or end delimiter (ED) and disregarding sums carried over".
//   [LI]   felser.ch PROFIBUS Manual, "Length information" - LE/LEr count "DA, SA, FC and the PDU";
//          "The value ranges from 4 to 249, so that no more than 246 bytes can be transferred to the
//          PDU"; "No value <4 is allowed, because a telegram must comprise at least one DA, SA, FC
//          and a data byte"; "The longest telegram therefore comprises 255 bytes overall".
// ```
//
// Each golden telegram gives its FC as a literal, and not as the macro of the module. Its comment
// derives the literal from [PBM] + [FC]. The comment beside each FCS shows its sum.
//
// [LI] forbids LE < 4. The builder must refuse a zero-octet data unit, and the parser must refuse
// LE < 4. test_sd2_length_field_minimum_is_four tests both. Three more sources agree with [LI] on
// the range: embien.com "Profibus Fieldbus Data Link Layer", the automation-networks PROFIBUS
// glossary, and the telegram-format table of the Gantner IDL 101 manual. Each prints LE 4..249 over
// a 1..246 octet PDU.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/profibus/profibus.h"

#include <unity.h>

static embed_u8 profibus_work[16]; // the borrow an entry takes; Profibus never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static int popcount8(embed_u8 v)
{
    int n = 0;
    for (int b = 0; b < 8; b++)
    {
        n += (v >> b) & 1;
    }
    return n;
}

// Flip each bit of each octet in turn; a telegram with one corrupted bit must never parse. PROFIBUS
// FDL has a Hamming distance of 4 [TF]. Thus the check always detects a single-bit error.
static void every_single_bit_flip_is_refused(const embed_u8 *frame, embed_word len)
{
    embed_u8 f[16];
    PbTelegram t;
    for (embed_word i = 0; i < len; i++)
    {
        for (int b = 0; b < 8; b++)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f), .src = (frame), .bytes = (len));
            f[i] ^= (embed_u8)(1u << b);
            ProfibusV.parse_args.frame = f;
            ProfibusV.parse_args.len = len;
            ProfibusV.parse_args.out = &t;
            Profibus.parse(profibus_work);
            TEST_ASSERT_FALSE(ProfibusV.ok);
        }
    }
}

// [TF] prints the delimiters and states the four start delimiters differ from each other in at least
// four bits.
void test_delimiters_and_their_hamming_distance(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x10, PB_SD1);
    TEST_ASSERT_EQUAL_HEX8(0x68, PB_SD2);
    TEST_ASSERT_EQUAL_HEX8(0xA2, PB_SD3);
    TEST_ASSERT_EQUAL_HEX8(0xDC, PB_SD4);
    TEST_ASSERT_EQUAL_HEX8(0x16, PB_ED);

    static const embed_u8 SD[4] = {PB_SD1, PB_SD2, PB_SD3, PB_SD4};
    for (int i = 0; i < 4; i++)
    {
        for (int j = i + 1; j < 4; j++)
        {
            TEST_ASSERT_TRUE_MESSAGE(popcount8((embed_u8)(SD[i] ^ SD[j])) >= 4,
                                     "start delimiters closer than a Hamming distance of 4");
        }
    }
}

// [PBM] splits the FC octet into fields:
//
// ```
//   b7 Res = 0, b6 Frame Type = 1 for a request, b5 FCB, b4 FCV, b3..b0 Function
// ```
//
// [FC] gives the numbers of the functions that this module names:
//
// ```
//   Request FDL Status = 9  -> b3..b0 = 0x9
//   SRD low            = 12 -> b3..b0 = 0xC
//   SRD high           = 13 -> b3..b0 = 0xD
// ```
//
// FCB and FCV are state of each transaction. Thus only the reserved bit, the frame-type bit and the
// function nibble keep one value.
void test_frame_control_function_codes(void)
{
    static const embed_u8 REQUESTS[3] = {PB_FC_REQUEST_FDL_STATUS, PB_FC_SRD_LOW, PB_FC_SRD_HIGH};
    for (embed_word i = 0; i < EMBED_SIZEOF(REQUESTS); i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, (embed_u8)(REQUESTS[i] & 0x80u));
        TEST_ASSERT_EQUAL_HEX8(0x40, (embed_u8)(REQUESTS[i] & 0x40u));
    }
    TEST_ASSERT_EQUAL_HEX8(0x09, (embed_u8)(PB_FC_REQUEST_FDL_STATUS & 0x0Fu));
    TEST_ASSERT_EQUAL_HEX8(0x0C, (embed_u8)(PB_FC_SRD_LOW & 0x0Fu));
    TEST_ASSERT_EQUAL_HEX8(0x0D, (embed_u8)(PB_FC_SRD_HIGH & 0x0Fu));
}

// [CS]: the arithmetical sum of the body octets, carries discarded.
//
//   {0x03, 0x02, 0x49} = 3 + 2 + 73                 = 78  = 0x4E
//   {0xFF, 0xFF, 0x02} = 255 + 255 + 2 = 512, - 256 = 256, - 256 = 0
//   {0x80, 0x80, 0x80, 0x81} = 128 * 3 + 129 = 513, - 256 = 257, - 256 = 1
//   an empty body sums to 0
void test_fcs_is_the_arithmetic_sum_with_carries_discarded(void)
{
    static const embed_u8 A[3] = {0x03, 0x02, 0x49};
    ProfibusV.fcs_args.bytes = A;
    ProfibusV.fcs_args.len = 3;
    Profibus.fcs(profibus_work);
    TEST_ASSERT_EQUAL_HEX8(0x4E, ProfibusV.value);

    static const embed_u8 B[3] = {0xFF, 0xFF, 0x02};
    ProfibusV.fcs_args.bytes = B;
    ProfibusV.fcs_args.len = 3;
    Profibus.fcs(profibus_work);
    TEST_ASSERT_EQUAL_HEX8(0x00, ProfibusV.value);

    static const embed_u8 C[4] = {0x80, 0x80, 0x80, 0x81};
    ProfibusV.fcs_args.bytes = C;
    ProfibusV.fcs_args.len = 4;
    Profibus.fcs(profibus_work);
    TEST_ASSERT_EQUAL_HEX8(0x01, ProfibusV.value);

    ProfibusV.fcs_args.bytes = A;
    ProfibusV.fcs_args.len = 0;
    Profibus.fcs(profibus_work);
    TEST_ASSERT_EQUAL_HEX8(0x00, ProfibusV.value);
}

// [TF] telegram without data field: SD1 DA SA FC FCS ED, six octets.
//
// ```
//   SD1 = 0x10 [TF]
//   DA  = 0x03, SA = 0x02
//   FC  = Request FDL Status: b6 request + function 9 = 0x40 | 0x09 = 0x49 [PBM][FC]
//   FCS = 0x03 + 0x02 + 0x49 = 3 + 2 + 73 = 78 = 0x4E [CS]
//   ED  = 0x16 [TF]
// ```
void test_sd1_telegram(void)
{
    embed_u8 out[32];
    PbTelegram t;

    ProfibusV.build_sd1_args.da = 0x03;
    ProfibusV.build_sd1_args.sa = 0x02;
    ProfibusV.build_sd1_args.fc = 0x49;
    ProfibusV.build_sd1_args.out = out;
    ProfibusV.build_sd1_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd1(profibus_work);
    TEST_ASSERT_EQUAL_UINT(6u, ProfibusV.n);
    static const embed_u8 WANT[6] = {0x10, 0x03, 0x02, 0x49, 0x4E, 0x16};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    ProfibusV.parse_args.frame = WANT;
    ProfibusV.parse_args.len = EMBED_SIZEOF(WANT);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_TRUE(ProfibusV.ok);
    TEST_ASSERT_EQUAL_HEX8(PB_SD1, t.sd);
    TEST_ASSERT_EQUAL_HEX8(0x03, t.da);
    TEST_ASSERT_EQUAL_HEX8(0x02, t.sa);
    TEST_ASSERT_EQUAL_HEX8(0x49, t.fc);
    TEST_ASSERT_EQUAL_UINT(0u, t.data_len);
    TEST_ASSERT_NULL(t.data);

    every_single_bit_flip_is_refused(WANT, EMBED_SIZEOF(WANT));
}

// [TF] telegram with variable data length: SD2 LE LEr SD2 DA SA FC PDU FCS ED.
//
// ```
//   SD2 = 0x68, again after LEr [TF]
//   LE  = DA + SA + FC + PDU = 3 + 4 = 7, and LEr repeats it [LI]
//   DA  = 0x05, SA = 0x02
//   FC  = SRD low: b6 request + b5 FCB + function 12 = 0x40 | 0x20 | 0x0C = 0x6C [PBM][FC]
//   PDU = 0x11 0x22 0x33 0x44
//   FCS = 0x05 + 0x02 + 0x6C + 0x11 + 0x22 + 0x33 + 0x44
//       = 5 + 2 + 108 + 17 + 34 + 51 + 68 = 285, - 256 = 29 = 0x1D [CS]
//   ED  = 0x16 [TF]
//   total = 4 header + LE 7 + FCS + ED = 13 octets
// ```
void test_sd2_telegram(void)
{
    embed_u8 out[32];
    PbTelegram t;
    static const embed_u8 PDU[4] = {0x11, 0x22, 0x33, 0x44};

    ProfibusV.build_sd2_args.da = 0x05;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x6C;
    ProfibusV.build_sd2_args.data = PDU;
    ProfibusV.build_sd2_args.data_len = EMBED_SIZEOF(PDU);
    ProfibusV.build_sd2_args.out = out;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(13u, ProfibusV.n);
    static const embed_u8 WANT[13] = {0x68, 0x07, 0x07, 0x68, 0x05, 0x02, 0x6C, 0x11, 0x22, 0x33, 0x44, 0x1D, 0x16};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    ProfibusV.parse_args.frame = WANT;
    ProfibusV.parse_args.len = EMBED_SIZEOF(WANT);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_TRUE(ProfibusV.ok);
    TEST_ASSERT_EQUAL_HEX8(PB_SD2, t.sd);
    TEST_ASSERT_EQUAL_HEX8(0x05, t.da);
    TEST_ASSERT_EQUAL_HEX8(0x02, t.sa);
    TEST_ASSERT_EQUAL_HEX8(0x6C, t.fc);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PDU), t.data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PDU, t.data, EMBED_SIZEOF(PDU));

    every_single_bit_flip_is_refused(WANT, EMBED_SIZEOF(WANT));
}

// [TF] telegram with fixed data length: SD3 DA SA FC PDU FCS ED, the PDU exactly 8 octets.
//
// ```
//   SD3 = 0xA2 [TF]
//   DA  = 0x05, SA = 0x02
//   FC  = SRD high: b6 request + b5 FCB + b4 FCV + function 13
//       = 0x40 | 0x20 | 0x10 | 0x0D = 0x7D [PBM][FC]
//   PDU = 1 2 3 4 5 6 7 8, which sums to 36 = 0x24
//   FCS = 0x05 + 0x02 + 0x7D + 0x24 = 5 + 2 + 125 + 36 = 168 = 0xA8 [CS]
//   ED  = 0x16 [TF]
//   total = SD3 + DA + SA + FC + 8 + FCS + ED = 14 octets
// ```
void test_sd3_telegram(void)
{
    embed_u8 out[32];
    PbTelegram t;
    static const embed_u8 EIGHT[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    ProfibusV.build_sd3_args.da = 0x05;
    ProfibusV.build_sd3_args.sa = 0x02;
    ProfibusV.build_sd3_args.fc = 0x7D;
    ProfibusV.build_sd3_args.data = EIGHT;
    ProfibusV.build_sd3_args.out = out;
    ProfibusV.build_sd3_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd3(profibus_work);
    TEST_ASSERT_EQUAL_UINT(14u, ProfibusV.n);
    static const embed_u8 WANT[14] = {0xA2, 0x05, 0x02, 0x7D, 1, 2, 3, 4, 5, 6, 7, 8, 0xA8, 0x16};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    ProfibusV.parse_args.frame = WANT;
    ProfibusV.parse_args.len = EMBED_SIZEOF(WANT);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_TRUE(ProfibusV.ok);
    TEST_ASSERT_EQUAL_HEX8(PB_SD3, t.sd);
    TEST_ASSERT_EQUAL_HEX8(0x05, t.da);
    TEST_ASSERT_EQUAL_HEX8(0x02, t.sa);
    TEST_ASSERT_EQUAL_HEX8(0x7D, t.fc);
    TEST_ASSERT_EQUAL_UINT(8u, t.data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(EIGHT, t.data, 8);

    every_single_bit_flip_is_refused(WANT, EMBED_SIZEOF(WANT));
}

// The module's own FC macros must build the same telegrams the derived literals above build.
void test_frame_control_macros_build_the_derived_telegrams(void)
{
    embed_u8 a[32];
    embed_u8 b[32];
    static const embed_u8 EIGHT[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const embed_u8 PDU[4] = {0x11, 0x22, 0x33, 0x44};

    ProfibusV.build_sd1_args.da = 0x03;
    ProfibusV.build_sd1_args.sa = 0x02;
    ProfibusV.build_sd1_args.fc = 0x49;
    ProfibusV.build_sd1_args.out = a;
    ProfibusV.build_sd1_args.cap = EMBED_SIZEOF(a);
    Profibus.build_sd1(profibus_work);
    TEST_ASSERT_EQUAL_UINT(6u, ProfibusV.n);
    ProfibusV.build_sd1_args.da = 0x03;
    ProfibusV.build_sd1_args.sa = 0x02;
    ProfibusV.build_sd1_args.fc = PB_FC_REQUEST_FDL_STATUS;
    ProfibusV.build_sd1_args.out = b;
    ProfibusV.build_sd1_args.cap = EMBED_SIZEOF(b);
    Profibus.build_sd1(profibus_work);
    TEST_ASSERT_EQUAL_UINT(6u, ProfibusV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, 6);

    ProfibusV.build_sd2_args.da = 0x05;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x6C;
    ProfibusV.build_sd2_args.data = PDU;
    ProfibusV.build_sd2_args.data_len = EMBED_SIZEOF(PDU);
    ProfibusV.build_sd2_args.out = a;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(a);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(13u, ProfibusV.n);
    ProfibusV.build_sd2_args.da = 0x05;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = PB_FC_SRD_LOW;
    ProfibusV.build_sd2_args.data = PDU;
    ProfibusV.build_sd2_args.data_len = EMBED_SIZEOF(PDU);
    ProfibusV.build_sd2_args.out = b;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(b);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(13u, ProfibusV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, 13);

    ProfibusV.build_sd3_args.da = 0x05;
    ProfibusV.build_sd3_args.sa = 0x02;
    ProfibusV.build_sd3_args.fc = 0x7D;
    ProfibusV.build_sd3_args.data = EIGHT;
    ProfibusV.build_sd3_args.out = a;
    ProfibusV.build_sd3_args.cap = EMBED_SIZEOF(a);
    Profibus.build_sd3(profibus_work);
    TEST_ASSERT_EQUAL_UINT(14u, ProfibusV.n);
    ProfibusV.build_sd3_args.da = 0x05;
    ProfibusV.build_sd3_args.sa = 0x02;
    ProfibusV.build_sd3_args.fc = PB_FC_SRD_HIGH;
    ProfibusV.build_sd3_args.data = EIGHT;
    ProfibusV.build_sd3_args.out = b;
    ProfibusV.build_sd3_args.cap = EMBED_SIZEOF(b);
    Profibus.build_sd3(profibus_work);
    TEST_ASSERT_EQUAL_UINT(14u, ProfibusV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, 14);
}

// [LI]: LE counts DA + SA + FC + PDU, its range is 4 to 249, the PDU carries at most 246 octets, and
// "The longest telegram therefore comprises 255 bytes overall" - 4 header + 249 + FCS + ED = 255.
// LEr repeats LE. A PDU of 247 would make LE 250, past the range. Thus no telegram can carry it.
void test_sd2_length_field_across_the_range(void)
{
    static embed_u8 data[246];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)(i * 3 + 1);
    }
    embed_u8 out[300];

    for (embed_word dl = 1; dl <= EMBED_SIZEOF(data); dl++)
    {
        ProfibusV.build_sd2_args.da = 0x03;
        ProfibusV.build_sd2_args.sa = 0x02;
        ProfibusV.build_sd2_args.fc = 0x6C;
        ProfibusV.build_sd2_args.data = data;
        ProfibusV.build_sd2_args.data_len = dl;
        ProfibusV.build_sd2_args.out = out;
        ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
        Profibus.build_sd2(profibus_work);
        embed_word n = ProfibusV.n;
        TEST_ASSERT_EQUAL_UINT(9u + dl, n);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(3 + dl), out[1]);
        TEST_ASSERT_EQUAL_HEX8(out[1], out[2]);
        TEST_ASSERT_EQUAL_HEX8(PB_SD2, out[3]);

        PbTelegram t;
        ProfibusV.parse_args.frame = out;
        ProfibusV.parse_args.len = n;
        ProfibusV.parse_args.out = &t;
        Profibus.parse(profibus_work);
        TEST_ASSERT_TRUE(ProfibusV.ok);
        TEST_ASSERT_EQUAL_UINT(dl, t.data_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(data, t.data, dl);
    }

    ProfibusV.build_sd2_args.da = 0x03;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x6C;
    ProfibusV.build_sd2_args.data = data;
    ProfibusV.build_sd2_args.data_len = 246;
    ProfibusV.build_sd2_args.out = out;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(255u, ProfibusV.n);
    ProfibusV.build_sd2_args.da = 0x03;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x6C;
    ProfibusV.build_sd2_args.data = data;
    ProfibusV.build_sd2_args.data_len = 247;
    ProfibusV.build_sd2_args.out = out;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
}

// [LI]: "No value <4 is allowed, because a telegram must comprise at least one DA, SA, FC and a data
// byte." An SD2 with an empty data unit has LE = 3. Thus the builder must not make it. The parser must
// not accept it. [TF] gives SD1 as the format for a telegram without a data field.
void test_sd2_length_field_minimum_is_four(void)
{
    embed_u8 out[16];
    ProfibusV.build_sd2_args.da = 0x7F;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x49;
    ProfibusV.build_sd2_args.data = EMBED_NULL;
    ProfibusV.build_sd2_args.data_len = 0;
    ProfibusV.build_sd2_args.out = out;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);

    // SD2 LE=3 LEr=3 SD2 DA=0x7F SA=0x02 FC=0x49, FCS = 127 + 2 + 73 = 202 = 0xCA, ED.
    static const embed_u8 LE_THREE[9] = {0x68, 0x03, 0x03, 0x68, 0x7F, 0x02, 0x49, 0xCA, 0x16};
    PbTelegram t;
    ProfibusV.parse_args.frame = LE_THREE;
    ProfibusV.parse_args.len = EMBED_SIZEOF(LE_THREE);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);
}

// Refusals of structure that do not depend on the FCS. LEr must repeat LE, and the SD2 octet comes
// again after LEr. The parser takes only the three data telegrams. SD4 is the token telegram. Its
// format [TF] is SD4 DA SA, without an FC, an FCS or an ED. 0x11 is not a delimiter.
void test_parse_refuses_a_malformed_frame(void)
{
    PbTelegram t;
    embed_u8 f[16];
    static const embed_u8 SD2[13] = {0x68, 0x07, 0x07, 0x68, 0x05, 0x02, 0x6C, 0x11, 0x22, 0x33, 0x44, 0x1D, 0x16};

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f), .src = (SD2), .bytes = (EMBED_SIZEOF(SD2)));
    f[2] = 0x08; // LEr no longer repeats LE
    ProfibusV.parse_args.frame = f;
    ProfibusV.parse_args.len = EMBED_SIZEOF(SD2);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f), .src = (SD2), .bytes = (EMBED_SIZEOF(SD2)));
    f[3] = 0x10; // the repeated start delimiter is not SD2
    ProfibusV.parse_args.frame = f;
    ProfibusV.parse_args.len = EMBED_SIZEOF(SD2);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);

    static const embed_u8 SD4[6] = {0xDC, 0x03, 0x02, 0x00, 0x00, 0x16};
    ProfibusV.parse_args.frame = SD4;
    ProfibusV.parse_args.len = EMBED_SIZEOF(SD4);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);

    static const embed_u8 UNKNOWN[6] = {0x11, 0x03, 0x02, 0x49, 0x4E, 0x16};
    ProfibusV.parse_args.frame = UNKNOWN;
    ProfibusV.parse_args.len = EMBED_SIZEOF(UNKNOWN);
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);
}

// A telegram is complete only with its end delimiter. Thus the parse refuses each prefix.
void test_parse_refuses_a_truncated_telegram(void)
{
    PbTelegram t;
    static const embed_u8 SD2[13] = {0x68, 0x07, 0x07, 0x68, 0x05, 0x02, 0x6C, 0x11, 0x22, 0x33, 0x44, 0x1D, 0x16};
    for (embed_word n = 0; n < EMBED_SIZEOF(SD2); n++)
    {
        ProfibusV.parse_args.frame = SD2;
        ProfibusV.parse_args.len = n;
        ProfibusV.parse_args.out = &t;
        Profibus.parse(profibus_work);
        TEST_ASSERT_FALSE(ProfibusV.ok);
    }
    static const embed_u8 SD3[14] = {0xA2, 0x05, 0x02, 0x7D, 1, 2, 3, 4, 5, 6, 7, 8, 0xA8, 0x16};
    for (embed_word n = 0; n < EMBED_SIZEOF(SD3); n++)
    {
        ProfibusV.parse_args.frame = SD3;
        ProfibusV.parse_args.len = n;
        ProfibusV.parse_args.out = &t;
        Profibus.parse(profibus_work);
        TEST_ASSERT_FALSE(ProfibusV.ok);
    }
    ProfibusV.parse_args.frame = EMBED_NULL;
    ProfibusV.parse_args.len = 6;
    ProfibusV.parse_args.out = &t;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);
    ProfibusV.parse_args.frame = SD2;
    ProfibusV.parse_args.len = EMBED_SIZEOF(SD2);
    ProfibusV.parse_args.out = EMBED_NULL;
    Profibus.parse(profibus_work);
    TEST_ASSERT_FALSE(ProfibusV.ok);
}

// The three formats [TF] are 6, 9 + PDU and 14 octets long. Thus one octet short of each writes
// nothing and not a headless telegram.
void test_builders_refuse_a_short_buffer(void)
{
    embed_u8 out[32];
    static const embed_u8 EIGHT[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const embed_u8 PDU[4] = {0x11, 0x22, 0x33, 0x44};

    for (embed_word cap = 0; cap < 6; cap++)
    {
        ProfibusV.build_sd1_args.da = 0x03;
        ProfibusV.build_sd1_args.sa = 0x02;
        ProfibusV.build_sd1_args.fc = 0x49;
        ProfibusV.build_sd1_args.out = out;
        ProfibusV.build_sd1_args.cap = cap;
        Profibus.build_sd1(profibus_work);
        TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
    }
    for (embed_word cap = 0; cap < 13; cap++)
    {
        ProfibusV.build_sd2_args.da = 0x05;
        ProfibusV.build_sd2_args.sa = 0x02;
        ProfibusV.build_sd2_args.fc = 0x6C;
        ProfibusV.build_sd2_args.data = PDU;
        ProfibusV.build_sd2_args.data_len = EMBED_SIZEOF(PDU);
        ProfibusV.build_sd2_args.out = out;
        ProfibusV.build_sd2_args.cap = cap;
        Profibus.build_sd2(profibus_work);
        TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
    }
    for (embed_word cap = 0; cap < 14; cap++)
    {
        ProfibusV.build_sd3_args.da = 0x05;
        ProfibusV.build_sd3_args.sa = 0x02;
        ProfibusV.build_sd3_args.fc = 0x7D;
        ProfibusV.build_sd3_args.data = EIGHT;
        ProfibusV.build_sd3_args.out = out;
        ProfibusV.build_sd3_args.cap = cap;
        Profibus.build_sd3(profibus_work);
        TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
    }

    ProfibusV.build_sd1_args.da = 0x03;
    ProfibusV.build_sd1_args.sa = 0x02;
    ProfibusV.build_sd1_args.fc = 0x49;
    ProfibusV.build_sd1_args.out = EMBED_NULL;
    ProfibusV.build_sd1_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd1(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
    ProfibusV.build_sd2_args.da = 0x05;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x6C;
    ProfibusV.build_sd2_args.data = EMBED_NULL;
    ProfibusV.build_sd2_args.data_len = 4;
    ProfibusV.build_sd2_args.out = out;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
    ProfibusV.build_sd3_args.da = 0x05;
    ProfibusV.build_sd3_args.sa = 0x02;
    ProfibusV.build_sd3_args.fc = 0x7D;
    ProfibusV.build_sd3_args.data = EMBED_NULL;
    ProfibusV.build_sd3_args.out = out;
    ProfibusV.build_sd3_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd3(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);

    // Each builder refuses a telegram with no place to go.
    ProfibusV.build_sd2_args.da = 0x05;
    ProfibusV.build_sd2_args.sa = 0x02;
    ProfibusV.build_sd2_args.fc = 0x6C;
    ProfibusV.build_sd2_args.data = PDU;
    ProfibusV.build_sd2_args.data_len = EMBED_SIZEOF(PDU);
    ProfibusV.build_sd2_args.out = EMBED_NULL;
    ProfibusV.build_sd2_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd2(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
    ProfibusV.build_sd3_args.da = 0x05;
    ProfibusV.build_sd3_args.sa = 0x02;
    ProfibusV.build_sd3_args.fc = 0x7D;
    ProfibusV.build_sd3_args.data = EIGHT;
    ProfibusV.build_sd3_args.out = EMBED_NULL;
    ProfibusV.build_sd3_args.cap = EMBED_SIZEOF(out);
    Profibus.build_sd3(profibus_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfibusV.n);
}

// DA and SA are single octets [TF]. Thus every one of the 256 values must survive a build and parse
// unchanged, whatever FCS it produces.
void test_address_octets_round_trip(void)
{
    embed_u8 out[16];
    PbTelegram t;
    for (unsigned da = 0; da < 256; da++)
    {
        ProfibusV.build_sd1_args.da = (embed_u8)da;
        ProfibusV.build_sd1_args.sa = (embed_u8)(255 - da);
        ProfibusV.build_sd1_args.fc = 0x6C;
        ProfibusV.build_sd1_args.out = out;
        ProfibusV.build_sd1_args.cap = EMBED_SIZEOF(out);
        Profibus.build_sd1(profibus_work);
        embed_word n = ProfibusV.n;
        TEST_ASSERT_EQUAL_UINT(6u, n);
        ProfibusV.parse_args.frame = out;
        ProfibusV.parse_args.len = n;
        ProfibusV.parse_args.out = &t;
        Profibus.parse(profibus_work);
        TEST_ASSERT_TRUE(ProfibusV.ok);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)da, t.da);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(255 - da), t.sa);
    }
}
