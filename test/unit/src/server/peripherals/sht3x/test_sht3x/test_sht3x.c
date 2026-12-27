// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Sensirion SHT3x codec (server/peripherals/sht3x/sht3x.h).
//
// Expected values come from the SHT3x-DIS data sheet (version 7, December 2022): Table 20 for the
// CRC-8 properties and its worked example, section 4.13 for the two conversion formulas, and
// Tables 9 / 14 / 17 / 16 for the command codes.
//
// test_datasheet_crc_check_value is the load-bearing case. Table 20 publishes exactly one CRC
// example, "CRC (0xBEEF) = 0x92", and it is the only thing standing between a corrupted I2C read
// and a temperature that is silently wrong. The same published word carries the six-byte response
// test, so that vector's input octets are the data sheet's and not this codec's own output.

#include "server/peripherals/sht3x/sht3x.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// Table 20: polynomial 0x31, initialization 0xFF, no reflection, final XOR 0x00,
// "Examples  CRC (0xBEEF) = 0x92".
void test_datasheet_crc_check_value(void)
{
    static const embed_u8 BEEF[2] = {0xBE, 0xEF};
    Sht3xV.crc8_args.data = BEEF;
    Sht3xV.crc8_args.len = EMBED_SIZEOF(BEEF);
    Sht3x.crc8(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_HEX8(0x92, Sht3xV.crc);

    // the CRC covers exactly the two data bytes. Thus a different pair gives a different check byte
    static const embed_u8 OTHER[2] = {0xBE, 0xEE};
    Sht3xV.crc8_args.data = OTHER;
    Sht3xV.crc8_args.len = EMBED_SIZEOF(OTHER);
    Sht3x.crc8(protocore_sht3x_span());
    TEST_ASSERT_NOT_EQUAL(0x92, Sht3xV.crc);
    static const embed_u8 SWAPPED[2] = {0xEF, 0xBE};
    Sht3xV.crc8_args.data = SWAPPED;
    Sht3xV.crc8_args.len = EMBED_SIZEOF(SWAPPED);
    Sht3x.crc8(protocore_sht3x_span());
    TEST_ASSERT_NOT_EQUAL(0x92, Sht3xV.crc);

    // an initialization of 0xFF and not 0x00 is what makes a zero word check non-zero
    static const embed_u8 ZEROS[2] = {0x00, 0x00};
    Sht3xV.crc8_args.data = ZEROS;
    Sht3xV.crc8_args.len = EMBED_SIZEOF(ZEROS);
    Sht3x.crc8(protocore_sht3x_span());
    TEST_ASSERT_NOT_EQUAL(0x00, Sht3xV.crc);
}

// Section 4.13: T[C] = -45 + 175 * S_T / (2^16 - 1). In milli-degrees, and with 65535 = 5 * 13107,
// three points come out exact:
//
// ```
//   S = 0     -> -45000 + 0                  = -45000
//   S = 13107 -> -45000 + 175000/5   = -45000 + 35000  = -10000
//   S = 26214 -> -45000 + 175000*2/5 = -45000 + 70000  =  25000
//   S = 39321 -> -45000 + 175000*3/5 = -45000 + 105000 =  60000
//   S = 65535 -> -45000 + 175000                       = 130000
// ```
void test_datasheet_temperature_formula(void)
{
    Sht3xV.temp_mc_args.raw = 0;
    Sht3x.temp_mc(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(-45000, Sht3xV.milli);
    Sht3xV.temp_mc_args.raw = 13107;
    Sht3x.temp_mc(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(-10000, Sht3xV.milli);
    Sht3xV.temp_mc_args.raw = 26214;
    Sht3x.temp_mc(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(25000, Sht3xV.milli);
    Sht3xV.temp_mc_args.raw = 39321;
    Sht3x.temp_mc(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(60000, Sht3xV.milli);
    Sht3xV.temp_mc_args.raw = 65535;
    Sht3x.temp_mc(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(130000, Sht3xV.milli);
}

// Section 4.13: RH[%] = 100 * S_RH / (2^16 - 1), in milli-percent, at the same exact points.
//   S = 0 -> 0; 13107 -> 20000; 26214 -> 40000; 39321 -> 60000; 65535 -> 100000
void test_datasheet_humidity_formula(void)
{
    Sht3xV.rh_mpct_args.raw = 0;
    Sht3x.rh_mpct(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(0, Sht3xV.milli);
    Sht3xV.rh_mpct_args.raw = 13107;
    Sht3x.rh_mpct(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(20000, Sht3xV.milli);
    Sht3xV.rh_mpct_args.raw = 26214;
    Sht3x.rh_mpct(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(40000, Sht3xV.milli);
    Sht3xV.rh_mpct_args.raw = 39321;
    Sht3x.rh_mpct(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(60000, Sht3xV.milli);
    Sht3xV.rh_mpct_args.raw = 65535;
    Sht3x.rh_mpct(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(100000, Sht3xV.milli);
}

// The formulas are monotonic in the raw tick and never leave the sensor's own range: full scale is
// -45 C .. 130 C and 0 .. 100 %RH, and a reading past either end is a decode bug, not a reading.
void test_conversions_stay_inside_the_sensor_range(void)
{
    Sht3xV.temp_mc_args.raw = 0;
    Sht3x.temp_mc(protocore_sht3x_span());
    embed_i32 prev_t = Sht3xV.milli;
    Sht3xV.rh_mpct_args.raw = 0;
    Sht3x.rh_mpct(protocore_sht3x_span());
    embed_i32 prev_h = Sht3xV.milli;
    for (embed_u32 raw = 257; raw <= 65535u; raw += 257)
    {
        Sht3xV.temp_mc_args.raw = (embed_u16)raw;
        Sht3x.temp_mc(protocore_sht3x_span());
        const embed_i32 t = Sht3xV.milli;
        Sht3xV.rh_mpct_args.raw = (embed_u16)raw;
        Sht3x.rh_mpct(protocore_sht3x_span());
        const embed_i32 h = Sht3xV.milli;
        TEST_ASSERT_TRUE(t >= prev_t);
        TEST_ASSERT_TRUE(h >= prev_h);
        TEST_ASSERT_TRUE(t >= -45000 && t <= 130000);
        TEST_ASSERT_TRUE(h >= 0 && h <= 100000);
        prev_t = t;
        prev_h = h;
    }
}

// Section 4.4: the sensor sends two temperature bytes, then their CRC, then two humidity bytes and
// their CRC. Both words here are the data sheet's own 0xBEEF. Thus the six input octets are entirely
// published values; the two outputs are the formulas applied to S = 48879:
//
// ```
//   T  = -45000 + 175000 * 48879 / 65535. 175000 * 48879 = 8 553 825 000, and
//        8 553 825 000 / 65535 = 130 523 remainder 195. Thus T = -45000 + 130523 =  85523
//   RH =           100000 * 48879 / 65535. 100000 * 48879 = 4 887 900 000, and
//        4 887 900 000 / 65535 =  74 584 remainder 37 560. Thus RH =              74584
// ```
void test_six_byte_response(void)
{
    static const embed_u8 RESP[6] = {0xBE, 0xEF, 0x92, 0xBE, 0xEF, 0x92};
    embed_i32 t = 0;
    embed_i32 h = 0;
    Sht3xV.parse_args.resp = RESP;
    Sht3xV.parse_args.temp_mc = &t;
    Sht3xV.parse_args.rh_mpct = &h;
    Sht3x.parse(protocore_sht3x_span());
    TEST_ASSERT_TRUE(Sht3xV.ok);
    TEST_ASSERT_EQUAL_INT32(85523, t);
    TEST_ASSERT_EQUAL_INT32(74584, h);

    // either output is optional; the CRCs are still checked
    Sht3xV.parse_args.resp = RESP;
    Sht3xV.parse_args.temp_mc = EMBED_NULL;
    Sht3xV.parse_args.rh_mpct = &h;
    Sht3x.parse(protocore_sht3x_span());
    TEST_ASSERT_TRUE(Sht3xV.ok);
    TEST_ASSERT_EQUAL_INT32(74584, h);
    Sht3xV.parse_args.resp = RESP;
    Sht3xV.parse_args.temp_mc = &t;
    Sht3xV.parse_args.rh_mpct = EMBED_NULL;
    Sht3x.parse(protocore_sht3x_span());
    TEST_ASSERT_TRUE(Sht3xV.ok);
    TEST_ASSERT_EQUAL_INT32(85523, t);
    Sht3xV.parse_args.resp = RESP;
    Sht3xV.parse_args.temp_mc = EMBED_NULL;
    Sht3xV.parse_args.rh_mpct = EMBED_NULL;
    Sht3x.parse(protocore_sht3x_span());
    TEST_ASSERT_TRUE(Sht3xV.ok);
}

// A corrupted read is refused and not converted: an SHT3x on a long or noisy bus is exactly
// what the per-word CRC exists for, and a wrong temperature that looks plausible is the failure
// mode worth stopping.
void test_corrupt_response_is_refused(void)
{
    embed_u8 bad[6];
    embed_i32 t = 0x5A5A5A;
    embed_i32 h = 0x5A5A5A;

    static const embed_u8 GOOD[6] = {0xBE, 0xEF, 0x92, 0xBE, 0xEF, 0x92};
    for (embed_word i = 0; i < 6; i++)
    {
        for (embed_word k = 0; k < 6; k++)
        {
            bad[k] = GOOD[k];
        }
        bad[i] ^= 0x01;
        Sht3xV.parse_args.resp = bad;
        Sht3xV.parse_args.temp_mc = &t;
        Sht3xV.parse_args.rh_mpct = &h;
        Sht3x.parse(protocore_sht3x_span());
        TEST_ASSERT_FALSE(Sht3xV.ok);
    }
    // nothing was written through on the refusal
    TEST_ASSERT_EQUAL_INT32(0x5A5A5A, t);
    TEST_ASSERT_EQUAL_INT32(0x5A5A5A, h);

    Sht3xV.parse_args.resp = EMBED_NULL;
    Sht3xV.parse_args.temp_mc = &t;
    Sht3xV.parse_args.rh_mpct = &h;
    Sht3x.parse(protocore_sht3x_span());
    TEST_ASSERT_FALSE(Sht3xV.ok);
}

// Tables 9, 14, 16 and 17: the 16-bit commands, sent most significant byte first.
void test_datasheet_command_codes(void)
{
    // Table 9, single shot with clock stretching disabled: high 0x2400, medium 0x240B, low 0x2416
    TEST_ASSERT_EQUAL_HEX16(0x2400, SHT3X_CMD_SINGLE_HIGH);
    TEST_ASSERT_EQUAL_HEX16(0x240B, SHT3X_CMD_SINGLE_MED);
    TEST_ASSERT_EQUAL_HEX16(0x2416, SHT3X_CMD_SINGLE_LOW);
    // Table 14 soft reset, Table 17 read status register, Table 16 heater on / off
    TEST_ASSERT_EQUAL_HEX16(0x30A2, SHT3X_CMD_SOFT_RESET);
    TEST_ASSERT_EQUAL_HEX16(0xF32D, SHT3X_CMD_READ_STATUS);
    TEST_ASSERT_EQUAL_HEX16(0x306D, SHT3X_CMD_HEATER_ON);
    TEST_ASSERT_EQUAL_HEX16(0x3066, SHT3X_CMD_HEATER_OFF);
}
