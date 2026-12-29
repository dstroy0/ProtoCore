// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the PMBus numeric encodings (server/peripherals/pmbus.h).
//
// The expected values come from the PMBus Power System Management Protocol Specification, Part II, Revision 1.3.1.
// LINEAR11 comes from section 7.3 and Figure 4, and DIRECT comes from section 7.4.1. VOUT_MODE comes from section
// 8.3.1, Table 2 and Figures 7 to 10. ULINEAR16 comes from section 8.4.1.1, and the STATUS_BYTE bits from Table 15.
// The command codes and their SMBus transaction types come from Table 31 (Appendix I).
//
// test_linear11_field_layout is the most important case. Figure 4 splits the word into a 5-bit two's complement
// exponent above an 11-bit two's complement mantissa. The two fields must sign-extend. If one is wrong, a -1 A
// current reads as +2047 A, or a 12 V rail reads as 768 V. A consumer can not see the error, because the value stays
// in each plausible range.

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/pmbus/pmbus.h"

#include "devices/smbus_device.h" // the SMBus slave model that answers each bus case

#include <unity.h>

static embed_u8 pmbus_work[16]; // the borrow an entry takes; Pmbus never reads it

// The power part on the bus: a conformant SMBus slave at the address that the cases name.
#define TEST_PMBUS_ADDR 0x40u
static protocore_smbus_dev s_part;

void setUp(void)
{
    protocore_bus_host_reset();
    protocore_bus_host_detach_all();
    TEST_ASSERT_NOT_EQUAL_INT(0, protocore_smbus_dev_place(&s_part, TEST_PMBUS_ADDR));
}
void tearDown(void)
{
    protocore_bus_host_detach_all();
}

// Section 7.3 / Figure 4: bits [15:11] are N, an 11-bit two's complement Y sits in bits [10:0].
//   0xD300 -> N = 0xD300 >> 11 = 0b11010 = 26, and 26 - 32 = -6
//             Y = 0xD300 & 0x7FF = 0x300 = 768 (bit 10 clear. Thus positive)
//   0x07FF -> N = 0, Y = 0x7FF = 2047 with bit 10 set. Thus 2047 - 2048 = -1
//   0x0400 -> Y = 1024 with bit 10 set: 1024 - 2048 = -1024, the most negative mantissa
//   0x03FF -> Y = 1023, the largest positive mantissa
void test_linear11_field_layout(void)
{
    Pmbus.l11_mantissa_args.word = 0xD300;
    Pmbus.l11_mantissa(pmbus_work);
    TEST_ASSERT_EQUAL_INT16(768, Pmbus.mantissa);
    Pmbus.l11_exponent_args.word = 0xD300;
    Pmbus.l11_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-6, Pmbus.exp);

    Pmbus.l11_mantissa_args.word = 0x07FF;
    Pmbus.l11_mantissa(pmbus_work);
    TEST_ASSERT_EQUAL_INT16(-1, Pmbus.mantissa);
    Pmbus.l11_exponent_args.word = 0x07FF;
    Pmbus.l11_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(0, Pmbus.exp);

    Pmbus.l11_mantissa_args.word = 0x0400;
    Pmbus.l11_mantissa(pmbus_work);
    TEST_ASSERT_EQUAL_INT16(-1024, Pmbus.mantissa);
    Pmbus.l11_mantissa_args.word = 0x03FF;
    Pmbus.l11_mantissa(pmbus_work);
    TEST_ASSERT_EQUAL_INT16(1023, Pmbus.mantissa);
    Pmbus.l11_mantissa_args.word = 0xF800;
    Pmbus.l11_mantissa(pmbus_work);
    TEST_ASSERT_EQUAL_INT16(0, Pmbus.mantissa); // exponent bits only

    // the exponent's own two's complement range, at both ends and either side of the sign bit
    Pmbus.l11_exponent_args.word = 0x0000;
    Pmbus.l11_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(0, Pmbus.exp);
    Pmbus.l11_exponent_args.word = (embed_u16)(15u << 11);
    Pmbus.l11_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(15, Pmbus.exp); // b01111
    Pmbus.l11_exponent_args.word = (embed_u16)(16u << 11);
    Pmbus.l11_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-16, Pmbus.exp); // b10000
    Pmbus.l11_exponent_args.word = (embed_u16)(31u << 11);
    Pmbus.l11_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-1, Pmbus.exp); // b11111
}

// Section 7.3: X = Y * 2^N, returned in micro-units.
//   0xD300 -> 768 * 2^-6 = 12.0        -> 12 000 000
//   0x07FF ->  -1 * 2^0  = -1.0        -> -1 000 000
//   0x0019 ->  25 * 2^0  = 25.0        -> 25 000 000, a plausible READ_TEMPERATURE_1
//   0x07D8 -> -40 * 2^0  = -40.0       -> -40 000 000 (Y = 2008, 2008 - 2048 = -40)
//   0xE802 ->   2 * 2^-3 = 0.25        ->    250 000  (N = 0b11101 = 29, 29 - 32 = -3)
void test_linear11_decode(void)
{
    Pmbus.linear11_micro_args.word = 0xD300;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(12000000, Pmbus.micro);
    Pmbus.linear11_micro_args.word = 0x07FF;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(-1000000, Pmbus.micro);
    Pmbus.linear11_micro_args.word = 0x0019;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(25000000, Pmbus.micro);
    Pmbus.linear11_micro_args.word = 0x07D8;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(-40000000, Pmbus.micro);
    Pmbus.linear11_micro_args.word = 0xE802;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(250000, Pmbus.micro);
    Pmbus.linear11_micro_args.word = 0x0000;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(0, Pmbus.micro);
}

// Section 7.3 says devices "must accept and be able to process any value of N". A word can have an exponent that
// moves the value out of an int32 of micro-units. The decoder reports that word as not valid, and does not wrap it
// into a small value that looks plausible.
void test_linear11_out_of_range_is_refused(void)
{
    // Y = 1023 at N = 15 is 1023 * 32768 = 33 521 664, which past the micro scaling is ~3.35e13.
    Pmbus.linear11_micro_args.word = (embed_u16)((15u << 11) | 1023u);
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
    // and the same at the negative end
    Pmbus.linear11_micro_args.word = (embed_u16)((15u << 11) | 0x400u);
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
    // 2147 A would fit; 2148 A would not. Thus the boundary is real and not a blanket refusal
    Pmbus.linear11_micro_args.word = (embed_u16)((1u << 11) | 1023u);
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(2046000000, Pmbus.micro);
}

// The encoder picks the exponent that keeps the most significant mantissa bits. Thus a round trip
// returns the value to within the 11 signed bits the format has - not to some coarser step.
void test_linear11_round_trip_keeps_the_mantissa_resolution(void)
{
    static const embed_i32 VALS[8] = {12000000, 1000000, 3300000, -5000000, 250000, 0, 48000000, -125000};
    for (embed_word i = 0; i < 8; i++)
    {
        Pmbus.linear11_encode_args.micro = VALS[i];
        Pmbus.linear11_encode(pmbus_work);
        const embed_u16 w = Pmbus.word;
        Pmbus.linear11_micro_args.word = w;
        Pmbus.linear11_micro(pmbus_work);
        const embed_i32 back = Pmbus.micro;
        const embed_i32 err = back > VALS[i] ? back - VALS[i] : VALS[i] - back;
        const embed_i32 mag = VALS[i] < 0 ? -VALS[i] : VALS[i];
        TEST_ASSERT_TRUE_MESSAGE(err <= mag / 512 + 1, "round trip lost more than the mantissa resolution");
    }
    // exactly representable values come back exactly: 12 = 768 * 2^-6 is one of them. The case keeps the encoded
    // word first, because the two calls report through the same namespace.
    Pmbus.linear11_encode_args.micro = 12000000;
    Pmbus.linear11_encode(pmbus_work);
    const embed_u16 exact = Pmbus.word;
    Pmbus.linear11_micro_args.word = exact;
    Pmbus.linear11_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(12000000, Pmbus.micro);
    Pmbus.linear11_encode_args.micro = 0;
    Pmbus.linear11_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(0, Pmbus.word);
}

// Section 8.3.1, Table 2 with Figures 7 to 10: VOUT_MODE is a 3-bit Mode in bits [7:5] over a
// 5-bit Parameter. Mode 000b is ULINEAR16, 001b VID, 010b DIRECT and 011b IEEE half precision.
void test_vout_mode_selector(void)
{
    Pmbus.vout_mode_kind_args.vout_mode = 0x00;
    Pmbus.vout_mode_kind(pmbus_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PMBUS_MODE_LINEAR, Pmbus.kind);
    Pmbus.vout_mode_kind_args.vout_mode = 0x17;
    Pmbus.vout_mode_kind(pmbus_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PMBUS_MODE_LINEAR, Pmbus.kind);
    Pmbus.vout_mode_kind_args.vout_mode = 0x20;
    Pmbus.vout_mode_kind(pmbus_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PMBUS_MODE_VID, Pmbus.kind);
    Pmbus.vout_mode_kind_args.vout_mode = 0x40;
    Pmbus.vout_mode_kind(pmbus_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PMBUS_MODE_DIRECT, Pmbus.kind);
    Pmbus.vout_mode_kind_args.vout_mode = 0x60;
    Pmbus.vout_mode_kind(pmbus_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PMBUS_MODE_IEEE, Pmbus.kind);
    TEST_ASSERT_EQUAL_UINT8(0, PROTOCORE_PMBUS_MODE_LINEAR);
    TEST_ASSERT_EQUAL_UINT8(1, PROTOCORE_PMBUS_MODE_VID);
    TEST_ASSERT_EQUAL_UINT8(2, PROTOCORE_PMBUS_MODE_DIRECT);
    TEST_ASSERT_EQUAL_UINT8(3, PROTOCORE_PMBUS_MODE_IEEE);
}

// Table 2: the Parameter is the "five bit two's complement exponent for the mantissa". A part with steps of
// 1.953125 mV reports 0x17: bits [4:0] = 0b10111 = 23, and 23 - 32 = -9.
void test_vout_mode_exponent(void)
{
    Pmbus.vout_exponent_args.vout_mode = 0x17;
    Pmbus.vout_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-9, Pmbus.exp);
    Pmbus.vout_exponent_args.vout_mode = 0x00;
    Pmbus.vout_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(0, Pmbus.exp);
    Pmbus.vout_exponent_args.vout_mode = 0x0F;
    Pmbus.vout_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(15, Pmbus.exp); // b01111, the largest positive
    Pmbus.vout_exponent_args.vout_mode = 0x10;
    Pmbus.vout_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-16, Pmbus.exp); // b10000, the most negative
    Pmbus.vout_exponent_args.vout_mode = 0x1F;
    Pmbus.vout_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-1, Pmbus.exp); // b11111
    // the Mode bits above it are not part of the exponent
    Pmbus.vout_exponent_args.vout_mode = 0xF7;
    Pmbus.vout_exponent(pmbus_work);
    TEST_ASSERT_EQUAL_INT8(-9, Pmbus.exp);
}

// Section 8.4.1.1: Voltage = V * 2^N, V a 16-bit unsigned integer and N from VOUT_MODE.
//   614 at 2^-9 = 614 / 512 = 1.19921875 V -> 1 199 218 micro-units once truncated
//   512 at 2^-9 = 1.0 V exactly            -> 1 000 000
//     2 at 2^1  = 4.0 V                    -> 4 000 000
void test_ulinear16_decode(void)
{
    Pmbus.linear16_micro_args.word = 614;
    Pmbus.linear16_micro_args.exponent = -9;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(1199218, Pmbus.micro);
    Pmbus.linear16_micro_args.word = 512;
    Pmbus.linear16_micro_args.exponent = -9;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(1000000, Pmbus.micro);
    Pmbus.linear16_micro_args.word = 2;
    Pmbus.linear16_micro_args.exponent = 1;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(4000000, Pmbus.micro);
    Pmbus.linear16_micro_args.word = 0;
    Pmbus.linear16_micro_args.exponent = -9;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(0, Pmbus.micro);
    // section 8.1.1 limits ULINEAR16 to positive values. Thus the mantissa never has a sign.
    // Full scale is one step short of 2^16 * 2^-9 = 128 V: 65535 / 512 = 128 - 1/512 = 127.998046875,
    // which truncates to 127 998 046 micro-volts.
    Pmbus.linear16_micro_args.word = 65535;
    Pmbus.linear16_micro_args.exponent = -9;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(127998046, Pmbus.micro);
}

// Encode then decode returns the commanded voltage to within one mantissa step at the part's own
// exponent, which at 2^-9 is 1953 micro-volts.
void test_ulinear16_round_trip(void)
{
    static const embed_i32 VALS[5] = {1000000, 1200000, 3300000, 5000000, 12000000};
    for (embed_word i = 0; i < 5; i++)
    {
        Pmbus.linear16_encode_args.micro = VALS[i];
        Pmbus.linear16_encode_args.exponent = -9;
        Pmbus.linear16_encode(pmbus_work);
        const embed_u16 w = Pmbus.word;
        Pmbus.linear16_micro_args.word = w;
        Pmbus.linear16_micro_args.exponent = -9;
        Pmbus.linear16_micro(pmbus_work);
        const embed_i32 back = Pmbus.micro;
        const embed_i32 err = back > VALS[i] ? back - VALS[i] : VALS[i] - back;
        TEST_ASSERT_TRUE_MESSAGE(err <= 1953, "round trip lost more than one mantissa step");
    }
    // 1.0 V at 2^-9 is exactly mantissa 512
    Pmbus.linear16_encode_args.micro = 1000000;
    Pmbus.linear16_encode_args.exponent = -9;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(512, Pmbus.word);
}

// Section 7.4.1: X = (1/m) * (Y * 10^-R - b), with m, Y and b two's complement integers and R the
// one-byte two's complement exponent.
//   Y=5,  m=1, b=0, R=0 -> (5 - 0) / 1        =  5
//   Y=4,  m=2, b=0, R=0 -> 4 / 2              =  2
//   Y=5,  m=1, b=0, R=1 -> (5 * 10^-1) / 1    =  0.5
//   Y=5,  m=1, b=1, R=0 -> (5 - 1) / 1        =  4
//   Y=50, m=1, b=0, R=-1 -> 50 * 10^1         =  500  (a negative R scales up)
void test_direct_format(void)
{
    Pmbus.direct_micro_args.word = 5;
    Pmbus.direct_micro_args.m = 1;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = 0;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(5000000, Pmbus.micro);
    Pmbus.direct_micro_args.word = 4;
    Pmbus.direct_micro_args.m = 2;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = 0;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(2000000, Pmbus.micro);
    Pmbus.direct_micro_args.word = 5;
    Pmbus.direct_micro_args.m = 1;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = 1;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(500000, Pmbus.micro);
    Pmbus.direct_micro_args.word = 5;
    Pmbus.direct_micro_args.m = 1;
    Pmbus.direct_micro_args.b = 1;
    Pmbus.direct_micro_args.r = 0;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(4000000, Pmbus.micro);
    Pmbus.direct_micro_args.word = 50;
    Pmbus.direct_micro_args.m = 1;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = -1;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(500000000, Pmbus.micro);
    // Y is two's complement. Thus a word above 0x7FFF is a negative reading
    Pmbus.direct_micro_args.word = 0xFFFB;
    Pmbus.direct_micro_args.m = 1;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = 0;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(-5000000, Pmbus.micro);
    // a zero slope has no inverse
    Pmbus.direct_micro_args.word = 5;
    Pmbus.direct_micro_args.m = 0;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = 0;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
}

// Table 15: STATUS_BYTE bit 7 BUSY, 6 OFF, 5 VOUT_OV_FAULT, 4 IOUT_OC_FAULT, 3 VIN_UV_FAULT,
// 2 TEMPERATURE, 1 CML, 0 NONE_OF_THE_ABOVE. Section 17.2: the STATUS_WORD's low byte is the same
// register. Thus a host reading the word finds these bits unmoved in its lower half.
void test_status_byte_bits(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, PROTOCORE_PMBUS_ST_NONE_ABOVE);
    TEST_ASSERT_EQUAL_HEX8(0x02, PROTOCORE_PMBUS_ST_CML);
    TEST_ASSERT_EQUAL_HEX8(0x04, PROTOCORE_PMBUS_ST_TEMPERATURE);
    TEST_ASSERT_EQUAL_HEX8(0x08, PROTOCORE_PMBUS_ST_VIN_UV);
    TEST_ASSERT_EQUAL_HEX8(0x10, PROTOCORE_PMBUS_ST_IOUT_OC);
    TEST_ASSERT_EQUAL_HEX8(0x20, PROTOCORE_PMBUS_ST_VOUT_OV);
    TEST_ASSERT_EQUAL_HEX8(0x40, PROTOCORE_PMBUS_ST_OFF);
    TEST_ASSERT_EQUAL_HEX8(0x80, PROTOCORE_PMBUS_ST_BUSY);

    // the eight are different single bits, and together they fill the byte
    const embed_u8 all =
        (embed_u8)(PROTOCORE_PMBUS_ST_NONE_ABOVE | PROTOCORE_PMBUS_ST_CML | PROTOCORE_PMBUS_ST_TEMPERATURE |
                   PROTOCORE_PMBUS_ST_VIN_UV | PROTOCORE_PMBUS_ST_IOUT_OC | PROTOCORE_PMBUS_ST_VOUT_OV |
                   PROTOCORE_PMBUS_ST_OFF | PROTOCORE_PMBUS_ST_BUSY);
    TEST_ASSERT_EQUAL_HEX8(0xFF, all);
}

// Table 31, Appendix I: the command codes. A wrong code reads some other parameter and the value
// still decodes. Thus nothing downstream can tell.
void test_command_codes(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, PROTOCORE_PMBUS_PAGE);
    TEST_ASSERT_EQUAL_HEX8(0x01, PROTOCORE_PMBUS_OPERATION);
    TEST_ASSERT_EQUAL_HEX8(0x02, PROTOCORE_PMBUS_ON_OFF_CONFIG);
    TEST_ASSERT_EQUAL_HEX8(0x03, PROTOCORE_PMBUS_CLEAR_FAULTS);
    TEST_ASSERT_EQUAL_HEX8(0x19, PROTOCORE_PMBUS_CAPABILITY);
    TEST_ASSERT_EQUAL_HEX8(0x20, PROTOCORE_PMBUS_VOUT_MODE);
    TEST_ASSERT_EQUAL_HEX8(0x21, PROTOCORE_PMBUS_VOUT_COMMAND);
    TEST_ASSERT_EQUAL_HEX8(0x24, PROTOCORE_PMBUS_VOUT_MAX);
    TEST_ASSERT_EQUAL_HEX8(0x40, PROTOCORE_PMBUS_VOUT_OV_FAULT_LIM);
    TEST_ASSERT_EQUAL_HEX8(0x46, PROTOCORE_PMBUS_IOUT_OC_FAULT_LIM);
    TEST_ASSERT_EQUAL_HEX8(0x4F, PROTOCORE_PMBUS_OT_FAULT_LIMIT);
    TEST_ASSERT_EQUAL_HEX8(0x55, PROTOCORE_PMBUS_VIN_OV_FAULT_LIM);
    TEST_ASSERT_EQUAL_HEX8(0x78, PROTOCORE_PMBUS_STATUS_BYTE);
    TEST_ASSERT_EQUAL_HEX8(0x79, PROTOCORE_PMBUS_STATUS_WORD);
    TEST_ASSERT_EQUAL_HEX8(0x7A, PROTOCORE_PMBUS_STATUS_VOUT);
    TEST_ASSERT_EQUAL_HEX8(0x7B, PROTOCORE_PMBUS_STATUS_IOUT);
    TEST_ASSERT_EQUAL_HEX8(0x7C, PROTOCORE_PMBUS_STATUS_INPUT);
    TEST_ASSERT_EQUAL_HEX8(0x7D, PROTOCORE_PMBUS_STATUS_TEMP);
    TEST_ASSERT_EQUAL_HEX8(0x7E, PROTOCORE_PMBUS_STATUS_CML);
    TEST_ASSERT_EQUAL_HEX8(0x88, PROTOCORE_PMBUS_READ_VIN);
    TEST_ASSERT_EQUAL_HEX8(0x89, PROTOCORE_PMBUS_READ_IIN);
    TEST_ASSERT_EQUAL_HEX8(0x8B, PROTOCORE_PMBUS_READ_VOUT);
    TEST_ASSERT_EQUAL_HEX8(0x8C, PROTOCORE_PMBUS_READ_IOUT);
    TEST_ASSERT_EQUAL_HEX8(0x8D, PROTOCORE_PMBUS_READ_TEMP_1);
    TEST_ASSERT_EQUAL_HEX8(0x8E, PROTOCORE_PMBUS_READ_TEMP_2);
    TEST_ASSERT_EQUAL_HEX8(0x90, PROTOCORE_PMBUS_READ_FAN_SPEED_1);
    TEST_ASSERT_EQUAL_HEX8(0x96, PROTOCORE_PMBUS_READ_POUT);
    TEST_ASSERT_EQUAL_HEX8(0x97, PROTOCORE_PMBUS_READ_PIN);
    TEST_ASSERT_EQUAL_HEX8(0x99, PROTOCORE_PMBUS_MFR_ID);
    TEST_ASSERT_EQUAL_HEX8(0x9A, PROTOCORE_PMBUS_MFR_MODEL);
    TEST_ASSERT_EQUAL_HEX8(0x9B, PROTOCORE_PMBUS_MFR_REVISION);
}

// Section 8.3.1: LINEAR16 is Y * 2^N. The decoder stops a value outside an int32 of micro-units, and does not wrap it.
// These are the cases.
//   65535 * 2^0 V is 6.5e10 micro-volts, past the int32 range.
//   An exponent of 32 or more shifts each mantissa but 0 past the range.
// An exponent of -64 shifts every mantissa to 0.
void test_ulinear16_refuses_a_value_past_the_range(void)
{
    Pmbus.linear16_micro_args.word = 65535;
    Pmbus.linear16_micro_args.exponent = 0;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
    Pmbus.linear16_micro_args.word = 1;
    Pmbus.linear16_micro_args.exponent = 32;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
    Pmbus.linear16_micro_args.word = 65535;
    Pmbus.linear16_micro_args.exponent = -64;
    Pmbus.linear16_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(0, Pmbus.micro);
}

// The encode of LINEAR16 is the inverse, Y = X / 2^N, cut toward zero. These are the cases.
//   0 V, and a negative value, give 0, because section 8.1.1 keeps ULINEAR16 positive.
//   An exponent of -40 or less leaves no room for a mantissa, and gives 0.
//   8 V at N = 2 is 8 / 4 = 2.
//   2000 V at N = -9 is 1 024 000, past 16 bits, and so it clamps to 0xFFFF.
void test_ulinear16_encode_bounds(void)
{
    Pmbus.linear16_encode_args.micro = 0;
    Pmbus.linear16_encode_args.exponent = -9;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(0u, Pmbus.word);
    Pmbus.linear16_encode_args.micro = -5000000;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(0u, Pmbus.word);
    Pmbus.linear16_encode_args.micro = 5000000;
    Pmbus.linear16_encode_args.exponent = -40;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(0u, Pmbus.word);
    Pmbus.linear16_encode_args.micro = 8000000;
    Pmbus.linear16_encode_args.exponent = 2;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(2u, Pmbus.word);
    Pmbus.linear16_encode_args.micro = 2000000000;
    Pmbus.linear16_encode_args.exponent = -9;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, Pmbus.word);
}

// Section 7.4.1: the decoder stops a DIRECT value outside an int32 of micro-units. Y = 0x7FFF, m = 1, b = 0, R = 0 is
// 32767 units, which is 3.3e10 micro-units, and Y = 0x8000 is -32768 units.
void test_direct_refuses_a_value_past_the_range(void)
{
    Pmbus.direct_micro_args.word = 0x7FFFu;
    Pmbus.direct_micro_args.m = 1;
    Pmbus.direct_micro_args.b = 0;
    Pmbus.direct_micro_args.r = 0;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
    Pmbus.direct_micro_args.word = 0x8000u;
    Pmbus.direct_micro(pmbus_work);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_PMBUS_INVALID, Pmbus.micro);
}

// ---- the bus entries, against an SMBus slave (PMBus Part I sec 5: PMBus runs on SMBus) ----

// PAGE (0x00) is a Write Byte. VOUT_MODE (0x20) is a Read Byte. Section 8.2: 0x17 is the LINEAR16 mode with N = -9.
void test_page_and_vout_mode_go_over_the_bus(void)
{
    embed_u8 mode = 0;
    Pmbus.begin(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    Pmbus.set_page_args.addr = TEST_PMBUS_ADDR;
    Pmbus.set_page_args.page = 2u;
    Pmbus.set_page(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_HEX16(2u, s_part.reg[PROTOCORE_PMBUS_PAGE]);

    s_part.reg[PROTOCORE_PMBUS_VOUT_MODE] = 0x17u;
    Pmbus.read_vout_mode_args.addr = TEST_PMBUS_ADDR;
    Pmbus.read_vout_mode_args.out = &mode;
    Pmbus.read_vout_mode(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_HEX8(0x17u, mode);
}

// READ_VIN (0x88) is a Read Word in LINEAR11. 0xD300 is N = -6 and Y = 768, and so 768 / 64 = 12 V.
void test_read_linear11_decodes_the_word_of_the_part(void)
{
    embed_i32 micro = 0;
    s_part.reg[PROTOCORE_PMBUS_READ_VIN] = 0xD300u;
    Pmbus.read_linear11_args.addr = TEST_PMBUS_ADDR;
    Pmbus.read_linear11_args.cmd = PROTOCORE_PMBUS_READ_VIN;
    Pmbus.read_linear11_args.micro = &micro;
    Pmbus.read_linear11(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_INT32(12000000, micro);

    Pmbus.read_linear11_args.micro = EMBED_NULL;
    Pmbus.read_linear11(pmbus_work);
    TEST_ASSERT_FALSE(Pmbus.ok);

    // A part that does not acknowledge gives no reading.
    protocore_bus_host_fail_next(1);
    Pmbus.read_linear11_args.micro = &micro;
    Pmbus.read_linear11(pmbus_work);
    TEST_ASSERT_FALSE(Pmbus.ok);
}

// READ_VOUT (0x8B) is a Read Word in LINEAR16, at the exponent of VOUT_MODE. 2560 at N = -9 is 5 V.
void test_read_linear16_decodes_at_the_exponent_of_the_part(void)
{
    embed_i32 micro = 0;
    s_part.reg[PROTOCORE_PMBUS_READ_VOUT] = 2560u;
    Pmbus.read_linear16_args.addr = TEST_PMBUS_ADDR;
    Pmbus.read_linear16_args.cmd = PROTOCORE_PMBUS_READ_VOUT;
    Pmbus.read_linear16_args.exponent = -9;
    Pmbus.read_linear16_args.micro = &micro;
    Pmbus.read_linear16(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_INT32(5000000, micro);

    Pmbus.read_linear16_args.micro = EMBED_NULL;
    Pmbus.read_linear16(pmbus_work);
    TEST_ASSERT_FALSE(Pmbus.ok);

    // A part that does not acknowledge gives no reading.
    protocore_bus_host_fail_next(1);
    Pmbus.read_linear16_args.micro = &micro;
    Pmbus.read_linear16(pmbus_work);
    TEST_ASSERT_FALSE(Pmbus.ok);
}

// VOUT_COMMAND (0x21) is a Write Word in LINEAR16. 3.3 V at N = -9 is 3.3 * 512 = 1689.6, and the encode cuts it to
// 1689 (0x0699).
void test_write_linear16_commands_the_output_voltage(void)
{
    Pmbus.write_linear16_args.addr = TEST_PMBUS_ADDR;
    Pmbus.write_linear16_args.cmd = PROTOCORE_PMBUS_VOUT_COMMAND;
    Pmbus.write_linear16_args.exponent = -9;
    Pmbus.write_linear16_args.micro = 3300000;
    Pmbus.write_linear16(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0699u, s_part.reg[PROTOCORE_PMBUS_VOUT_COMMAND]);
}

// STATUS_BYTE (0x78) is a Read Byte and STATUS_WORD (0x79) a Read Word. CLEAR_FAULTS (0x03) is a Send Byte: the
// command code alone.
void test_status_and_clear_faults_go_over_the_bus(void)
{
    embed_u8 status = 0;
    embed_u16 word = 0;
    s_part.reg[PROTOCORE_PMBUS_STATUS_BYTE] = PROTOCORE_PMBUS_ST_OFF | PROTOCORE_PMBUS_ST_CML;
    s_part.reg[PROTOCORE_PMBUS_STATUS_WORD] = 0x0842u;
    Pmbus.status_byte_args.addr = TEST_PMBUS_ADDR;
    Pmbus.status_byte_args.out = &status;
    Pmbus.status_byte(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_HEX8(0x42u, status);
    Pmbus.status_word_args.addr = TEST_PMBUS_ADDR;
    Pmbus.status_word_args.out = &word;
    Pmbus.status_word(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0842u, word);

    Pmbus.clear_faults_args.addr = TEST_PMBUS_ADDR;
    Pmbus.clear_faults(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_PMBUS_CLEAR_FAULTS, s_part.last_cmd);
}

// MFR_ID (0x99) is a Block Read: a count, then that many octets of text.
void test_read_mfr_string_reads_the_block_of_the_part(void)
{
    static const embed_u8 id[] = {'A', 'C', 'M', 'E'};
    embed_u8 out[16] = {0};
    embed_word len = 0;
    s_part.block_cmd = PROTOCORE_PMBUS_MFR_ID;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_part.block, .src = id, .bytes = EMBED_SIZEOF(id));
    s_part.block_len = (embed_u8)EMBED_SIZEOF(id);
    Pmbus.read_mfr_string_args.addr = TEST_PMBUS_ADDR;
    Pmbus.read_mfr_string_args.cmd = PROTOCORE_PMBUS_MFR_ID;
    Pmbus.read_mfr_string_args.out = out;
    Pmbus.read_mfr_string_args.cap = EMBED_SIZEOF(out);
    Pmbus.read_mfr_string_args.len = &len;
    Pmbus.read_mfr_string(pmbus_work);
    TEST_ASSERT_TRUE(Pmbus.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(id), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(id, out, EMBED_SIZEOF(id));
}

// The smallest values take the lowest exponent, 2^-16, and keep the resolution of its step of 15.26 micro-units.
void test_linear11_encode_goes_to_the_lowest_exponent(void)
{
    static const embed_i32 VALS[4] = {1000, -1000, 16, -15000};
    for (embed_word i = 0; i < EMBED_SIZEOF(VALS) / EMBED_SIZEOF(VALS[0]); i++)
    {
        Pmbus.linear11_encode_args.micro = VALS[i];
        Pmbus.linear11_encode(pmbus_work);
        const embed_u16 word = Pmbus.word;
        Pmbus.l11_exponent_args.word = word;
        Pmbus.l11_exponent(pmbus_work);
        TEST_ASSERT_EQUAL_INT8(-16, Pmbus.exp);
        Pmbus.linear11_micro_args.word = word;
        Pmbus.linear11_micro(pmbus_work);
        TEST_ASSERT_INT32_WITHIN(16, VALS[i], Pmbus.micro);
    }
}

// Each value of the range keeps its mantissa in 11 bits, at both ends of the range too.
void test_linear11_encode_at_the_ends_of_the_range(void)
{
    static const embed_i32 VALS[2] = {2147483647, -2147483647};
    for (embed_word i = 0; i < EMBED_SIZEOF(VALS) / EMBED_SIZEOF(VALS[0]); i++)
    {
        Pmbus.linear11_encode_args.micro = VALS[i];
        Pmbus.linear11_encode(pmbus_work);
        Pmbus.linear11_micro_args.word = Pmbus.word;
        Pmbus.linear11_micro(pmbus_work);
        TEST_ASSERT_INT32_WITHIN(4000000, VALS[i], Pmbus.micro);
    }
}

// An exponent of zero leaves the value as it is.
void test_ulinear16_with_an_exponent_of_zero(void)
{
    Pmbus.linear16_encode_args.micro = 42000000;
    Pmbus.linear16_encode_args.exponent = 0;
    Pmbus.linear16_encode(pmbus_work);
    TEST_ASSERT_EQUAL_UINT16(42u, Pmbus.word);
}
