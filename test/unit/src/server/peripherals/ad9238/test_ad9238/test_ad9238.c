// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the ADI high-speed-ADC SPI configuration-port codec
// (server/peripherals/ad9238/ad9238.h).
//
// The document that governs these tests is Analog Devices AN-877 Rev. A (20 pages), with the title
// `Interfacing to High Speed ADCs via SPI`. Its FORMAT section publishes the instruction word field by field: Figure
// 7 "Instruction Phase Bit Field", plus READ/WRITE, WORD LENGTH, Table 2 and ADDRESS BITS. Its CHIP
// PROGRAMMING section publishes the register addresses verbatim as section headings.
//
// The part in the name of the module does not have this port. The AD9238 Data Sheet Rev. D (46
// pages, 6/2021) has no Serial Port Interface section, no SCLK / SDIO / CSB pin, and no register
// map. The strings "SPI", "SCLK", "SDIO" and "CSB" do not occur in it. The data format is a pin:
// "20 DFS Data Output Format Select Bit (Low for Offset Binary, High for Twos Complement)".
//
// The header ad9238.h cites a "Serial Port Interface (SPI)" section of that data sheet, which does
// not exist. Thus AN-877 is the only published source for each value that this codec builds.
//
// The main cases are test_an877_transfer_register_write and
// test_an877_output_mode_write_transaction. Each builds a whole transaction from an address that
// AN-877 prints as a section heading (0x0FF, 0x014). The data byte also comes from AN-877 (Bit 0
// software transfer; Table 11 code 01 = twos complement).
//
// The eight test_an877_*_register_is_* cases fail by design. The CHIP PROGRAMMING section of AN-877
// publishes these addresses:
//
// ```
//   Modes (0x008), Output Test Modes (0x00D), Analog Input (0x00F), Offset Adjust (0x010),
//   Output Mode (0x014), Output Delay Adjust (0x017), Reference Adjust (0x018),
//   Device Indexing (0x004 and 0x005)
// ```
//
// The header ad9238.h carries 0x09, 0x15, 0x14, 0x18, 0x0A, 0x0F, 0x10 and 0x08 for those names.
// VREF and OFFSET_ADJUST have the value of the other.
//
// AD9238_REG_OUTPUT_PHASE (0x0D) has no counterpart in AN-877. The only phase register of the note
// is Clock Divider Phase (0x016). Thus no case asserts it.

#include "server/peripherals/ad9238/ad9238.h"

#include <unity.h>

static embed_u8 ad9238_work[16]; // the borrow an entry takes; Ad9238 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Build one instruction word and return it as the 16-bit value the two octets carry, MSB first.
static embed_u16 word_of(embed_bool read, embed_u16 addr, embed_u8 nbytes)
{
    embed_u8 w[2] = {0xA5u, 0x5Au};
    Ad9238V.build_instruction_args.read = read;
    Ad9238V.build_instruction_args.reg_addr = addr;
    Ad9238V.build_instruction_args.nbytes = nbytes;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_TRUE(Ad9238V.ok);
    return (embed_u16)(((embed_u16)w[0] << 8) | w[1]);
}

// AN-877 FORMAT, Figure 7 "Instruction Phase Bit Field", the 16 bits in transmission order:
//
// ```
//     R/W W1 W0 A12 A11 A10 A9 A8 A7 A6 A5 A4 A3 A2 A1 A0
// ```
//
// Bit Order: in MSB-first mode, the bit order is highest-order bit to lowest-order bit. MSB first
// is the power-up default. Thus the first octet on the wire is bits 15..8.
//
// Each expected word is that field list as a number:
//
// ```
//   R/W = 1        -> bit 15         -> 0x8000
//   W1:W0 = nbytes-1 -> bits 14:13   -> 0x2000 per step
//   A12..A0        -> bits 12:0      -> the address itself
// ```
void test_an877_instruction_phase_bit_field(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0000u, word_of(EMBED_FALSE, 0x0000u, 1u));
    TEST_ASSERT_EQUAL_HEX16(0x8000u, word_of(EMBED_TRUE, 0x0000u, 1u));
    TEST_ASSERT_EQUAL_HEX16(0x0001u, word_of(EMBED_FALSE, 0x0001u, 1u));
    TEST_ASSERT_EQUAL_HEX16(0x80FFu, word_of(EMBED_TRUE, 0x00FFu, 1u));
    TEST_ASSERT_EQUAL_HEX16(0x2000u, word_of(EMBED_FALSE, 0x0000u, 2u));
    TEST_ASSERT_EQUAL_HEX16(0x4000u, word_of(EMBED_FALSE, 0x0000u, 3u));
    TEST_ASSERT_EQUAL_HEX16(0x6000u, word_of(EMBED_FALSE, 0x0000u, 4u));
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, word_of(EMBED_TRUE, 0x1FFFu, 4u));
}

// AN-877 WORD LENGTH: W1:W0 + 1 is the number of bytes to transfer. Table 2 gives the four
// settings: 00 one byte, 01 two bytes, 10 three bytes, 11 four or more.
// The inverse is W1:W0 = nbytes - 1, for every documented count.
void test_an877_word_length_is_w1w0_plus_one(void)
{
    for (embed_u8 n = 1u; n <= 4u; n++)
    {
        embed_u16 word = word_of(EMBED_FALSE, 0x0123u, n);
        TEST_ASSERT_EQUAL_HEX16((embed_u16)(n - 1u), (embed_u16)((word >> 13) & 0x3u));
        TEST_ASSERT_EQUAL_HEX16(0x0123u, (embed_u16)(word & 0x1FFFu));
    }
}

// AN-877 ADDRESS BITS: the other 13 bits are the start address of the data sent. 13 bits hold 0x0000 through 0x1FFF.
// Thus 0x2000 is the first value that the field cannot carry. A codec that truncates it addresses a different register.
void test_an877_address_field_is_thirteen_bits(void)
{
    embed_u8 w[2];
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = 0x1FFFu;
    Ad9238V.build_instruction_args.nbytes = 1u;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_TRUE(Ad9238V.ok);
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = 0x2000u;
    Ad9238V.build_instruction_args.nbytes = 1u;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_FALSE(Ad9238V.ok);
    Ad9238V.build_instruction_args.read = EMBED_TRUE;
    Ad9238V.build_instruction_args.reg_addr = 0xFFFFu;
    Ad9238V.build_instruction_args.nbytes = 1u;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_FALSE(Ad9238V.ok);
    Ad9238V.build_write_args.reg_addr = 0x2000u;
    Ad9238V.build_write_args.value = 0x00u;
    Ad9238V.build_write_args.out = w;
    Ad9238V.build_write_args.cap = 3u;
    Ad9238.build_write(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
    Ad9238V.build_read_args.reg_addr = 0x2000u;
    Ad9238V.build_read_args.out = w;
    Ad9238V.build_read_args.cap = 2u;
    Ad9238.build_read(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
}

// AN-877 READ/WRITE: the first bit in the stream is the read/write indicator bit (R/W). When this bit is high, the
// controller requests a read. One bit carries the direction. Thus two words for the same address and byte count differ
// in exactly bit 15, for each address.
void test_an877_read_write_bit_is_the_only_difference(void)
{
    for (embed_u16 addr = 0u; addr <= 0x1FFFu; addr = (embed_u16)(addr + 0x0111u))
    {
        embed_u16 r = word_of(EMBED_TRUE, addr, 1u);
        embed_u16 w = word_of(EMBED_FALSE, addr, 1u);
        TEST_ASSERT_EQUAL_HEX16(0x8000u, (embed_u16)(r ^ w));
    }
}

// AN-877 "TRANSFER REGISTER (MASTER-SLAVE LATCHING) (0x0FF)" and, under it, "Bit 0 - Software Transfer". A software
// transfer starts when the controller sets Bit 0 of this register.
//
// The transaction of that sentence, through Figure 7:
//
// ```
//   R/W = 0, W1:W0 = 00 (one data byte), A12..A0 = 0x0FF -> word 0x00FF -> octets 0x00 0xFF
//   data byte = bit 0 set                                                -> octet 0x01
// ```
void test_an877_transfer_register_write(void)
{
    embed_u8 out[4] = {0u, 0u, 0u, 0xEEu};
    Ad9238V.build_transfer_args.out = out;
    Ad9238V.build_transfer_args.cap = EMBED_SIZEOF(out);
    Ad9238.build_transfer(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(3u, Ad9238V.n);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, out[3]);
    TEST_ASSERT_EQUAL_HEX16(0x00FFu, (embed_u16)AD9238_REG_DEVICE_UPDATE);
}

// AN-877 CHIP PROGRAMMING, three addresses printed as section headings:
//
// ```
//   "CONFIGURATION REGISTER (0X000)" - SDO active, LSB first, soft reset, mirrored into the low nibble
//   "Chip ID (0x001)"                - read-only chip identifier
//   "Chip Grade (0x002)"             - optional grade register
// ```
void test_an877_configuration_chip_id_and_grade_addresses(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0000u, (embed_u16)AD9238_REG_CHIP_PORT_CONFIG);
    TEST_ASSERT_EQUAL_HEX16(0x0001u, (embed_u16)AD9238_REG_CHIP_ID);
    TEST_ASSERT_EQUAL_HEX16(0x0002u, (embed_u16)AD9238_REG_CHIP_GRADE);
}

// A read of the Chip ID of AN-877 (0x001) is only the instruction word. In the READ/WRITE section of the note, the
// device turns SDIO around and drives the data out. Thus the controller sends 2 octets, and clocks the answer back. R/W
// = 1, W1:W0 = 00, A12..A0 = 0x001 -> 0x8001 -> octets 0x80 0x01.
void test_an877_chip_id_read_transaction(void)
{
    embed_u8 out[3] = {0u, 0u, 0xEEu};
    Ad9238V.build_read_args.reg_addr = 0x001u;
    Ad9238V.build_read_args.out = out;
    Ad9238V.build_read_args.cap = EMBED_SIZEOF(out);
    Ad9238.build_read(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(2u, Ad9238V.n);
    TEST_ASSERT_EQUAL_HEX8(0x80u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, out[2]);
}

// AN-877 "Output Mode (0x014)" with Table 11 "Output Data Format", whose code 01 is twos complement.
// The write that selects it, through Figure 7:
//
// ```
//   R/W = 0, W1:W0 = 00, A12..A0 = 0x014 -> word 0x0014 -> octets 0x00 0x14
//   data byte = Table 11 code 01 in Bits[1:0]           -> octet 0x01
// ```
//
// The case writes the address as a literal, and does not take it from ad9238.h. The own value of the
// header for that name is 0x0A (see test_an877_output_mode_register_is_0x014).
void test_an877_output_mode_write_transaction(void)
{
    embed_u8 out[4] = {0u, 0u, 0u, 0xEEu};
    Ad9238V.build_write_args.reg_addr = 0x014u;
    Ad9238V.build_write_args.value = 0x01u;
    Ad9238V.build_write_args.out = out;
    Ad9238V.build_write_args.cap = EMBED_SIZEOF(out);
    Ad9238.build_write(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(3u, Ad9238V.n);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x14u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, out[3]);
}

// AN-877 Table 11, "Output Data Format", Bit 1 to Bit 0:
//
// ```
//   00 offset binary, 01 twos complement, 10 gray code, 11 reserved.
// ```
void test_an877_output_data_format_codes(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00u, (embed_u8)AD9238_FORMAT_OFFSET_BINARY);
    TEST_ASSERT_EQUAL_HEX8(0x01u, (embed_u8)AD9238_FORMAT_TWOS_COMPLEMENT);
    TEST_ASSERT_EQUAL_HEX8(0x02u, (embed_u8)AD9238_FORMAT_GRAY_CODE);
}

// AN-877 "Output Test Modes (0x00D)", Bit 3 to Bit 0, the eight settings in the order of the note:
//
// ```
//   0000 normal ADC, 0001 digital midscale, 0010 +FS, 0011 -FS, 0100 alternating checkerboard,
//   0101 PN23 (X23 + X18 + 1), 0110 PN9 (X9 + X5 + 1), 0111 output words toggle between all 1s and 0s.
// ```
void test_an877_output_test_mode_codes(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00u, (embed_u8)AD9238_TEST_OFF);
    TEST_ASSERT_EQUAL_HEX8(0x01u, (embed_u8)AD9238_TEST_MIDSCALE_SHORT);
    TEST_ASSERT_EQUAL_HEX8(0x02u, (embed_u8)AD9238_TEST_POS_FULLSCALE);
    TEST_ASSERT_EQUAL_HEX8(0x03u, (embed_u8)AD9238_TEST_NEG_FULLSCALE);
    TEST_ASSERT_EQUAL_HEX8(0x04u, (embed_u8)AD9238_TEST_CHECKERBOARD);
    TEST_ASSERT_EQUAL_HEX8(0x05u, (embed_u8)AD9238_TEST_PN23);
    TEST_ASSERT_EQUAL_HEX8(0x06u, (embed_u8)AD9238_TEST_PN9);
    TEST_ASSERT_EQUAL_HEX8(0x07u, (embed_u8)AD9238_TEST_ONE_ZERO_TOGGLE);
}

// AN-877 WORD LENGTH and Table 2 define W1:W0 over two bits. Thus 1 through 4 bytes is the whole range
// the field can name. A count outside it has no encoding.
void test_byte_counts_outside_one_to_four_are_refused(void)
{
    embed_u8 w[2];
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = 0x0000u;
    Ad9238V.build_instruction_args.nbytes = 0u;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_FALSE(Ad9238V.ok);
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = 0x0000u;
    Ad9238V.build_instruction_args.nbytes = 5u;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_FALSE(Ad9238V.ok);
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = 0x0000u;
    Ad9238V.build_instruction_args.nbytes = 255u;
    Ad9238V.build_instruction_args.out2 = w;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_FALSE(Ad9238V.ok);
}

// A builder that cannot write the whole transaction writes none of it. A partial instruction word is a different
// address. A caller that clocks it out programs the wrong register.
void test_null_and_undersized_buffers_fail_closed(void)
{
    embed_u8 out[3];
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = 0x0000u;
    Ad9238V.build_instruction_args.nbytes = 1u;
    Ad9238V.build_instruction_args.out2 = EMBED_NULL;
    Ad9238.build_instruction(ad9238_work);
    TEST_ASSERT_FALSE(Ad9238V.ok);
    Ad9238V.build_write_args.reg_addr = 0x0009u;
    Ad9238V.build_write_args.value = 0x01u;
    Ad9238V.build_write_args.out = EMBED_NULL;
    Ad9238V.build_write_args.cap = 3u;
    Ad9238.build_write(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
    Ad9238V.build_write_args.reg_addr = 0x0009u;
    Ad9238V.build_write_args.value = 0x01u;
    Ad9238V.build_write_args.out = out;
    Ad9238V.build_write_args.cap = 2u;
    Ad9238.build_write(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
    Ad9238V.build_read_args.reg_addr = 0x0009u;
    Ad9238V.build_read_args.out = EMBED_NULL;
    Ad9238V.build_read_args.cap = 2u;
    Ad9238.build_read(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
    Ad9238V.build_read_args.reg_addr = 0x0009u;
    Ad9238V.build_read_args.out = out;
    Ad9238V.build_read_args.cap = 1u;
    Ad9238.build_read(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
    Ad9238V.build_transfer_args.out = EMBED_NULL;
    Ad9238V.build_transfer_args.cap = 3u;
    Ad9238.build_transfer(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
    Ad9238V.build_transfer_args.out = out;
    Ad9238V.build_transfer_args.cap = 2u;
    Ad9238.build_transfer(ad9238_work);
    TEST_ASSERT_EQUAL_size_t(0u, Ad9238V.n);
}

// Every named register addresses a different byte, and each fits the 13-bit field. Thus a write to one name can never
// go to another. The check is pairwise, and not name by name.
void test_named_register_addresses_are_distinct(void)
{
    static const embed_u16 REG[] = {
        (embed_u16)AD9238_REG_CHIP_PORT_CONFIG, (embed_u16)AD9238_REG_CHIP_ID,      (embed_u16)AD9238_REG_CHIP_GRADE,
        (embed_u16)AD9238_REG_CHANNEL_INDEX,    (embed_u16)AD9238_REG_POWER_DOWN,   (embed_u16)AD9238_REG_OUTPUT_MODE,
        (embed_u16)AD9238_REG_OUTPUT_PHASE,     (embed_u16)AD9238_REG_OUTPUT_DELAY, (embed_u16)AD9238_REG_VREF,
        (embed_u16)AD9238_REG_ANALOG_INPUT,     (embed_u16)AD9238_REG_TEST_IO,      (embed_u16)AD9238_REG_OFFSET_ADJUST,
        (embed_u16)AD9238_REG_DEVICE_UPDATE,
    };
    const embed_word n = EMBED_SIZEOF(REG) / EMBED_SIZEOF(REG[0]);
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_TRUE(REG[i] <= 0x1FFFu);
        embed_u8 out[3];
        Ad9238V.build_write_args.reg_addr = REG[i];
        Ad9238V.build_write_args.value = 0x00u;
        Ad9238V.build_write_args.out = out;
        Ad9238V.build_write_args.cap = EMBED_SIZEOF(out);
        Ad9238.build_write(ad9238_work);
        TEST_ASSERT_EQUAL_size_t(3u, Ad9238V.n);
        embed_u16 word = (embed_u16)(((embed_u16)out[0] << 8) | out[1]);
        TEST_ASSERT_EQUAL_HEX16(REG[i], (embed_u16)(word & 0x1FFFu));
        for (embed_word j = i + 1; j < n; j++)
        {
            TEST_ASSERT_NOT_EQUAL_HEX16(REG[i], REG[j]);
        }
    }
}

// AN-877 CHIP PROGRAMMING: "Modes (0x008) ... Register 0x008 controls the mode of the chip", with
// Bit 2 to Bit 0 the internal power-down mode and Table 5 the chip power modes.
void test_an877_modes_register_is_0x008(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0008u, (embed_u16)AD9238_REG_POWER_DOWN);
}

// AN-877: "Output Test Modes (0x00D) ... Register 0x00D enables available test modes". Bit 3 to Bit 0 carry the pattern
// codes that test_an877_output_test_mode_codes checks.
void test_an877_output_test_modes_register_is_0x00d(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x000Du, (embed_u16)AD9238_REG_TEST_IO);
}

// AN-877: "Analog Input (0x00F) ... Register 0x00F configures the analog input."
void test_an877_analog_input_register_is_0x00f(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x000Fu, (embed_u16)AD9238_REG_ANALOG_INPUT);
}

// AN-877: "Offset Adjust (0x010)". The header ad9238.h carries 0x18 for this name, and 0x10 for VREF. Those are the two
// values in the wrong order, because AN-877 puts Reference Adjust at 0x018.
void test_an877_offset_adjust_register_is_0x010(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0010u, (embed_u16)AD9238_REG_OFFSET_ADJUST);
}

// AN-877: "Output Mode (0x014)", the register of the data format field of Table 11. The section "Output Test Modes
// (0x00D)" refers back to it for the format of Test Modes 1, 2, 3, 5 and 6.
void test_an877_output_mode_register_is_0x014(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0014u, (embed_u16)AD9238_REG_OUTPUT_MODE);
}

// AN-877: "Output Delay Adjust (0x017) ... Register 0x017 sets the fine delay in the output latch."
void test_an877_output_delay_adjust_register_is_0x017(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0017u, (embed_u16)AD9238_REG_OUTPUT_DELAY);
}

// AN-877: "Reference Adjust (0x018)". With register 0x018, the controller can select and/or adjust the internal
// reference voltage. Bit 7 to Bit 6 are VREF Select.
void test_an877_reference_adjust_register_is_0x018(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0018u, (embed_u16)AD9238_REG_VREF);
}

// AN-877: "Device Indexing (0x004 and 0x005)". Register 0x005 refers to the lower-order devices ADC0 through ADC3.
// Register 0x004 refers to the upper-order devices ADC4 through ADC7. A two-channel part indexes out of that pair. Thus
// the channel-select register is one of those two addresses.
void test_an877_device_index_register_is_0x004_or_0x005(void)
{
    const embed_u16 idx = (embed_u16)AD9238_REG_CHANNEL_INDEX;
    TEST_ASSERT_TRUE_MESSAGE(idx == 0x0004u || idx == 0x0005u, "AN-877 indexes devices at 0x004 / 0x005");
}
