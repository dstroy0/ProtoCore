// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the TI LDC1614 inductance-to-digital codec (server/peripherals/ldc1614/ldc1614.h).
//
// Each expected value comes from TI datasheet SNOSCY9A (LDC1612/LDC1614, rev March 2018). Figure 14 gives the
// register list and the two ID reset values. Figures 15/16 and Tables 1/2 give the DATA0_MSB / DATA0_LSB bit layout.
// Equation 5 gives the 28-bit combine, and equation 4 gives the sensor frequency. Tables 27/28 give the reserved
// fields that a write of CONFIG and MUX_CONFIG must carry.
//
// test_datasheet_register_ids_and_data_layout is the most important case. It holds the split at bit 12 that
// separates the four error flags from DATA0[27:16]. A codec that reads the whole MSB register as data reports a
// very wrong coil frequency when an error flag latches. No other part of the system can see the error.

#include "server/peripherals/ldc1614/ldc1614.h"

#include "devices/ldc1614_device.h"

#include <unity.h>

static protocore_ldc1614_dev s_part;

void setUp(void)
{
    protocore_bus_host_reset();
    protocore_bus_host_detach_all();
    protocore_ldc1614_dev_place(&s_part, (embed_u16)PROTOCORE_LDC1614_I2C_ADDR);
}
void tearDown(void)
{
    protocore_bus_host_detach_all();
}

// Figure 14 register list, and the two ID registers with their published reset values. 0x5449 is
// also "TI" in US-ASCII: 0x54 'T', 0x49 'I'.
void test_datasheet_register_map(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, LDC1614_REG_DATA_CH0_MSB);
    TEST_ASSERT_EQUAL_HEX8(0x01, LDC1614_REG_DATA_CH0_LSB);
    TEST_ASSERT_EQUAL_HEX8(0x08, LDC1614_REG_RCOUNT_CH0);
    TEST_ASSERT_EQUAL_HEX8(0x10, LDC1614_REG_SETTLECOUNT_CH0);
    TEST_ASSERT_EQUAL_HEX8(0x14, LDC1614_REG_CLOCK_DIVIDERS_CH0);
    TEST_ASSERT_EQUAL_HEX8(0x18, LDC1614_REG_STATUS);
    TEST_ASSERT_EQUAL_HEX8(0x19, LDC1614_REG_ERROR_CONFIG);
    TEST_ASSERT_EQUAL_HEX8(0x1A, LDC1614_REG_CONFIG);
    TEST_ASSERT_EQUAL_HEX8(0x1B, LDC1614_REG_MUX_CONFIG);
    TEST_ASSERT_EQUAL_HEX8(0x1E, LDC1614_REG_DRIVE_CURRENT_CH0);
    TEST_ASSERT_EQUAL_HEX8(0x7E, LDC1614_REG_MANUFACTURER_ID);
    TEST_ASSERT_EQUAL_HEX8(0x7F, LDC1614_REG_DEVICE_ID);

    TEST_ASSERT_EQUAL_HEX16(0x5449, LDC1614_MANUFACTURER_ID);
    TEST_ASSERT_EQUAL_HEX16(((embed_u16)'T' << 8) | (embed_u16)'I', LDC1614_MANUFACTURER_ID);
    TEST_ASSERT_EQUAL_HEX16(0x3055, LDC1614_DEVICE_ID);
}

// Table 1: DATA0_MSB bit 15 ERR_UR0, 14 ERR_OR0, 13 ERR_WD0, 12 ERR_AE0, 11:0 DATA0[27:16].
// Table 2: DATA0_LSB 15:0 DATA0[15:0]. Equation 5: DATAx = DATAx_MSB * 65536 + DATAx_LSB, where
// DATAx_MSB names the 12-bit field, not the register - so the flags never reach the result.
void test_datasheet_register_ids_and_data_layout(void)
{
    // every flag set over a 12-bit field of 0x123: the data is the field alone.
    Ldc1614V.data_args.msb_reg = 0xF123;
    Ldc1614V.data_args.lsb_reg = 0x4567;
    Ldc1614.data(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX32(0x01234567u, Ldc1614V.value);
    Ldc1614V.error_args.msb_reg = 0xF123;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x0F, Ldc1614V.flags);

    // no flag set: the same data, and no flags.
    Ldc1614V.data_args.msb_reg = 0x0123;
    Ldc1614V.data_args.lsb_reg = 0x4567;
    Ldc1614.data(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX32(0x01234567u, Ldc1614V.value);
    Ldc1614V.error_args.msb_reg = 0x0123;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x00, Ldc1614V.flags);

    // each flag alone, at the bit Table 1 names it at.
    Ldc1614V.error_args.msb_reg = 0x8000;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x08, Ldc1614V.flags); // ERR_UR0, bit 15
    Ldc1614V.error_args.msb_reg = 0x4000;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x04, Ldc1614V.flags); // ERR_OR0, bit 14
    Ldc1614V.error_args.msb_reg = 0x2000;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x02, Ldc1614V.flags); // ERR_WD0, bit 13
    Ldc1614V.error_args.msb_reg = 0x1000;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x01, Ldc1614V.flags); // ERR_AE0, bit 12
    // bit 11 is the top data bit. It is not a flag.
    Ldc1614V.error_args.msb_reg = 0x0800;
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x00, Ldc1614V.flags);
}

// Table 37 notes: DATAx 0x000'0000 is the under-range condition and 0xFFF'FFFF the over-range one.
// Thus the two sentinels must come through the combine with no change.
void test_range_sentinels_round_trip(void)
{
    Ldc1614V.data_args.msb_reg = 0x0000;
    Ldc1614V.data_args.lsb_reg = 0x0000;
    Ldc1614.data(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX32(0x0000000u, Ldc1614V.value);
    Ldc1614V.data_args.msb_reg = 0x0FFF;
    Ldc1614V.data_args.lsb_reg = 0xFFFF;
    Ldc1614.data(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFu, Ldc1614V.value);
    // the flags above a full-scale field do not push the result past 28 bits.
    Ldc1614V.data_args.msb_reg = 0xFFFF;
    Ldc1614V.data_args.lsb_reg = 0xFFFF;
    Ldc1614.data(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFu, Ldc1614V.value);
}

// Equation 4 with FREF_DIVIDER and FIN_DIVIDER at 1 gives these cases of f_SENSOR = f_REF * DATA / 2^28.
//   DATA = 2^27      -> f_REF / 2       = 20 000 000 Hz at f_REF = 40 MHz.
//   DATA = 2^26      -> f_REF / 4       = 10 000 000 Hz.
//   DATA = 2^28 - 1  -> just under f_REF: (40e6 * (2^28-1)) >> 28 = 39 999 999 Hz.
//     The shift takes one off, because 40e6 * (2^28 - 1) = 40e6 * 2^28 - 40e6, and 40e6 / 2^28 < 1.
void test_equation4_sensor_frequency(void)
{
    Ldc1614V.sensor_freq_hz_args.data28 = 1u << 27;
    Ldc1614V.sensor_freq_hz_args.fref_hz = 40000000u;
    Ldc1614.sensor_freq_hz(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_UINT64(20000000ULL, Ldc1614V.hz);
    Ldc1614V.sensor_freq_hz_args.data28 = 1u << 26;
    Ldc1614V.sensor_freq_hz_args.fref_hz = 40000000u;
    Ldc1614.sensor_freq_hz(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_UINT64(10000000ULL, Ldc1614V.hz);
    Ldc1614V.sensor_freq_hz_args.data28 = 0x0FFFFFFFu;
    Ldc1614V.sensor_freq_hz_args.fref_hz = 40000000u;
    Ldc1614.sensor_freq_hz(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_UINT64(39999999ULL, Ldc1614V.hz);
    // under-range data is zero frequency, whatever the reference.
    Ldc1614V.sensor_freq_hz_args.data28 = 0u;
    Ldc1614V.sensor_freq_hz_args.fref_hz = 40000000u;
    Ldc1614.sensor_freq_hz(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_UINT64(0ULL, Ldc1614V.hz);
    // the product exceeds 32 bits long before the shift. Thus a 32-bit intermediate would wrap here.
    Ldc1614V.sensor_freq_hz_args.data28 = 1u << 27;
    Ldc1614V.sensor_freq_hz_args.fref_hz = 35000000u;
    Ldc1614.sensor_freq_hz(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_UINT64(17500000ULL, Ldc1614V.hz);
}

// The start sequence writes each register that Figure 14 names, at its own address, as (reg, msb, lsb) triples.
// CONFIG is last, because the part starts its conversions when CONFIG.SLEEP_MODE_EN changes to b0.
void test_build_config_writes_the_datasheet_registers_in_order(void)
{
    embed_u8 buf[LDC1614_CONFIG_MAX];
    Ldc1614V.build_config_args.buf = buf;
    Ldc1614V.build_config_args.cap = EMBED_SIZEOF(buf);
    Ldc1614V.build_config_args.rcount = 0xFFFF;
    Ldc1614V.build_config_args.settlecount = 0x0400;
    Ldc1614.build_config(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_size_t(21, Ldc1614V.n);

    static const embed_u8 ORDER[7] = {
        LDC1614_REG_RCOUNT_CH0,
        LDC1614_REG_SETTLECOUNT_CH0,
        LDC1614_REG_CLOCK_DIVIDERS_CH0,
        LDC1614_REG_DRIVE_CURRENT_CH0,
        LDC1614_REG_ERROR_CONFIG,
        LDC1614_REG_MUX_CONFIG,
        LDC1614_REG_CONFIG,
    };
    for (embed_word i = 0; i < 7; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(ORDER[i], buf[i * 3]);
    }

    // the two caller-supplied counts land big-endian, as in the frame of a 16-bit register write.
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x04, buf[4]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[5]);
}

// Tables 27 and 28 make the reserved fields mandatory values and not don't-cares: CONFIG[5:0]
// must be b00'0001 and MUX_CONFIG[12:3] must be b00'0100'0001. A write that gets them wrong is
// "improper device operation" per section 7.6.1, and nothing reports it.
void test_build_config_honors_the_reserved_fields(void)
{
    embed_u8 buf[LDC1614_CONFIG_MAX];
    Ldc1614V.build_config_args.buf = buf;
    Ldc1614V.build_config_args.cap = EMBED_SIZEOF(buf);
    Ldc1614V.build_config_args.rcount = 0xFFFF;
    Ldc1614V.build_config_args.settlecount = 0x0400;
    Ldc1614.build_config(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_size_t(21, Ldc1614V.n);

    const embed_u16 clock_dividers = (embed_u16)(((embed_u16)buf[7] << 8) | buf[8]);
    const embed_u16 mux = (embed_u16)(((embed_u16)buf[16] << 8) | buf[17]);
    const embed_u16 config = (embed_u16)(((embed_u16)buf[19] << 8) | buf[20]);

    // equation 4 only holds at divider 1. Thus both dividers are 1: FIN_DIVIDER0 [15:12], FREF [9:0].
    TEST_ASSERT_EQUAL_UINT16(1, (clock_dividers >> 12) & 0x000F);
    TEST_ASSERT_EQUAL_UINT16(1, clock_dividers & 0x03FF);

    // MUX_CONFIG: AUTOSCAN_EN b0 (single channel), reserved b00'0100'0001, DEGLITCH b101 = 10 MHz.
    TEST_ASSERT_EQUAL_UINT16(0, (mux >> 15) & 1u);
    TEST_ASSERT_EQUAL_HEX16(0x041, (mux >> 3) & 0x03FFu);
    TEST_ASSERT_EQUAL_UINT16(5, mux & 0x0007u);

    // CONFIG: ACTIVE_CHAN b00 (channel 0), SLEEP_MODE_EN b0 (active), reserved b00'0001.
    TEST_ASSERT_EQUAL_UINT16(0, (config >> 14) & 0x0003u);
    TEST_ASSERT_EQUAL_UINT16(0, (config >> 13) & 1u);
    TEST_ASSERT_EQUAL_HEX16(0x01, config & 0x003Fu);
}

// The codec writes a whole sequence or none of it. A partial start sequence would leave the part in conversion on
// a half-written configuration.
void test_build_config_refuses_a_short_buffer(void)
{
    embed_u8 small[LDC1614_CONFIG_MAX - 1];
    small[0] = 0xAA;
    Ldc1614V.build_config_args.buf = small;
    Ldc1614V.build_config_args.cap = EMBED_SIZEOF(small);
    Ldc1614V.build_config_args.rcount = 0xFFFF;
    Ldc1614V.build_config_args.settlecount = 0x0400;
    Ldc1614.build_config(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_size_t(0, Ldc1614V.n);
    TEST_ASSERT_EQUAL_HEX8(0xAA, small[0]); // untouched
    Ldc1614V.build_config_args.buf = small;
    Ldc1614V.build_config_args.cap = 0;
    Ldc1614V.build_config_args.rcount = 0xFFFF;
    Ldc1614V.build_config_args.settlecount = 0x0400;
    Ldc1614.build_config(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_size_t(0, Ldc1614V.n);
}

void test_build_config_refuses_a_null_buffer(void)
{
    Ldc1614V.build_config_args.buf = EMBED_NULL;
    Ldc1614V.build_config_args.cap = LDC1614_CONFIG_MAX;
    Ldc1614V.build_config_args.rcount = 0xFFFF;
    Ldc1614V.build_config_args.settlecount = 0x0400;
    Ldc1614.build_config(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_size_t(0, Ldc1614V.n);
}

// ---------------------------------------------------------------------------
// The I2C binding, against a model of the part (test/core_setup/hal/host/devices/ldc1614_device.h)
// ---------------------------------------------------------------------------

static void begin_at(embed_u8 addr)
{
    Ldc1614V.begin_args.addr = addr;
    Ldc1614V.begin_args.rcount = 0xFFFFu;
    Ldc1614V.begin_args.settlecount = 0x0400u;
    Ldc1614.begin(protocore_ldc1614_span());
}

static embed_u32 read_ch0(void)
{
    embed_u32 out = 0xFFFFFFFFu;
    Ldc1614V.read_ch0_args.out = &out;
    Ldc1614.read_ch0(protocore_ldc1614_span());
    return out;
}

// begin() reads DEVICE_ID first, and does not configure a part that does not answer 3055h.
void test_begin_refuses_a_part_that_is_not_an_ldc1614(void)
{
    s_part.reg[0x7Fu] = 0x3054u; // the DEVICE_ID of a sibling part
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    TEST_ASSERT_FALSE(Ldc1614V.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0080u, s_part.reg[0x08u]); // RCOUNT0 holds its reset value
    TEST_ASSERT_FALSE(protocore_ldc1614_dev_awake(&s_part));
}

// begin() writes the bring-up sequence. Each register holds what build_config laid down, and CONFIG, written last,
// takes the part out of Sleep Mode (7.4.1).
void test_begin_leaves_the_part_configured_and_converting(void)
{
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    TEST_ASSERT_TRUE(Ldc1614V.ok);
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, s_part.reg[0x08u]); // RCOUNT0
    TEST_ASSERT_EQUAL_HEX16(0x0400u, s_part.reg[0x10u]); // SETTLECOUNT0
    TEST_ASSERT_EQUAL_HEX16(0x1001u, s_part.reg[0x14u]); // CLOCK_DIVIDERS0
    TEST_ASSERT_EQUAL_HEX16(0x9000u, s_part.reg[0x1Eu]); // DRIVE_CURRENT0
    TEST_ASSERT_EQUAL_HEX16(0x0000u, s_part.reg[0x19u]); // ERROR_CONFIG
    TEST_ASSERT_EQUAL_HEX16(0x020Du, s_part.reg[0x1Bu]); // MUX_CONFIG
    TEST_ASSERT_EQUAL_HEX16(0x1601u, s_part.reg[0x1Au]); // CONFIG
    TEST_ASSERT_TRUE(protocore_ldc1614_dev_awake(&s_part));
    // the last transfer of the sequence is the write of CONFIG
    embed_u32 len = 0u;
    const embed_u8 *last = protocore_bus_host_txn_bytes(protocore_bus_host_count() - 1u, &len);
    TEST_ASSERT_EQUAL_UINT32(3u, len);
    TEST_ASSERT_EQUAL_HEX8(0x1Au, last[0]);
}

// 7.6.2 and 7.6.3: the 28-bit result is DATA0[27:16] in bits 11:0 of DATA0_MSB, then DATA0[15:0] in DATA0_LSB. A
// conversion with the four flags raised still reads back as its own value, and the read clears the flags.
void test_a_conversion_reads_back_whole_and_the_flags_stay_out(void)
{
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    static const embed_u32 APPLIED[5] = {0u, 1u, 0x0ABC1234u, 0x08000000u, 0x0FFFFFFFu};
    for (embed_u32 i = 0; i < 5u; i++)
    {
        s_part.ch0 = APPLIED[i];
        s_part.err = (embed_u8)(i & 0x0Fu);
        TEST_ASSERT_EQUAL_HEX32(APPLIED[i], read_ch0());
        TEST_ASSERT_TRUE(Ldc1614V.ok);
    }

    s_part.ch0 = 0x0ABC1234u;
    s_part.err = 0x0Fu; // ERR_UR0, ERR_OR0, ERR_WD0 and ERR_AE0
    TEST_ASSERT_EQUAL_HEX32(0x0ABC1234u, read_ch0());
    Ldc1614V.error_args.msb_reg = s_part.reg[0x00u];
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x0Fu, Ldc1614V.flags);
    TEST_ASSERT_EQUAL_HEX32(0x0ABC1234u, read_ch0()); // "Cleared by reading the register"
    Ldc1614V.error_args.msb_reg = s_part.reg[0x00u];
    Ldc1614.error(protocore_ldc1614_span());
    TEST_ASSERT_EQUAL_HEX8(0x00u, Ldc1614V.flags);
}

// 7.4.1: the part powers up in Sleep Mode. A read before begin() gives no conversion.
void test_nothing_converts_while_the_part_is_asleep(void)
{
    s_part.ch0 = 0x0ABC1234u;
    TEST_ASSERT_EQUAL_HEX32(0u, read_ch0());
    TEST_ASSERT_TRUE(Ldc1614V.ok);
}

// 7.5.1: ADDR high puts the part at 0x2B. begin() sends later transfers to the address that the caller gives.
// An address of zero takes the ADDR low default.
void test_begin_sends_later_transfers_to_the_address_it_was_given(void)
{
    protocore_bus_host_detach_all();
    protocore_ldc1614_dev_place(&s_part, 0x2Bu);
    begin_at(0x2Bu);
    TEST_ASSERT_TRUE(Ldc1614V.ok);
    TEST_ASSERT_EQUAL_HEX16(0x2Bu, protocore_bus_host_txn_at(protocore_bus_host_count() - 1u)->target);
    begin_at(0u);
    TEST_ASSERT_EQUAL_HEX16(PROTOCORE_LDC1614_I2C_ADDR,
                            protocore_bus_host_txn_at(protocore_bus_host_count() - 1u)->target);
}

// A part that answers its DEVICE_ID and then does not acknowledge the next write. The model of the part answers the
// read, and then fails the transfer after it.
static embed_u32 nack_after_one(void *ctx, const embed_u8 *w, embed_u32 wlen, embed_u8 *r, embed_u32 rlen)
{
    const embed_u32 n = protocore_ldc1614_dev_txn(ctx, w, wlen, r, rlen);
    protocore_bus_host_fail_next(1u);
    return n;
}

// A transfer that the part does not acknowledge fails begin, at the DEVICE_ID read or at a write of the sequence.
void test_a_refused_transfer_fails_begin(void)
{
    protocore_bus_host_fail_next(1u);
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    TEST_ASSERT_FALSE(Ldc1614V.ok);

    protocore_bus_host_detach_all();
    protocore_ldc1614_dev_init(&s_part);
    protocore_bus_host_attach(PROTOCORE_BUS_HOST_I2C, (embed_u16)PROTOCORE_LDC1614_I2C_ADDR, &s_part, nack_after_one);
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    TEST_ASSERT_FALSE(Ldc1614V.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0080u, s_part.reg[0x08u]); // the write of RCOUNT0 did not land
    TEST_ASSERT_FALSE(protocore_ldc1614_dev_awake(&s_part));
    protocore_bus_host_fail_next(0u);
}

// A read of the channel that the part does not acknowledge fails. The call stops a null destination before anything
// reaches the bus.
void test_read_ch0_fails_closed(void)
{
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    protocore_bus_host_fail_next(1u);
    (void)read_ch0();
    TEST_ASSERT_FALSE(Ldc1614V.ok);

    protocore_bus_host_reset();
    Ldc1614V.read_ch0_args.out = EMBED_NULL;
    Ldc1614.read_ch0(protocore_ldc1614_span());
    TEST_ASSERT_FALSE(Ldc1614V.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_bus_host_count());

    // The MSB read succeeds and the LSB read fails.
    protocore_bus_host_reset();
    protocore_bus_host_fail_after(1u, 1u);
    (void)read_ch0();
    TEST_ASSERT_FALSE(Ldc1614V.ok);
}

// A context in a zeroed borrow has no address before begin(). The reads then go to the default address.
void test_a_zeroed_context_reads_at_the_default_address(void)
{
    static _Alignas(16) embed_u8 zeroed[PROTOCORE_I2C_DEVICE_BORROW];
    begin_at((embed_u8)PROTOCORE_LDC1614_I2C_ADDR);
    embed_u32 out = 0xFFFFFFFFu;
    Ldc1614V.read_ch0_args.out = &out;
    Ldc1614.read_ch0(zeroed);
    TEST_ASSERT_TRUE(Ldc1614V.ok);
}
