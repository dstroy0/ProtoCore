// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the I2C drivers on a bus that stops. A device can leave the bus at each transfer of a call. Thus each
// case runs its call again and again: the first transfer fails, then the second one, and so on. The driver reports each
// of these failures, and it reports no success before the last transfer passes.

#include "server/peripherals/ads1115/ads1115.h"
#include "server/peripherals/fdc2214/fdc2214.h"
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/ina219/ina219.h"
#include "server/peripherals/mpr121/mpr121.h"
#include "server/peripherals/rtc/rtc.h"
#include "server/peripherals/sht3x/sht3x.h"
#include "server/peripherals/vl53l0x/vl53l0x.h"

#include <unity.h>

void setUp(void)
{
    protocore_bus_host_reset();
}
void tearDown(void)
{
}

/** @brief One call of a driver. It gives the success that the driver reports. */
typedef embed_bool (*DriverCall)(void);

// Run @p call with a failure at each of its transfers in turn. The device answers each run with @p reply. The result is
// the number of the transfers that must pass.
static embed_u32 transfers_that_count(DriverCall call, const embed_u8 *reply, embed_u32 len)
{
    embed_u32 passed = 0u;
    for (;;)
    {
        protocore_bus_host_reset();
        protocore_bus_host_preload(reply, len);
        protocore_bus_host_fail_after(passed, 1u);
        if (call())
        {
            protocore_bus_host_fail_next(0u); // the failure that no transfer took
            return passed;
        }
        passed++;
        TEST_ASSERT_TRUE_MESSAGE(passed < 100u, "the driver reports no success");
    }
}

// The address of the last transfer.
static embed_u16 last_target(void)
{
    return protocore_bus_host_txn_at(protocore_bus_host_count() - 1u)->target;
}

// --- SHT3x -----------------------------------------------------------------

// 0x6666 and 0x8000 with their CRC-8 (polynomial 0x31, start value 0xFF).
static const embed_u8 SHT3X_REPLY[6] = {0x66, 0x66, 0x93, 0x80, 0x00, 0xA2};
static EMBED_ALIGN(16) embed_u8 sht3x_fresh[PROTOCORE_I2C_DEVICE_BORROW];

static embed_bool sht3x_begin(void)
{
    Sht3xV.begin_args.addr = 0u;
    Sht3x.begin(sht3x_fresh);
    return Sht3xV.ok;
}

static embed_bool sht3x_read(void)
{
    embed_i32 temperature = 0;
    embed_i32 humidity = 0;
    Sht3xV.read_args.temp_mc = &temperature;
    Sht3xV.read_args.rh_mpct = &humidity;
    Sht3x.read(sht3x_fresh);
    return Sht3xV.ok;
}

// A read with no begin goes to the default address. A begin sends the soft reset, to the default address or to the one
// that the caller gives.
void test_sht3x(void)
{
    for (embed_u8 at = 0u; at < 6u; at += 3u)
    {
        Sht3xV.crc8_args.data = &SHT3X_REPLY[at];
        Sht3xV.crc8_args.len = 2u;
        Sht3x.crc8(sht3x_fresh);
        TEST_ASSERT_EQUAL_HEX8(SHT3X_REPLY[at + 2u], Sht3xV.crc);
    }
    TEST_ASSERT_EQUAL_UINT32(2u, transfers_that_count(sht3x_read, SHT3X_REPLY, EMBED_SIZEOF(SHT3X_REPLY)));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_SHT3X_I2C_ADDR, last_target());
    TEST_ASSERT_EQUAL_UINT32(1u, transfers_that_count(sht3x_begin, SHT3X_REPLY, 0u));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_SHT3X_I2C_ADDR, last_target());
    Sht3xV.begin_args.addr = 0x45u;
    Sht3x.begin(sht3x_fresh);
    TEST_ASSERT_TRUE(Sht3xV.ok);
    TEST_ASSERT_EQUAL_UINT16(0x45u, last_target());
}

// --- ADS1115 ---------------------------------------------------------------

static const embed_u8 WORD_REPLY[2] = {0x12, 0x34};
static EMBED_ALIGN(16) embed_u8 ads1115_fresh[PROTOCORE_I2C_DEVICE_BORROW];

static embed_bool ads1115_read(void)
{
    Ads1115V.read_uv_args.channel = 1u;
    Ads1115V.read_uv_args.gain = 1u;
    Ads1115V.read_uv_args.microvolts = EMBED_NULL; // the caller wants the conversion alone
    Ads1115.read_uv(ads1115_fresh);
    return Ads1115V.ok;
}

void test_ads1115(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, transfers_that_count(ads1115_read, WORD_REPLY, EMBED_SIZEOF(WORD_REPLY)));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_ADS1115_I2C_ADDR, last_target());
}

// --- INA219 ----------------------------------------------------------------

static EMBED_ALIGN(16) embed_u8 ina219_fresh[PROTOCORE_I2C_DEVICE_BORROW];

static embed_bool ina219_begin(void)
{
    Ina219V.begin_args.addr = 0u;
    Ina219V.begin_args.current_lsb_ua = 0u;
    Ina219V.begin_args.shunt_mohm = 0u;
    Ina219.begin(ina219_fresh);
    return Ina219V.ok;
}

static embed_bool ina219_bus(void)
{
    Ina219V.read_bus_mv_args.millivolts = EMBED_NULL;
    Ina219.read_bus_mv(ina219_fresh);
    return Ina219V.ok;
}

static embed_bool ina219_shunt(void)
{
    Ina219V.read_shunt_uv_args.microvolts = EMBED_NULL;
    Ina219.read_shunt_uv(ina219_fresh);
    return Ina219V.ok;
}

static embed_bool ina219_current(void)
{
    Ina219V.read_current_ua_args.microamps = EMBED_NULL;
    Ina219.read_current_ua(ina219_fresh);
    return Ina219V.ok;
}

static embed_bool ina219_power(void)
{
    Ina219V.read_power_uw_args.microwatts = EMBED_NULL;
    Ina219.read_power_uw(ina219_fresh);
    return Ina219V.ok;
}

// A read with no begin takes the default address and the default scale. A begin with zeros takes the same defaults.
void test_ina219(void)
{
    static const DriverCall READS[] = {ina219_bus, ina219_shunt, ina219_current, ina219_power};
    for (embed_word at = 0u; at < EMBED_SIZEOF(READS) / EMBED_SIZEOF(READS[0]); at++)
    {
        TEST_ASSERT_EQUAL_UINT32(1u, transfers_that_count(READS[at], WORD_REPLY, EMBED_SIZEOF(WORD_REPLY)));
        TEST_ASSERT_EQUAL_UINT16(PROTOCORE_INA219_I2C_ADDR, last_target());
    }
    embed_i32 before = 0;
    protocore_bus_host_preload(WORD_REPLY, EMBED_SIZEOF(WORD_REPLY));
    Ina219V.read_current_ua_args.microamps = &before;
    Ina219.read_current_ua(ina219_fresh);
    TEST_ASSERT_TRUE(Ina219V.ok);
    TEST_ASSERT_EQUAL_INT32(0x1234 * PROTOCORE_INA219_CURRENT_LSB_UA, before);

    TEST_ASSERT_EQUAL_UINT32(2u, transfers_that_count(ina219_begin, WORD_REPLY, 0u));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_INA219_I2C_ADDR, last_target());
    embed_i32 after = 0;
    protocore_bus_host_preload(WORD_REPLY, EMBED_SIZEOF(WORD_REPLY));
    Ina219V.read_current_ua_args.microamps = &after;
    Ina219.read_current_ua(ina219_fresh);
    TEST_ASSERT_EQUAL_INT32(before, after);
}

// --- FDC2214 ---------------------------------------------------------------

static const embed_u8 FDC2214_REPLY[2] = {(embed_u8)(FDC2214_DEVICE_ID >> 8), (embed_u8)FDC2214_DEVICE_ID};
static EMBED_ALIGN(16) embed_u8 fdc2214_fresh[PROTOCORE_I2C_DEVICE_BORROW];

static embed_bool fdc2214_begin(void)
{
    Fdc2214V.begin_args.addr = 0u;
    Fdc2214V.begin_args.rcount = 0x1000u;
    Fdc2214V.begin_args.settlecount = 0x0100u;
    Fdc2214.begin(fdc2214_fresh);
    return Fdc2214V.ok;
}

static embed_bool fdc2214_read(void)
{
    embed_u32 value = 0u;
    Fdc2214V.read_ch0_args.out = &value;
    Fdc2214.read_ch0(fdc2214_fresh);
    return Fdc2214V.ok;
}

void test_fdc2214(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, transfers_that_count(fdc2214_read, WORD_REPLY, EMBED_SIZEOF(WORD_REPLY)));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_FDC2214_I2C_ADDR, last_target());
    // The identity, and then one transfer for each register of the configuration. The begin sets the count of them.
    // Thus the call comes before the read of the count.
    const embed_u32 transfers = transfers_that_count(fdc2214_begin, FDC2214_REPLY, EMBED_SIZEOF(FDC2214_REPLY));
    TEST_ASSERT_EQUAL_UINT32(1u + (embed_u32)(Fdc2214V.n / 3u), transfers);
}

// --- MPR121 ----------------------------------------------------------------

static EMBED_ALIGN(16) embed_u8 mpr121_fresh[PROTOCORE_MPR121_BORROW];

static embed_bool mpr121_begin(void)
{
    Mpr121V.begin_args.addr = 0u;
    Mpr121.begin(mpr121_fresh);
    return Mpr121V.ok;
}

// A status or a value that does not arrive is zero: no electrode has a touch.
void test_mpr121(void)
{
    static const embed_u8 TOUCHED[2] = {0x05, 0x00};
    protocore_bus_host_preload(TOUCHED, EMBED_SIZEOF(TOUCHED));
    Mpr121.read_touched(mpr121_fresh);
    TEST_ASSERT_EQUAL_HEX16(0x0005u, Mpr121V.value);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_MPR121_I2C_ADDR, last_target());
    protocore_bus_host_fail_next(1u);
    Mpr121.read_touched(mpr121_fresh);
    TEST_ASSERT_EQUAL_HEX16(0u, Mpr121V.value);
    protocore_bus_host_preload(TOUCHED, EMBED_SIZEOF(TOUCHED));
    Mpr121V.read_filtered_args.e = 3u;
    Mpr121.read_filtered(mpr121_fresh);
    TEST_ASSERT_EQUAL_HEX16(0x0005u, Mpr121V.value);
    protocore_bus_host_fail_next(1u);
    Mpr121.read_filtered(mpr121_fresh);
    TEST_ASSERT_EQUAL_HEX16(0u, Mpr121V.value);
    TEST_ASSERT_EQUAL_UINT32(MPR121_INIT_MAX / 2u, transfers_that_count(mpr121_begin, TOUCHED, 0u));
}

// --- VL53L0X ---------------------------------------------------------------

static EMBED_ALIGN(16) embed_u8 vl53l0x_fresh[PROTOCORE_I2C_DEVICE_BORROW];

static embed_bool vl53l0x_begin(void)
{
    Vl53l0xV.begin_args.addr = 0u;
    Vl53l0x.begin(vl53l0x_fresh);
    return Vl53l0xV.ok;
}

static embed_bool vl53l0x_read(void)
{
    embed_u16 distance = 0u;
    Vl53l0xV.read_mm_args.mm = &distance;
    Vl53l0x.read_mm(vl53l0x_fresh);
    return Vl53l0xV.ok;
}

void test_vl53l0x(void)
{
    static const embed_u8 IDENTITY[1] = {VL53L0X_MODEL_ID};
    // An interrupt status with data ready, then a range status of 11 (valid) with a distance of 0x0123
    static const embed_u8 RANGE[13] = {0x07, 0x58, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x23};
    TEST_ASSERT_EQUAL_UINT32(2u, transfers_that_count(vl53l0x_read, RANGE, EMBED_SIZEOF(RANGE)));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_VL53L0X_I2C_ADDR, last_target());
    TEST_ASSERT_EQUAL_UINT32(2u, transfers_that_count(vl53l0x_begin, IDENTITY, EMBED_SIZEOF(IDENTITY)));
}

// --- DS1307 and DS3231 -----------------------------------------------------

// The time source of the clock gives the time of the part, and zero where the part gives none.
void test_rtc(void)
{
    static const embed_u8 TIME[7] = {0x05, 0x04, 0x03, 0x02, 0x02, 0x01, 0x24}; // 2024-01-02 03:04:05
    static const embed_u8 NO_MONTH[7] = {0x05, 0x04, 0x03, 0x02, 0x02, 0x13, 0x24};
    static const embed_u8 NO_YEAR[7] = {0x05, 0x04, 0x03, 0x02, 0x02, 0x01, 0xA0};
    TEST_ASSERT_TRUE(Rtc.begin(protocore_rtc_span()));
    protocore_bus_host_preload(TIME, EMBED_SIZEOF(TIME));
    TEST_ASSERT_EQUAL_UINT32(1704164645u, protocore_rtc_time_source());
    protocore_bus_host_fail_next(1u);
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_rtc_time_source());
    protocore_bus_host_reset();
    protocore_bus_host_preload(NO_MONTH, EMBED_SIZEOF(NO_MONTH));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_rtc_time_source());
    protocore_bus_host_preload(NO_YEAR, EMBED_SIZEOF(NO_YEAR));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_rtc_time_source());
}
