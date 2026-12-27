// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/ina219/ina219.h"
#include "server/peripherals/pca9685/pca9685.h"
#include "server/peripherals/rtc/rtc.h"
#include "server/peripherals/sht3x/sht3x.h"
#include "server/peripherals/smbus/smbus.h"
#include "server/peripherals/spi/spi.h"
#include <unity.h>

void setUp(void)
{
    protocore_bus_host_reset();
}
void tearDown(void)
{
}

static void expect_tx(const embed_u8 *want, embed_word len, const char *what)
{
    embed_u32 got = 0;
    const embed_u8 *tx = protocore_bus_host_written(&got);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE((embed_u32)len, got, what);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, tx, len, what);
}

void test_sht3x_read_wire(void)
{
    embed_u8 reply[6];
    reply[0] = 0x66;
    reply[1] = 0x66;
    Sht3xV.crc8_args.data = &reply[0];
    Sht3xV.crc8_args.len = 2;
    Sht3x.crc8(protocore_sht3x_span());
    reply[2] = Sht3xV.crc;
    reply[3] = 0x80;
    reply[4] = 0x00;
    Sht3xV.crc8_args.data = &reply[3];
    Sht3xV.crc8_args.len = 2;
    Sht3x.crc8(protocore_sht3x_span());
    reply[5] = Sht3xV.crc;
    protocore_bus_host_preload(reply, EMBED_SIZEOF(reply));

    embed_i32 t = 0;
    embed_i32 rh = 0;
    Sht3xV.read_args.temp_mc = &t;
    Sht3xV.read_args.rh_mpct = &rh;
    Sht3x.read(protocore_sht3x_span());
    TEST_ASSERT_TRUE(Sht3xV.ok);

    const embed_u8 want[2] = {(embed_u8)(SHT3X_CMD_SINGLE_HIGH >> 8), (embed_u8)(SHT3X_CMD_SINGLE_HIGH & 0xFF)};
    expect_tx(want, EMBED_SIZEOF(want), "sht3x measurement command");

    Sht3xV.temp_mc_args.raw = 0x6666;
    Sht3x.temp_mc(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(Sht3xV.milli, t);
    Sht3xV.rh_mpct_args.raw = 0x8000;
    Sht3x.rh_mpct(protocore_sht3x_span());
    TEST_ASSERT_EQUAL_INT32(Sht3xV.milli, rh);
}

void test_sht3x_bad_crc_rejected(void)
{
    embed_u8 reply[6] = {0x66, 0x66, 0x00, 0x80, 0x00, 0x00};
    protocore_bus_host_preload(reply, EMBED_SIZEOF(reply));
    embed_i32 t = 0;
    embed_i32 rh = 0;
    Sht3xV.read_args.temp_mc = &t;
    Sht3xV.read_args.rh_mpct = &rh;
    Sht3x.read(protocore_sht3x_span());
    TEST_ASSERT_FALSE(Sht3xV.ok);
}

void test_pca9685_set_pwm_wire(void)
{
    Pca9685V.set_pwm_args.channel = 3;
    Pca9685V.set_pwm_args.on = 0;
    Pca9685V.set_pwm_args.off = 2048;
    Pca9685.set_pwm(protocore_pca9685_span());
    TEST_ASSERT_TRUE(Pca9685V.ok);
    const embed_u8 want[5] = {(embed_u8)(PCA9685_REG_LED0_ON_L + 4 * 3), 0x00, 0x00, (embed_u8)(2048 & 0xFF),
                              (embed_u8)((2048 >> 8) & 0x1F)};
    expect_tx(want, EMBED_SIZEOF(want), "pca9685 channel 3 write");
}

void test_pca9685_servo_wire(void)
{
    Pca9685V.set_servo_us_args.channel = 0;
    Pca9685V.set_servo_us_args.microseconds = 1500;
    Pca9685.set_servo_us(protocore_pca9685_span());
    TEST_ASSERT_TRUE(Pca9685V.ok);
    Pca9685V.us_to_count_args.microseconds = 1500;
    Pca9685V.us_to_count_args.freq_hz = PROTOCORE_PCA9685_FREQ;
    Pca9685.us_to_count(protocore_pca9685_span());
    embed_u16 off = Pca9685V.count;
    const embed_u8 want[5] = {PCA9685_REG_LED0_ON_L, 0x00, 0x00, (embed_u8)(off & 0xFF), (embed_u8)((off >> 8) & 0x1F)};
    expect_tx(want, EMBED_SIZEOF(want), "pca9685 servo write");
}

void test_ina219_wire_is_big_endian(void)
{
    Ina219V.begin_args.addr = 0x40;
    Ina219V.begin_args.current_lsb_ua = 100;
    Ina219V.begin_args.shunt_mohm = 100;
    Ina219.begin(protocore_ina219_span());
    TEST_ASSERT_TRUE(Ina219V.ok);

    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(1, protocore_bus_host_count());
    embed_u32 n = 0;
    const embed_u8 *first = protocore_bus_host_txn_bytes(0, &n);
    TEST_ASSERT_EQUAL_UINT32(3, n);
    TEST_ASSERT_EQUAL_HEX8(INA219_REG_CALIBRATION, first[0]);
    embed_u16 cal = (embed_u16)(((embed_u16)first[1] << 8) | first[2]);
    Ina219V.calibration_args.current_lsb_ua = 100;
    Ina219V.calibration_args.shunt_mohm = 100;
    Ina219.calibration(protocore_ina219_span());
    TEST_ASSERT_EQUAL_UINT16(Ina219V.cal, cal);

    for (embed_u32 i = 0; i < protocore_bus_host_count(); i++)
    {
        TEST_ASSERT_EQUAL_UINT16(0x40, protocore_bus_host_txn_at(i)->target);
    }
}

void test_rtc_read_wire(void)
{
    const embed_u8 regs[7] = {0x05, 0x04, 0x03, 0x02, 0x02, 0x01, 0x24};
    protocore_bus_host_preload(regs, EMBED_SIZEOF(regs));

    embed_u32 rtc_epoch = Rtc.read_epoch(protocore_rtc_span());
    embed_u32 epoch = rtc_epoch;

    const embed_u8 want[1] = {0x00};
    expect_tx(want, EMBED_SIZEOF(want), "rtc register pointer");

    embed_u32 expect = 0;
    embed_bool rtc_ok = Rtc.regs_to_epoch(protocore_rtc_span(), regs, &expect);
    TEST_ASSERT_TRUE(rtc_ok);
    TEST_ASSERT_EQUAL_UINT32(expect, epoch);
}

void test_rtc_set_wire(void)
{
    embed_u32 epoch = 1700000000u;
    embed_bool rtc_ok = Rtc.set_epoch(protocore_rtc_span(), epoch);
    TEST_ASSERT_TRUE(rtc_ok);

    embed_u8 want[8];
    want[0] = 0x00;
    Rtc.epoch_to_regs(protocore_rtc_span(), epoch, &want[1]);
    expect_tx(want, EMBED_SIZEOF(want), "rtc set");
}

void test_smbus_pec_on_the_wire(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_TRUE);
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), 0x2A, 0x10, 0x5A);
    TEST_ASSERT_TRUE(smbus_ok);

    const embed_u8 payload[2] = {0x10, 0x5A};
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, payload, EMBED_SIZEOF(payload));
    const embed_u8 want[3] = {0x10, 0x5A, smbus_value};
    expect_tx(want, EMBED_SIZEOF(want), "smbus write byte with pec");
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
}

void test_smbus_without_pec(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), 0x2A, 0x10, 0x5A);
    TEST_ASSERT_TRUE(smbus_ok);
    const embed_u8 want[2] = {0x10, 0x5A};
    expect_tx(want, EMBED_SIZEOF(want), "smbus write byte without pec");
}

void test_smbus_word_is_little_endian(void)
{
    embed_bool smbus_ok = Smbus.write_word(protocore_smbus_span(), 0x2A, 0x20, 0xBEEF);
    TEST_ASSERT_TRUE(smbus_ok);
    const embed_u8 want[3] = {0x20, 0xEF, 0xBE};
    expect_tx(want, EMBED_SIZEOF(want), "smbus write word");
}

void test_smbus_read_word_wire(void)
{
    const embed_u8 reply[2] = {0xEF, 0xBE};
    protocore_bus_host_preload(reply, EMBED_SIZEOF(reply));
    embed_u16 v = 0;
    embed_bool smbus_ok = Smbus.read_word(protocore_smbus_span(), 0x2A, 0x20, &v);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0xBEEF, v);
    const embed_u8 want[1] = {0x20};
    expect_tx(want, EMBED_SIZEOF(want), "smbus read word command");
}

void test_i2c_scan_probes_every_address(void)
{
    embed_u8 found[8];
    TEST_ASSERT_EQUAL_size_t(0, protocore_i2c_scan(found, EMBED_SIZEOF(found)));

    embed_u32 want = PROTOCORE_I2C_SCAN_LAST - PROTOCORE_I2C_SCAN_FIRST + 1;
    TEST_ASSERT_EQUAL_UINT32(want, protocore_bus_host_count());
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_I2C_SCAN_FIRST, protocore_bus_host_txn_at(0)->target);
    TEST_ASSERT_EQUAL_UINT32(0, protocore_bus_host_txn_at(0)->wlen);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_I2C_SCAN_LAST, protocore_bus_host_txn_at(want - 1)->target);
}

void test_transfers_carry_their_address(void)
{
    Pca9685V.set_pwm_args.channel = 0;
    Pca9685V.set_pwm_args.on = 0;
    Pca9685V.set_pwm_args.off = 0;
    Pca9685.set_pwm(protocore_pca9685_span());
    TEST_ASSERT_TRUE(Pca9685V.ok);
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), 0x2A, 0x10, 0x5A);
    TEST_ASSERT_TRUE(smbus_ok);

    TEST_ASSERT_EQUAL_UINT32(2, protocore_bus_host_count());
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_PCA9685_I2C_ADDR, protocore_bus_host_txn_at(0)->target);
    TEST_ASSERT_EQUAL_UINT16(0x2A, protocore_bus_host_txn_at(1)->target);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_BUS_HOST_I2C, protocore_bus_host_txn_at(0)->kind);
}

void test_rtc_read_is_one_transaction(void)
{
    const embed_u8 regs[7] = {0x05, 0x04, 0x03, 0x02, 0x02, 0x01, 0x24};
    protocore_bus_host_preload(regs, EMBED_SIZEOF(regs));
    embed_u32 rtc_epoch = Rtc.read_epoch(protocore_rtc_span());
    (void)rtc_epoch;

    TEST_ASSERT_EQUAL_UINT32(1, protocore_bus_host_count());
    const protocore_bus_host_rec *t = protocore_bus_host_txn_at(0);
    TEST_ASSERT_EQUAL_UINT32(1, t->wlen);
    TEST_ASSERT_EQUAL_UINT32(7, t->rlen);
}

void test_pca9685_begin_settles_the_oscillator(void)
{
    Pca9685V.begin_args.addr = PROTOCORE_PCA9685_I2C_ADDR;
    Pca9685V.begin_args.freq_hz = PROTOCORE_PCA9685_FREQ;
    Pca9685.begin(protocore_pca9685_span());
    TEST_ASSERT_TRUE(Pca9685V.ok);

    TEST_ASSERT_EQUAL_UINT32(5, protocore_bus_host_count());
    embed_u32 gap = protocore_bus_host_gap_us(2, 3);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32_MESSAGE(500, gap, "oscillator settle was skipped");
}

void test_failure_propagates(void)
{
    protocore_bus_host_fail_next(1);
    embed_i32 mv = 0;
    Ina219V.read_bus_mv_args.millivolts = &mv;
    Ina219.read_bus_mv(protocore_ina219_span());
    TEST_ASSERT_FALSE(Ina219V.ok);
}

void test_spi_wire(void)
{
    TEST_ASSERT_TRUE(protocore_spi_begin());
    const embed_u8 out[3] = {0xDE, 0xAD, 0xBE};
    TEST_ASSERT_TRUE(protocore_spi_write(out, EMBED_SIZEOF(out)));
    expect_tx(out, EMBED_SIZEOF(out), "spi write");

    const embed_u8 reply[2] = {0x11, 0x22};
    protocore_bus_host_preload(reply, EMBED_SIZEOF(reply));
    embed_u8 in[3] = {0xFF, 0xFF, 0xFF};
    TEST_ASSERT_TRUE(protocore_spi_read(in, EMBED_SIZEOF(in)));
    TEST_ASSERT_EQUAL_HEX8(0x11, in[0]);
    TEST_ASSERT_EQUAL_HEX8(0x22, in[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, in[2]);
}
