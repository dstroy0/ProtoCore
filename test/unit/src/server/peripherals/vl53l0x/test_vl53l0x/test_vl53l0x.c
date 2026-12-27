// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the VL53L0X time-of-flight range codec (server/peripherals/vl53l0x/vl53l0x.h).
//
// The register semantics come from ST, and not from this library. The VL53L0X API of ST extracts the device range
// status as `DeviceRangeStatusInternal = ((DeviceRangeStatus & 0x78) >> 3)`. It reads the single value 11 as a good
// range measurement. Every other code is a hardware, phase, signal or min-range failure.
//
// Thus the main case is test_range_status_is_bits_6_to_3. It walks all sixteen codes of that field, and asserts that
// only 11 reads as valid. Thus a mask or shift that is off by one bit cannot pass. The driver reads the 16-bit distance
// at RESULT_RANGE_STATUS + 10 high octet first. The own driver of ST writes that as `readReg16Bit(RESULT_RANGE_STATUS +
// 10)`.

// The bus cases at the bottom drive a datasheet model of the part (test/core_setup/hal/host/devices/ vl53l0x_device.h).
// A suite puts a distance in front of the sensor. The driver polls data-ready, reads the result block, and clears the
// interrupt. The millimeters come back through its own decode. A driver that never clears the interrupt reads a
// plausible distance forever. Only a model that latches one measurement for each interrupt catches that.

#include "server/peripherals/vl53l0x/vl53l0x.h"

#include "devices/vl53l0x_device.h"

#include <unity.h>

static protocore_vl53l0x_dev s_part;

void setUp(void)
{
    protocore_bus_host_reset();
    protocore_bus_host_detach_all();
    protocore_vl53l0x_dev_place(&s_part, (embed_u16)PROTOCORE_VL53L0X_I2C_ADDR);
}
void tearDown(void)
{
    protocore_bus_host_detach_all();
}

// The distance is the register pair at RESULT_RANGE_STATUS + 10 / + 11, high octet first.
void test_range_is_the_big_endian_register_pair(void)
{
    Vl53l0xV.range_mm_args.hi = 0x00;
    Vl53l0xV.range_mm_args.lo = 0x00;
    Vl53l0x.range_mm(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT16(0u, Vl53l0xV.mm);
    // 0x04D2 = 4*256 + 13*16 + 2 = 1024 + 208 + 2 = 1234 mm
    Vl53l0xV.range_mm_args.hi = 0x04;
    Vl53l0xV.range_mm_args.lo = 0xD2;
    Vl53l0x.range_mm(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT16(1234u, Vl53l0xV.mm);
    // the two octets are not interchangeable: swapping them names a different distance
    Vl53l0xV.range_mm_args.hi = 0xD2;
    Vl53l0xV.range_mm_args.lo = 0x04;
    Vl53l0x.range_mm(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT16(0xD204u, Vl53l0xV.mm);
    // 8190 mm is the out-of-range value the part reports when nothing is in front of it
    Vl53l0xV.range_mm_args.hi = 0x1F;
    Vl53l0xV.range_mm_args.lo = 0xFE;
    Vl53l0x.range_mm(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT16(8190u, Vl53l0xV.mm);
    Vl53l0xV.range_mm_args.hi = 0xFF;
    Vl53l0xV.range_mm_args.lo = 0xFF;
    Vl53l0x.range_mm(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT16(65535u, Vl53l0xV.mm);
}

// Every high octet lands in bits 15:8 and every low octet in bits 7:0, over the whole range.
void test_range_octets_never_overlap(void)
{
    for (unsigned hi = 0; hi < 256u; hi += 17u)
    {
        for (unsigned lo = 0; lo < 256u; lo += 19u)
        {
            Vl53l0xV.range_mm_args.hi = (embed_u8)hi;
            Vl53l0xV.range_mm_args.lo = (embed_u8)lo;
            Vl53l0x.range_mm(protocore_vl53l0x_span());
            embed_u16 mm = Vl53l0xV.mm;
            TEST_ASSERT_EQUAL_UINT8((embed_u8)hi, (embed_u8)(mm >> 8));
            TEST_ASSERT_EQUAL_UINT8((embed_u8)lo, (embed_u8)(mm & 0xFFu));
        }
    }
}

// The driver of ST polls RESULT_INTERRUPT_STATUS until one of its low three bits is 1. The bits above them are the
// interrupt configuration, and not a data-ready report.
void test_data_ready_is_the_low_three_interrupt_bits(void)
{
    Vl53l0xV.data_ready_args.interrupt_status = 0x00;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    Vl53l0xV.data_ready_args.interrupt_status = 0x01;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    Vl53l0xV.data_ready_args.interrupt_status = 0x02;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    Vl53l0xV.data_ready_args.interrupt_status = 0x04;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    Vl53l0xV.data_ready_args.interrupt_status = 0x07;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    // bits 3 and up on their own are not a data-ready report
    Vl53l0xV.data_ready_args.interrupt_status = 0x08;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    Vl53l0xV.data_ready_args.interrupt_status = 0x10;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    Vl53l0xV.data_ready_args.interrupt_status = 0xF8;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    // A low bit at 1 is still a report when the bits above it are also 1.
    Vl53l0xV.data_ready_args.interrupt_status = 0xFF;
    Vl53l0x.data_ready(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
}

// ST: DeviceRangeStatusInternal = (RESULT_RANGE_STATUS & 0x78) >> 3, and 11 is the good range measurement.
void test_range_status_is_bits_6_to_3(void)
{
    TEST_ASSERT_EQUAL_UINT8(11u, (embed_u8)VL53L0X_RANGE_VALID);

    for (unsigned code = 0; code < 16u; code++)
    {
        // the field sits in bits 6:3; bits 7, 2, 1 and 0 belong to other fields and must not leak in
        embed_u8 reg = (embed_u8)((code << 3) | 0x87u);
        Vl53l0xV.range_status_args.range_status_reg = reg;
        Vl53l0x.range_status(protocore_vl53l0x_span());
        TEST_ASSERT_EQUAL_UINT8((embed_u8)code, Vl53l0xV.status);
        if (code == VL53L0X_RANGE_VALID)
        {
            Vl53l0xV.range_valid_args.range_status_reg = reg;
            Vl53l0x.range_valid(protocore_vl53l0x_span());
            TEST_ASSERT_TRUE(Vl53l0xV.ok);
        }
        else
        {
            Vl53l0xV.range_valid_args.range_status_reg = reg;
            Vl53l0x.range_valid(protocore_vl53l0x_span());
            TEST_ASSERT_FALSE(Vl53l0xV.ok);
        }
    }
}

// The named ST failure codes, written as the register octet that a part reports.
void test_named_status_codes(void)
{
    Vl53l0xV.range_status_args.range_status_reg = 11u << 3;
    Vl53l0x.range_status(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT8(11u, Vl53l0xV.status); // Good range measurement.
    Vl53l0xV.range_valid_args.range_status_reg = 11u << 3;
    Vl53l0x.range_valid(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    Vl53l0xV.range_status_args.range_status_reg = 1u << 3;
    Vl53l0x.range_status(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT8(1u, Vl53l0xV.status); // VCSEL continuity fail
    Vl53l0xV.range_valid_args.range_status_reg = 1u << 3;
    Vl53l0x.range_valid(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    Vl53l0xV.range_status_args.range_status_reg = 4u << 3;
    Vl53l0x.range_status(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT8(4u, Vl53l0xV.status); // signal fail
    Vl53l0xV.range_valid_args.range_status_reg = 4u << 3;
    Vl53l0x.range_valid(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    Vl53l0xV.range_status_args.range_status_reg = 6u << 3;
    Vl53l0x.range_status(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT8(6u, Vl53l0xV.status); // phase fail
    Vl53l0xV.range_valid_args.range_status_reg = 6u << 3;
    Vl53l0x.range_valid(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    Vl53l0xV.range_status_args.range_status_reg = 8u << 3;
    Vl53l0x.range_status(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_UINT8(8u, Vl53l0xV.status); // min range fail
    Vl53l0xV.range_valid_args.range_status_reg = 8u << 3;
    Vl53l0x.range_valid(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    // a zero register is not a valid measurement. That is the important fail-closed case: a part that never answered
    // leaves the buffer at zero
    Vl53l0xV.range_valid_args.range_status_reg = 0x00;
    Vl53l0x.range_valid(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
}

// The documented register addresses and the identification value, from the part's register map.
void test_register_map(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, VL53L0X_REG_SYSRANGE_START);
    TEST_ASSERT_EQUAL_HEX8(0x0B, VL53L0X_REG_SYSTEM_INTERRUPT_CLEAR);
    TEST_ASSERT_EQUAL_HEX8(0x13, VL53L0X_REG_RESULT_INTERRUPT_STATUS);
    TEST_ASSERT_EQUAL_HEX8(0x14, VL53L0X_REG_RESULT_RANGE_STATUS);
    TEST_ASSERT_EQUAL_HEX8(0xC0, VL53L0X_REG_IDENTIFICATION_MODEL_ID);
    TEST_ASSERT_EQUAL_HEX8(0xEE, VL53L0X_MODEL_ID);
}

// begin() reads IDENTIFICATION_MODEL_ID first, and refuses each value that is not 0xEE. Thus a wrong part on the bus
// does not get range commands.
void test_begin_refuses_a_wrong_model_id(void)
{
    s_part.reg[VL53L0X_REG_IDENTIFICATION_MODEL_ID] = 0xAA;
    Vl53l0xV.begin_args.addr = 0x29;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);

    // the only octet that went out is the model-id register address, no SYSRANGE_START behind it
    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(1u, n);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_IDENTIFICATION_MODEL_ID, tx[0]);
}

// With the right model id, begin arms continuous back-to-back range measurement: SYSRANGE_START = 0x02.
void test_begin_arms_continuous_ranging(void)
{
    Vl53l0xV.begin_args.addr = 0x29;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);

    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(3u, n);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_IDENTIFICATION_MODEL_ID, tx[0]);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_SYSRANGE_START, tx[1]);
    TEST_ASSERT_EQUAL_HEX8(0x02, tx[2]);
}

// A read with no measurement pending answers false and reads no result registers.
void test_read_refuses_when_no_measurement_is_ready(void)
{
    Vl53l0xV.begin_args.addr = 0x29;
    Vl53l0x.begin(protocore_vl53l0x_span());
    protocore_bus_host_reset(); // The capture below tests the read, and not the bring-up.
    embed_u16 mm = 0xFFFF;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(0xFFFF, mm); // untouched

    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(1u, n);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_RESULT_INTERRUPT_STATUS, tx[0]);
}

// A ready, valid measurement: the twelve result registers from RESULT_RANGE_STATUS. Status 11 is in bits 6:3 of the
// first, and the distance is in the eleventh and twelfth. The driver clears the interrupt after.
void test_read_takes_the_distance_from_offset_ten(void)
{
    Vl53l0xV.begin_args.addr = 0x29;
    Vl53l0x.begin(protocore_vl53l0x_span());
    s_part.range_status = 11u; // DeviceRangeStatus 11: the measurement completed
    protocore_vl53l0x_dev_measure(&s_part, 1234u);
    protocore_bus_host_reset(); // The capture below tests the read, and not the bring-up.

    embed_u16 mm = 0;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(1234u, mm);

    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(4u, n);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_RESULT_INTERRUPT_STATUS, tx[0]);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_RESULT_RANGE_STATUS, tx[1]);
    TEST_ASSERT_EQUAL_HEX8(VL53L0X_REG_SYSTEM_INTERRUPT_CLEAR, tx[2]);
    TEST_ASSERT_EQUAL_HEX8(0x01, tx[3]);
}

// A ready measurement whose status is not 11 answers false. The value exists, but the part says that it is not
// trustworthy. A caller that ignores that publishes a wrong distance.
void test_read_refuses_an_invalid_status(void)
{
    Vl53l0xV.begin_args.addr = 0x29;
    Vl53l0x.begin(protocore_vl53l0x_span());
    s_part.range_status = 4u; // DeviceRangeStatus 4: signal fail
    protocore_vl53l0x_dev_measure(&s_part, 1234u);

    embed_u16 mm = 0;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
}

// The driver refuses a null destination, and does not write through it.
void test_read_refuses_a_null_destination(void)
{
    Vl53l0xV.read_mm_args.mm = EMBED_NULL;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
}

// ---------------------------------------------------------------------------
// Over the bus, against the device model
// ---------------------------------------------------------------------------

// DS11555 Table 5 publishes the reference registers after a fresh reset: 0xC0 = 0xEE, 0xC1 = 0xAA,
// 0xC2 = 0x10. Asserted through the platform seam, because every case below reads registers back
// and a model that started elsewhere would agree with a wrong driver.
void test_ds11555_model_reference_registers(void)
{
    embed_u8 reg = 0xC0u;
    embed_u8 r[3] = {0u, 0u, 0u};
    TEST_ASSERT_TRUE(
        protocore_platform_i2c_write_read(0u, (embed_u16)PROTOCORE_VL53L0X_I2C_ADDR, &reg, 1u, r, 3u, 10u));
    TEST_ASSERT_EQUAL_HEX8(0xEEu, r[0]); // IDENTIFICATION_MODEL_ID
    TEST_ASSERT_EQUAL_HEX8(0xAAu, r[1]); // and the two beside it, read in ascending order
    TEST_ASSERT_EQUAL_HEX8(0x10u, r[2]);
}

// begin() reads the model ID first, and refuses each part that is not a VL53L0X. Thus a part that answers with a
// different ID never starts range measurement.
void test_begin_refuses_a_part_that_is_not_a_vl53l0x(void)
{
    s_part.reg[0xC0u] = 0x12u;
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, s_part.ranging);
}

// The API of ST defines SYSRANGE_START bit 1 as back-to-back mode, which starts continuous range measurement. begin()
// writes it. Thus the part continues to convert.
void test_begin_starts_continuous_back_to_back_ranging(void)
{
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x02u, s_part.reg[0x00u]);
    TEST_ASSERT_EQUAL_UINT8(1u, s_part.ranging);
}

// A distance in front of the sensor comes back as millimeters. The driver polls the interrupt, reads the twelve result
// registers, and takes the pair at +10 / +11 high octet first.
void test_a_distance_in_front_of_the_sensor_reads_back(void)
{
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());

    static const embed_u16 APPLIED[5] = {0u, 30u, 255u, 1000u, 2000u};
    for (embed_u32 i = 0; i < 5u; i++)
    {
        protocore_vl53l0x_dev_measure(&s_part, APPLIED[i]);
        embed_u16 mm = 0xFFFFu;
        Vl53l0xV.read_mm_args.mm = &mm;
        Vl53l0x.read_mm(protocore_vl53l0x_span());
        TEST_ASSERT_TRUE(Vl53l0xV.ok);
        TEST_ASSERT_EQUAL_UINT16(APPLIED[i], mm);
    }
}

// ST's API treats DeviceRangeStatus 11 (VL53L0X_DEVICEERROR_RANGECOMPLETE) as the completed
// measurement and every other code as a failure. The distance still comes back - the driver reports
// it either way - but the reading says whether to believe it.
void test_only_rangecomplete_reports_a_valid_reading(void)
{
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());

    for (embed_u8 status = 0u; status < 16u; status++)
    {
        s_part.range_status = status;
        protocore_vl53l0x_dev_measure(&s_part, 1234u);
        embed_u16 mm = 0u;
        Vl53l0xV.read_mm_args.mm = &mm;
        Vl53l0x.read_mm(protocore_vl53l0x_span());
        if (status == 11u)
        {
            TEST_ASSERT_TRUE(Vl53l0xV.ok);
        }
        else
        {
            TEST_ASSERT_FALSE(Vl53l0xV.ok);
        }
        TEST_ASSERT_EQUAL_UINT16(1234u, mm); // The driver reports the distance in both cases.
    }
}

// The driver clears the interrupt after the read. Thus the next poll finds no data ready, and does not give back the
// same measurement again. A driver with no clear reads forever.
void test_the_interrupt_is_cleared_so_a_reading_is_not_served_twice(void)
{
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());

    protocore_vl53l0x_dev_measure(&s_part, 500u);
    embed_u16 mm = 0u;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(500u, mm);
    TEST_ASSERT_EQUAL_HEX8(0x00u, s_part.reg[0x13u]); // The driver acknowledged the interrupt.

    // The part did not measure again. Thus the next read finds nothing ready.
    mm = 0xFFFFu;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(0xFFFFu, mm); // It did not change the millimeters of the caller.

    // a fresh measurement raises it again
    protocore_vl53l0x_dev_measure(&s_part, 600u);
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(600u, mm);
}

// Nothing converts until SYSRANGE_START says so. Thus a distance present before begin() reports no
// data ready and not a reading.
void test_nothing_is_measured_before_ranging_starts(void)
{
    protocore_vl53l0x_dev_measure(&s_part, 500u);
    embed_u16 mm = 0xFFFFu;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(0xFFFFu, mm);
}

// begin() sends later transfers to the address in its argument, and back to the DS11555 default when the argument is
// zero. Thus the address is state, and not a constant.
void test_begin_sends_later_transfers_to_the_address_it_was_given(void)
{
    protocore_bus_host_detach_all();
    protocore_vl53l0x_dev_place(&s_part, 0x30u);
    Vl53l0xV.begin_args.addr = 0x30u;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_TRUE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x30u, protocore_bus_host_log[protocore_bus_host_log_len - 1u].target);
    Vl53l0xV.begin_args.addr = 0u;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_EQUAL_HEX16(PROTOCORE_VL53L0X_I2C_ADDR, protocore_bus_host_log[protocore_bus_host_log_len - 1u].target);
}

// The driver reports a refused transfer, and does not show it as a started sensor.
void test_a_refused_transfer_fails_begin(void)
{
    protocore_bus_host_fail = 1u;
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, s_part.ranging);
}

// The driver reports a refused result-block read, and does not change the millimeters of the caller.
void test_a_refused_result_read_fails_the_reading(void)
{
    Vl53l0xV.begin_args.addr = (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    Vl53l0x.begin(protocore_vl53l0x_span());
    protocore_vl53l0x_dev_measure(&s_part, 500u);
    protocore_bus_host_fail = 2u; // let the interrupt poll through, refuse the block read after it
    embed_u16 mm = 4321u;
    Vl53l0xV.read_mm_args.mm = &mm;
    Vl53l0x.read_mm(protocore_vl53l0x_span());
    TEST_ASSERT_FALSE(Vl53l0xV.ok);
    TEST_ASSERT_EQUAL_UINT16(4321u, mm);
}
