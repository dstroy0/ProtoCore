// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "services/fieldbus/modbus/modbus_master/modbus_master.h"
#include <unity.h>

static uint8_t modbus_master_work[16]; // the borrow an entry takes; ModbusMaster never reads it

void setUp()
{
    Modbus.server_init(protocore_modbus_span());
}
void tearDown()
{
}

void test_build_read_bytes()
{
    uint8_t adu[16];
    embed_word modbus_master_n =
        ModbusMaster.build_read(modbus_master_work, (uint8_t)MODBUS_FC_READ_HOLDING_REGS, 1, 1, 0, 2, adu, sizeof(adu));
    embed_word n = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(12, n);
    const uint8_t expect[12] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x02};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expect, adu, 12);
}

void test_build_rejects_bad_args()
{
    uint8_t adu[16];
    embed_word modbus_master_n = ModbusMaster.build_read(modbus_master_work, 0x06, 1, 1, 0, 2, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read(modbus_master_work, 0x03, 1, 1, 0, 0, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read(modbus_master_work, 0x03, 1, 1, 0, 200, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read(modbus_master_work, 0x03, 1, 1, 0, 2, adu, 4);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
}

void test_round_trip_holding_regs()
{
    ModbusV.set_holding_reg_args.addr = 0;
    ModbusV.set_holding_reg_args.value = 0x1234;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 1;
    ModbusV.set_holding_reg_args.value = 0xABCD;
    Modbus.set_holding_reg(protocore_modbus_span());

    uint8_t req[16];
    embed_word modbus_master_n =
        ModbusMaster.build_read(modbus_master_work, (uint8_t)MODBUS_FC_READ_HOLDING_REGS, 7, 1, 0, 2, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(12, rn);

    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    TEST_ASSERT_TRUE(pn > 0);

    uint16_t regs[4];
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, resp, pn, regs, 4, &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(2, got);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(0x1234, regs[0]);
    TEST_ASSERT_EQUAL_HEX16(0xABCD, regs[1]);
}

void test_round_trip_exception()
{

    uint8_t req[16];
    embed_word modbus_master_n = ModbusMaster.build_read(modbus_master_work, (uint8_t)MODBUS_FC_READ_HOLDING_REGS, 9, 1,
                                                         60000, 1, req, sizeof(req));
    embed_word rn = modbus_master_n;
    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    TEST_ASSERT_TRUE(pn > 0);

    uint16_t regs[4];
    uint8_t ex = 0;
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, resp, pn, regs, 4, &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(0, got);
    TEST_ASSERT_EQUAL_UINT8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, ex);
}

void test_parse_short_frame_fails()
{
    uint8_t buf[4] = {0, 1, 0, 0};
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, buf, sizeof(buf), NULL, 0, NULL);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

void test_build_null_out_and_input_fc()
{
    uint8_t adu[16];
    embed_word modbus_master_n = ModbusMaster.build_read(modbus_master_work, 0x03, 1, 1, 0, 2, NULL, 16);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read(modbus_master_work, 0x04, 1, 1, 0, 2, adu, sizeof(adu));
    embed_word n = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(12, n);
    TEST_ASSERT_EQUAL_HEX8(0x04, adu[7]);
}

void test_parse_null_adu()
{
    uint16_t regs[4];
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, NULL, 12, regs, 4, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

void test_parse_bad_protocol_id()
{
    uint16_t regs[4];
    uint8_t ex = 0xFF;
    uint8_t adu[13] = {0, 7, 0, 1, 0, 7, 1, 3, 4, 0, 0, 0, 0};
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), regs, 4, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
    adu[2] = 1;
    adu[3] = 0;
    modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), regs, 4, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

void test_parse_unexpected_function()
{
    uint16_t regs[4];
    uint8_t ex = 0xFF;
    uint8_t adu[13] = {0, 7, 0, 0, 0, 7, 1, 0x06, 4, 0, 0, 0, 0};
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), regs, 4, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

void test_parse_exception_null_out()
{
    uint16_t regs[4];
    uint8_t adu[9] = {0, 9, 0, 0, 0, 3, 1, 0x83, 0x02};
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), regs, 4, NULL);
    TEST_ASSERT_EQUAL_INT(0, modbus_master_i32);
}

void test_parse_bad_byte_count()
{
    uint16_t regs[4];
    uint8_t ex = 0xFF;
    uint8_t odd[13] = {0, 7, 0, 0, 0, 7, 1, 3, 3, 0, 0, 0, 0};
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, odd, sizeof(odd), regs, 4, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
    uint8_t truncated[11] = {0, 7, 0, 0, 0, 7, 1, 3, 4, 0, 0};
    modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, truncated, sizeof(truncated), regs, 4, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

void test_parse_max_regs_and_null_out()
{
    uint8_t ex = 0xFF;

    uint8_t adu[17] = {0, 7, 0, 0, 0, 11, 1, 3, 8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint16_t regs[2];
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), regs, 2, &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(2, got);
    TEST_ASSERT_EQUAL_HEX16(0x1122, regs[0]);
    TEST_ASSERT_EQUAL_HEX16(0x3344, regs[1]);

    modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), NULL, 8, &ex);
    int got2 = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(4, got2);
}

void test_parse_accepts_input_regs_function()
{
    uint16_t regs[4];
    uint8_t ex = 0xFF;
    uint8_t adu[11] = {0, 7, 0, 0, 0, 5, 1, 0x04, 2, 0x12, 0x34};
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, adu, sizeof(adu), regs, 4, &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(1, got);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(0x1234, regs[0]);
}

void test_build_write_single_bytes()
{
    uint8_t adu[16];
    embed_word modbus_master_n =
        ModbusMaster.build_write_single(modbus_master_work, 0x0102, 1, 0x0013, 0xABCD, adu, sizeof(adu));
    embed_word n = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(12, n);
    const uint8_t expect[12] = {0x01, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x13, 0xAB, 0xCD};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expect, adu, 12);
}

void test_round_trip_write_single()
{
    uint8_t req[16];
    embed_word modbus_master_n = ModbusMaster.build_write_single(modbus_master_work, 3, 1, 7, 0x5A5A, req, sizeof(req));
    embed_word rn = modbus_master_n;
    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    TEST_ASSERT_TRUE(pn > 0);

    uint16_t addr = 0;
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, resp, pn, &addr, &ex);
    int w = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(1, w);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(7, addr);
    ModbusV.get_holding_reg_args.addr = 7;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x5A5A, ModbusV.value);
}

void test_build_write_multiple_bytes()
{
    uint8_t adu[32];
    const uint16_t vals[2] = {0x1111, 0x2222};
    embed_word modbus_master_n =
        ModbusMaster.build_write_multiple(modbus_master_work, 0x0102, 1, 0x0000, vals, 2, adu, sizeof(adu));
    embed_word n = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(17, n);

    const uint8_t expect[17] = {0x01, 0x02, 0x00, 0x00, 0x00, 0x0B, 0x01, 0x10, 0x00,
                                0x00, 0x00, 0x02, 0x04, 0x11, 0x11, 0x22, 0x22};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expect, adu, 17);
}

void test_round_trip_write_multiple()
{
    const uint16_t vals[3] = {0xDEAD, 0xBEEF, 0xF00D};
    uint8_t req[32];
    embed_word modbus_master_n =
        ModbusMaster.build_write_multiple(modbus_master_work, 5, 1, 30, vals, 3, req, sizeof(req));
    embed_word rn = modbus_master_n;
    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    TEST_ASSERT_TRUE(pn > 0);

    uint16_t start = 0;
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, resp, pn, &start, &ex);
    int w = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(3, w);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(30, start);
    ModbusV.get_holding_reg_args.addr = 30;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0xDEAD, ModbusV.value);
    ModbusV.get_holding_reg_args.addr = 31;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0xBEEF, ModbusV.value);
    ModbusV.get_holding_reg_args.addr = 32;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0xF00D, ModbusV.value);
}

void test_build_write_rejects_bad_args()
{
    uint8_t adu[300];
    const uint16_t vals[2] = {1, 2};
    embed_word modbus_master_n = ModbusMaster.build_write_single(modbus_master_work, 1, 1, 0, 5, NULL, 16);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_single(modbus_master_work, 1, 1, 0, 5, adu, 4);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_multiple(modbus_master_work, 1, 1, 0, vals, 2, NULL, 32);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_multiple(modbus_master_work, 1, 1, 0, NULL, 2, adu, 32);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_multiple(modbus_master_work, 1, 1, 0, vals, 0, adu, 32);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_multiple(modbus_master_work, 1, 1, 0, vals, 124, adu, 300);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_multiple(modbus_master_work, 1, 1, 0, vals, 2, adu, 16);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
}

void test_parse_write_response_edges()
{
    uint16_t addr = 0xFFFF;
    uint8_t ex = 0;

    uint8_t exc[9] = {0, 3, 0, 0, 0, 3, 1, 0x86, 0x02};
    int modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, exc, sizeof(exc), &addr, &ex);
    TEST_ASSERT_EQUAL_INT(0, modbus_master_i32);
    TEST_ASSERT_EQUAL_UINT8(0x02, ex);
    TEST_ASSERT_EQUAL_HEX16(0, addr);

    uint8_t shortf[11] = {0, 3, 0, 0, 0, 5, 1, 0x06, 0, 7, 0};
    modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, shortf, sizeof(shortf), &addr, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
    uint8_t badfc[12] = {0, 3, 0, 0, 0, 6, 1, 0x03, 0, 7, 0, 1};
    modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, badfc, sizeof(badfc), &addr, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);

    uint8_t badproto[12] = {0, 3, 0, 1, 0, 6, 1, 0x06, 0, 7, 0xAB, 0xCD};
    modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, badproto, sizeof(badproto), &addr, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
    modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, NULL, 12, &addr, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

void test_round_trip_read_coils()
{
    ModbusV.set_coil_args.addr = 0;
    ModbusV.set_coil_args.on = EMBED_TRUE;
    Modbus.set_coil(protocore_modbus_span());
    ModbusV.set_coil_args.addr = 1;
    ModbusV.set_coil_args.on = EMBED_FALSE;
    Modbus.set_coil(protocore_modbus_span());
    ModbusV.set_coil_args.addr = 2;
    ModbusV.set_coil_args.on = EMBED_TRUE;
    Modbus.set_coil(protocore_modbus_span());
    ModbusV.set_coil_args.addr = 9;
    ModbusV.set_coil_args.on = EMBED_TRUE;
    Modbus.set_coil(protocore_modbus_span());

    uint8_t req[16];
    embed_word modbus_master_n =
        ModbusMaster.build_read_bits(modbus_master_work, (uint8_t)MODBUS_FC_READ_COILS, 7, 1, 0, 10, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(12, rn);
    TEST_ASSERT_EQUAL_HEX8(0x01, req[7]);

    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    TEST_ASSERT_TRUE(pn > 0);

    uint8_t bits[10];
    uint8_t ex = 0xFF;
    int modbus_master_i32 =
        ModbusMaster.parse_read_bits_response(modbus_master_work, resp, pn, 10, bits, sizeof(bits), &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(10, got);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_UINT8(1, bits[0]);
    TEST_ASSERT_EQUAL_UINT8(0, bits[1]);
    TEST_ASSERT_EQUAL_UINT8(1, bits[2]);
    TEST_ASSERT_EQUAL_UINT8(1, bits[9]);
    TEST_ASSERT_EQUAL_UINT8(0, bits[8]);
}

void test_round_trip_read_discrete_inputs()
{
    ModbusV.set_discrete_input_args.addr = 3;
    ModbusV.set_discrete_input_args.on = EMBED_TRUE;
    Modbus.set_discrete_input(protocore_modbus_span());
    ModbusV.set_discrete_input_args.addr = 4;
    ModbusV.set_discrete_input_args.on = EMBED_TRUE;
    Modbus.set_discrete_input(protocore_modbus_span());

    uint8_t req[16];
    embed_word modbus_master_n = ModbusMaster.build_read_bits(
        modbus_master_work, (uint8_t)MODBUS_FC_READ_DISCRETE_INPUTS, 8, 1, 0, 6, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_HEX8(0x02, req[7]);
    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    uint8_t bits[6];
    uint8_t ex = 0xFF;
    int modbus_master_i32 =
        ModbusMaster.parse_read_bits_response(modbus_master_work, resp, pn, 6, bits, sizeof(bits), &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(6, got);
    TEST_ASSERT_EQUAL_UINT8(1, bits[3]);
    TEST_ASSERT_EQUAL_UINT8(1, bits[4]);
    TEST_ASSERT_EQUAL_UINT8(0, bits[5]);
}

void test_round_trip_write_single_coil()
{
    ModbusV.set_coil_args.addr = 5;
    ModbusV.set_coil_args.on = EMBED_FALSE;
    Modbus.set_coil(protocore_modbus_span());
    uint8_t req[16];
    embed_word modbus_master_n =
        ModbusMaster.build_write_single_coil(modbus_master_work, 11, 1, 5, EMBED_TRUE, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(12, rn);
    TEST_ASSERT_EQUAL_HEX8(0x05, req[7]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, req[10]);
    TEST_ASSERT_EQUAL_HEX8(0x00, req[11]);

    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    uint16_t addr = 0xFFFF;
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, resp, pn, &addr, &ex);
    int wrote = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(1, wrote);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(5, addr);
    ModbusV.get_coil_args.addr = 5;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_TRUE(ModbusV.ok);
}

void test_round_trip_write_multiple_coils()
{

    for (uint16_t a = 0; a < 12; a++)
    {
        ModbusV.set_coil_args.addr = a;
        ModbusV.set_coil_args.on = EMBED_FALSE;
        Modbus.set_coil(protocore_modbus_span());
    }
    const uint8_t pattern[12] = {1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 1};

    uint8_t req[24];
    embed_word modbus_master_n =
        ModbusMaster.build_write_multiple_coils(modbus_master_work, 12, 1, 0, pattern, 12, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(7 + 6 + 2, rn);
    TEST_ASSERT_EQUAL_HEX8(0x0F, req[7]);
    TEST_ASSERT_EQUAL_HEX8(2, req[12]);
    TEST_ASSERT_EQUAL_HEX8(0x55, req[13]);
    TEST_ASSERT_EQUAL_HEX8(0x0B, req[14]);

    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    uint16_t addr = 0xFFFF;
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_write_response(modbus_master_work, resp, pn, &addr, &ex);
    int wrote = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(12, wrote);
    TEST_ASSERT_EQUAL_HEX16(0, addr);
    for (uint16_t a = 0; a < 12; a++)
    {
        ModbusV.get_coil_args.addr = a;
        Modbus.get_coil(protocore_modbus_span());
        TEST_ASSERT_EQUAL_UINT8(pattern[a], ModbusV.ok ? 1 : 0);
    }
}

void test_bit_build_and_parse_guards()
{
    uint8_t adu[16];

    embed_word modbus_master_n = ModbusMaster.build_read_bits(modbus_master_work, 0x03, 1, 1, 0, 8, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read_bits(modbus_master_work, 0x01, 1, 1, 0, 0, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read_bits(modbus_master_work, 0x01, 1, 1, 0, 2001, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_read_bits(modbus_master_work, 0x01, 1, 1, 0, 8, NULL, 16);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);

    modbus_master_n = ModbusMaster.build_write_single_coil(modbus_master_work, 1, 1, 0, EMBED_TRUE, NULL, 16);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    const uint8_t bits[4] = {1, 0, 1, 1};
    modbus_master_n = ModbusMaster.build_write_multiple_coils(modbus_master_work, 1, 1, 0, NULL, 4, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_write_multiple_coils(modbus_master_work, 1, 1, 0, bits, 0, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n =
        ModbusMaster.build_write_multiple_coils(modbus_master_work, 1, 1, 0, bits, 1969, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);

    uint8_t resp[16] = {0, 7, 0, 0, 0, 4, 1, 0x01, 2, 0x05, 0x00};
    uint8_t out[8];
    uint8_t ex = 0;
    int modbus_master_i32 =
        ModbusMaster.parse_read_bits_response(modbus_master_work, resp, 11, 4, out, sizeof(out), &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);

    uint8_t exc[9] = {0, 7, 0, 0, 0, 3, 1, 0x81, 0x02};
    modbus_master_i32 =
        ModbusMaster.parse_read_bits_response(modbus_master_work, exc, sizeof(exc), 4, out, sizeof(out), &ex);
    TEST_ASSERT_EQUAL_INT(0, modbus_master_i32);
    TEST_ASSERT_EQUAL_UINT8(0x02, ex);
}

void test_round_trip_mask_write()
{
    ModbusV.set_holding_reg_args.addr = 10;
    ModbusV.set_holding_reg_args.value = 0x1234;
    Modbus.set_holding_reg(protocore_modbus_span());

    uint8_t req[16];
    embed_word modbus_master_n =
        ModbusMaster.build_mask_write(modbus_master_work, 5, 1, 10, 0xF0FF, 0x0500, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(14, rn);
    TEST_ASSERT_EQUAL_HEX8(0x16, req[7]);

    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    uint16_t addr = 0, andm = 0, orm = 0;
    uint8_t ex = 0xFF;
    int modbus_master_i32 =
        ModbusMaster.parse_mask_write_response(modbus_master_work, resp, pn, &addr, &andm, &orm, &ex);
    int r = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(1, r);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(10, addr);
    TEST_ASSERT_EQUAL_HEX16(0xF0FF, andm);
    TEST_ASSERT_EQUAL_HEX16(0x0500, orm);
    ModbusV.get_holding_reg_args.addr = 10;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x1534, ModbusV.value);
}

void test_round_trip_read_write_multiple()
{
    ModbusV.set_holding_reg_args.addr = 20;
    ModbusV.set_holding_reg_args.value = 0x1111;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 21;
    ModbusV.set_holding_reg_args.value = 0x2222;
    Modbus.set_holding_reg(protocore_modbus_span());

    const uint16_t wvals[2] = {0xAAAA, 0xBBBB};
    uint8_t req[32];
    embed_word modbus_master_n =
        ModbusMaster.build_read_write_multiple(modbus_master_work, 9, 1, 20, 2, 20, wvals, 2, req, sizeof(req));
    embed_word rn = modbus_master_n;
    TEST_ASSERT_EQUAL_size_t(7 + 10 + 4, rn);
    TEST_ASSERT_EQUAL_HEX8(0x17, req[7]);

    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    uint16_t regs[2];
    uint8_t ex = 0xFF;
    int modbus_master_i32 = ModbusMaster.parse_response(modbus_master_work, resp, pn, regs, 2, &ex);
    int got = modbus_master_i32;
    TEST_ASSERT_EQUAL_INT(2, got);
    TEST_ASSERT_EQUAL_UINT8(0, ex);
    TEST_ASSERT_EQUAL_HEX16(0xAAAA, regs[0]);
    TEST_ASSERT_EQUAL_HEX16(0xBBBB, regs[1]);
    ModbusV.get_holding_reg_args.addr = 21;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0xBBBB, ModbusV.value);
}

void test_fc16_17_guards()
{
    uint8_t adu[32];
    const uint16_t vals[2] = {1, 2};

    embed_word modbus_master_n = ModbusMaster.build_mask_write(modbus_master_work, 1, 1, 0, 0, 0, NULL, 16);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n = ModbusMaster.build_mask_write(modbus_master_work, 1, 1, 0, 0, 0, adu, 8);
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);

    modbus_master_n =
        ModbusMaster.build_read_write_multiple(modbus_master_work, 1, 1, 0, 2, 0, NULL, 2, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n =
        ModbusMaster.build_read_write_multiple(modbus_master_work, 1, 1, 0, 0, 0, vals, 2, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n =
        ModbusMaster.build_read_write_multiple(modbus_master_work, 1, 1, 0, 126, 0, vals, 2, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n =
        ModbusMaster.build_read_write_multiple(modbus_master_work, 1, 1, 0, 2, 0, vals, 0, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);
    modbus_master_n =
        ModbusMaster.build_read_write_multiple(modbus_master_work, 1, 1, 0, 2, 0, vals, 122, adu, sizeof(adu));
    TEST_ASSERT_EQUAL_size_t(0, modbus_master_n);

    uint8_t req[16];
    modbus_master_n = ModbusMaster.build_mask_write(modbus_master_work, 1, 1, 60000, 0xFFFF, 0, req, sizeof(req));
    embed_word rn = modbus_master_n;
    uint8_t resp[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = rn;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = sizeof(resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    uint8_t ex = 0;
    int modbus_master_i32 = ModbusMaster.parse_mask_write_response(modbus_master_work, resp, pn, NULL, NULL, NULL, &ex);
    TEST_ASSERT_EQUAL_INT(0, modbus_master_i32);
    TEST_ASSERT_EQUAL_UINT8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, ex);

    uint8_t shortf[10] = {0, 1, 0, 0, 0, 8, 1, 0x16, 0, 0};
    modbus_master_i32 =
        ModbusMaster.parse_mask_write_response(modbus_master_work, shortf, sizeof(shortf), NULL, NULL, NULL, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
    uint8_t badfc[14] = {0, 1, 0, 0, 0, 8, 1, 0x06, 0, 0, 0, 0, 0, 0};
    modbus_master_i32 =
        ModbusMaster.parse_mask_write_response(modbus_master_work, badfc, sizeof(badfc), NULL, NULL, NULL, &ex);
    TEST_ASSERT_EQUAL_INT(-1, modbus_master_i32);
}

// ---- each builder and each parser with one operand wrong -----------------------------------------------------------

#define BUILDERS 8
// The octets of the request that build_one makes.
static const embed_word BUILT[BUILDERS] = {12u, 12u, 12u, 15u, 12u, 17u, 14u, 21u};

// Makes the request of one kind. A count of 0 takes the count that BUILT is for.
static embed_word build_one(embed_word which, uint8_t *out, embed_word cap, embed_bool data, uint16_t count)
{
    static const uint16_t WORDS[2] = {1u, 2u};
    static const uint8_t BITS[9] = {1u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 1u};
    const uint16_t *const words = data ? WORDS : NULL;
    const uint8_t *const bits = data ? BITS : NULL;
    switch (which)
    {
    case 0:
        return ModbusMaster.build_read(modbus_master_work, 0x03, 1, 1, 0, count != 0u ? count : 2u, out, cap);
    case 1:
        return ModbusMaster.build_read_bits(modbus_master_work, 0x01, 1, 1, 0, count != 0u ? count : 2u, out, cap);
    case 2:
        return ModbusMaster.build_write_single_coil(modbus_master_work, 1, 1, 0, data, out, cap);
    case 3:
        return ModbusMaster.build_write_multiple_coils(modbus_master_work, 1, 1, 0, bits, count != 0u ? count : 9u, out,
                                                       cap);
    case 4:
        return ModbusMaster.build_write_single(modbus_master_work, 1, 1, 0, 7u, out, cap);
    case 5:
        return ModbusMaster.build_write_multiple(modbus_master_work, 1, 1, 0, words, count != 0u ? count : 2u, out,
                                                 cap);
    case 6:
        return ModbusMaster.build_mask_write(modbus_master_work, 1, 1, 0, 1u, 2u, out, cap);
    default:
        return ModbusMaster.build_read_write_multiple(modbus_master_work, 1, 1, 0, 1u, 0, words,
                                                      count != 0u ? count : 2u, out, cap);
    }
}

// No buffer, a buffer one octet short, a list that is absent and a count past the limit of the function give 0.
void test_each_builder_refuses_a_wrong_operand(void)
{
    static const uint16_t PAST[BUILDERS] = {126u, 2001u, 0u, 1969u, 0u, 124u, 0u, 122u};
    static uint8_t out[512];
    for (embed_word which = 0u; which < BUILDERS; which++)
    {
        TEST_ASSERT_EQUAL_size_t(BUILT[which], build_one(which, out, BUILT[which], EMBED_TRUE, 0u));
        TEST_ASSERT_EQUAL_size_t(0u, build_one(which, out, BUILT[which] - 1u, EMBED_TRUE, 0u));
        TEST_ASSERT_EQUAL_size_t(0u, build_one(which, NULL, sizeof(out), EMBED_TRUE, 0u));
        if (PAST[which] != 0u)
        {
            TEST_ASSERT_EQUAL_size_t(0u, build_one(which, out, sizeof(out), EMBED_TRUE, PAST[which]));
        }
        const embed_bool has_list = which == 3u || which == 5u || which == 7u;
        TEST_ASSERT_EQUAL_size_t(has_list ? 0u : BUILT[which], build_one(which, out, sizeof(out), EMBED_FALSE, 0u));
    }
}

#define PARSERS 4
// A whole response of each kind.
static const uint8_t RESPONSE[PARSERS][14] = {
    {0, 1, 0, 0, 0, 7, 1, 0x03, 4, 0, 1, 0, 2, 0},
    {0, 1, 0, 0, 0, 4, 1, 0x01, 1, 0x05, 0, 0, 0, 0},
    {0, 1, 0, 0, 0, 6, 1, 0x10, 0, 9, 0, 2, 0, 0},
    {0, 1, 0, 0, 0, 8, 1, 0x16, 0, 9, 0, 1, 0, 2},
};

// Reads a response with no place for any result.
static int parse_one(embed_word which, const uint8_t *adu, embed_word len)
{
    switch (which)
    {
    case 0:
        return ModbusMaster.parse_response(modbus_master_work, adu, len, NULL, 4u, NULL);
    case 1:
        return ModbusMaster.parse_read_bits_response(modbus_master_work, adu, len, 3u, NULL, 8u, NULL);
    case 2:
        return ModbusMaster.parse_write_response(modbus_master_work, adu, len, NULL, NULL);
    default:
        return ModbusMaster.parse_mask_write_response(modbus_master_work, adu, len, NULL, NULL, NULL, NULL);
    }
}

// Each parser takes its response with no place for a result. It refuses no response, one that is too short, another
// protocol and another function. An exception response gives 0.
void test_each_parser_refuses_a_wrong_response(void)
{
    static const int WANT[PARSERS] = {2, 3, 2, 1};
    uint8_t adu[14];
    for (embed_word which = 0u; which < PARSERS; which++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = adu, .src = RESPONSE[which], .bytes = sizeof(adu));
        TEST_ASSERT_EQUAL_INT(WANT[which], parse_one(which, adu, sizeof(adu)));
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, NULL, sizeof(adu)));
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, 8u));
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, 9u));
        for (embed_word octet = 2u; octet < 4u; octet++)
        {
            adu[octet] = 1u;
            TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, sizeof(adu)));
            adu[octet] = 0u;
        }
        const uint8_t function = adu[7];
        adu[7] = 0x2B;
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, sizeof(adu)));
        adu[7] = function | 0x80u;
        TEST_ASSERT_EQUAL_INT(0, parse_one(which, adu, sizeof(adu)));
    }
}

// MODBUS Messaging on TCP/IP Implementation Guide V1.0b sec 3.1.3: the Length field counts the unit id and the PDU. A
// length past the octets that arrived, and one with no room for a function code and one octet more, are not valid.
void test_the_length_field_bounds_the_response(void)
{
    uint8_t adu[14];
    for (embed_word which = 0u; which < PARSERS; which++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = adu, .src = RESPONSE[which], .bytes = sizeof(adu));
        // Explicit cast widens the low octet of the field
        const embed_word whole = 6u + (embed_word)adu[5];
        TEST_ASSERT_TRUE(parse_one(which, adu, whole) > 0);
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, whole - 1u));
        static const uint8_t WRONG[3] = {0u, 2u, 9u};
        for (embed_word k = 0u; k < 3u; k++)
        {
            adu[5] = WRONG[k];
            TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, sizeof(adu)));
        }
        adu[5] = RESPONSE[which][5];
        adu[4] = 1u;
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, sizeof(adu)));
        // The octets that the function needs are past the end that the field gives.
        adu[4] = 0u;
        adu[5] = 3u;
        TEST_ASSERT_EQUAL_INT(-1, parse_one(which, adu, sizeof(adu)));
    }
}

// Sec 4.4.1.3: a client discards a response whose transaction id refers to no pending transaction. The unit and the
// function are those of the request too, and an exception sets the high bit of the function.
void test_a_response_matches_its_request_only(void)
{
    uint8_t req[12];
    TEST_ASSERT_EQUAL_size_t(12u,
                             ModbusMaster.build_read(modbus_master_work, 3u, 0x0102u, 7u, 0u, 1u, req, sizeof(req)));
    uint8_t resp[11] = {1, 2, 0, 0, 0, 5, 7, 3, 2, 0x12, 0x34};
    TEST_ASSERT_TRUE(ModbusMaster.response_matches(modbus_master_work, req, resp, sizeof(resp)));
    static const uint8_t PLACES[] = {0u, 1u, 2u, 3u, 4u, 6u, 7u};
    for (embed_word k = 0u; k < sizeof(PLACES); k++)
    {
        resp[PLACES[k]] ^= 1u;
        TEST_ASSERT_FALSE(ModbusMaster.response_matches(modbus_master_work, req, resp, sizeof(resp)));
        resp[PLACES[k]] ^= 1u;
    }
    TEST_ASSERT_FALSE(ModbusMaster.response_matches(modbus_master_work, req, resp, sizeof(resp) - 1u));
    TEST_ASSERT_FALSE(ModbusMaster.response_matches(modbus_master_work, req, NULL, sizeof(resp)));
    TEST_ASSERT_FALSE(ModbusMaster.response_matches(modbus_master_work, NULL, resp, sizeof(resp)));
    static const uint8_t EXCEPTION[9] = {1, 2, 0, 0, 0, 3, 7, 0x83, 2};
    TEST_ASSERT_TRUE(ModbusMaster.response_matches(modbus_master_work, req, EXCEPTION, sizeof(EXCEPTION)));
}

// The count of bits comes from the request, and a count that no request has is wrong.
void test_a_bit_count_that_no_request_has_is_refused(void)
{
    static const uint16_t BAD[2] = {0u, 2001u};
    for (embed_word i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_INT(
            -1, ModbusMaster.parse_read_bits_response(modbus_master_work, RESPONSE[1], 14u, BAD[i], NULL, 8u, NULL));
    }
}

// The caller's list has fewer places than the response has bits. The parse fills the places and stops.
void test_a_short_list_takes_the_first_bits(void)
{
    uint8_t bits[3] = {9u, 9u, 9u};
    TEST_ASSERT_EQUAL_INT(
        2, ModbusMaster.parse_read_bits_response(modbus_master_work, RESPONSE[1], 14u, 3u, bits, 2u, NULL));
    TEST_ASSERT_EQUAL_UINT8(1u, bits[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, bits[1]);
    TEST_ASSERT_EQUAL_UINT8(9u, bits[2]);
}
