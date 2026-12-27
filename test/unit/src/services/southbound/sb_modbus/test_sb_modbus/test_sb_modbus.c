// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "services/southbound/sb_modbus/sb_modbus.h"
#include "services/southbound/southbound/southbound.h"
#include <unity.h>

static embed_u8 sb_modbus_work[16]; // the borrow an entry takes; SbModbus never reads it

static int loopback_txn(void *io, const embed_u8 *req, embed_word req_len, embed_u8 *resp, embed_word resp_cap)
{
    (void)io;
    ModbusV.process_adu_args.req = req;
    ModbusV.process_adu_args.req_len = req_len;
    ModbusV.process_adu_args.resp = resp;
    ModbusV.process_adu_args.protocore_resp_cap = resp_cap;
    Modbus.process_adu(protocore_modbus_span());
    embed_word pn = ModbusV.n;
    return (pn == 0) ? -1 : (int)pn;
}

static int fail_txn(void *io, const embed_u8 *req, embed_word req_len, embed_u8 *resp, embed_word resp_cap)
{
    (void)io;
    (void)req;
    (void)req_len;
    (void)resp;
    (void)resp_cap;
    return -42;
}

static protocore_sb_modbus_ctx g_ctx;
static SouthboundDriver g_drv;

// Fill a driver instance from the transport seam and the slave it addresses.
static embed_i32 sbm_init(protocore_sb_modbus_ctx *ctx, protocore_sb_modbus_txn txn, void *io, ModbusFunction fc,
                          embed_u8 unit)
{
    SbModbusV.ctx = ctx;
    SbModbusV.txn = txn;
    SbModbusV.io = io;
    SbModbusV.fc = fc;
    SbModbusV.unit = unit;
    SbModbus.init(sb_modbus_work);
    return SbModbusV.i32;
}

// Bind a vtable to an instance.
static embed_i32 sbm_driver(SouthboundDriver *drv_out, const char *name, protocore_sb_modbus_ctx *ctx)
{
    SbModbusV.drv_out = drv_out;
    SbModbusV.name = name;
    SbModbusV.ctx = ctx;
    SbModbus.driver(sb_modbus_work);
    return SbModbusV.i32;
}

static embed_i32 sb_add(const SouthboundDriver *drv)
{
    SouthboundV.drv = drv;
    Southbound.add(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_read(const char *name, embed_u32 point, embed_i32 *value_out)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value_out = value_out;
    Southbound.read(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_write(const char *name, embed_u32 point, embed_i32 value)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value = value;
    Southbound.write(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_read_block(const char *name, embed_u32 first, embed_i32 *out, embed_word n)
{
    SouthboundV.name = name;
    SouthboundV.block.first = first;
    SouthboundV.block.out = out;
    SouthboundV.block.n = n;
    Southbound.read_block(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_write_block(const char *name, embed_u32 first, const embed_i32 *in, embed_word n)
{
    SouthboundV.name = name;
    SouthboundV.block.first = first;
    SouthboundV.block.in = in;
    SouthboundV.block.n = n;
    Southbound.write_block(protocore_southbound_span());
    return SouthboundV.i32;
}

void setUp()
{
    Modbus.server_init(protocore_modbus_span());
    Southbound.clear(protocore_southbound_span());
}
void tearDown()
{
}

void test_read_single_holding()
{
    ModbusV.set_holding_reg_args.addr = 10;
    ModbusV.set_holding_reg_args.value = 0xBEEF;
    Modbus.set_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_INT(SB_OK, sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1));
    TEST_ASSERT_EQUAL_INT(SB_OK, sbm_driver(&g_drv, "plc", &g_ctx));
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_add(&g_drv));

    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_read("plc", 10, &v));
    TEST_ASSERT_EQUAL_INT32(0xBEEF, v);
}

void test_read_block_matrix()
{
    for (embed_u16 i = 0; i < 4; i++)
    {
        ModbusV.set_holding_reg_args.addr = (embed_u16)(20 + i);
        ModbusV.set_holding_reg_args.value = (embed_u16)(0x1000 + i);
        Modbus.set_holding_reg(protocore_modbus_span());
    }
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    embed_i32 vals[4] = {0, 0, 0, 0};
    TEST_ASSERT_EQUAL_INT(4, sb_read_block("plc", 20, vals, 4));
    TEST_ASSERT_EQUAL_INT32(0x1000, vals[0]);
    TEST_ASSERT_EQUAL_INT32(0x1001, vals[1]);
    TEST_ASSERT_EQUAL_INT32(0x1002, vals[2]);
    TEST_ASSERT_EQUAL_INT32(0x1003, vals[3]);
}

void test_read_input_registers()
{
    ModbusV.set_input_reg_args.addr = 5;
    ModbusV.set_input_reg_args.value = 0x0777;
    Modbus.set_input_reg(protocore_modbus_span());
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_INPUT_REGS, 1);
    sbm_driver(&g_drv, "sensor", &g_ctx);
    sb_add(&g_drv);

    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_read("sensor", 5, &v));
    TEST_ASSERT_EQUAL_INT32(0x0777, v);
}

void test_modbus_exception_surfaces()
{
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    embed_i32 v = 123;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SB_MODBUS_EXCEPTION, sb_read("plc", 60000, &v));
    TEST_ASSERT_EQUAL_UINT8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, g_ctx.last_exception);
    TEST_ASSERT_EQUAL_INT32(123, v);
}

void test_transport_error_propagates()
{
    sbm_init(&g_ctx, fail_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(-42, sb_read("plc", 0, &v));
    embed_i32 blk[2] = {0, 0};
    TEST_ASSERT_EQUAL_INT(-42, sb_read_block("plc", 0, blk, 2));
}

void test_write_single_round_trip()
{
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    TEST_ASSERT_EQUAL_INT(SB_OK, sb_write("plc", 8, 0x4242));
    ModbusV.get_holding_reg_args.addr = 8;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x4242, ModbusV.value);
    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_read("plc", 8, &v));
    TEST_ASSERT_EQUAL_INT32(0x4242, v);
}

void test_write_block_round_trip()
{
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    embed_i32 in[3] = {0x0A0A, 0x0B0B, 0x0C0C};
    TEST_ASSERT_EQUAL_INT(3, sb_write_block("plc", 40, in, 3));
    embed_i32 back[3] = {0, 0, 0};
    TEST_ASSERT_EQUAL_INT(3, sb_read_block("plc", 40, back, 3));
    TEST_ASSERT_EQUAL_INT32(0x0A0A, back[0]);
    TEST_ASSERT_EQUAL_INT32(0x0B0B, back[1]);
    TEST_ASSERT_EQUAL_INT32(0x0C0C, back[2]);
}

void test_input_registers_read_only()
{
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_INPUT_REGS, 1);
    sbm_driver(&g_drv, "sensor", &g_ctx);
    sb_add(&g_drv);

    TEST_ASSERT_NULL(g_drv.write);
    TEST_ASSERT_NULL(g_drv.write_block);
    TEST_ASSERT_EQUAL_INT(SB_ERR_UNSUPPORTED, sb_write("sensor", 0, 1));
    embed_i32 in[2] = {1, 2};
    TEST_ASSERT_EQUAL_INT(SB_ERR_UNSUPPORTED, sb_write_block("sensor", 0, in, 2));
}

void test_write_bounds()
{
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write("plc", 0, 0x10000));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write("plc", 0, -1));
    embed_i32 big[124];
    for (int i = 0; i < 124; i++)
    {
        big[i] = 1;
    }
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write_block("plc", 0, big, 124));
    embed_i32 bad[2] = {0, 0x10000};
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write_block("plc", 0, bad, 2));
}

void test_init_rejects_bad_args()
{
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_init(&g_ctx, EMBED_NULL, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_WRITE_SINGLE_REG, 1));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_init(EMBED_NULL, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1));
}

void test_read_bounds()
{
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read("plc", 0x10000, &v));
    embed_i32 blk[130];
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read_block("plc", 0, blk, 126));

    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read_block("plc", 0xFFFF, blk, 2));
}

void test_txid_increments()
{
    ModbusV.set_holding_reg_args.addr = 0;
    ModbusV.set_holding_reg_args.value = 0x0001;
    Modbus.set_holding_reg(protocore_modbus_span());
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);

    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_UINT16(0, g_ctx.txid);
    sb_read("plc", 0, &v);
    TEST_ASSERT_EQUAL_UINT16(1, g_ctx.txid);
    sb_read("plc", 0, &v);
    TEST_ASSERT_EQUAL_UINT16(2, g_ctx.txid);
}

// What the slave below changes in the reply of the loopback.
typedef struct
{
    embed_word at; ///< the octet that changes
    embed_u8 bits; ///< the bits that change in it
    int length;    ///< the length that the transport reports, or 0 for the length of the reply
} ReplyFault;

static int faulty_txn(void *io, const embed_u8 *req, embed_word req_len, embed_u8 *resp, embed_word resp_cap)
{
    const ReplyFault *const fault = (const ReplyFault *)io;
    const int pn = loopback_txn(EMBED_NULL, req, req_len, resp, resp_cap);
    TEST_ASSERT_TRUE(pn > 0);
    resp[fault->at] ^= fault->bits;
    return fault->length ? fault->length : pn;
}

// The octets of an ADU: the transaction id at 0, the unit at 6, the function at 7, and the byte count or the address at
// 8. A reply with another value in one of them belongs to another request. The driver gives no value for it.
void test_a_reply_to_another_request_is_refused()
{
    static const ReplyFault READ_FAULTS[] = {
        {0, 0x01, 0}, {1, 0x01, 0}, {6, 0x02, 0}, {7, 0x07, 0}, {2, 0x01, 0},
        {8, 0x02, 0}, {0, 0x00, 8}, {0, 0x00, 5}, {0, 0x00, 9}, {0, 0x00, MODBUS_ADU_MAX + 1}};
    embed_i32 v[2] = {-7, -7};
    for (embed_word i = 0; i < EMBED_SIZEOF(READ_FAULTS) / EMBED_SIZEOF(READ_FAULTS[0]); i++)
    {
        Southbound.clear(protocore_southbound_span());
        sbm_init(&g_ctx, faulty_txn, (void *)&READ_FAULTS[i], MODBUS_FC_READ_HOLDING_REGS, 1);
        sbm_driver(&g_drv, "plc", &g_ctx);
        sb_add(&g_drv);
        TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read("plc", 0, v));
        TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read_block("plc", 0, v, 2));
        TEST_ASSERT_EQUAL_INT32(-7, v[0]);
        TEST_ASSERT_EQUAL_INT32(-7, v[1]);
    }

    // A write reply repeats the address at 8 and the value, or the count, at 10.
    static const ReplyFault WRITE_FAULTS[] = {{0, 0x01, 0}, {6, 0x02, 0}, {9, 0x01, 0}, {11, 0x01, 0}, {0, 0x00, 11}};
    const embed_i32 in[2] = {1, 2};
    for (embed_word i = 0; i < EMBED_SIZEOF(WRITE_FAULTS) / EMBED_SIZEOF(WRITE_FAULTS[0]); i++)
    {
        Southbound.clear(protocore_southbound_span());
        sbm_init(&g_ctx, faulty_txn, (void *)&WRITE_FAULTS[i], MODBUS_FC_READ_HOLDING_REGS, 1);
        sbm_driver(&g_drv, "plc", &g_ctx);
        sb_add(&g_drv);
        TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write("plc", 0, 1));
        TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write_block("plc", 0, in, 2));
    }
}

// The error of the transport and the exception of the slave get to the caller, for the writes also.
void test_a_write_reports_the_transport_and_the_exception()
{
    const embed_i32 in[2] = {1, 2};
    sbm_init(&g_ctx, fail_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    sbm_driver(&g_drv, "plc", &g_ctx);
    sb_add(&g_drv);
    TEST_ASSERT_EQUAL_INT(-42, sb_write("plc", 0, 1));
    TEST_ASSERT_EQUAL_INT(-42, sb_write_block("plc", 0, in, 2));

    g_ctx.txn = loopback_txn;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SB_MODBUS_EXCEPTION, sb_write("plc", 0xFFFF, 1));
    TEST_ASSERT_EQUAL_UINT8(2, g_ctx.last_exception); // ILLEGAL DATA ADDRESS
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SB_MODBUS_EXCEPTION, sb_write_block("plc", 0xFFFE, in, 2));
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_write("plc", 0, 1));
    TEST_ASSERT_EQUAL_UINT8(0, g_ctx.last_exception);
}

// The driver refuses each argument out of its range. It needs an instance with a transport, a name and an output.
void test_each_argument_out_of_range()
{
    const embed_i32 in[2] = {1, -2};
    embed_i32 v[2];
    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_INPUT_REGS, 1);
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_driver(EMBED_NULL, "plc", &g_ctx));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_driver(&g_drv, EMBED_NULL, &g_ctx));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_driver(&g_drv, "plc", EMBED_NULL));
    g_ctx.txn = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sbm_driver(&g_drv, "plc", &g_ctx));

    sbm_init(&g_ctx, loopback_txn, EMBED_NULL, MODBUS_FC_READ_HOLDING_REGS, 1);
    TEST_ASSERT_EQUAL_INT(SB_OK, sbm_driver(&g_drv, "plc", &g_ctx));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.write(&g_ctx, 0x10000u, 1));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.write_block(&g_ctx, 0, in, 0));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.write_block(&g_ctx, 0x10000u, in, 1));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.write_block(&g_ctx, 0xFFFFu, in, 2));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.write_block(&g_ctx, 0, in, 2));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.read_block(&g_ctx, 0, v, 0));
    g_ctx.fc = MODBUS_FC_WRITE_SINGLE_REG; // a function that is no read
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, g_drv.read(&g_ctx, 0, v));
}
