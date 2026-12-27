// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Modbus TCP / RTU slave core (services/fieldbus/modbus/modbus.h).
//
// The main case is test_map_published_pdu_examples. For every function code that this server implements, Modbus
// Application Protocol V1.1b3 prints a request PDU. It also prints the exact response PDU of a server that conforms
// (sections 6.1 to 6.12, and section 7 for the exception form). This file loads each of those examples into the data
// model. It compares the server's answer octet for octet against the published one. That single table pins bit packing
// order, big-endian register order, byte counts and the +0x80 exception function code.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the pool of the accepted connection.
#include "network_drivers/transport/tcp/server/server.h"     // TcpListener: port 502 of the live cases
#include "server/clock/clock.h"                              // Clock.millis: what a dispatch pass stamps
#include "server/core/proto_handler/proto_handler.h"         // ProtoHandler: the handler that Modbus.handler gives
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "test/core_setup/hal/host/host_peer.h" // the peer that plays the Modbus TCP client

#include <unity.h>

void setUp(void)
{
    Modbus.server_init(protocore_modbus_span());
}
void tearDown(void)
{
}

// Wrap a PDU in an MBAP header and run it. Return the response PDU length. The MBAP Length field counts the Unit
// Identifier plus the PDU (Modbus Messaging on TCP/IP V1.0b section 3.1.3).
static embed_u8 g_resp[MODBUS_ADU_MAX + 16];

static embed_word run_pdu(const embed_u8 *pdu, embed_word pdu_len, const embed_u8 **out_pdu)
{
    embed_u8 adu[MODBUS_ADU_MAX + 16];
    adu[0] = 0x12; // Transaction Identifier
    adu[1] = 0x34;
    adu[2] = 0x00; // Protocol Identifier = 0
    adu[3] = 0x00;
    adu[4] = (embed_u8)((1 + pdu_len) >> 8);
    adu[5] = (embed_u8)((1 + pdu_len) & 0xFF);
    adu[6] = 0x07; // Unit Identifier
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (adu + 7), .src = (pdu), .bytes = (pdu_len));

    ModbusV.process_adu_args.req = adu;
    ModbusV.process_adu_args.req_len = 7 + pdu_len;
    ModbusV.process_adu_args.resp = g_resp;
    ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(g_resp);
    Modbus.process_adu(protocore_modbus_span());
    embed_word n = ModbusV.n;
    if (n == 0)
    {
        return 0;
    }
    TEST_ASSERT_EQUAL_HEX8(0x12, g_resp[0]); // the Transaction Identifier comes back unchanged
    TEST_ASSERT_EQUAL_HEX8(0x34, g_resp[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_resp[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_resp[3]);
    TEST_ASSERT_EQUAL_HEX8(0x07, g_resp[6]); // and so is the Unit Identifier
    embed_word declared = (embed_word)((g_resp[4] << 8) | g_resp[5]);
    TEST_ASSERT_EQUAL_UINT(n - 6, declared); // Length counts the unit id and the response PDU
    if (out_pdu)
    {
        *out_pdu = g_resp + 7;
    }
    return n - 7;
}

// Set a run of coils from a packed bitfield. The LSB of the first byte is the lowest address.
static void load_coils(embed_u16 start, embed_u16 qty, const embed_u8 *packed)
{
    for (embed_u16 i = 0; i < qty; i++)
    {
        ModbusV.set_coil_args.addr = (embed_u16)(start + i);
        ModbusV.set_coil_args.on = (packed[i >> 3] >> (i & 7)) & 1u;
        Modbus.set_coil(protocore_modbus_span());
    }
}

static void load_discrete(embed_u16 start, embed_u16 qty, const embed_u8 *packed)
{
    for (embed_u16 i = 0; i < qty; i++)
    {
        ModbusV.set_discrete_input_args.addr = (embed_u16)(start + i);
        ModbusV.set_discrete_input_args.on = (packed[i >> 3] >> (i & 7)) & 1u;
        Modbus.set_discrete_input(protocore_modbus_span());
    }
}

// Modbus Application Protocol V1.1b3 sections 6.1 - 6.12 and 7: one worked request/response pair
// per implemented function code, transcribed from the spec's own tables.
void test_map_published_pdu_examples(void)
{
    const embed_u8 *rsp = EMBED_NULL;

    // section 6.1, "read discrete outputs 20-38": start 0013h, quantity 0013h. The published
    // response packs the coil states as CD 6B 05.
    static const embed_u8 COILS_1[3] = {0xCD, 0x6B, 0x05};
    load_coils(0x0013, 0x0013, COILS_1);
    static const embed_u8 REQ_1[5] = {0x01, 0x00, 0x13, 0x00, 0x13};
    static const embed_u8 RSP_1[5] = {0x01, 0x03, 0xCD, 0x6B, 0x05};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_1), run_pdu(REQ_1, EMBED_SIZEOF(REQ_1), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_1, rsp, EMBED_SIZEOF(RSP_1));

    // section 6.2, "read discrete inputs 197-218": start 00C4h, quantity 0016h, answer AC DB 35.
    static const embed_u8 INPUTS_2[3] = {0xAC, 0xDB, 0x35};
    load_discrete(0x00C4, 0x0016, INPUTS_2);
    static const embed_u8 REQ_2[5] = {0x02, 0x00, 0xC4, 0x00, 0x16};
    static const embed_u8 RSP_2[5] = {0x02, 0x03, 0xAC, 0xDB, 0x35};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_2), run_pdu(REQ_2, EMBED_SIZEOF(REQ_2), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_2, rsp, EMBED_SIZEOF(RSP_2));

    // section 6.3, "read registers 108-110": 022Bh (555), 0000h (0), 0064h (100).
    ModbusV.set_holding_reg_args.addr = 0x006B;
    ModbusV.set_holding_reg_args.value = 0x022B;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 0x006C;
    ModbusV.set_holding_reg_args.value = 0x0000;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 0x006D;
    ModbusV.set_holding_reg_args.value = 0x0064;
    Modbus.set_holding_reg(protocore_modbus_span());
    static const embed_u8 REQ_3[5] = {0x03, 0x00, 0x6B, 0x00, 0x03};
    static const embed_u8 RSP_3[8] = {0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_3), run_pdu(REQ_3, EMBED_SIZEOF(REQ_3), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_3, rsp, EMBED_SIZEOF(RSP_3));

    // section 6.4, "read input register 9": contents 000Ah (10 decimal).
    ModbusV.set_input_reg_args.addr = 0x0008;
    ModbusV.set_input_reg_args.value = 0x000A;
    Modbus.set_input_reg(protocore_modbus_span());
    static const embed_u8 REQ_4[5] = {0x04, 0x00, 0x08, 0x00, 0x01};
    static const embed_u8 RSP_4[4] = {0x04, 0x02, 0x00, 0x0A};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_4), run_pdu(REQ_4, EMBED_SIZEOF(REQ_4), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_4, rsp, EMBED_SIZEOF(RSP_4));

    // section 6.5, "write Coil 173 ON": the normal response echoes the request.
    static const embed_u8 REQ_5[5] = {0x05, 0x00, 0xAC, 0xFF, 0x00};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(REQ_5), run_pdu(REQ_5, EMBED_SIZEOF(REQ_5), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_5, rsp, EMBED_SIZEOF(REQ_5));
    ModbusV.get_coil_args.addr = 0x00AC;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_TRUE(ModbusV.ok);

    // section 6.6, "write register 2 to 0003h": the normal response echoes the request.
    static const embed_u8 REQ_6[5] = {0x06, 0x00, 0x01, 0x00, 0x03};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(REQ_6), run_pdu(REQ_6, EMBED_SIZEOF(REQ_6), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_6, rsp, EMBED_SIZEOF(REQ_6));
    ModbusV.get_holding_reg_args.addr = 0x0001;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x0003, ModbusV.value);

    // Section 6.11: write a series of 10 coils from coil 20. The data is CD 01. The response is only the function code,
    // `Starting Address` and quantity.
    static const embed_u8 REQ_15[8] = {0x0F, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD, 0x01};
    static const embed_u8 RSP_15[5] = {0x0F, 0x00, 0x13, 0x00, 0x0A};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_15), run_pdu(REQ_15, EMBED_SIZEOF(REQ_15), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_15, rsp, EMBED_SIZEOF(RSP_15));
    // the spec's own bit table for this example reads
    //   Bit:     1 1 0 0 1 1 0 1   0 0 0 0 0 0 0 1
    //   Output: 27 26 25 24 23 22 21 20   -  -  -  -  -  - 29 28
    // so outputs 20..29, which are PDU addresses 19..28, are 1 0 1 1 0 0 1 1 1 0
    static const embed_u8 WANT_BITS[10] = {1, 0, 1, 1, 0, 0, 1, 1, 1, 0};
    for (embed_u16 i = 0; i < 10; i++)
    {
        ModbusV.get_coil_args.addr = (embed_u16)(0x0013 + i);
        Modbus.get_coil(protocore_modbus_span());
        TEST_ASSERT_EQUAL_INT(WANT_BITS[i], ModbusV.ok ? 1 : 0);
    }

    // Section 6.12: write two registers, from register 2, to 000A and 0102 hex.
    static const embed_u8 REQ_16[10] = {0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02};
    static const embed_u8 RSP_16[5] = {0x10, 0x00, 0x01, 0x00, 0x02};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_16), run_pdu(REQ_16, EMBED_SIZEOF(REQ_16), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_16, rsp, EMBED_SIZEOF(RSP_16));
    ModbusV.get_holding_reg_args.addr = 0x0001;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x000A, ModbusV.value);
    ModbusV.get_holding_reg_args.addr = 0x0002;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x0102, ModbusV.value);

    // Section 7, the exception example: a Read Coils of address 04A1h (1185), which does not exist in the server. The
    // server answers function code 81h with exception code 02 (ILLEGAL DATA ADDRESS).
    static const embed_u8 REQ_EX[5] = {0x01, 0x04, 0xA1, 0x00, 0x01};
    static const embed_u8 RSP_EX[2] = {0x81, 0x02};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_EX), run_pdu(REQ_EX, EMBED_SIZEOF(REQ_EX), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_EX, rsp, EMBED_SIZEOF(RSP_EX));
}

// Modbus Application Protocol V1.1b3 section 7: "the server sets the MSB of the function code to 1
// ... exactly 80 hexadecimal higher". An unsupported function draws exception 01.
void test_unsupported_function_returns_illegal_function(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    static const embed_u8 UNSUPPORTED[6] = {0x07, 0x08, 0x0B, 0x0C, 0x11, 0x14};
    for (embed_word i = 0; i < EMBED_SIZEOF(UNSUPPORTED); i++)
    {
        embed_u8 pdu[5] = {UNSUPPORTED[i], 0x00, 0x00, 0x00, 0x01};
        TEST_ASSERT_EQUAL_UINT(2u, run_pdu(pdu, EMBED_SIZEOF(pdu), &rsp));
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(UNSUPPORTED[i] + 0x80), rsp[0]);
        TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_FUNCTION, rsp[1]);
    }
}

// Modbus Application Protocol V1.1b3 figures 11-14: the quantity of coils/inputs must be 0001h to 07D0h. The quantity
// of registers must be 0001h to 007Dh. If not, the answer is exception 03 (ILLEGAL DATA VALUE).
void test_quantity_bounds(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    struct
    {
        embed_u8 fc;
        embed_u16 hi_ok;  // the largest quantity the spec allows
        embed_u16 hi_bad; // one past it
        embed_u16 limit;  // how many of that item this build's data model holds
    } static const CASES[] = {
        {MODBUS_FC_READ_COILS, 2000, 2001, PROTOCORE_MODBUS_COILS},
        {MODBUS_FC_READ_DISCRETE_INPUTS, 2000, 2001, PROTOCORE_MODBUS_DISCRETE_INPUTS},
        {MODBUS_FC_READ_HOLDING_REGS, 125, 126, PROTOCORE_MODBUS_HOLDING_REGS},
        {MODBUS_FC_READ_INPUT_REGS, 125, 126, PROTOCORE_MODBUS_INPUT_REGS},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 pdu[5] = {CASES[i].fc, 0x00, 0x00, 0x00, 0x00};
        embed_bool is_bit = (CASES[i].fc == MODBUS_FC_READ_COILS || CASES[i].fc == MODBUS_FC_READ_DISCRETE_INPUTS);

        pdu[3] = 0x00; // a quantity of zero is below the 0001h floor
        pdu[4] = 0x00;
        TEST_ASSERT_EQUAL_UINT(2u, run_pdu(pdu, EMBED_SIZEOF(pdu), &rsp));
        TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);

        pdu[3] = (embed_u8)(CASES[i].hi_bad >> 8);
        pdu[4] = (embed_u8)CASES[i].hi_bad;
        TEST_ASSERT_EQUAL_UINT(2u, run_pdu(pdu, EMBED_SIZEOF(pdu), &rsp));
        TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);

        // the top of the spec's range is never a data-value problem. It either reads, or it runs
        // off the end of this build's data model and is a data-address problem instead
        pdu[3] = (embed_u8)(CASES[i].hi_ok >> 8);
        pdu[4] = (embed_u8)CASES[i].hi_ok;
        embed_word n = run_pdu(pdu, EMBED_SIZEOF(pdu), &rsp);
        if (CASES[i].hi_ok > CASES[i].limit)
        {
            TEST_ASSERT_EQUAL_UINT(2u, n);
            TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);
        }
        else
        {
            embed_u8 bytes = is_bit ? (embed_u8)((CASES[i].hi_ok + 7) / 8) : (embed_u8)(CASES[i].hi_ok * 2);
            TEST_ASSERT_EQUAL_UINT((embed_word)2 + bytes, n);
            TEST_ASSERT_EQUAL_HEX8(CASES[i].fc, rsp[0]);
            TEST_ASSERT_EQUAL_HEX8(bytes, rsp[1]);
        }
    }
}

// Modbus Application Protocol V1.1b3 figures 11-14: `Starting Address + Quantity == OK` is one check. Thus the last
// in-range element passes, and one past it does not.
void test_address_plus_quantity_boundary(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    embed_u16 last = PROTOCORE_MODBUS_HOLDING_REGS - 1;

    embed_u8 ok[5] = {MODBUS_FC_READ_HOLDING_REGS, (embed_u8)(last >> 8), (embed_u8)last, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(4u, run_pdu(ok, EMBED_SIZEOF(ok), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_READ_HOLDING_REGS, rsp[0]);

    embed_u8 over[5] = {MODBUS_FC_READ_HOLDING_REGS, (embed_u8)(last >> 8), (embed_u8)last, 0x00, 0x02};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(over, EMBED_SIZEOF(over), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);
}

// Modbus Application Protocol V1.1b3 section 6.5: "A value of FF 00 hex requests the output to be
// ON. A value of 00 00 requests it to be OFF. All other values are illegal."
void test_write_single_coil_value_is_ff00_or_0000(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    ModbusV.set_coil_args.addr = 5;
    ModbusV.set_coil_args.on = EMBED_TRUE;
    Modbus.set_coil(protocore_modbus_span());

    static const embed_u8 OFF[5] = {0x05, 0x00, 0x05, 0x00, 0x00};
    TEST_ASSERT_EQUAL_UINT(5u, run_pdu(OFF, EMBED_SIZEOF(OFF), &rsp));
    ModbusV.get_coil_args.addr = 5;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok);

    static const embed_u8 ILLEGAL[5] = {0x05, 0x00, 0x05, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(ILLEGAL, EMBED_SIZEOF(ILLEGAL), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);
    ModbusV.get_coil_args.addr = 5;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok); // "will not affect the coil"
}

// Modbus Application Protocol V1.1b3 figures 21-22: the Byte Count must equal the quantity's own
// packing, N for coils and 2N for registers, else exception 03.
void test_write_multiple_byte_count_must_match_quantity(void)
{
    const embed_u8 *rsp = EMBED_NULL;

    static const embed_u8 COIL_BC_WRONG[8] = {0x0F, 0x00, 0x00, 0x00, 0x0A, 0x03, 0xCD, 0x01};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(COIL_BC_WRONG, EMBED_SIZEOF(COIL_BC_WRONG), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);

    static const embed_u8 REG_BC_WRONG[10] = {0x10, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x0A, 0x01, 0x02};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(REG_BC_WRONG, EMBED_SIZEOF(REG_BC_WRONG), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);

    // and the declared byte count must actually be present in the PDU
    static const embed_u8 REG_SHORT[8] = {0x10, 0x00, 0x00, 0x00, 0x02, 0x04, 0x00, 0x0A};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(REG_SHORT, EMBED_SIZEOF(REG_SHORT), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);
}

// Modbus Application Protocol V1.1b3 section 6.11 / 6.12: the quantity limits for the multiple
// writes are 07B0h coils (1968) and 007Bh registers (123).
void test_write_multiple_quantity_limits(void)
{
    const embed_u8 *rsp = EMBED_NULL;

    embed_u8 coils[6 + 247] = {0x0F, 0x00, 0x00, 0x07, 0xB1, 0xF7};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(coils, EMBED_SIZEOF(coils), &rsp)); // 1969 coils
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);

    embed_u8 regs[6 + 248] = {0x10, 0x00, 0x00, 0x00, 0x7C, 0xF8};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(regs, EMBED_SIZEOF(regs), &rsp)); // 124 registers
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);
}

// Modbus Application Protocol V1.1b3 section 6.16: Mask Write Register computes this:
//
// ```
//   Result = (Current AND And_Mask) OR (Or_Mask AND (NOT And_Mask))
// ```
//
// The spec's own worked line is Current 12h, And F2h, Or 25h, with the result 17h. The response
// echoes the request.
void test_mask_write_register(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    ModbusV.set_holding_reg_args.addr = 4;
    ModbusV.set_holding_reg_args.value = 0x0012;
    Modbus.set_holding_reg(protocore_modbus_span());
    static const embed_u8 REQ[7] = {0x16, 0x00, 0x04, 0x00, 0xF2, 0x00, 0x25};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(REQ), run_pdu(REQ, EMBED_SIZEOF(REQ), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ, rsp, EMBED_SIZEOF(REQ));
    ModbusV.get_holding_reg_args.addr = 4;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x0017, ModbusV.value);
}

// Modbus Application Protocol V1.1b3 section 6.17: the published example reads six registers from register 4 (address
// 0003h). It writes three from register 15 (address 000Eh). The spec also states that the write occurs before the read.
// Thus a second case reads back through the span that it just wrote.
void test_read_write_multiple_registers(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    static const embed_u16 READ_BACK[6] = {0x00FE, 0x0ACD, 0x0001, 0x0003, 0x000D, 0x00FF};
    for (embed_u16 i = 0; i < 6; i++)
    {
        ModbusV.set_holding_reg_args.addr = (embed_u16)(0x0003 + i);
        ModbusV.set_holding_reg_args.value = READ_BACK[i];
        Modbus.set_holding_reg(protocore_modbus_span());
    }
    static const embed_u8 REQ[16] = {0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00,
                                     0x03, 0x06, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF};
    static const embed_u8 RSP[14] = {0x17, 0x0C, 0x00, 0xFE, 0x0A, 0xCD, 0x00,
                                     0x01, 0x00, 0x03, 0x00, 0x0D, 0x00, 0xFF};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP), run_pdu(REQ, EMBED_SIZEOF(REQ), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP, rsp, EMBED_SIZEOF(RSP));
    for (embed_u16 i = 0; i < 3; i++)
    {
        ModbusV.get_holding_reg_args.addr = (embed_u16)(0x000E + i);
        Modbus.get_holding_reg(protocore_modbus_span());
        TEST_ASSERT_EQUAL_HEX16(0x00FF, ModbusV.value);
    }

    // a transaction with an overlap reads what the write in the same PDU just put there
    ModbusV.set_holding_reg_args.addr = 20;
    ModbusV.set_holding_reg_args.value = 0x1111;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 21;
    ModbusV.set_holding_reg_args.value = 0x2222;
    Modbus.set_holding_reg(protocore_modbus_span());
    static const embed_u8 OVERLAP[14] = {0x17, 0x00, 0x14, 0x00, 0x02, 0x00, 0x14,
                                         0x00, 0x02, 0x04, 0x00, 0xAA, 0x00, 0xBB};
    static const embed_u8 WANT[6] = {0x17, 0x04, 0x00, 0xAA, 0x00, 0xBB};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), run_pdu(OVERLAP, EMBED_SIZEOF(OVERLAP), &rsp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, rsp, EMBED_SIZEOF(WANT));
}

// Modbus Messaging on TCP/IP V1.0b section 3.1.3: the value 0 identifies the MODBUS protocol. The Length field is a
// byte count of the fields after it. A frame that breaks either is not a Modbus frame. Thus the server sends nothing.
void test_mbap_header_validation(void)
{
    // Read Holding Registers, address 0, one register: MBAP Length 0006h = unit id + a 5-octet PDU.
    embed_u8 adu[16] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01};
    embed_u8 out[MODBUS_ADU_MAX];
    ModbusV.process_adu_args.req = adu;
    ModbusV.process_adu_args.req_len = 12;
    ModbusV.process_adu_args.resp = out;
    ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(out);
    Modbus.process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(11u, ModbusV.n); // MBAP + 4

    embed_u8 bad[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (adu), .bytes = (EMBED_SIZEOF(adu)));
    bad[3] = 0x01; // Protocol Identifier is not 0
    ModbusV.process_adu_args.req = bad;
    ModbusV.process_adu_args.req_len = 12;
    ModbusV.process_adu_args.resp = out;
    ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(out);
    Modbus.process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (adu), .bytes = (EMBED_SIZEOF(adu)));
    bad[5] = 0x20; // Length claims more octets than the frame carries
    ModbusV.process_adu_args.req = bad;
    ModbusV.process_adu_args.req_len = 12;
    ModbusV.process_adu_args.resp = out;
    ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(out);
    Modbus.process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (adu), .bytes = (EMBED_SIZEOF(adu)));
    bad[5] = 0x01; // Length below the unit id + one function code octet
    ModbusV.process_adu_args.req = bad;
    ModbusV.process_adu_args.req_len = 12;
    ModbusV.process_adu_args.resp = out;
    ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(out);
    Modbus.process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    // a frame shorter than MBAP + a function code is not addressable at all
    for (embed_word n = 0; n < 8; n++)
    {
        ModbusV.process_adu_args.req = adu;
        ModbusV.process_adu_args.req_len = n;
        ModbusV.process_adu_args.resp = out;
        ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(out);
        Modbus.process_adu(protocore_modbus_span());
        TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);
    }
}

// The write callback reports the function code, the first address and the count written, for each
// of the four write function codes.
static embed_u8 g_cb_fc;
static embed_u16 g_cb_start;
static embed_u16 g_cb_count;
static int g_cb_hits;

static void write_cb(embed_u8 fc, embed_u16 start, embed_u16 count)
{
    g_cb_fc = fc;
    g_cb_start = start;
    g_cb_count = count;
    g_cb_hits++;
}

void test_write_callback_reports_each_write(void)
{
    ModbusV.on_write_args.cb = write_cb;
    Modbus.on_write(protocore_modbus_span());
    g_cb_hits = 0;

    static const embed_u8 COIL[5] = {0x05, 0x00, 0x09, 0xFF, 0x00};
    TEST_ASSERT_EQUAL_UINT(5u, run_pdu(COIL, EMBED_SIZEOF(COIL), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_WRITE_SINGLE_COIL, g_cb_fc);
    TEST_ASSERT_EQUAL_UINT16(9, g_cb_start);
    TEST_ASSERT_EQUAL_UINT16(1, g_cb_count);

    static const embed_u8 REGS[10] = {0x10, 0x00, 0x02, 0x00, 0x02, 0x04, 0x00, 0x01, 0x00, 0x02};
    TEST_ASSERT_EQUAL_UINT(5u, run_pdu(REGS, EMBED_SIZEOF(REGS), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_WRITE_MULTIPLE_REGS, g_cb_fc);
    TEST_ASSERT_EQUAL_UINT16(2, g_cb_start);
    TEST_ASSERT_EQUAL_UINT16(2, g_cb_count);
    TEST_ASSERT_EQUAL_INT(2, g_cb_hits);

    // a read fires nothing, and a rejected write fires nothing
    static const embed_u8 READ[5] = {0x03, 0x00, 0x00, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(4u, run_pdu(READ, EMBED_SIZEOF(READ), EMBED_NULL));
    static const embed_u8 REJECT[5] = {0x05, 0x00, 0x09, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(REJECT, EMBED_SIZEOF(REJECT), EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(2, g_cb_hits);

    ModbusV.on_write_args.cb = EMBED_NULL;
    Modbus.on_write(protocore_modbus_span());
}

// The data model refuses out-of-range addresses instead of writing past its tables, and
// protocore_modbus_server_init() zeroes every one of them.
void test_data_model_bounds_and_reset(void)
{
    ModbusV.set_coil_args.addr = PROTOCORE_MODBUS_COILS;
    ModbusV.set_coil_args.on = EMBED_TRUE;
    Modbus.set_coil(protocore_modbus_span());
    ModbusV.set_discrete_input_args.addr = PROTOCORE_MODBUS_DISCRETE_INPUTS;
    ModbusV.set_discrete_input_args.on = EMBED_TRUE;
    Modbus.set_discrete_input(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = PROTOCORE_MODBUS_HOLDING_REGS;
    ModbusV.set_holding_reg_args.value = 0xBEEF;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_input_reg_args.addr = PROTOCORE_MODBUS_INPUT_REGS;
    ModbusV.set_input_reg_args.value = 0xBEEF;
    Modbus.set_input_reg(protocore_modbus_span());
    ModbusV.get_coil_args.addr = PROTOCORE_MODBUS_COILS;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok);
    ModbusV.get_discrete_input_args.addr = PROTOCORE_MODBUS_DISCRETE_INPUTS;
    Modbus.get_discrete_input(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok);
    ModbusV.get_holding_reg_args.addr = PROTOCORE_MODBUS_HOLDING_REGS;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0, ModbusV.value);
    ModbusV.get_input_reg_args.addr = PROTOCORE_MODBUS_INPUT_REGS;
    Modbus.get_input_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0, ModbusV.value);

    ModbusV.set_coil_args.addr = 1;
    ModbusV.set_coil_args.on = EMBED_TRUE;
    Modbus.set_coil(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 1;
    ModbusV.set_holding_reg_args.value = 0x1234;
    Modbus.set_holding_reg(protocore_modbus_span());
    Modbus.server_init(protocore_modbus_span());
    ModbusV.get_coil_args.addr = 1;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok);
    ModbusV.get_holding_reg_args.addr = 1;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0, ModbusV.value);
}

// MODBUS over Serial Line V1.02 section 2.5.1: the RTU ADU is as follows:
//
// ```
//   [Address][PDU][CRC lo][CRC hi]
// ```
//
// The CRC-16 (init FFFFh, reflected polynomial A001h) covers the address and the PDU, low byte
// first. A frame that the server built itself must validate when it goes back in. An RS-485 peer
// sees the address round trip and the low-byte-first order.
#if PROTOCORE_ENABLE_MODBUS_RTU
static embed_u16 rtu_crc(const embed_u8 *p, embed_word n)
{
    embed_u16 crc = 0xFFFF;
    for (embed_word i = 0; i < n; i++)
    {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
        {
            crc = (crc & 1u) ? (embed_u16)((crc >> 1) ^ 0xA001u) : (embed_u16)(crc >> 1);
        }
    }
    return crc;
}

void test_rtu_frame_round_trip(void)
{
    ModbusV.set_holding_reg_args.addr = 0;
    ModbusV.set_holding_reg_args.value = 0x1234;
    Modbus.set_holding_reg(protocore_modbus_span());

    embed_u8 req[8] = {0x11, 0x03, 0x00, 0x00, 0x00, 0x01};
    embed_u16 crc = rtu_crc(req, 6);
    req[6] = (embed_u8)(crc & 0xFF);
    req[7] = (embed_u8)(crc >> 8);

    embed_u8 resp[MODBUS_ADU_MAX];
    ModbusV.rtu_process_adu_args.req = req;
    ModbusV.rtu_process_adu_args.req_len = EMBED_SIZEOF(req);
    ModbusV.rtu_process_adu_args.resp = resp;
    ModbusV.rtu_process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
    ModbusV.rtu_process_adu_args.my_addr = 0x11;
    Modbus.rtu_process_adu(protocore_modbus_span());
    embed_word n = ModbusV.n;
    TEST_ASSERT_EQUAL_UINT(7u, n); // addr + fc + byte count + 2 data + 2 CRC
    TEST_ASSERT_EQUAL_HEX8(0x11, resp[0]);
    TEST_ASSERT_EQUAL_HEX8(0x03, resp[1]);
    TEST_ASSERT_EQUAL_HEX8(0x02, resp[2]);
    TEST_ASSERT_EQUAL_HEX8(0x12, resp[3]);
    TEST_ASSERT_EQUAL_HEX8(0x34, resp[4]);
    embed_u16 rcrc = rtu_crc(resp, n - 2);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(rcrc & 0xFF), resp[n - 2]); // low byte first on the wire
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(rcrc >> 8), resp[n - 1]);
}

// MODBUS over Serial Line V1.02 section 2.4.1: the slave discards a frame that fails the CRC, with no reply. It ignores
// a frame for another slave. It executes a broadcast (address 0), but sends no response.
void test_rtu_crc_address_and_broadcast(void)
{
    embed_u8 resp[MODBUS_ADU_MAX];

    embed_u8 bad[8] = {0x11, 0x03, 0x00, 0x00, 0x00, 0x01};
    embed_u16 crc = rtu_crc(bad, 6);
    bad[6] = (embed_u8)((crc & 0xFF) ^ 0x01); // one bit wrong
    bad[7] = (embed_u8)(crc >> 8);
    ModbusV.rtu_process_adu_args.req = bad;
    ModbusV.rtu_process_adu_args.req_len = EMBED_SIZEOF(bad);
    ModbusV.rtu_process_adu_args.resp = resp;
    ModbusV.rtu_process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
    ModbusV.rtu_process_adu_args.my_addr = 0x11;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    embed_u8 other[8] = {0x12, 0x03, 0x00, 0x00, 0x00, 0x01};
    crc = rtu_crc(other, 6);
    other[6] = (embed_u8)(crc & 0xFF);
    other[7] = (embed_u8)(crc >> 8);
    ModbusV.rtu_process_adu_args.req = other;
    ModbusV.rtu_process_adu_args.req_len = EMBED_SIZEOF(other);
    ModbusV.rtu_process_adu_args.resp = resp;
    ModbusV.rtu_process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
    ModbusV.rtu_process_adu_args.my_addr = 0x11;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    embed_u8 bcast[8] = {0x00, 0x06, 0x00, 0x03, 0xAB, 0xCD};
    crc = rtu_crc(bcast, 6);
    bcast[6] = (embed_u8)(crc & 0xFF);
    bcast[7] = (embed_u8)(crc >> 8);
    ModbusV.rtu_process_adu_args.req = bcast;
    ModbusV.rtu_process_adu_args.req_len = EMBED_SIZEOF(bcast);
    ModbusV.rtu_process_adu_args.resp = resp;
    ModbusV.rtu_process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
    ModbusV.rtu_process_adu_args.my_addr = 0x11;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);
    ModbusV.get_holding_reg_args.addr = 3;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0xABCD, ModbusV.value); // executed all the same
}

// An RTU frame shorter than an address, a function code and a CRC gets no reply. A response buffer too small for the
// response gets none, and the request changes no state.
void test_rtu_refuses_a_short_frame_or_a_short_buffer(void)
{
    embed_u8 resp[MODBUS_ADU_MAX];
    embed_u8 req[8] = {0x11, 0x06, 0x00, 0x04, 0x56, 0x78};
    embed_u16 crc = rtu_crc(req, 6);
    req[6] = (embed_u8)(crc & 0xFF);
    req[7] = (embed_u8)(crc >> 8);

    ModbusV.rtu_process_adu_args.req = req;
    ModbusV.rtu_process_adu_args.req_len = 3u;
    ModbusV.rtu_process_adu_args.resp = resp;
    ModbusV.rtu_process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
    ModbusV.rtu_process_adu_args.my_addr = 0x11;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    ModbusV.rtu_process_adu_args.req_len = EMBED_SIZEOF(req);
    ModbusV.rtu_process_adu_args.protocore_resp_cap = 3u;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);

    // An echo of FC6 needs 5 bytes, and a buffer of 7 leaves 4 after the address and the CRC.
    ModbusV.rtu_process_adu_args.protocore_resp_cap = 7u;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(0u, ModbusV.n);
    ModbusV.get_holding_reg_args.addr = 4;
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x0000, ModbusV.value);

    ModbusV.rtu_process_adu_args.protocore_resp_cap = 8u;
    Modbus.rtu_process_adu(protocore_modbus_span());
    TEST_ASSERT_EQUAL_UINT(8u, ModbusV.n);
    Modbus.get_holding_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x5678, ModbusV.value);
}
#endif // PROTOCORE_ENABLE_MODBUS_RTU

// Modbus Application Protocol V1.1b3 sec 7: a request too short for its function code is an ILLEGAL DATA VALUE (03).
void test_a_short_pdu_is_an_illegal_data_value(void)
{
    static const struct
    {
        embed_u8 fc;
        embed_u8 min_len; // the function code and the fixed fields of the request
    } CASES[] = {
        {MODBUS_FC_READ_COILS, 5u},           {MODBUS_FC_READ_DISCRETE_INPUTS, 5u},
        {MODBUS_FC_READ_HOLDING_REGS, 5u},    {MODBUS_FC_READ_INPUT_REGS, 5u},
        {MODBUS_FC_WRITE_SINGLE_COIL, 5u},    {MODBUS_FC_WRITE_SINGLE_REG, 5u},
        {MODBUS_FC_WRITE_MULTIPLE_COILS, 6u}, {MODBUS_FC_WRITE_MULTIPLE_REGS, 6u},
        {MODBUS_FC_MASK_WRITE_REG, 7u},       {MODBUS_FC_READ_WRITE_MULTIPLE_REGS, 10u},
    };
    static embed_u8 pdu[16];
    const embed_u8 *rsp = EMBED_NULL;
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = pdu, .val = 0, .bytes = EMBED_SIZEOF(pdu));
        pdu[0] = CASES[i].fc;
        TEST_ASSERT_EQUAL_UINT(2u, run_pdu(pdu, (embed_word)CASES[i].min_len - 1u, &rsp));
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(CASES[i].fc | 0x80u), rsp[0]);
        TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);
    }
}

// A single write to an address past the table is an ILLEGAL DATA ADDRESS (02), and it changes nothing.
void test_a_single_write_past_the_table_is_an_illegal_address(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    const embed_u8 COIL[5] = {MODBUS_FC_WRITE_SINGLE_COIL, (embed_u8)(PROTOCORE_MODBUS_COILS >> 8),
                              (embed_u8)PROTOCORE_MODBUS_COILS, 0xFF, 0x00};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(COIL, EMBED_SIZEOF(COIL), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);

    const embed_u8 REG[5] = {MODBUS_FC_WRITE_SINGLE_REG, (embed_u8)(PROTOCORE_MODBUS_HOLDING_REGS >> 8),
                             (embed_u8)PROTOCORE_MODBUS_HOLDING_REGS, 0x12, 0x34};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(REG, EMBED_SIZEOF(REG), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);

    const embed_u8 MASK[7] = {MODBUS_FC_MASK_WRITE_REG,
                              (embed_u8)(PROTOCORE_MODBUS_HOLDING_REGS >> 8),
                              (embed_u8)PROTOCORE_MODBUS_HOLDING_REGS,
                              0x00,
                              0xF2,
                              0x00,
                              0x25};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(MASK, EMBED_SIZEOF(MASK), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);
}

// A multiple write that runs past the table is an ILLEGAL DATA ADDRESS (02). FC23 refuses a bad write count with 03,
// and a span past the table with 02.
void test_a_multiple_write_past_the_table_is_an_illegal_address(void)
{
    const embed_u8 *rsp = EMBED_NULL;
    const embed_u16 last_coil = (embed_u16)(PROTOCORE_MODBUS_COILS - 1u);
    const embed_u8 COILS[7] = {
        MODBUS_FC_WRITE_MULTIPLE_COILS, (embed_u8)(last_coil >> 8), (embed_u8)last_coil, 0x00, 0x02, 0x01, 0x03};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(COILS, EMBED_SIZEOF(COILS), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);

    const embed_u16 last_reg = (embed_u16)(PROTOCORE_MODBUS_HOLDING_REGS - 1u);
    const embed_u8 REGS[10] = {MODBUS_FC_WRITE_MULTIPLE_REGS,
                               (embed_u8)(last_reg >> 8),
                               (embed_u8)last_reg,
                               0x00,
                               0x02,
                               0x04,
                               0x00,
                               0x01,
                               0x00,
                               0x02};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(REGS, EMBED_SIZEOF(REGS), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);

    embed_u8 rw[12] = {
        MODBUS_FC_READ_WRITE_MULTIPLE_REGS, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(rw, EMBED_SIZEOF(rw), &rsp)); // a write count of 3 for one register
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_VALUE, rsp[1]);

    rw[9] = 0x02;
    rw[5] = (embed_u8)(PROTOCORE_MODBUS_HOLDING_REGS >> 8); // the write span starts past the table
    rw[6] = (embed_u8)PROTOCORE_MODBUS_HOLDING_REGS;
    TEST_ASSERT_EQUAL_UINT(2u, run_pdu(rw, EMBED_SIZEOF(rw), &rsp));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_EX_ILLEGAL_DATA_ADDRESS, rsp[1]);
}

// The getters of discrete inputs and input registers read what the setters wrote, inside the table.
void test_the_input_getters_read_the_table(void)
{
    ModbusV.set_discrete_input_args.addr = 9;
    ModbusV.set_discrete_input_args.on = EMBED_TRUE;
    Modbus.set_discrete_input(protocore_modbus_span());
    ModbusV.get_discrete_input_args.addr = 9;
    Modbus.get_discrete_input(protocore_modbus_span());
    TEST_ASSERT_TRUE(ModbusV.ok);

    ModbusV.set_input_reg_args.addr = 11;
    ModbusV.set_input_reg_args.value = 0x4321;
    Modbus.set_input_reg(protocore_modbus_span());
    ModbusV.get_input_reg_args.addr = 11;
    Modbus.get_input_reg(protocore_modbus_span());
    TEST_ASSERT_EQUAL_HEX16(0x4321, ModbusV.value);
}

// The write callback reports FC6, FC15, FC22 and FC23 with the function code, the first address and the count.
void test_write_callback_reports_the_other_writes(void)
{
    ModbusV.on_write_args.cb = write_cb;
    Modbus.on_write(protocore_modbus_span());
    g_cb_hits = 0;

    static const embed_u8 REG[5] = {0x06, 0x00, 0x07, 0x12, 0x34};
    TEST_ASSERT_EQUAL_UINT(5u, run_pdu(REG, EMBED_SIZEOF(REG), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_WRITE_SINGLE_REG, g_cb_fc);
    TEST_ASSERT_EQUAL_UINT16(7, g_cb_start);
    TEST_ASSERT_EQUAL_UINT16(1, g_cb_count);

    static const embed_u8 COILS[8] = {0x0F, 0x00, 0x10, 0x00, 0x0A, 0x02, 0xCD, 0x01};
    TEST_ASSERT_EQUAL_UINT(5u, run_pdu(COILS, EMBED_SIZEOF(COILS), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_WRITE_MULTIPLE_COILS, g_cb_fc);
    TEST_ASSERT_EQUAL_UINT16(16, g_cb_start);
    TEST_ASSERT_EQUAL_UINT16(10, g_cb_count);

    static const embed_u8 MASK[7] = {0x16, 0x00, 0x04, 0x00, 0xF2, 0x00, 0x25};
    TEST_ASSERT_EQUAL_UINT(7u, run_pdu(MASK, EMBED_SIZEOF(MASK), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_MASK_WRITE_REG, g_cb_fc);
    TEST_ASSERT_EQUAL_UINT16(4, g_cb_start);
    TEST_ASSERT_EQUAL_UINT16(1, g_cb_count);

    static const embed_u8 RW[13] = {0x17, 0x00, 0x03, 0x00, 0x01, 0x00, 0x0E, 0x00, 0x01, 0x02, 0x00, 0xFF};
    TEST_ASSERT_EQUAL_UINT(4u, run_pdu(RW, 12u, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(MODBUS_FC_READ_WRITE_MULTIPLE_REGS, g_cb_fc);
    TEST_ASSERT_EQUAL_UINT16(14, g_cb_start);
    TEST_ASSERT_EQUAL_UINT16(1, g_cb_count);
    TEST_ASSERT_EQUAL_INT(4, g_cb_hits);

    ModbusV.on_write_args.cb = EMBED_NULL;
    Modbus.on_write(protocore_modbus_span());
}

// One request through process_adu with a response buffer of @p cap bytes. Gives the length of the response.
static embed_word run_cap(const embed_u8 *pdu, embed_word pdu_len, embed_word cap)
{
    static embed_u8 adu[MODBUS_ADU_MAX];
    adu[0] = 0x00;
    adu[1] = 0x01;
    adu[2] = 0x00;
    adu[3] = 0x00;
    adu[4] = (embed_u8)((1 + pdu_len) >> 8);
    adu[5] = (embed_u8)((1 + pdu_len) & 0xFF);
    adu[6] = 0x01;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = adu + 7, .src = pdu, .bytes = pdu_len);
    ModbusV.process_adu_args.req = adu;
    ModbusV.process_adu_args.req_len = 7 + pdu_len;
    ModbusV.process_adu_args.resp = g_resp;
    ModbusV.process_adu_args.protocore_resp_cap = cap;
    Modbus.process_adu(protocore_modbus_span());
    return ModbusV.n;
}

static embed_u16 holding_at(embed_u16 addr)
{
    ModbusV.get_holding_reg_args.addr = addr;
    Modbus.get_holding_reg(protocore_modbus_span());
    return ModbusV.value;
}

// A response that does not fit the buffer of the caller goes out as nothing. The request changes no state, and the
// response does not run past the buffer. The MBAP header takes 7 bytes of each buffer.
void test_a_response_that_does_not_fit_changes_no_state(void)
{
    ModbusV.on_write_args.cb = write_cb;
    Modbus.on_write(protocore_modbus_span());
    g_cb_hits = 0;

    // 1 byte for the PDU holds not even an exception. The byte past the buffer stays as it was.
    static const embed_u8 BAD_FC[1] = {0x63};
    g_resp[8] = 0xA5;
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(BAD_FC, EMBED_SIZEOF(BAD_FC), 8u));
    TEST_ASSERT_EQUAL_HEX8(0xA5, g_resp[8]);
    TEST_ASSERT_EQUAL_UINT(9u, run_cap(BAD_FC, EMBED_SIZEOF(BAD_FC), 9u)); // 2 bytes hold the exception

    static const embed_u8 READ_COIL[5] = {0x01, 0x00, 0x00, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(READ_COIL, EMBED_SIZEOF(READ_COIL), 9u));
    static const embed_u8 READ_REG[5] = {0x03, 0x00, 0x00, 0x00, 0x01};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(READ_REG, EMBED_SIZEOF(READ_REG), 10u));

    static const embed_u8 COIL[5] = {0x05, 0x00, 0x03, 0xFF, 0x00};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(COIL, EMBED_SIZEOF(COIL), 11u));
    ModbusV.get_coil_args.addr = 3;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok);

    static const embed_u8 REG[5] = {0x06, 0x00, 0x05, 0x12, 0x34};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(REG, EMBED_SIZEOF(REG), 11u));
    TEST_ASSERT_EQUAL_HEX16(0x0000, holding_at(5));

    static const embed_u8 COILS[7] = {0x0F, 0x00, 0x00, 0x00, 0x08, 0x01, 0xFF};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(COILS, EMBED_SIZEOF(COILS), 11u));
    ModbusV.get_coil_args.addr = 0;
    Modbus.get_coil(protocore_modbus_span());
    TEST_ASSERT_FALSE(ModbusV.ok);

    static const embed_u8 REGS[8] = {0x10, 0x00, 0x06, 0x00, 0x01, 0x02, 0xBE, 0xEF};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(REGS, EMBED_SIZEOF(REGS), 11u));
    TEST_ASSERT_EQUAL_HEX16(0x0000, holding_at(6));

    static const embed_u8 MASK[7] = {0x16, 0x00, 0x08, 0x00, 0x00, 0xFF, 0xFF};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(MASK, EMBED_SIZEOF(MASK), 13u));
    TEST_ASSERT_EQUAL_HEX16(0x0000, holding_at(8));

    static const embed_u8 RW[12] = {0x17, 0x00, 0x00, 0x00, 0x02, 0x00, 0x09, 0x00, 0x01, 0x02, 0x55, 0xAA};
    TEST_ASSERT_EQUAL_UINT(0u, run_cap(RW, EMBED_SIZEOF(RW), 12u));
    TEST_ASSERT_EQUAL_HEX16(0x0000, holding_at(9));

    TEST_ASSERT_EQUAL_INT(0, g_cb_hits);
    ModbusV.on_write_args.cb = EMBED_NULL;
    Modbus.on_write(protocore_modbus_span());
}

// ---- Modbus TCP over a connection of the host peer ------------------------------------------------------------------
// The peer opens a connection to port 502 of the stack. The env builds no session layer. Thus a case gives the data
// event to the handler of Modbus.handler, as the session does.

#define MODBUS_TCP_PORT 502u
#define MODBUS_SLOT 0u // the accepted connection takes the lowest free entry of the pool

static embed_u8 g_wire[2u * MODBUS_ADU_MAX];

static int tcp_begin(void)
{
    set_millis(0);
    Clock.millis(Clock.internal);
    host_peer_begin();
    queue_stage_reset();
    ConnPoolV.life.conn_timeout_ms = 60000u;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = MODBUS_TCP_PORT;
    TcpListenerV.bind.proto = PROTO_MODBUS;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    const int conn = host_peer_connect(MODBUS_TCP_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    host_peer_pump();
    tcp_capture_reset();
    return conn;
}

static void tcp_end(void)
{
    TcpListenerV.idx = 0;
    TcpListener.stop(protocore_tcp_listener_span());
}

// Gives the data event of the connection to the handler of Modbus, and lets the response reach the peer.
static void tcp_data(void)
{
    host_peer_pump();
    Modbus.handler(protocore_modbus_span());
    TEST_ASSERT_NOT_NULL(ModbusV.ptr);
    TEST_ASSERT_NOT_NULL(ModbusV.ptr->on_data);
    ModbusV.ptr->on_data(MODBUS_SLOT);
    host_peer_pump();
}

// Puts a read of one holding register at @p addr, transaction @p tid, at @p at in g_wire. Gives the offset after it.
static embed_word wire_read_reg(embed_word at, embed_u16 tid, embed_u16 addr)
{
    const embed_u8 adu[12] = {(embed_u8)(tid >> 8),  (embed_u8)tid,  0x00, 0x00, 0x00, 0x06, 0x01, 0x03,
                              (embed_u8)(addr >> 8), (embed_u8)addr, 0x00, 0x01};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_wire[at], .src = adu, .bytes = EMBED_SIZEOF(adu));
    return at + EMBED_SIZEOF(adu);
}

// Two requests in one segment get two responses, in order, each with its transaction id.
void test_modbus_tcp_answers_each_request_of_a_segment(void)
{
    const int conn = tcp_begin();
    ModbusV.set_holding_reg_args.addr = 1;
    ModbusV.set_holding_reg_args.value = 0x1234;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 2;
    ModbusV.set_holding_reg_args.value = 0xABCD;
    Modbus.set_holding_reg(protocore_modbus_span());

    embed_word n = wire_read_reg(0u, 0x0101u, 1u);
    n = wire_read_reg(n, 0x0202u, 2u);
    TEST_ASSERT_EQUAL_size_t(n, host_peer_send(conn, g_wire, n));
    tcp_data();

    static const embed_u8 WANT[22] = {0x01, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x03, 0x02, 0x12, 0x34,
                                      0x02, 0x02, 0x00, 0x00, 0x00, 0x05, 0x01, 0x03, 0x02, 0xAB, 0xCD};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, protocore_net_host_tx, EMBED_SIZEOF(WANT));
    tcp_end();
}

// A request waits in the receive ring until each of its bytes is there. Then the handler answers it.
void test_modbus_tcp_waits_for_the_rest_of_a_request(void)
{
    const int conn = tcp_begin();
    const embed_word n = wire_read_reg(0u, 0x0303u, 0u);
    TEST_ASSERT_EQUAL_size_t(5u, host_peer_send(conn, g_wire, 5u)); // less than the MBAP header
    tcp_data();
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_EQUAL_size_t(4u, host_peer_send(conn, &g_wire[5], 4u)); // the header, but not the whole PDU
    tcp_data();
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_EQUAL_size_t(n - 9u, host_peer_send(conn, &g_wire[9], n - 9u));
    tcp_data();
    TEST_ASSERT_EQUAL_size_t(11u, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(0x03, protocore_net_host_tx[0]);
    TEST_ASSERT_EQUAL_HEX8(0x03, protocore_net_host_tx[1]);
    tcp_end();
}

// A request that gets no response, here an MBAP Length below a unit id and a function code, leaves the connection up.
// A header with a Protocol Identifier other than 0 is not Modbus TCP, and the handler closes the connection.
void test_modbus_tcp_closes_a_connection_that_is_not_modbus(void)
{
    const int conn = tcp_begin();
    static const embed_u8 NOT_MODBUS[8] = {0x00, 0x01, 0x00, 0x07, 0x00, 0x02, 0x01, 0x03};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NOT_MODBUS), host_peer_send(conn, NOT_MODBUS, EMBED_SIZEOF(NOT_MODBUS)));
    tcp_data();
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    TEST_ASSERT_TRUE(host_peer_fin_seen(conn));
    tcp_end();
}
