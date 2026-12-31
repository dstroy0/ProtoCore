// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the CANopen (CiA 301) message codec (services/fieldbus/canopen/canopen.h).
//
// The load-bearing case is test_expedited_sdo_upload_of_the_identity_vendor_id. CiA 301's
// pre-defined connection set fixes the COB-ID as function code plus node id, and section 7.2.4
// fixes the SDO command octet bit for bit: command specifier in bits 7..5, n (unused data octets)
// in bits 3..2, e (expedited) in bit 1, s (size indicated) in bit 0, with the object index
// little-endian in data[1..2] and the sub-index in data[3]. Reading object 0x1018 sub 1 - the
// Identity Object's Vendor-ID, an object every compliant node carries - exercises every one of
// those fields at once, and each expected octet below is assembled from the bit layout and not
// read out of the encoder.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/canopen/canopen.h"
#include "shared/can/can.h"

#include <unity.h>

static embed_u8 canopen_work[16]; // the borrow an entry takes; Canopen never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The pre-defined connection set: each function code is a fixed 4-bit value in the 11-bit id, and
// the low 7 bits are the node id.
void test_predefined_connection_set(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x000u, CANOPEN_COB_NMT);
    TEST_ASSERT_EQUAL_HEX32(0x080u, CANOPEN_COB_SYNC);
    TEST_ASSERT_EQUAL_HEX32(0x080u, CANOPEN_COB_EMCY);
    TEST_ASSERT_EQUAL_HEX32(0x100u, CANOPEN_COB_TIME);
    TEST_ASSERT_EQUAL_HEX32(0x180u, CANOPEN_COB_TPDO1);
    TEST_ASSERT_EQUAL_HEX32(0x200u, CANOPEN_COB_RPDO1);
    TEST_ASSERT_EQUAL_HEX32(0x280u, CANOPEN_COB_TPDO2);
    TEST_ASSERT_EQUAL_HEX32(0x300u, CANOPEN_COB_RPDO2);
    TEST_ASSERT_EQUAL_HEX32(0x380u, CANOPEN_COB_TPDO3);
    TEST_ASSERT_EQUAL_HEX32(0x400u, CANOPEN_COB_RPDO3);
    TEST_ASSERT_EQUAL_HEX32(0x480u, CANOPEN_COB_TPDO4);
    TEST_ASSERT_EQUAL_HEX32(0x500u, CANOPEN_COB_RPDO4);
    TEST_ASSERT_EQUAL_HEX32(0x580u, CANOPEN_COB_SDO_TX);
    TEST_ASSERT_EQUAL_HEX32(0x600u, CANOPEN_COB_SDO_RX);
    TEST_ASSERT_EQUAL_HEX32(0x700u, CANOPEN_COB_HEARTBEAT);
    // The two masks partition the 11-bit identifier with nothing left over.
    TEST_ASSERT_EQUAL_HEX32(0x7FFu, CANOPEN_FUNC_MASK | CANOPEN_NODE_MASK);
    TEST_ASSERT_EQUAL_HEX32(0u, CANOPEN_FUNC_MASK & CANOPEN_NODE_MASK);
    // The bases are spaced one function code apart: 0x080 per step.
    TEST_ASSERT_EQUAL_HEX32(0x080u, CANOPEN_COB_RPDO1 - CANOPEN_COB_TPDO1);
    TEST_ASSERT_EQUAL_HEX32(0x080u, CANOPEN_COB_SDO_RX - CANOPEN_COB_SDO_TX);
}

// The request is COB-ID 0x600 + node with command 0x40 (ccs 2 = initiate upload, n/e/s all zero on
// a request); the response is COB-ID 0x580 + node with command
//   (2 << 5) | (n << 2) | (e << 1) | s  with n = 4 - 4 = 0, e = 1, s = 1  =  0x43,
// carrying the four data octets little-endian.
void test_expedited_sdo_upload_of_the_identity_vendor_id(void)
{
    CanFrame req;
    CanopenV.build_sdo_read_args.out = &req;
    CanopenV.build_sdo_read_args.node_id = 5;
    CanopenV.build_sdo_read_args.index = 0x1018u;
    CanopenV.build_sdo_read_args.sub = 1;
    Canopen.build_sdo_read(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x605u, req.id);
    TEST_ASSERT_FALSE(req.extended);
    TEST_ASSERT_EQUAL_UINT8(8u, req.dlc);
    static const embed_u8 WANT[8] = {0x40, 0x18, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, req.data, 8);

    CanFrame resp;
    resp.id = CANOPEN_COB_SDO_TX + 5;
    resp.extended = EMBED_FALSE;
    resp.rtr = EMBED_FALSE;
    resp.dlc = 8;
    static const embed_u8 RESP[8] = {0x43, 0x18, 0x10, 0x01, 0x9A, 0x02, 0x00, 0x00}; // vendor id 0x0000029A
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp.data), .src = (RESP), .bytes = (8));

    CanopenSdoResponse out;
    CanopenV.parse_sdo_response_args.f = &resp;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x1018u, out.index);
    TEST_ASSERT_EQUAL_UINT8(1u, out.sub);
    TEST_ASSERT_FALSE(out.is_abort);
    TEST_ASSERT_TRUE(out.is_upload);
    TEST_ASSERT_TRUE(out.expedited);
    TEST_ASSERT_EQUAL_UINT8(4u, out.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RESP + 4, out.data, 4);
}

// The n field counts the UNUSED octets of data[4..7]. Thus a shorter payload raises n and the reader
// must subtract it from 4. Command = (1 << 5) | ((4 - len) << 2) | 0x03 on a download request.
void test_sdo_expedited_download_encodes_the_unused_octet_count(void)
{
    struct
    {
        embed_u8 len;
        embed_u8 cmd;
    } static const CASES[] = {
        {1, 0x2F}, // n = 3: 0x20 | (3 << 2) | 0x03
        {2, 0x2B}, // n = 2
        {3, 0x27}, // n = 1
        {4, 0x23}, // n = 0
    };
    static const embed_u8 DATA[4] = {0x11, 0x22, 0x33, 0x44};
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        CanFrame f;
        CanopenV.build_sdo_write_args.out = &f;
        CanopenV.build_sdo_write_args.node_id = 0x7F;
        CanopenV.build_sdo_write_args.index = 0x6040u;
        CanopenV.build_sdo_write_args.sub = 0;
        CanopenV.build_sdo_write_args.data = DATA;
        CanopenV.build_sdo_write_args.len = CASES[i].len;
        Canopen.build_sdo_write(canopen_work);
        TEST_ASSERT_TRUE(CanopenV.ok);
        TEST_ASSERT_EQUAL_HEX32(0x600u + 0x7Fu, f.id);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].cmd, f.data[0]);
        TEST_ASSERT_EQUAL_HEX8(0x40u, f.data[1]); // 0x6040 little-endian
        TEST_ASSERT_EQUAL_HEX8(0x60u, f.data[2]);
        TEST_ASSERT_EQUAL_UINT8(0u, f.data[3]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, f.data + 4, CASES[i].len);
    }

    // The upload response side reads the same n back out.
    for (embed_u8 len = 1; len <= 4; len++)
    {
        CanFrame f;
        f.id = CANOPEN_COB_SDO_TX + 1;
        f.extended = EMBED_FALSE;
        f.rtr = EMBED_FALSE;
        f.dlc = 8;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (f.data), .val = (embed_u8)(0), .bytes = (8));
        f.data[0] = (embed_u8)(0x40u | (((embed_u8)(4u - len)) << 2) | 0x03u);
        f.data[4] = 0xAA;
        CanopenSdoResponse out;
        CanopenV.parse_sdo_response_args.f = &f;
        CanopenV.parse_sdo_response_args.out = &out;
        Canopen.parse_sdo_response(canopen_work);
        TEST_ASSERT_TRUE(CanopenV.ok);
        TEST_ASSERT_TRUE(out.expedited);
        TEST_ASSERT_EQUAL_UINT8(len, out.len);
    }

    CanFrame f;
    CanopenV.build_sdo_write_args.out = &f;
    CanopenV.build_sdo_write_args.node_id = 1;
    CanopenV.build_sdo_write_args.index = 0x1000u;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = DATA;
    CanopenV.build_sdo_write_args.len = 0;
    Canopen.build_sdo_write(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok); // expedited carries 1..4
    CanopenV.build_sdo_write_args.out = &f;
    CanopenV.build_sdo_write_args.node_id = 1;
    CanopenV.build_sdo_write_args.index = 0x1000u;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = DATA;
    CanopenV.build_sdo_write_args.len = 5;
    Canopen.build_sdo_write(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_sdo_write_args.out = &f;
    CanopenV.build_sdo_write_args.node_id = 1;
    CanopenV.build_sdo_write_args.index = 0x1000u;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = EMBED_NULL;
    CanopenV.build_sdo_write_args.len = 2;
    Canopen.build_sdo_write(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_sdo_read_args.out = &f;
    CanopenV.build_sdo_read_args.node_id = 0;
    CanopenV.build_sdo_read_args.index = 0x1000u;
    CanopenV.build_sdo_read_args.sub = 0;
    Canopen.build_sdo_read(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok); // node 0 is not an SDO server
    CanopenV.build_sdo_read_args.out = &f;
    CanopenV.build_sdo_read_args.node_id = 128;
    CanopenV.build_sdo_read_args.index = 0x1000u;
    CanopenV.build_sdo_read_args.sub = 0;
    Canopen.build_sdo_read(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok); // node ids are 1..127
}

// An abort is command specifier 4 (0x80) with the 32-bit abort code little-endian in data[4..7].
void test_sdo_abort_carries_the_code_little_endian(void)
{
    CanFrame f;
    CanopenV.build_sdo_abort_args.out = &f;
    CanopenV.build_sdo_abort_args.node_id = 3;
    CanopenV.build_sdo_abort_args.index = 0x1018u;
    CanopenV.build_sdo_abort_args.sub = 9;
    CanopenV.build_sdo_abort_args.abort_code = CANOPEN_ABORT_NO_SUBINDEX;
    CanopenV.build_sdo_abort_args.to_server = EMBED_FALSE;
    Canopen.build_sdo_abort(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x583u, f.id);                                            // server -> client
    static const embed_u8 WANT[8] = {0x80, 0x18, 0x10, 0x09, 0x11, 0x00, 0x09, 0x06}; // 0x06090011
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, f.data, 8);

    CanopenSdoResponse out;
    CanopenV.parse_sdo_response_args.f = &f;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_TRUE(out.is_abort);
    TEST_ASSERT_EQUAL_HEX32(CANOPEN_ABORT_NO_SUBINDEX, out.abort_code);
    TEST_ASSERT_EQUAL_HEX16(0x1018u, out.index);
    TEST_ASSERT_EQUAL_UINT8(9u, out.sub);
    TEST_ASSERT_EQUAL_UINT8(0u, out.len);

    // to_server picks the client -> server COB-ID instead.
    CanopenV.build_sdo_abort_args.out = &f;
    CanopenV.build_sdo_abort_args.node_id = 3;
    CanopenV.build_sdo_abort_args.index = 0x1018u;
    CanopenV.build_sdo_abort_args.sub = 9;
    CanopenV.build_sdo_abort_args.abort_code = CANOPEN_ABORT_NO_OBJECT;
    CanopenV.build_sdo_abort_args.to_server = EMBED_TRUE;
    Canopen.build_sdo_abort(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x603u, f.id);
    TEST_ASSERT_EQUAL_HEX8(0x00u, f.data[4]); // 0x06020000
    TEST_ASSERT_EQUAL_HEX8(0x02u, f.data[6]);
    TEST_ASSERT_EQUAL_HEX8(0x06u, f.data[7]);
}

// The download-initiate acknowledgement is command specifier 3 (0x60) and carries no data.
void test_sdo_download_acknowledgement(void)
{
    CanFrame f;
    f.id = CANOPEN_COB_SDO_TX + 10;
    f.extended = EMBED_FALSE;
    f.rtr = EMBED_FALSE;
    f.dlc = 8;
    static const embed_u8 ACK[8] = {0x60, 0x40, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f.data), .src = (ACK), .bytes = (8));

    CanopenSdoResponse out;
    CanopenV.parse_sdo_response_args.f = &f;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_FALSE(out.is_abort);
    TEST_ASSERT_FALSE(out.is_upload);
    TEST_ASSERT_FALSE(out.expedited);
    TEST_ASSERT_EQUAL_HEX16(0x6040u, out.index);
    TEST_ASSERT_EQUAL_UINT8(0u, out.len);

    // A command specifier the server never sends (1 = client download) is refused.
    f.data[0] = 0x20;
    CanopenV.parse_sdo_response_args.f = &f;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);

    // An SDO response must arrive on 0x580 + node with a nonzero node.
    f.data[0] = 0x60;
    f.id = CANOPEN_COB_SDO_RX + 10;
    CanopenV.parse_sdo_response_args.f = &f;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    f.id = CANOPEN_COB_SDO_TX;
    CanopenV.parse_sdo_response_args.f = &f;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    f.id = CANOPEN_COB_SDO_TX + 10;
    f.dlc = 7;
    CanopenV.parse_sdo_response_args.f = &f;
    CanopenV.parse_sdo_response_args.out = &out;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// NMT node control is COB-ID 0 with two octets: the command, then the addressed node (0 = all).
void test_nmt_node_control(void)
{
    CanFrame f;
    CanopenV.build_nmt_args.out = &f;
    CanopenV.build_nmt_args.command = CANOPEN_NMT_START;
    CanopenV.build_nmt_args.node_id = 0;
    Canopen.build_nmt(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x000u, f.id);
    TEST_ASSERT_EQUAL_UINT8(2u, f.dlc);
    TEST_ASSERT_EQUAL_HEX8(0x01u, f.data[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, f.data[1]);

    CanopenV.build_nmt_args.out = &f;
    CanopenV.build_nmt_args.command = CANOPEN_NMT_RESET_COMM;
    CanopenV.build_nmt_args.node_id = 42;
    Canopen.build_nmt(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x82u, f.data[0]);
    TEST_ASSERT_EQUAL_UINT8(42u, f.data[1]);

    TEST_ASSERT_EQUAL_HEX8(0x01u, CANOPEN_NMT_START);
    TEST_ASSERT_EQUAL_HEX8(0x02u, CANOPEN_NMT_STOP);
    TEST_ASSERT_EQUAL_HEX8(0x80u, CANOPEN_NMT_PRE_OP);
    TEST_ASSERT_EQUAL_HEX8(0x81u, CANOPEN_NMT_RESET_NODE);
    TEST_ASSERT_EQUAL_HEX8(0x82u, CANOPEN_NMT_RESET_COMM);

    CanopenV.build_nmt_args.out = &f;
    CanopenV.build_nmt_args.command = CANOPEN_NMT_START;
    CanopenV.build_nmt_args.node_id = 128;
    Canopen.build_nmt(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_nmt_args.out = EMBED_NULL;
    CanopenV.build_nmt_args.command = CANOPEN_NMT_START;
    CanopenV.build_nmt_args.node_id = 1;
    Canopen.build_nmt(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);

    CanopenMsg m;
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_INT(CANOPEN_T_NMT, m.type);
    TEST_ASSERT_EQUAL_UINT8(0u, m.node_id);
}

// SYNC is the 0x080 function code with node 0 and no data; EMCY is the same function code with a
// nonzero node. Thus classification turns on the node bits alone.
void test_sync_and_emcy_share_a_function_code(void)
{
    CanFrame sync;
    CanopenV.build_sync_args.out = &sync;
    Canopen.build_sync(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x080u, sync.id);
    TEST_ASSERT_EQUAL_UINT8(0u, sync.dlc);

    CanopenMsg m;
    CanopenV.parse_args.f = &sync;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_INT(CANOPEN_T_SYNC, m.type);
    TEST_ASSERT_EQUAL_UINT8(0u, m.node_id);

    static const embed_u8 MSEF[5] = {0x01, 0x02, 0x03, 0x04, 0x05};
    CanFrame emcy;
    // 0x8130 = the "communication error / bus off" emergency error code
    CanopenV.build_emcy_args.out = &emcy;
    CanopenV.build_emcy_args.node_id = 4;
    CanopenV.build_emcy_args.error_code = 0x8130u;
    CanopenV.build_emcy_args.error_reg = 0x11;
    CanopenV.build_emcy_args.msef = MSEF;
    Canopen.build_emcy(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x084u, emcy.id);
    TEST_ASSERT_EQUAL_UINT8(8u, emcy.dlc);
    TEST_ASSERT_EQUAL_HEX8(0x30u, emcy.data[0]); // error code little-endian
    TEST_ASSERT_EQUAL_HEX8(0x81u, emcy.data[1]);
    TEST_ASSERT_EQUAL_HEX8(0x11u, emcy.data[2]); // object 0x1001 error register
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MSEF, emcy.data + 3, 5);

    CanopenV.parse_args.f = &emcy;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_INT(CANOPEN_T_EMCY, m.type);
    TEST_ASSERT_EQUAL_UINT8(4u, m.node_id);

    embed_u8 node = 0, reg = 0;
    embed_u16 code = 0;
    embed_u8 got[5];
    CanopenV.parse_emcy_args.f = &emcy;
    CanopenV.parse_emcy_args.node_id = &node;
    CanopenV.parse_emcy_args.error_code = &code;
    CanopenV.parse_emcy_args.error_reg = &reg;
    CanopenV.parse_emcy_args.msef = got;
    Canopen.parse_emcy(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT8(4u, node);
    TEST_ASSERT_EQUAL_HEX16(0x8130u, code);
    TEST_ASSERT_EQUAL_HEX8(0x11u, reg);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MSEF, got, 5);

    // A SYNC frame is never an EMCY, whatever its length.
    sync.dlc = 8;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (sync.data), .val = (embed_u8)(0), .bytes = (8));
    CanopenV.parse_emcy_args.f = &sync;
    CanopenV.parse_emcy_args.node_id = &node;
    CanopenV.parse_emcy_args.error_code = &code;
    CanopenV.parse_emcy_args.error_reg = &reg;
    CanopenV.parse_emcy_args.msef = got;
    Canopen.parse_emcy(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_emcy_args.out = &emcy;
    CanopenV.build_emcy_args.node_id = 0;
    CanopenV.build_emcy_args.error_code = 0;
    CanopenV.build_emcy_args.error_reg = 0;
    CanopenV.build_emcy_args.msef = MSEF;
    Canopen.build_emcy(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// The heartbeat is 0x700 + node with one octet of NMT state. Bit 7 is the boot toggle and is masked
// off. Thus a toggled Operational still reads as Operational.
void test_heartbeat_state_and_toggle_bit(void)
{
    CanFrame f;
    CanopenV.build_heartbeat_args.out = &f;
    CanopenV.build_heartbeat_args.node_id = 0x7F;
    CanopenV.build_heartbeat_args.state = CANOPEN_STATE_OPERATIONAL;
    Canopen.build_heartbeat(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x77Fu, f.id); // 0x700 + 127
    TEST_ASSERT_EQUAL_UINT8(1u, f.dlc);
    TEST_ASSERT_EQUAL_HEX8(0x05u, f.data[0]);

    embed_u8 node = 0, state = 0xFF;
    CanopenV.parse_heartbeat_args.f = &f;
    CanopenV.parse_heartbeat_args.node_id = &node;
    CanopenV.parse_heartbeat_args.state = &state;
    Canopen.parse_heartbeat(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT8(0x7Fu, node);
    TEST_ASSERT_EQUAL_HEX8(CANOPEN_STATE_OPERATIONAL, state);

    f.data[0] = (embed_u8)(0x80u | CANOPEN_STATE_OPERATIONAL);
    CanopenV.parse_heartbeat_args.f = &f;
    CanopenV.parse_heartbeat_args.node_id = &node;
    CanopenV.parse_heartbeat_args.state = &state;
    Canopen.parse_heartbeat(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(CANOPEN_STATE_OPERATIONAL, state);

    // Boot-up is the state-0 heartbeat a node emits on entering Pre-operational.
    CanopenV.build_heartbeat_args.out = &f;
    CanopenV.build_heartbeat_args.node_id = 1;
    CanopenV.build_heartbeat_args.state = CANOPEN_STATE_BOOTUP;
    Canopen.build_heartbeat(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    CanopenV.parse_heartbeat_args.f = &f;
    CanopenV.parse_heartbeat_args.node_id = &node;
    CanopenV.parse_heartbeat_args.state = &state;
    Canopen.parse_heartbeat(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00u, state);

    TEST_ASSERT_EQUAL_HEX8(0x00u, CANOPEN_STATE_BOOTUP);
    TEST_ASSERT_EQUAL_HEX8(0x04u, CANOPEN_STATE_STOPPED);
    TEST_ASSERT_EQUAL_HEX8(0x05u, CANOPEN_STATE_OPERATIONAL);
    TEST_ASSERT_EQUAL_HEX8(0x7Fu, CANOPEN_STATE_PRE_OP);

    CanopenV.build_heartbeat_args.out = &f;
    CanopenV.build_heartbeat_args.node_id = 0;
    CanopenV.build_heartbeat_args.state = CANOPEN_STATE_OPERATIONAL;
    Canopen.build_heartbeat(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_heartbeat_args.out = &f;
    CanopenV.build_heartbeat_args.node_id = 128;
    CanopenV.build_heartbeat_args.state = CANOPEN_STATE_OPERATIONAL;
    Canopen.build_heartbeat(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);

    CanFrame other = f;
    other.id = CANOPEN_COB_SDO_TX + 1;
    CanopenV.parse_heartbeat_args.f = &other;
    CanopenV.parse_heartbeat_args.node_id = &node;
    CanopenV.parse_heartbeat_args.state = &state;
    Canopen.parse_heartbeat(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    other.id = CANOPEN_COB_HEARTBEAT; // node 0 is not a heartbeat producer
    CanopenV.parse_heartbeat_args.f = &other;
    CanopenV.parse_heartbeat_args.node_id = &node;
    CanopenV.parse_heartbeat_args.state = &state;
    Canopen.parse_heartbeat(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// TIME_OF_DAY is a 28-bit millisecond-after-midnight field plus 16 bits of days since 1984-01-01,
// both little-endian. The reserved top 4 bits of the millisecond word are masked off on both sides.
//
// 2000-01-01 is 16 years after the CANopen epoch, of which 1984, 1988, 1992 and 1996 are leap:
//
// ```
//   16 * 365 + 4 = 5844 days.
// ```
//
// The largest legal instant is 86400000 - 1 = 86399999 ms = 0x05265BFF, which fits the 28 bits.
void test_time_of_day(void)
{
    CanFrame f;
    CanopenV.build_time_args.out = &f;
    CanopenV.build_time_args.ms_since_midnight = 86399999u;
    CanopenV.build_time_args.days_since_1984 = 5844u;
    Canopen.build_time(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x100u, f.id);
    TEST_ASSERT_EQUAL_UINT8(CANOPEN_TIME_LEN, f.dlc);
    static const embed_u8 WANT[6] = {0xFF, 0x5B, 0x26, 0x05, 0xD4, 0x16}; // 5844 = 0x16D4
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, f.data, 6);

    CanopenTime t;
    CanopenV.parse_time_args.f = &f;
    CanopenV.parse_time_args.out = &t;
    Canopen.parse_time(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT32(86399999u, t.ms_since_midnight);
    TEST_ASSERT_EQUAL_UINT16(5844u, t.days_since_1984);

    // The four reserved bits never reach the wire, and never come back off it.
    CanopenV.build_time_args.out = &f;
    CanopenV.build_time_args.ms_since_midnight = 0xF0000001u;
    CanopenV.build_time_args.days_since_1984 = 1;
    Canopen.build_time(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00u, f.data[3]);
    CanopenV.parse_time_args.f = &f;
    CanopenV.parse_time_args.out = &t;
    Canopen.parse_time(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT32(1u, t.ms_since_midnight);

    f.data[3] = 0xF0; // a peer that left them set
    CanopenV.parse_time_args.f = &f;
    CanopenV.parse_time_args.out = &t;
    Canopen.parse_time(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT32(1u, t.ms_since_midnight);

    CanopenMsg m;
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_INT(CANOPEN_T_TIME, m.type);

    f.dlc = 5; // shorter than the TIME_OF_DAY structure
    CanopenV.parse_time_args.f = &f;
    CanopenV.parse_time_args.out = &t;
    Canopen.parse_time(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    f.dlc = CANOPEN_TIME_LEN;
    f.id = CANOPEN_COB_SYNC;
    CanopenV.parse_time_args.f = &f;
    CanopenV.parse_time_args.out = &t;
    Canopen.parse_time(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// Each PDO number has its own base and the classifier reports which one a frame belongs to.
void test_pdo_bases_and_classification(void)
{
    static const embed_u32 TX[4] = {CANOPEN_COB_TPDO1, CANOPEN_COB_TPDO2, CANOPEN_COB_TPDO3, CANOPEN_COB_TPDO4};
    static const embed_u32 RX[4] = {CANOPEN_COB_RPDO1, CANOPEN_COB_RPDO2, CANOPEN_COB_RPDO3, CANOPEN_COB_RPDO4};
    static const embed_u8 DATA[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    for (embed_u8 n = 1; n <= 4; n++)
    {
        CanFrame f;
        CanopenMsg m;
        CanopenV.build_tpdo_args.out = &f;
        CanopenV.build_tpdo_args.pdo_num = n;
        CanopenV.build_tpdo_args.node_id = 9;
        CanopenV.build_tpdo_args.data = DATA;
        CanopenV.build_tpdo_args.len = 8;
        Canopen.build_tpdo(canopen_work);
        TEST_ASSERT_TRUE(CanopenV.ok);
        TEST_ASSERT_EQUAL_HEX32(TX[n - 1] + 9u, f.id);
        TEST_ASSERT_EQUAL_UINT8(8u, f.dlc);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, f.data, 8);
        CanopenV.parse_args.f = &f;
        CanopenV.parse_args.out = &m;
        Canopen.parse(canopen_work);
        TEST_ASSERT_TRUE(CanopenV.ok);
        TEST_ASSERT_EQUAL_INT(CANOPEN_T_TPDO, m.type);
        TEST_ASSERT_EQUAL_UINT8(n, m.pdo_num);
        TEST_ASSERT_EQUAL_UINT8(9u, m.node_id);

        CanopenV.build_rpdo_args.out = &f;
        CanopenV.build_rpdo_args.pdo_num = n;
        CanopenV.build_rpdo_args.node_id = 9;
        CanopenV.build_rpdo_args.data = DATA;
        CanopenV.build_rpdo_args.len = 2;
        Canopen.build_rpdo(canopen_work);
        TEST_ASSERT_TRUE(CanopenV.ok);
        TEST_ASSERT_EQUAL_HEX32(RX[n - 1] + 9u, f.id);
        TEST_ASSERT_EQUAL_UINT8(2u, f.dlc);
        CanopenV.parse_args.f = &f;
        CanopenV.parse_args.out = &m;
        Canopen.parse(canopen_work);
        TEST_ASSERT_TRUE(CanopenV.ok);
        TEST_ASSERT_EQUAL_INT(CANOPEN_T_RPDO, m.type);
        TEST_ASSERT_EQUAL_UINT8(n, m.pdo_num);
    }

    CanFrame f;
    CanopenV.build_tpdo_args.out = &f;
    CanopenV.build_tpdo_args.pdo_num = 0;
    CanopenV.build_tpdo_args.node_id = 9;
    CanopenV.build_tpdo_args.data = DATA;
    CanopenV.build_tpdo_args.len = 8;
    Canopen.build_tpdo(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok); // PDO numbers are 1..4
    CanopenV.build_tpdo_args.out = &f;
    CanopenV.build_tpdo_args.pdo_num = 5;
    CanopenV.build_tpdo_args.node_id = 9;
    CanopenV.build_tpdo_args.data = DATA;
    CanopenV.build_tpdo_args.len = 8;
    Canopen.build_tpdo(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_tpdo_args.out = &f;
    CanopenV.build_tpdo_args.pdo_num = 1;
    CanopenV.build_tpdo_args.node_id = 9;
    CanopenV.build_tpdo_args.data = DATA;
    CanopenV.build_tpdo_args.len = 9;
    Canopen.build_tpdo(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok); // classic CAN carries 8
    CanopenV.build_rpdo_args.out = &f;
    CanopenV.build_rpdo_args.pdo_num = 1;
    CanopenV.build_rpdo_args.node_id = 0;
    CanopenV.build_rpdo_args.data = DATA;
    CanopenV.build_rpdo_args.len = 8;
    Canopen.build_rpdo(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_rpdo_args.out = &f;
    CanopenV.build_rpdo_args.pdo_num = 1;
    CanopenV.build_rpdo_args.node_id = 9;
    CanopenV.build_rpdo_args.data = EMBED_NULL;
    CanopenV.build_rpdo_args.len = 4;
    Canopen.build_rpdo(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    // A zero-length PDO is legal.
    CanopenV.build_tpdo_args.out = &f;
    CanopenV.build_tpdo_args.pdo_num = 1;
    CanopenV.build_tpdo_args.node_id = 9;
    CanopenV.build_tpdo_args.data = EMBED_NULL;
    CanopenV.build_tpdo_args.len = 0;
    Canopen.build_tpdo(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, f.dlc);
}

// The default profile is 11-bit standard frames only, and an unassigned function code stays
// unclassified and not being forced into the nearest one.
void test_classifier_rejects_extended_and_unknown(void)
{
    CanFrame f;
    CanopenMsg m;
    CanopenV.build_heartbeat_args.out = &f;
    CanopenV.build_heartbeat_args.node_id = 1;
    CanopenV.build_heartbeat_args.state = CANOPEN_STATE_OPERATIONAL;
    Canopen.build_heartbeat(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    f.extended = EMBED_TRUE;
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    f.extended = EMBED_FALSE;
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);

    f.id = 0x781u; // function code 0x780 is not in the pre-defined connection set
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_INT(CANOPEN_T_UNKNOWN, m.type);

    f.id = 0x180u; // a PDO base with node 0 addresses nobody
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_INT(CANOPEN_T_UNKNOWN, m.type);

    CanopenV.parse_args.f = EMBED_NULL;
    CanopenV.parse_args.out = &m;
    Canopen.parse(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.parse_args.f = &f;
    CanopenV.parse_args.out = EMBED_NULL;
    Canopen.parse(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// A segmented transfer starts with an initiate naming the object and the total size (e = 0, s = 1,
// so the command is (1 << 5) | 1 = 0x21) and the size little-endian in data[4..7].
void test_segmented_download_initiate(void)
{
    CanFrame f;
    CanopenV.build_sdo_download_init_args.out = &f;
    CanopenV.build_sdo_download_init_args.node_id = 2;
    CanopenV.build_sdo_download_init_args.index = 0x1008u;
    CanopenV.build_sdo_download_init_args.sub = 0;
    CanopenV.build_sdo_download_init_args.total_size = 17;
    Canopen.build_sdo_download_init(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x602u, f.id);
    static const embed_u8 WANT[8] = {0x21, 0x08, 0x10, 0x00, 0x11, 0x00, 0x00, 0x00}; // 17 = 0x11
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, f.data, 8);
    CanopenV.build_sdo_download_init_args.out = &f;
    CanopenV.build_sdo_download_init_args.node_id = 0;
    CanopenV.build_sdo_download_init_args.index = 0x1008u;
    CanopenV.build_sdo_download_init_args.sub = 0;
    CanopenV.build_sdo_download_init_args.total_size = 17;
    Canopen.build_sdo_download_init(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// A segment octet is  t (bit 4) | n (bits 3..1) | c (bit 0), where n counts the UNUSED octets of
// data[1..7]. Thus a full 7-octet segment has n = 0 and a 3-octet final segment has n = 4:
//
// ```
//   (4 << 1) | 1 = 0x09.
// ```
void test_segment_command_octet_layout(void)
{
    static const embed_u8 SEVEN[7] = {1, 2, 3, 4, 5, 6, 7};
    CanFrame f;

    // A full segment with toggle 0 that is not the last
    CanopenV.build_sdo_download_segment_args.out = &f;
    CanopenV.build_sdo_download_segment_args.node_id = 2;
    CanopenV.build_sdo_download_segment_args.toggle = EMBED_FALSE;
    CanopenV.build_sdo_download_segment_args.data = SEVEN;
    CanopenV.build_sdo_download_segment_args.len = 7;
    CanopenV.build_sdo_download_segment_args.last = EMBED_FALSE;
    Canopen.build_sdo_download_segment(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00u, f.data[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SEVEN, f.data + 1, 7);

    // The next one has toggle 1
    CanopenV.build_sdo_download_segment_args.out = &f;
    CanopenV.build_sdo_download_segment_args.node_id = 2;
    CanopenV.build_sdo_download_segment_args.toggle = EMBED_TRUE;
    CanopenV.build_sdo_download_segment_args.data = SEVEN;
    CanopenV.build_sdo_download_segment_args.len = 7;
    CanopenV.build_sdo_download_segment_args.last = EMBED_FALSE;
    Canopen.build_sdo_download_segment(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x10u, f.data[0]);

    // The last one has 3 octets, and n gives the 4 that are empty
    CanopenV.build_sdo_download_segment_args.out = &f;
    CanopenV.build_sdo_download_segment_args.node_id = 2;
    CanopenV.build_sdo_download_segment_args.toggle = EMBED_FALSE;
    CanopenV.build_sdo_download_segment_args.data = SEVEN;
    CanopenV.build_sdo_download_segment_args.len = 3;
    CanopenV.build_sdo_download_segment_args.last = EMBED_TRUE;
    Canopen.build_sdo_download_segment(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x09u, f.data[0]);

    // The reader takes the same octet apart
    embed_bool toggle = EMBED_TRUE, last = EMBED_FALSE;
    embed_u8 data[7], len = 0;
    CanopenV.parse_sdo_segment_args.f = &f;
    CanopenV.parse_sdo_segment_args.toggle = &toggle;
    CanopenV.parse_sdo_segment_args.data = data;
    CanopenV.parse_sdo_segment_args.len = &len;
    CanopenV.parse_sdo_segment_args.last = &last;
    Canopen.parse_sdo_segment(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_FALSE(toggle);
    TEST_ASSERT_TRUE(last);
    TEST_ASSERT_EQUAL_UINT8(3u, len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SEVEN, data, 3);

    // An upload segment request is command specifier 3. Thus it is not a segment frame.
    CanopenV.build_sdo_upload_segment_req_args.out = &f;
    CanopenV.build_sdo_upload_segment_req_args.node_id = 2;
    CanopenV.build_sdo_upload_segment_req_args.toggle = EMBED_TRUE;
    Canopen.build_sdo_upload_segment_req(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x70u, f.data[0]); // (3 << 5) | 0x10
    CanopenV.parse_sdo_segment_args.f = &f;
    CanopenV.parse_sdo_segment_args.toggle = &toggle;
    CanopenV.parse_sdo_segment_args.data = data;
    CanopenV.parse_sdo_segment_args.len = &len;
    CanopenV.parse_sdo_segment_args.last = &last;
    Canopen.parse_sdo_segment(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_sdo_upload_segment_req_args.out = &f;
    CanopenV.build_sdo_upload_segment_req_args.node_id = 2;
    CanopenV.build_sdo_upload_segment_req_args.toggle = EMBED_FALSE;
    Canopen.build_sdo_upload_segment_req(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x60u, f.data[0]);

    // A segment with no data is not legal
    CanopenV.build_sdo_download_segment_args.out = &f;
    CanopenV.build_sdo_download_segment_args.node_id = 2;
    CanopenV.build_sdo_download_segment_args.toggle = EMBED_FALSE;
    CanopenV.build_sdo_download_segment_args.data = SEVEN;
    CanopenV.build_sdo_download_segment_args.len = 0;
    CanopenV.build_sdo_download_segment_args.last = EMBED_FALSE;
    Canopen.build_sdo_download_segment(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_sdo_download_segment_args.out = &f;
    CanopenV.build_sdo_download_segment_args.node_id = 2;
    CanopenV.build_sdo_download_segment_args.toggle = EMBED_FALSE;
    CanopenV.build_sdo_download_segment_args.data = SEVEN;
    CanopenV.build_sdo_download_segment_args.len = 8;
    CanopenV.build_sdo_download_segment_args.last = EMBED_FALSE;
    Canopen.build_sdo_download_segment(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_sdo_download_segment_args.out = &f;
    CanopenV.build_sdo_download_segment_args.node_id = 2;
    CanopenV.build_sdo_download_segment_args.toggle = EMBED_FALSE;
    CanopenV.build_sdo_download_segment_args.data = EMBED_NULL;
    CanopenV.build_sdo_download_segment_args.len = 4;
    CanopenV.build_sdo_download_segment_args.last = EMBED_FALSE;
    Canopen.build_sdo_download_segment(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_sdo_upload_segment_req_args.out = &f;
    CanopenV.build_sdo_upload_segment_req_args.node_id = 128;
    CanopenV.build_sdo_upload_segment_req_args.toggle = EMBED_FALSE;
    Canopen.build_sdo_upload_segment_req(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// Reassembly accepts segments only while the toggle alternates 0,1,0,1 and stops on the last one.
// 17 octets arrive as 7 + 7 + 3, matching the size the initiate declared.
void test_segmented_upload_reassembly(void)
{
    static const embed_u8 SRC[17] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                     0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    embed_u8 buf[32];
    CanopenSdoReasm r;
    CanopenV.sdo_reasm_init_args.r = &r;
    CanopenV.sdo_reasm_init_args.buf = buf;
    CanopenV.sdo_reasm_init_args.cap = EMBED_SIZEOF(buf);
    Canopen.sdo_reasm_init(canopen_work);
    TEST_ASSERT_FALSE(r.expect_toggle); // the first segment carries toggle 0
    TEST_ASSERT_FALSE(r.done);

    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC;
    CanopenV.sdo_reasm_feed_args.len = 7;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_FALSE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC + 7;
    CanopenV.sdo_reasm_feed_args.len = 7;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_TRUE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC + 14;
    CanopenV.sdo_reasm_feed_args.len = 3;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_FALSE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_TRUE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_TRUE(r.done);
    TEST_ASSERT_EQUAL_size_t(17u, r.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC, buf, 17);

    // The reassembly takes nothing after the last segment.
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC;
    CanopenV.sdo_reasm_feed_args.len = 1;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_TRUE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);

    // A repeated toggle is the CiA 301 "toggle bit not alternated" condition and is refused.
    CanopenV.sdo_reasm_init_args.r = &r;
    CanopenV.sdo_reasm_init_args.buf = buf;
    CanopenV.sdo_reasm_init_args.cap = EMBED_SIZEOF(buf);
    Canopen.sdo_reasm_init(canopen_work);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC;
    CanopenV.sdo_reasm_feed_args.len = 7;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_FALSE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC + 7;
    CanopenV.sdo_reasm_feed_args.len = 7;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_FALSE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    TEST_ASSERT_EQUAL_size_t(7u, r.len); // the refused segment did not land
    TEST_ASSERT_EQUAL_HEX32(0x05030000u, CANOPEN_ABORT_TOGGLE);

    // A segment that will not fit is refused and not truncated into the buffer.
    embed_u8 tiny[8];
    CanopenV.sdo_reasm_init_args.r = &r;
    CanopenV.sdo_reasm_init_args.buf = tiny;
    CanopenV.sdo_reasm_init_args.cap = EMBED_SIZEOF(tiny);
    Canopen.sdo_reasm_init(canopen_work);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC;
    CanopenV.sdo_reasm_feed_args.len = 7;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_FALSE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC + 7;
    CanopenV.sdo_reasm_feed_args.len = 7;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_TRUE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    TEST_ASSERT_EQUAL_size_t(7u, r.len);

    CanopenV.sdo_reasm_init_args.r = &r;
    CanopenV.sdo_reasm_init_args.buf = EMBED_NULL;
    CanopenV.sdo_reasm_init_args.cap = 0;
    Canopen.sdo_reasm_init(canopen_work);
    CanopenV.sdo_reasm_feed_args.r = &r;
    CanopenV.sdo_reasm_feed_args.data = SRC;
    CanopenV.sdo_reasm_feed_args.len = 1;
    CanopenV.sdo_reasm_feed_args.toggle = EMBED_FALSE;
    CanopenV.sdo_reasm_feed_args.last = EMBED_FALSE;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.sdo_reasm_init_args.r = EMBED_NULL;
    CanopenV.sdo_reasm_init_args.buf = buf;
    CanopenV.sdo_reasm_init_args.cap = EMBED_SIZEOF(buf);
    Canopen.sdo_reasm_init(canopen_work); // must not fault
}

// CiA 301: a node has a number from 1 to 127. Each builder refuses a call with no frame, and a node out of that range.
void test_each_builder_refuses_no_frame_and_a_bad_node(void)
{
    static const embed_u8 DATA[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    CanFrame frame;
    CanopenV.build_sync_args.out = EMBED_NULL;
    Canopen.build_sync(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.build_time_args = (CanopenBuildTimeArgs){.out = EMBED_NULL};
    Canopen.build_time(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);

    const struct
    {
        CanFrame *out;
        embed_u8 node;
        embed_bool ok;
    } calls[] = {{EMBED_NULL, 5u, EMBED_FALSE},
                 {&frame, 0u, EMBED_FALSE},
                 {&frame, 128u, EMBED_FALSE},
                 {&frame, 127u, EMBED_TRUE}};
    for (embed_word k = 0u; k < EMBED_SIZEOF(calls) / EMBED_SIZEOF(calls[0]); k++)
    {
        CanFrame *const out = calls[k].out;
        const embed_u8 node = calls[k].node;
        CanopenV.build_heartbeat_args = (CanopenBuildHeartbeatArgs){.out = out, .node_id = node};
        CanopenV.build_emcy_args = (CanopenBuildEmcyArgs){.out = out, .node_id = node, .msef = EMBED_NULL};
        CanopenV.build_tpdo_args =
            (CanopenBuildTpdoArgs){.out = out, .pdo_num = 1u, .node_id = node, .data = DATA, .len = 8u};
        CanopenV.build_rpdo_args = (CanopenBuildRpdoArgs){.out = out, .pdo_num = 1u, .node_id = node, .len = 0u};
        CanopenV.build_sdo_read_args = (CanopenBuildSdoReadArgs){.out = out, .node_id = node};
        CanopenV.build_sdo_write_args =
            (CanopenBuildSdoWriteArgs){.out = out, .node_id = node, .data = DATA, .len = 4u};
        CanopenV.build_sdo_abort_args = (CanopenBuildSdoAbortArgs){.out = out, .node_id = node};
        CanopenV.build_sdo_download_init_args = (CanopenBuildSdoDownloadInitArgs){.out = out, .node_id = node};
        CanopenV.build_sdo_download_segment_args =
            (CanopenBuildSdoDownloadSegmentArgs){.out = out, .node_id = node, .data = DATA, .len = 7u};
        CanopenV.build_sdo_upload_segment_req_args = (CanopenBuildSdoUploadSegmentReqArgs){.out = out, .node_id = node};
        void (*const builders[])(const embed_u8 *) = {
            Canopen.build_heartbeat,
            Canopen.build_emcy,
            Canopen.build_tpdo,
            Canopen.build_rpdo,
            Canopen.build_sdo_read,
            Canopen.build_sdo_write,
            Canopen.build_sdo_abort,
            Canopen.build_sdo_download_init,
            Canopen.build_sdo_download_segment,
            Canopen.build_sdo_upload_segment_req,
        };
        for (embed_word b = 0u; b < EMBED_SIZEOF(builders) / EMBED_SIZEOF(builders[0]); b++)
        {
            builders[b](canopen_work);
            TEST_ASSERT_EQUAL(calls[k].ok, CanopenV.ok);
        }
    }
}

// A payload has a bound for each frame. A builder refuses a length that has no octets with it.
void test_each_builder_refuses_a_bad_payload(void)
{
    static const embed_u8 DATA[16] = {0u};
    CanFrame frame;
    const CanopenBuildTpdoArgs pdos[] = {
        {.out = &frame, .pdo_num = 1u, .node_id = 1u, .data = DATA, .len = 9u},
        {.out = &frame, .pdo_num = 1u, .node_id = 1u, .data = EMBED_NULL, .len = 1u},
        {.out = &frame, .pdo_num = 0u, .node_id = 1u, .data = DATA, .len = 1u},
        {.out = &frame, .pdo_num = 5u, .node_id = 1u, .data = DATA, .len = 1u},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(pdos) / EMBED_SIZEOF(pdos[0]); k++)
    {
        CanopenV.build_tpdo_args = pdos[k];
        Canopen.build_tpdo(canopen_work);
        TEST_ASSERT_FALSE(CanopenV.ok);
    }
    const struct
    {
        const embed_u8 *data;
        embed_u8 len;
    } writes[] = {{EMBED_NULL, 4u}, {DATA, 0u}, {DATA, 8u}};
    for (embed_word k = 0u; k < EMBED_SIZEOF(writes) / EMBED_SIZEOF(writes[0]); k++)
    {
        CanopenV.build_sdo_write_args =
            (CanopenBuildSdoWriteArgs){.out = &frame, .node_id = 1u, .data = writes[k].data, .len = writes[k].len};
        Canopen.build_sdo_write(canopen_work);
        TEST_ASSERT_FALSE(CanopenV.ok);
        CanopenV.build_sdo_download_segment_args = (CanopenBuildSdoDownloadSegmentArgs){
            .out = &frame, .node_id = 1u, .data = writes[k].data, .len = writes[k].len};
        Canopen.build_sdo_download_segment(canopen_work);
        TEST_ASSERT_FALSE(CanopenV.ok);
    }
}

// CiA 301 predefined connection set: 0x580 is the answer of an SDO server, and 0x600 the request to it.
void test_the_classifier_tells_the_two_sdo_directions(void)
{
    CanopenMsg msg;
    CanFrame frame = {.id = 0x585u, .dlc = 8u};
    CanopenV.parse_args = (CanopenParseArgs){.f = &frame, .out = &msg};
    Canopen.parse(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL(CANOPEN_T_SDO_TX, msg.type);
    TEST_ASSERT_EQUAL_UINT8(5u, msg.node_id);
    frame.id = 0x605u;
    Canopen.parse(canopen_work);
    TEST_ASSERT_EQUAL(CANOPEN_T_SDO_RX, msg.type);
    CanopenV.parse_args.out = EMBED_NULL;
    Canopen.parse(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
}

// Give @p frame to each decoder that takes one kind of frame, and hold each result against @p want.
static void decoders_say(const CanFrame *frame, const embed_bool want[5])
{
    static CanopenTime time;
    static CanopenSdoResponse response;
    CanopenV.parse_emcy_args = (CanopenParseEmcyArgs){.f = frame};
    CanopenV.parse_heartbeat_args = (CanopenParseHeartbeatArgs){.f = frame};
    CanopenV.parse_time_args = (CanopenParseTimeArgs){.f = frame, .out = &time};
    CanopenV.parse_sdo_response_args = (CanopenParseSdoResponseArgs){.f = frame, .out = &response};
    CanopenV.parse_sdo_segment_args = (CanopenParseSdoSegmentArgs){.f = frame};
    void (*const decoders[])(const embed_u8 *) = {Canopen.parse_emcy, Canopen.parse_heartbeat, Canopen.parse_time,
                                                  Canopen.parse_sdo_response, Canopen.parse_sdo_segment};
    for (embed_word k = 0u; k < EMBED_SIZEOF(decoders) / EMBED_SIZEOF(decoders[0]); k++)
    {
        decoders[k](canopen_work);
        TEST_ASSERT_EQUAL(want[k], CanopenV.ok);
    }
}

// Each decoder takes its own frame only: 11-bit, whole, and with its function code. Each result is optional.
void test_each_decoder_takes_only_its_own_frame(void)
{
    static const embed_bool NONE[5] = {EMBED_FALSE};
    static const struct
    {
        CanFrame frame;
        embed_bool want[5];
    } OWN[] = {
        {{.id = 0x085u, .dlc = 8u}, {EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE}},
        {{.id = 0x705u, .dlc = 1u}, {EMBED_FALSE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}},
        {{.id = 0x100u, .dlc = 6u}, {EMBED_FALSE, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE}},
        // An upload answer with no size: each of the four octets counts
        {{.id = 0x585u, .dlc = 8u, .data = {0x42u}}, {EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE}},
        // A server node of 0, and a command that no server sends
        {{.id = 0x580u, .dlc = 8u, .data = {0x42u}}, {EMBED_FALSE}},
        {{.id = 0x585u, .dlc = 8u, .data = {0xE0u}}, {EMBED_FALSE}},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(OWN) / EMBED_SIZEOF(OWN[0]); k++)
    {
        decoders_say(&OWN[k].frame, OWN[k].want);
        CanFrame other = OWN[k].frame;
        other.dlc = 0u;
        decoders_say(&other, NONE);
        other = OWN[k].frame;
        other.extended = EMBED_TRUE;
        other.data[0] = 0xE0u; // not a segment
        decoders_say(&other, NONE);
    }
    decoders_say(EMBED_NULL, NONE);
    CanopenV.parse_time_args = (CanopenParseTimeArgs){.f = &OWN[2].frame, .out = EMBED_NULL};
    Canopen.parse_time(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.parse_sdo_response_args = (CanopenParseSdoResponseArgs){.f = &OWN[3].frame, .out = EMBED_NULL};
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenSdoResponse response;
    CanopenV.parse_sdo_response_args.out = &response;
    Canopen.parse_sdo_response(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_EQUAL_UINT8(4u, response.len);
}

void test_the_reassembly_refuses_a_missing_operand(void)
{
    static const embed_u8 DATA[1] = {9u};
    embed_u8 buf[4];
    CanopenSdoReasm r;
    CanopenV.sdo_reasm_init_args = (CanopenSdoReasmInitArgs){.r = EMBED_NULL};
    Canopen.sdo_reasm_init(canopen_work); // no state to set
    CanopenV.sdo_reasm_init_args = (CanopenSdoReasmInitArgs){.r = &r, .buf = EMBED_NULL, .cap = 0u};
    Canopen.sdo_reasm_init(canopen_work);
    CanopenV.sdo_reasm_feed_args = (CanopenSdoReasmFeedArgs){.r = &r, .data = DATA, .len = 1u};
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    CanopenV.sdo_reasm_feed_args.r = EMBED_NULL;
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);

    CanopenV.sdo_reasm_init_args = (CanopenSdoReasmInitArgs){.r = &r, .buf = buf, .cap = EMBED_SIZEOF(buf)};
    Canopen.sdo_reasm_init(canopen_work);
    CanopenV.sdo_reasm_feed_args = (CanopenSdoReasmFeedArgs){.r = &r, .data = EMBED_NULL, .len = 1u};
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_FALSE(CanopenV.ok);
    // A last segment with no octets ends the transfer
    CanopenV.sdo_reasm_feed_args =
        (CanopenSdoReasmFeedArgs){.r = &r, .data = EMBED_NULL, .len = 0u, .last = EMBED_TRUE};
    Canopen.sdo_reasm_feed(canopen_work);
    TEST_ASSERT_TRUE(CanopenV.ok);
    TEST_ASSERT_TRUE(r.done);
    TEST_ASSERT_EQUAL_size_t(0u, r.len);
}
