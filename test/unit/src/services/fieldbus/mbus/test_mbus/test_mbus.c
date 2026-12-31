// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the wired M-Bus frame + record codec (services/fieldbus/mbus/mbus.h).
//
// The load-bearing case is test_mbdoc_rsp_ud_example: the M-Bus Usergroup documentation rev 4.8
// (the published text of EN 13757-2/-3) prints one complete RSP_UD telegram with its variable data
// structure decoded field by field in chapter 6.3.3. Every octet of that telegram is fed in here
// and every published reading - id 12345678, manufacturer PAD, medium water, 12565 l, 113 l/h,
// 218.37 kWh - is asserted back out. A frame walker, a BCD decoder, a DIFE/VIFE skip and the VIF
// unit table all have to be right simultaneously for it to pass.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/mbus/mbus.h"

#include <unity.h>

static embed_u8 mbus_work[16]; // the borrow an entry takes; Mbus never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// MBDOC48 chapter 6.3.3, "Example for a RSP_UD with variable data structure answer (mode 1)".
static const embed_u8 RSP_UD[] = {
    0x68, 0x1F, 0x1F, 0x68,             // start, L, L, start
    0x08, 0x02, 0x72,                   // C = RSP_UD, address 2, CI = 72h (variable data)
    0x78, 0x56, 0x34, 0x12,             // identification number 12345678
    0x24, 0x40, 0x01, 0x07,             // manufacturer 4024h (PAD), generation 1, water
    0x55, 0x00, 0x00, 0x00,             // access no 55h, status 00h, signature 0000h
    0x03, 0x13, 0x15, 0x31, 0x00,       // record 1: volume, 12565 l (24-bit integer)
    0xDA, 0x02, 0x3B, 0x13, 0x01,       // record 2: max volume flow, 113 l/h (4-digit BCD)
    0x8B, 0x60, 0x04, 0x37, 0x18, 0x02, // record 3: energy, 218.37 kWh (6-digit BCD)
    0x18, 0x16,                         // checksum, stop
};

// The whole published telegram: framing, fixed header, and all three records.
void test_mbdoc_rsp_ud_example(void)
{
    MbusFrame f;
    embed_word used = 0;
    MbusV.parse_args.buf = RSP_UD;
    MbusV.parse_args.len = EMBED_SIZEOF(RSP_UD);
    MbusV.parse_args.out = &f;
    MbusV.parse_args.consumed = &used;
    Mbus.parse(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_UD), used);
    TEST_ASSERT_EQUAL_INT(MBUS_FRAME_LONG, f.type);
    TEST_ASSERT_EQUAL_HEX8(0x08, f.c);
    TEST_ASSERT_EQUAL_HEX8(0x02, f.a);
    TEST_ASSERT_EQUAL_HEX8(MBUS_CI_RSP_VARIABLE, f.ci);
    TEST_ASSERT_EQUAL_UINT(0x1F - 3, f.data_len); // L counts C + A + CI + user data

    MbusVarHeader h;
    MbusV.parse_var_header_args.body = f.data;
    MbusV.parse_var_header_args.len = f.data_len;
    MbusV.parse_var_header_args.out = &h;
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_UINT32(12345678u, h.id);
    TEST_ASSERT_EQUAL_HEX16(0x4024, h.manufacturer_raw);
    TEST_ASSERT_EQUAL_STRING("PAD", h.manufacturer);
    TEST_ASSERT_EQUAL_UINT8(1, h.version);
    TEST_ASSERT_EQUAL_UINT8(MBUS_MEDIUM_WATER, h.medium);
    TEST_ASSERT_EQUAL_UINT8(0x55, h.access_no);
    TEST_ASSERT_EQUAL_UINT8(0x00, h.status);
    TEST_ASSERT_EQUAL_UINT16(0x0000, h.signature);

    const embed_u8 *body = f.data + MBUS_VAR_HEADER_LEN;
    embed_word body_len = (embed_word)f.data_len - MBUS_VAR_HEADER_LEN;
    embed_word pos = 0;
    MbusRecord r;
    embed_i64 v = 0;
    MbusUnit unit = MBUS_UNIT_UNKNOWN;
    embed_i8 exp10 = 0;

    // Record 1: DIF 03 = 24-bit integer, VIF 13 = volume 10^(3-6) m3, i.e. litres.
    MbusV.record_next_args.body = body;
    MbusV.record_next_args.len = body_len;
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x03, r.dif);
    TEST_ASSERT_EQUAL_HEX8(MBUS_DIF_INT24, r.coding);
    TEST_ASSERT_EQUAL_HEX8(0x13, r.vif);
    TEST_ASSERT_EQUAL_UINT8(3, r.data_len);
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(12565, v);
    MbusV.vif_decode_args.vif = r.vif;
    MbusV.vif_decode_args.unit = &unit;
    MbusV.vif_decode_args.exp10 = &exp10;
    Mbus.vif_decode(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_UNIT_M3, unit);
    TEST_ASSERT_EQUAL_INT8(-3, exp10);

    // Record 2: DIF DA carries a DIFE (02); coding A = 4-digit BCD. VIF 3B = volume flow 10^-3 m3/h.
    MbusV.record_next_args.body = body;
    MbusV.record_next_args.len = body_len;
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX8(0xDA, r.dif);
    TEST_ASSERT_EQUAL_HEX8(MBUS_DIF_BCD4, r.coding);
    TEST_ASSERT_EQUAL_HEX8(0x3B, r.vif);
    TEST_ASSERT_EQUAL_UINT8(2, r.data_len);
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(113, v);
    MbusV.vif_decode_args.vif = r.vif;
    MbusV.vif_decode_args.unit = &unit;
    MbusV.vif_decode_args.exp10 = &exp10;
    Mbus.vif_decode(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_UNIT_M3_PER_H, unit);
    TEST_ASSERT_EQUAL_INT8(-3, exp10);

    // Record 3: DIF 8B carries a DIFE (60); coding B = 6-digit BCD. VIF 04 = energy 10^(4-3) Wh,
    // so the published 218.37 kWh is the raw 21837 scaled by 10^1 = 218370 Wh.
    MbusV.record_next_args.body = body;
    MbusV.record_next_args.len = body_len;
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x8B, r.dif);
    TEST_ASSERT_EQUAL_HEX8(MBUS_DIF_BCD6, r.coding);
    TEST_ASSERT_EQUAL_HEX8(0x04, r.vif);
    TEST_ASSERT_EQUAL_UINT8(3, r.data_len);
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(21837, v);
    MbusV.vif_decode_args.vif = r.vif;
    MbusV.vif_decode_args.unit = &unit;
    MbusV.vif_decode_args.exp10 = &exp10;
    Mbus.vif_decode(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_UNIT_WH, unit);
    TEST_ASSERT_EQUAL_INT8(1, exp10);

    TEST_ASSERT_EQUAL_UINT(body_len, pos); // three records exactly fill the body
    MbusV.record_next_args.body = body;
    MbusV.record_next_args.len = body_len;
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}

// MBDOC48 fig. 13: the single character format is one octet, E5h (decimal 229).
void test_single_character_ack(void)
{
    embed_u8 buf[4];
    MbusV.build_ack_args.buf = buf;
    MbusV.build_ack_args.cap = EMBED_SIZEOF(buf);
    Mbus.build_ack(mbus_work);
    TEST_ASSERT_EQUAL_UINT(1u, MbusV.n);
    TEST_ASSERT_EQUAL_HEX8(0xE5, buf[0]);

    MbusFrame f;
    embed_word used = 0;
    MbusV.parse_args.buf = buf;
    MbusV.parse_args.len = 1;
    MbusV.parse_args.out = &f;
    MbusV.parse_args.consumed = &used;
    Mbus.parse(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_FRAME_ACK, f.type);
    TEST_ASSERT_EQUAL_UINT(1u, used);
}

// MBDOC48 fig. 13 + table 1: SND_NKE is a short frame 10 C A CS 16 with C = 40h; the check sum is
// the arithmetic sum of C and A without carry. Thus 40h + 05h = 45h.
void test_snd_nke_short_frame(void)
{
    embed_u8 buf[8];
    MbusV.build_snd_nke_args.buf = buf;
    MbusV.build_snd_nke_args.cap = EMBED_SIZEOF(buf);
    MbusV.build_snd_nke_args.a = 0x05;
    Mbus.build_snd_nke(mbus_work);
    TEST_ASSERT_EQUAL_UINT(5u, MbusV.n);
    static const embed_u8 WANT[5] = {0x10, 0x40, 0x05, 0x45, 0x16};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 5);

    MbusFrame f;
    MbusV.parse_args.buf = buf;
    MbusV.parse_args.len = 5;
    MbusV.parse_args.out = &f;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_FRAME_SHORT, f.type);
    TEST_ASSERT_EQUAL_HEX8(MBUS_C_SND_NKE, f.c);
    TEST_ASSERT_EQUAL_HEX8(0x05, f.a);
}

// MBDOC48 table 1: REQ_UD2 is 5Bh with FCB = 0 and 7Bh with FCB = 1; REQ_UD1 is 5Ah / 7Ah. The FCB
// is bit 5 of the C field. Thus the two spellings differ by exactly 20h.
void test_req_ud_fcb_toggles_bit5(void)
{
    embed_u8 a[8], b[8];
    MbusV.build_req_ud2_args.buf = a;
    MbusV.build_req_ud2_args.cap = EMBED_SIZEOF(a);
    MbusV.build_req_ud2_args.a = 0x01;
    MbusV.build_req_ud2_args.fcb = EMBED_FALSE;
    Mbus.build_req_ud2(mbus_work);
    TEST_ASSERT_EQUAL_UINT(5u, MbusV.n);
    MbusV.build_req_ud2_args.buf = b;
    MbusV.build_req_ud2_args.cap = EMBED_SIZEOF(b);
    MbusV.build_req_ud2_args.a = 0x01;
    MbusV.build_req_ud2_args.fcb = EMBED_TRUE;
    Mbus.build_req_ud2(mbus_work);
    TEST_ASSERT_EQUAL_UINT(5u, MbusV.n);
    TEST_ASSERT_EQUAL_HEX8(0x5B, a[1]);
    TEST_ASSERT_EQUAL_HEX8(0x7B, b[1]);
    TEST_ASSERT_EQUAL_HEX8(0x20, (embed_u8)(a[1] ^ b[1]));

    MbusV.build_req_ud1_args.buf = a;
    MbusV.build_req_ud1_args.cap = EMBED_SIZEOF(a);
    MbusV.build_req_ud1_args.a = 0x01;
    MbusV.build_req_ud1_args.fcb = EMBED_FALSE;
    Mbus.build_req_ud1(mbus_work);
    TEST_ASSERT_EQUAL_UINT(5u, MbusV.n);
    MbusV.build_req_ud1_args.buf = b;
    MbusV.build_req_ud1_args.cap = EMBED_SIZEOF(b);
    MbusV.build_req_ud1_args.a = 0x01;
    MbusV.build_req_ud1_args.fcb = EMBED_TRUE;
    Mbus.build_req_ud1(mbus_work);
    TEST_ASSERT_EQUAL_UINT(5u, MbusV.n);
    TEST_ASSERT_EQUAL_HEX8(0x5A, a[1]);
    TEST_ASSERT_EQUAL_HEX8(0x7A, b[1]);
}

// MBDOC48 5.2: the control frame is a long frame with no user data and an L field of 3, and its
// check sum covers C, A and CI. 53h + FDh + 52h = 1A2h. Thus the low octet is A2h.
void test_control_frame_is_a_long_frame_with_l_three(void)
{
    embed_u8 buf[16];
    MbusV.build_long_args.buf = buf;
    MbusV.build_long_args.cap = EMBED_SIZEOF(buf);
    MbusV.build_long_args.c = MBUS_C_SND_UD;
    MbusV.build_long_args.a = 0xFD;
    MbusV.build_long_args.ci = MBUS_CI_SELECT;
    MbusV.build_long_args.data = EMBED_NULL;
    MbusV.build_long_args.data_len = 0;
    Mbus.build_long(mbus_work);
    embed_word n = MbusV.n;
    TEST_ASSERT_EQUAL_UINT(9u, n); // 68 L L 68 C A CI CS 16
    static const embed_u8 WANT[9] = {0x68, 0x03, 0x03, 0x68, 0x53, 0xFD, 0x52, 0xA2, 0x16};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 9);

    MbusFrame f;
    MbusV.parse_args.buf = buf;
    MbusV.parse_args.len = n;
    MbusV.parse_args.out = &f;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_FRAME_LONG, f.type);
    TEST_ASSERT_EQUAL_UINT8(0, f.data_len);
    TEST_ASSERT_NULL(f.data);
}

// MBDOC48 5.2: the L field gives the user data count plus 3, and the built frame is 6 + L octets.
// Rebuilding the published telegram's own header from its own fields must reproduce it octet for
// octet, checksum included.
void test_build_long_reproduces_the_published_telegram(void)
{
    embed_u8 buf[64];
    const embed_u8 *user = RSP_UD + 7;
    embed_u8 user_len = 0x1F - 3;
    MbusV.build_long_args.buf = buf;
    MbusV.build_long_args.cap = EMBED_SIZEOF(buf);
    MbusV.build_long_args.c = 0x08;
    MbusV.build_long_args.a = 0x02;
    MbusV.build_long_args.ci = MBUS_CI_RSP_VARIABLE;
    MbusV.build_long_args.data = user;
    MbusV.build_long_args.data_len = user_len;
    Mbus.build_long(mbus_work);
    embed_word n = MbusV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RSP_UD), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP_UD, buf, EMBED_SIZEOF(RSP_UD));
}

// A corrupted octet anywhere under the check sum changes the sum. Thus the frame is refused. Both the
// short and the long forms are covered, plus a broken stop octet and a mismatched doubled length.
void test_parse_refuses_a_damaged_frame(void)
{
    embed_u8 f[EMBED_SIZEOF(RSP_UD)];
    MbusFrame out;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f), .src = (RSP_UD), .bytes = (EMBED_SIZEOF(RSP_UD)));
    f[10] ^= 0x01; // an id octet, covered by the check sum
    MbusV.parse_args.buf = f;
    MbusV.parse_args.len = EMBED_SIZEOF(RSP_UD);
    MbusV.parse_args.out = &out;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f), .src = (RSP_UD), .bytes = (EMBED_SIZEOF(RSP_UD)));
    f[2] = 0x1E; // the doubled L field disagrees
    MbusV.parse_args.buf = f;
    MbusV.parse_args.len = EMBED_SIZEOF(RSP_UD);
    MbusV.parse_args.out = &out;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f), .src = (RSP_UD), .bytes = (EMBED_SIZEOF(RSP_UD)));
    f[EMBED_SIZEOF(RSP_UD) - 1] = 0x17; // the stop octet is not 16h
    MbusV.parse_args.buf = f;
    MbusV.parse_args.len = EMBED_SIZEOF(RSP_UD);
    MbusV.parse_args.out = &out;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    static const embed_u8 SHORT_BAD[5] = {0x10, 0x40, 0x05, 0x46, 0x16}; // check sum is 45h, not 46h
    MbusV.parse_args.buf = SHORT_BAD;
    MbusV.parse_args.len = 5;
    MbusV.parse_args.out = &out;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    static const embed_u8 UNKNOWN_START[5] = {0x11, 0x40, 0x05, 0x45, 0x16};
    MbusV.parse_args.buf = UNKNOWN_START;
    MbusV.parse_args.len = 5;
    MbusV.parse_args.out = &out;
    MbusV.parse_args.consumed = EMBED_NULL;
    Mbus.parse(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}

// A frame cut short of its own declared length is not a frame yet.
void test_parse_refuses_a_truncated_frame(void)
{
    MbusFrame out;
    for (embed_word n = 1; n < EMBED_SIZEOF(RSP_UD); n++)
    {
        MbusV.parse_args.buf = RSP_UD;
        MbusV.parse_args.len = n;
        MbusV.parse_args.out = &out;
        MbusV.parse_args.consumed = EMBED_NULL;
        Mbus.parse(mbus_work);
        TEST_ASSERT_FALSE(MbusV.ok);
    }
}

// MBDOC48 8.4.2 "Data Field Codes": the length each DIF low nibble names, in octets. 0101b is a
// 32-bit real and 1101b is variable (an LVAR octet carries the length). Thus both report 0 here.
void test_dif_data_field_lengths(void)
{
    MbusV.dif_data_len_args.coding = MBUS_DIF_NONE;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(0, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_INT8;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(1, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_INT16;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(2, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_INT24;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(3, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_INT32;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(4, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_REAL32;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(4, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_INT48;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(6, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_INT64;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(8, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_READOUT;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(0, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_BCD2;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(1, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_BCD4;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(2, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_BCD6;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(3, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_BCD8;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(4, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_VARIABLE;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(0, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_BCD12;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(6, MbusV.value);
    MbusV.dif_data_len_args.coding = MBUS_DIF_SPECIAL;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(0, MbusV.value);
    // only the low nibble selects the coding; the function / storage bits above it do not
    MbusV.dif_data_len_args.coding = 0x42;
    Mbus.dif_data_len(mbus_work);
    TEST_ASSERT_EQUAL_UINT8(2, MbusV.value);
}

// MBDOC48 8.4.3: each VIF range names a unit and an exponent formula. The boundary code of every
// range implemented is checked against the published formula, evaluated here.
void test_vif_unit_table(void)
{
    struct
    {
        embed_u8 vif;
        MbusUnit unit;
        embed_i8 exp10;
    } static const CASES[] = {
        {0x00, MBUS_UNIT_WH, -3},                                      // E000 0nnn energy 10^(nnn-3) Wh, nnn = 0
        {0x07, MBUS_UNIT_WH, 4},                                       // nnn = 7
        {0x08, MBUS_UNIT_J, 0},                                        // E000 1nnn energy 10^(nnn) J
        {0x0F, MBUS_UNIT_J, 7},        {0x10, MBUS_UNIT_M3, -6},       // E001 0nnn volume 10^(nnn-6) m3
        {0x17, MBUS_UNIT_M3, 1},       {0x18, MBUS_UNIT_KG, -3},       // E001 1nnn mass 10^(nnn-3) kg
        {0x1F, MBUS_UNIT_KG, 4},       {0x28, MBUS_UNIT_W, -3},        // E010 1nnn power 10^(nnn-3) W
        {0x2F, MBUS_UNIT_W, 4},        {0x30, MBUS_UNIT_J_PER_H, 0},   // E011 0nnn power 10^(nnn) J/h
        {0x37, MBUS_UNIT_J_PER_H, 7},  {0x38, MBUS_UNIT_M3_PER_H, -6}, // E011 1nnn volume flow 10^(nnn-6) m3/h
        {0x3F, MBUS_UNIT_M3_PER_H, 1}, {0x58, MBUS_UNIT_CELSIUS, -3},  // E101 10nn flow temperature 10^(nn-3) C
        {0x5B, MBUS_UNIT_CELSIUS, 0},  {0x5C, MBUS_UNIT_CELSIUS, -3},  // E101 11nn return temperature, same scale
        {0x60, MBUS_UNIT_K, -3},                                       // E110 00nn temperature difference 10^(nn-3) K
        {0x63, MBUS_UNIT_K, 0},        {0x64, MBUS_UNIT_CELSIUS, -3},  // E110 01nn external temperature 10^(nn-3) C
        {0x68, MBUS_UNIT_BAR, -3},                                     // E110 10nn pressure 10^(nn-3) bar
        {0x6B, MBUS_UNIT_BAR, 0},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        MbusUnit u = MBUS_UNIT_UNKNOWN;
        embed_i8 e = 127;
        MbusV.vif_decode_args.vif = CASES[i].vif;
        MbusV.vif_decode_args.unit = &u;
        MbusV.vif_decode_args.exp10 = &e;
        Mbus.vif_decode(mbus_work);
        TEST_ASSERT_TRUE(MbusV.ok);
        TEST_ASSERT_EQUAL_INT(CASES[i].unit, u);
        TEST_ASSERT_EQUAL_INT8(CASES[i].exp10, e);

        // the extension bit is bit 7 and carries no unit information. Thus setting it changes nothing
        MbusUnit u2 = MBUS_UNIT_UNKNOWN;
        embed_i8 e2 = 127;
        MbusV.vif_decode_args.vif = (embed_u8)(CASES[i].vif | 0x80u);
        MbusV.vif_decode_args.unit = &u2;
        MbusV.vif_decode_args.exp10 = &e2;
        Mbus.vif_decode(mbus_work);
        TEST_ASSERT_TRUE(MbusV.ok);
        TEST_ASSERT_EQUAL_INT(CASES[i].unit, u2);
        TEST_ASSERT_EQUAL_INT8(CASES[i].exp10, e2);
    }

    // 6Ch is a Time Point code, outside every measurement range this decoder covers
    MbusUnit u = MBUS_UNIT_WH;
    MbusV.vif_decode_args.vif = 0x6C;
    MbusV.vif_decode_args.unit = &u;
    MbusV.vif_decode_args.exp10 = EMBED_NULL;
    Mbus.vif_decode(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT(MBUS_UNIT_UNKNOWN, u);
}

// MBDOC48 6.7.4: a value with an F in the most significant BCD nibble is negative, the remaining
// digits carrying its magnitude. 12 34 56 as 6-digit BCD reads 563412 little-endian octet order.
void test_bcd_decoding_and_sign(void)
{
    static const embed_u8 POS[3] = {0x12, 0x34, 0x56};
    MbusRecord r = {0x0B, MBUS_DIF_BCD6, 0x00, POS, 3};
    embed_i64 v = 0;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(563412, v);

    static const embed_u8 NEG[3] = {0x12, 0x34, 0xF6}; // F in the top nibble, magnitude 63412
    r.data = NEG;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(-63412, v);

    static const embed_u8 BAD[3] = {0x12, 0x3A, 0x56}; // A is not a decimal digit
    r.data = BAD;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}

// MBDOC48 8.4.2: integer codings are little-endian and signed. -1 in every width is all-ones, and
// the most negative 16-bit value is 8000h.
void test_integer_decoding_is_little_endian_and_signed(void)
{
    static const embed_u8 LE16[2] = {0x34, 0x12};
    MbusRecord r = {0x02, MBUS_DIF_INT16, 0x00, LE16, 2};
    embed_i64 v = 0;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(0x1234, v);

    static const embed_u8 ONES[2] = {0xFF, 0xFF};
    r.data = ONES;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(-1, v);

    static const embed_u8 MIN16[2] = {0x00, 0x80};
    r.data = MIN16;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(-32768, v);

    static const embed_u8 LE32[4] = {0x78, 0x56, 0x34, 0x12};
    MbusRecord r32 = {0x04, MBUS_DIF_INT32, 0x00, LE32, 4};
    MbusV.record_value_int_args.r = &r32;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(0x12345678, v);
}

// A REAL32 record is IEEE-754 little-endian, and only that coding answers the real accessor.
// 1.0f is 3F800000 by the IEEE-754 single format's own definition (sign 0, biased exponent 127,
// zero mantissa). Thus its octets little-endian are 00 00 80 3F.
void test_real32_record(void)
{
    static const embed_u8 ONE[4] = {0x00, 0x00, 0x80, 0x3F};
    MbusRecord r = {0x05, MBUS_DIF_REAL32, 0x00, ONE, 4};
    embed_u32 bits = 0u;
    MbusV.record_value_real_args.r = &r;
    MbusV.record_value_real_args.out = &bits;
    Mbus.record_value_real(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x3F800000u, bits);

    embed_i64 v = 0;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok); // a real is not an integer coding

    MbusRecord i = {0x02, MBUS_DIF_INT16, 0x00, ONE, 2};
    MbusV.record_value_real_args.r = &i;
    MbusV.record_value_real_args.out = &bits;
    Mbus.record_value_real(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok); // and an integer is not a real
}

// MBDOC48 6.3.2: the LVAR octet before a variable-length record's data carries its length, and the
// walker must land on the record after it. 0Dh coding, LVAR 04, four octets of data.
void test_variable_length_record(void)
{
    static const embed_u8 BODY[] = {
        0x0D, 0x7C, 0x04, 'A', 'B', 'C', 'D', // variable-length record, LVAR = 4
        0x01, 0x13, 0x2A,                     // an 8-bit integer record after it
    };
    embed_word pos = 0;
    MbusRecord r;
    MbusV.record_next_args.body = BODY;
    MbusV.record_next_args.len = EMBED_SIZEOF(BODY);
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX8(MBUS_DIF_VARIABLE, r.coding);
    TEST_ASSERT_EQUAL_UINT8(4, r.data_len);
    TEST_ASSERT_EQUAL_HEX8('A', r.data[0]);

    MbusV.record_next_args.body = BODY;
    MbusV.record_next_args.len = EMBED_SIZEOF(BODY);
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX8(MBUS_DIF_INT8, r.coding);
    embed_i64 v = 0;
    MbusV.record_value_int_args.r = &r;
    MbusV.record_value_int_args.out = &v;
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_INT64(42, v);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(BODY), pos);
}

// A record whose declared data runs past the end of the body is refused and not read out of it.
void test_record_walk_refuses_an_overrun(void)
{
    static const embed_u8 SHORT_BODY[] = {0x04, 0x13, 0x01, 0x02}; // 32-bit coding, only 2 octets left
    embed_word pos = 0;
    MbusRecord r;
    MbusV.record_next_args.body = SHORT_BODY;
    MbusV.record_next_args.len = EMBED_SIZEOF(SHORT_BODY);
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    static const embed_u8 DANGLING_DIFE[] = {0x83, 0x84}; // an extension chain that never terminates
    pos = 0;
    MbusV.record_next_args.body = DANGLING_DIFE;
    MbusV.record_next_args.len = EMBED_SIZEOF(DANGLING_DIFE);
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    static const embed_u8 NO_VIF[] = {0x03}; // a DIF with no VIF after it
    pos = 0;
    MbusV.record_next_args.body = NO_VIF;
    MbusV.record_next_args.len = EMBED_SIZEOF(NO_VIF);
    MbusV.record_next_args.pos = &pos;
    MbusV.record_next_args.out = &r;
    Mbus.record_next(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}

// MBDOC48 6.3.1: the manufacturer field packs three uppercase letters at five bits each,
// letter = value + 64. "ABC" is therefore 1*1024 + 2*32 + 3 = 1091 = 0443h.
void test_manufacturer_code_packing(void)
{
    embed_u8 body[MBUS_VAR_HEADER_LEN] = {0};
    body[4] = 0x43; // 0443h little-endian
    body[5] = 0x04;
    MbusVarHeader h;
    MbusV.parse_var_header_args.body = body;
    MbusV.parse_var_header_args.len = EMBED_SIZEOF(body);
    MbusV.parse_var_header_args.out = &h;
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0443, h.manufacturer_raw);
    TEST_ASSERT_EQUAL_STRING("ABC", h.manufacturer);
    TEST_ASSERT_EQUAL_UINT32(0u, h.id);
}

// The fixed header is exactly twelve octets. Thus anything shorter cannot be decoded, and a non-BCD
// nibble in the identification number is a decode failure and not a wrong number.
void test_var_header_bounds_and_bcd_validation(void)
{
    MbusVarHeader h;
    embed_u8 body[MBUS_VAR_HEADER_LEN] = {0x78, 0x56, 0x34, 0x12, 0x24, 0x40, 0x01, 0x07, 0x55, 0, 0, 0};
    MbusV.parse_var_header_args.body = body;
    MbusV.parse_var_header_args.len = MBUS_VAR_HEADER_LEN;
    MbusV.parse_var_header_args.out = &h;
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_TRUE(MbusV.ok);
    MbusV.parse_var_header_args.body = body;
    MbusV.parse_var_header_args.len = MBUS_VAR_HEADER_LEN - 1;
    MbusV.parse_var_header_args.out = &h;
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);

    body[1] = 0x5A; // A is not a decimal digit
    MbusV.parse_var_header_args.body = body;
    MbusV.parse_var_header_args.len = MBUS_VAR_HEADER_LEN;
    MbusV.parse_var_header_args.out = &h;
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}

// A builder given less room than the frame needs writes nothing and reports 0.
void test_builders_refuse_a_short_buffer(void)
{
    embed_u8 buf[300];
    MbusV.build_ack_args.buf = buf;
    MbusV.build_ack_args.cap = 0;
    Mbus.build_ack(mbus_work);
    TEST_ASSERT_EQUAL_UINT(0u, MbusV.n);
    MbusV.build_short_args.buf = buf;
    MbusV.build_short_args.cap = 4;
    MbusV.build_short_args.c = MBUS_C_SND_NKE;
    MbusV.build_short_args.a = 0x01;
    Mbus.build_short(mbus_work);
    TEST_ASSERT_EQUAL_UINT(0u, MbusV.n);
    MbusV.build_long_args.buf = buf;
    MbusV.build_long_args.cap = 8;
    MbusV.build_long_args.c = 0x53;
    MbusV.build_long_args.a = 0x01;
    MbusV.build_long_args.ci = 0x51;
    MbusV.build_long_args.data = EMBED_NULL;
    MbusV.build_long_args.data_len = 0;
    Mbus.build_long(mbus_work);
    TEST_ASSERT_EQUAL_UINT(0u, MbusV.n);

    // MBDOC48 5.2: user data is 0..252 octets, since L is one octet and counts C + A + CI as well
    static embed_u8 big[MBUS_MAX_DATA];
    // L = 3 + 252 = 255 and the frame is 6 + L octets. Thus the largest M-Bus frame is 261 octets
    MbusV.build_long_args.buf = buf;
    MbusV.build_long_args.cap = EMBED_SIZEOF(buf);
    MbusV.build_long_args.c = 0x53;
    MbusV.build_long_args.a = 0x01;
    MbusV.build_long_args.ci = 0x51;
    MbusV.build_long_args.data = big;
    MbusV.build_long_args.data_len = MBUS_MAX_DATA;
    Mbus.build_long(mbus_work);
    TEST_ASSERT_EQUAL_UINT(261u, MbusV.n);
    MbusV.build_long_args.buf = buf;
    MbusV.build_long_args.cap = EMBED_SIZEOF(buf);
    MbusV.build_long_args.c = 0x53;
    MbusV.build_long_args.a = 0x01;
    MbusV.build_long_args.ci = 0x51;
    MbusV.build_long_args.data = big;
    MbusV.build_long_args.data_len = MBUS_MAX_DATA + 1;
    Mbus.build_long(mbus_work);
    TEST_ASSERT_EQUAL_UINT(0u, MbusV.n);
    MbusV.build_long_args.buf = buf;
    MbusV.build_long_args.cap = EMBED_SIZEOF(buf);
    MbusV.build_long_args.c = 0x53;
    MbusV.build_long_args.a = 0x01;
    MbusV.build_long_args.ci = 0x51;
    MbusV.build_long_args.data = EMBED_NULL;
    MbusV.build_long_args.data_len = 4;
    Mbus.build_long(mbus_work);
    TEST_ASSERT_EQUAL_UINT(0u, MbusV.n);
}

static embed_bool next_record(const embed_u8 *body, embed_word len, embed_word *pos, MbusRecord *out)
{
    MbusV.record_next_args = (MbusRecordNextArgs){.body = body, .len = len, .pos = pos, .out = out};
    Mbus.record_next(mbus_work);
    return MbusV.ok;
}

// EN 13757-3: DIF 0x0F and 0x1F begin the data of the manufacturer, which goes to the end of the telegram. Its octets
// are no records. DIF 0x2F is an idle filler, and the next record comes after it.
void test_the_manufacturer_data_is_one_record(void)
{
    static const embed_u8 DIFS[] = {0x0Fu, 0x1Fu};
    for (embed_word k = 0u; k < EMBED_SIZEOF(DIFS); k++)
    {
        // A filler, one INT8 record of energy, then manufacturer data that reads as an INT8 record too
        const embed_u8 body[] = {0x2Fu, 0x01u, 0x03u, 0x07u, DIFS[k], 0x01u, 0x03u, 0x09u};
        embed_word pos = 0u;
        MbusRecord r;
        TEST_ASSERT_TRUE(next_record(body, EMBED_SIZEOF(body), &pos, &r));
        TEST_ASSERT_EQUAL_size_t(1u, pos);
        TEST_ASSERT_NULL(r.data);
        TEST_ASSERT_TRUE(next_record(body, EMBED_SIZEOF(body), &pos, &r));
        TEST_ASSERT_EQUAL_HEX8(0x03u, r.vif);
        TEST_ASSERT_TRUE(next_record(body, EMBED_SIZEOF(body), &pos, &r));
        TEST_ASSERT_EQUAL_HEX8(DIFS[k], r.dif);
        TEST_ASSERT_EQUAL_UINT8(3u, r.data_len);
        TEST_ASSERT_EQUAL_PTR(body + 5, r.data);
        TEST_ASSERT_FALSE_MESSAGE(next_record(body, EMBED_SIZEOF(body), &pos, &r),
                                  "the manufacturer data gave a record");
    }
    // The data can have no octets, and one length octet counts them
    static const embed_u8 LAST[1] = {0x0Fu};
    static embed_u8 large[258];
    embed_word pos = 0u;
    MbusRecord r;
    TEST_ASSERT_TRUE(next_record(LAST, EMBED_SIZEOF(LAST), &pos, &r));
    TEST_ASSERT_NULL(r.data);
    large[0] = 0x0Fu;
    pos = 0u;
    TEST_ASSERT_TRUE(next_record(large, 256u, &pos, &r));
    TEST_ASSERT_EQUAL_UINT8(255u, r.data_len);
    pos = 0u;
    TEST_ASSERT_FALSE(next_record(large, 257u, &pos, &r));
}

// The chain of a DIFE and of a VIFE can end the octets, and so can the length octet of a variable field.
void test_a_record_that_ends_in_its_header_is_refused(void)
{
    static const embed_u8 DIFE[] = {0x81u, 0x81u};
    static const embed_u8 DIFE_THEN_END[] = {0x81u, 0x01u};
    static const embed_u8 VIFE[] = {0x01u, 0x83u};
    static const embed_u8 LVAR[] = {0x0Du, 0x03u};
    static const embed_u8 LVAR_LARGE[] = {0x0Du, 0x03u, 0xC0u};
    static const struct
    {
        const embed_u8 *body;
        embed_word len;
    } BAD[] = {{DIFE, EMBED_SIZEOF(DIFE)},
               {DIFE_THEN_END, EMBED_SIZEOF(DIFE_THEN_END)},
               {VIFE, EMBED_SIZEOF(VIFE)},
               {LVAR, EMBED_SIZEOF(LVAR)},
               {LVAR_LARGE, EMBED_SIZEOF(LVAR_LARGE)}};
    MbusRecord r;
    embed_word pos = 0u;
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        pos = 0u;
        TEST_ASSERT_FALSE(next_record(BAD[k].body, BAD[k].len, &pos, &r));
        TEST_ASSERT_EQUAL_size_t(0u, pos);
    }
    // One DIFE and one VIFE, then the value. A record of no data has no value.
    static const embed_u8 WHOLE[] = {0x81u, 0x01u, 0x83u, 0x3Bu, 0x07u, 0x00u, 0x03u};
    TEST_ASSERT_TRUE(next_record(WHOLE, EMBED_SIZEOF(WHOLE), &pos, &r));
    TEST_ASSERT_EQUAL_HEX8(0x07u, r.data[0]);
    TEST_ASSERT_TRUE(next_record(WHOLE, EMBED_SIZEOF(WHOLE), &pos, &r));
    TEST_ASSERT_NULL(r.data);

    TEST_ASSERT_FALSE(next_record(EMBED_NULL, 4u, &pos, &r));
    TEST_ASSERT_FALSE(next_record(WHOLE, EMBED_SIZEOF(WHOLE), EMBED_NULL, &r));
    pos = 0u;
    TEST_ASSERT_FALSE(next_record(WHOLE, EMBED_SIZEOF(WHOLE), &pos, EMBED_NULL));
}

void test_a_value_of_a_bad_record_is_refused(void)
{
    static const embed_u8 DATA[8] = {0x12u, 0x34u, 0x56u, 0x78u, 0u, 0u, 0u, 0u};
    embed_i64 value = 0;
    embed_u32 real = 0u;
    const MbusRecord whole = {.coding = MBUS_DIF_INT32, .data = DATA, .data_len = 4u};
    const MbusRecord bad[] = {
        {.coding = MBUS_DIF_INT32, .data = EMBED_NULL, .data_len = 4u},
        {.coding = MBUS_DIF_INT64, .data = DATA, .data_len = 0u},
        {.coding = MBUS_DIF_INT64, .data = DATA, .data_len = 9u},
        {.coding = MBUS_DIF_BCD2, .data = DATA, .data_len = 0u},
        {.coding = MBUS_DIF_BCD12, .data = DATA, .data_len = 7u},
        {.coding = MBUS_DIF_REAL32, .data = DATA, .data_len = 3u},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); k++)
    {
        MbusV.record_value_int_args = (MbusRecordValueIntArgs){.r = &bad[k], .out = &value};
        Mbus.record_value_int(mbus_work);
        TEST_ASSERT_FALSE(MbusV.ok);
        MbusV.record_value_real_args = (MbusRecordValueRealArgs){.r = &bad[k], .out = &real};
        Mbus.record_value_real(mbus_work);
        TEST_ASSERT_FALSE(MbusV.ok);
    }
    const struct
    {
        const MbusRecord *r;
        embed_i64 *value;
        embed_u32 *real;
    } missing[] = {{EMBED_NULL, &value, &real}, {&whole, EMBED_NULL, EMBED_NULL}};
    for (embed_word k = 0u; k < 2u; k++)
    {
        MbusV.record_value_int_args = (MbusRecordValueIntArgs){.r = missing[k].r, .out = missing[k].value};
        Mbus.record_value_int(mbus_work);
        TEST_ASSERT_FALSE(MbusV.ok);
        MbusV.record_value_real_args = (MbusRecordValueRealArgs){.r = missing[k].r, .out = missing[k].real};
        Mbus.record_value_real(mbus_work);
        TEST_ASSERT_FALSE(MbusV.ok);
    }
    // The low nibble of a BCD octet can be no digit too
    static const embed_u8 LOW[1] = {0x1Au};
    const MbusRecord low = {.coding = MBUS_DIF_BCD2, .data = LOW, .data_len = 1u};
    MbusV.record_value_int_args = (MbusRecordValueIntArgs){.r = &low, .out = &value};
    Mbus.record_value_int(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}

// Each code of the VIF table is in one range, and a code between two ranges has no unit.
void test_each_vif_between_the_ranges_has_no_unit(void)
{
    static const embed_u8 NONE[] = {0x20u, 0x27u, 0x40u, 0x57u, 0x6Cu, 0x7Fu};
    static const embed_u8 SOME[] = {0x00u, 0x08u, 0x10u, 0x18u, 0x28u, 0x2Fu, 0x30u, 0x37u, 0x38u,
                                    0x3Fu, 0x58u, 0x5Fu, 0x60u, 0x63u, 0x64u, 0x67u, 0x68u, 0x6Bu};
    MbusUnit unit = MBUS_UNIT_WH;
    for (embed_word k = 0u; k < EMBED_SIZEOF(NONE); k++)
    {
        MbusV.vif_decode_args = (MbusVifDecodeArgs){.vif = NONE[k], .unit = &unit, .exp10 = EMBED_NULL};
        Mbus.vif_decode(mbus_work);
        TEST_ASSERT_FALSE(MbusV.ok);
        TEST_ASSERT_EQUAL(MBUS_UNIT_UNKNOWN, unit);
    }
    for (embed_word k = 0u; k < EMBED_SIZEOF(SOME); k++)
    {
        embed_i8 exp10 = 0;
        MbusV.vif_decode_args = (MbusVifDecodeArgs){.vif = SOME[k], .unit = EMBED_NULL, .exp10 = &exp10};
        Mbus.vif_decode(mbus_work);
        TEST_ASSERT_TRUE(MbusV.ok);
    }
}

void test_each_frame_call_refuses_a_missing_operand(void)
{
    embed_u8 buf[16] = {0u};
    MbusFrame frame;
    embed_word consumed = 0u;
    MbusV.build_ack_args = (MbusBuildAckArgs){.buf = EMBED_NULL, .cap = 1u};
    Mbus.build_ack(mbus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbusV.n);
    MbusV.build_short_args = (MbusBuildShortArgs){.buf = EMBED_NULL, .cap = 5u};
    Mbus.build_short(mbus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbusV.n);
    const MbusBuildLongArgs longs[] = {
        {.buf = EMBED_NULL, .cap = EMBED_SIZEOF(buf)},
        {.buf = buf, .cap = EMBED_SIZEOF(buf), .data = buf, .data_len = 253u},
        {.buf = buf, .cap = EMBED_SIZEOF(buf), .data = EMBED_NULL, .data_len = 1u},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(longs) / EMBED_SIZEOF(longs[0]); k++)
    {
        MbusV.build_long_args = longs[k];
        Mbus.build_long(mbus_work);
        TEST_ASSERT_EQUAL_size_t(0u, MbusV.n);
    }

    static const embed_u8 ACK[1] = {MBUS_ACK};
    static const embed_u8 SHORT[5] = {0x10u, 0x40u, 0x01u, 0x41u, 0x16u};
    static const embed_u8 SHORT_OPEN[5] = {0x10u, 0x40u, 0x01u, 0x41u, 0x17u};
    static const embed_u8 LONG_SECOND[9] = {0x68u, 0x03u, 0x03u, 0x69u, 0x53u, 0x01u, 0x50u, 0xA4u, 0x16u};
    static const embed_u8 LONG_L[9] = {0x68u, 0x02u, 0x02u, 0x68u, 0x53u, 0x01u, 0x54u, 0x16u, 0x16u};
    const struct
    {
        MbusParseArgs args;
        embed_bool ok;
    } parses[] = {
        {{.buf = EMBED_NULL, .len = 1u, .out = &frame}, EMBED_FALSE},
        {{.buf = ACK, .len = 1u, .out = EMBED_NULL}, EMBED_FALSE},
        {{.buf = ACK, .len = 0u, .out = &frame}, EMBED_FALSE},
        {{.buf = ACK, .len = 1u, .out = &frame}, EMBED_TRUE},
        {{.buf = SHORT, .len = 4u, .out = &frame}, EMBED_FALSE},
        {{.buf = SHORT_OPEN, .len = 5u, .out = &frame}, EMBED_FALSE},
        {{.buf = SHORT, .len = 5u, .out = &frame}, EMBED_TRUE},
        {{.buf = SHORT, .len = 5u, .out = &frame, .consumed = &consumed}, EMBED_TRUE},
        {{.buf = LONG_SECOND, .len = 9u, .out = &frame}, EMBED_FALSE},
        {{.buf = LONG_L, .len = 9u, .out = &frame}, EMBED_FALSE},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(parses) / EMBED_SIZEOF(parses[0]); k++)
    {
        MbusV.parse_args = parses[k].args;
        Mbus.parse(mbus_work);
        TEST_ASSERT_EQUAL(parses[k].ok, MbusV.ok);
    }
    TEST_ASSERT_EQUAL_size_t(5u, consumed);

    MbusVarHeader header;
    static const embed_u8 LOW_NIBBLE[12] = {0x0Au};
    MbusV.parse_var_header_args = (MbusParseVarHeaderArgs){.body = EMBED_NULL, .len = 12u, .out = &header};
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
    MbusV.parse_var_header_args = (MbusParseVarHeaderArgs){.body = buf, .len = 12u, .out = EMBED_NULL};
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
    MbusV.parse_var_header_args = (MbusParseVarHeaderArgs){.body = LOW_NIBBLE, .len = 12u, .out = &header};
    Mbus.parse_var_header(mbus_work);
    TEST_ASSERT_FALSE(MbusV.ok);
}
