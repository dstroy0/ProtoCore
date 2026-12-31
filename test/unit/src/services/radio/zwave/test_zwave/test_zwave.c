// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Z-Wave Serial API frame codec (services/radio/zwave/zwave.h).
//
// The Silicon Labs Serial API (INS12350) fixes the data frame as SOF | LEN | Type | Command | Data |
// Checksum, where LEN counts Type through Checksum and the checksum is 0xFF XOR-folded over LEN
// through the last data octet. test_ins12350_getversion_frame is the load-bearing case: the
// FUNC_ID_ZW_GET_VERSION request is the shortest legal frame there is. Thus its five octets pin LEN's
// meaning and the checksum's span at once, and the checksum octet is derived here from the XOR
// definition and not copied from this codec.

#include "memoria_operor/memoria_operor.h"
#include "services/radio/zwave/zwave.h"

#include <unity.h>

static embed_u8 zwave_work[16]; // the borrow an entry takes; Zwave never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// A host request for FUNC_ID_ZW_GET_VERSION (0x15), type REQ, carrying no data.
//
//   LEN counts Type(1) + Command(1) + Checksum(1)          = 0x03
//   Checksum = 0xFF ^ LEN ^ Type ^ Command
//            = 0xFF ^ 0x03 ^ 0x00 ^ 0x15
//            = 0xFC ^ 0x00 ^ 0x15
//            = 0xE9
//   so the frame is 01 03 00 15 E9, five octets.
void test_ins12350_getversion_frame(void)
{
    static const embed_u8 WANT[5] = {ZWAVE_SOF, 0x03, ZWAVE_REQ, 0x15, 0xE9};
    embed_u8 out[16];
    embed_u16 zwave_value = Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x15, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(5, zwave_value);
    TEST_ASSERT_EQUAL_MEMORY(WANT, out, 5);

    embed_u8 type = 0xFF;
    embed_u8 cmd = 0;
    const embed_u8 *data = EMBED_NULL;
    embed_u8 data_len = 0xFF;
    int zwave_n = Zwave.parse_frame(zwave_work, WANT, EMBED_SIZEOF(WANT), &type, &cmd, &data, &data_len);
    TEST_ASSERT_EQUAL_INT(5, zwave_n);
    TEST_ASSERT_EQUAL_UINT8(ZWAVE_REQ, type);
    TEST_ASSERT_EQUAL_HEX8(0x15, cmd);
    TEST_ASSERT_EQUAL_UINT8(0, data_len);
}

// LEN counts Type + Command + Data + Checksum. Thus a frame with n data octets is n + 5 long and its
// LEN field reads n + 3.
void test_len_field_counts_type_through_checksum(void)
{
    for (embed_u8 n = 0; n <= 8; n++)
    {
        embed_u8 data[8];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (data), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(data)));
        embed_u8 out[32];
        embed_u16 zwave_value = Zwave.build_frame(zwave_work, ZWAVE_RES, 0x04, data, n, out, EMBED_SIZEOF(out));
        const embed_u16 total = zwave_value;
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(n + 5), total);
        TEST_ASSERT_EQUAL_HEX8(ZWAVE_SOF, out[0]);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)(n + 3), out[1]);
    }
}

// The checksum is 0xFF XORed with LEN through the last data octet, and lands in the final position.
void test_checksum_span_and_position(void)
{
    static const embed_u8 DATA[3] = {0x01, 0x0A, 0xAB};
    embed_u8 out[32];
    embed_u16 zwave_value =
        Zwave.build_frame(zwave_work, ZWAVE_RES, 0x04, DATA, EMBED_SIZEOF(DATA), out, EMBED_SIZEOF(out));
    const embed_u16 n = zwave_value;
    TEST_ASSERT_EQUAL_UINT16(8, n);

    embed_u8 want = 0xFF;
    for (embed_u16 i = 1; i < n - 1; i++) // LEN through the last data octet, excluding SOF
    {
        want = (embed_u8)(want ^ out[i]);
    }
    TEST_ASSERT_EQUAL_HEX8(want, out[n - 1]);
}

// Build then parse returns the type, command and data unchanged.
void test_build_then_parse_round_trip(void)
{
    static const embed_u8 DATA[3] = {0x01, 0x0A, 0xAB};
    embed_u8 buf[32];
    embed_u16 zwave_value =
        Zwave.build_frame(zwave_work, ZWAVE_RES, 0x04, DATA, EMBED_SIZEOF(DATA), buf, EMBED_SIZEOF(buf));
    const embed_u16 n = zwave_value;
    TEST_ASSERT_EQUAL_UINT16(8, n);

    embed_u8 type = 0;
    embed_u8 cmd = 0;
    const embed_u8 *data = EMBED_NULL;
    embed_u8 data_len = 0;
    int zwave_n = Zwave.parse_frame(zwave_work, buf, n, &type, &cmd, &data, &data_len);
    TEST_ASSERT_EQUAL_INT(8, zwave_n);
    TEST_ASSERT_EQUAL_UINT8(ZWAVE_RES, type);
    TEST_ASSERT_EQUAL_HEX8(0x04, cmd);
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(DATA), data_len);
    TEST_ASSERT_EQUAL_MEMORY(DATA, data, EMBED_SIZEOF(DATA));
}

// One flipped bit anywhere from LEN onward must fail the checksum. SOF is excluded: changing it
// makes the octet stop being a frame start, which is a different refusal.
void test_parse_rejects_a_corrupted_frame(void)
{
    static const embed_u8 DATA[4] = {0x11, 0x22, 0x33, 0x44};
    embed_u8 frame[32];
    embed_u16 zwave_value =
        Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x13, DATA, EMBED_SIZEOF(DATA), frame, EMBED_SIZEOF(frame));
    const embed_u16 n = zwave_value;
    TEST_ASSERT_EQUAL_UINT16(9, n);

    for (embed_u16 i = 2; i < n; i++) // Type, Command, Data, Checksum
    {
        embed_u8 bad[32];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (n));
        bad[i] = (embed_u8)(bad[i] ^ 0x01);
        int zwave_n = Zwave.parse_frame(zwave_work, bad, n, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
        TEST_ASSERT_EQUAL_INT(-1, zwave_n);
    }
}

// An octet that is not SOF does not start a data frame; the control bytes are told apart by the
// helpers instead.
void test_parse_rejects_a_non_sof_start(void)
{
    static const embed_u8 FRAME[5] = {0x00, 0x03, 0x00, 0x15, 0xE9};
    int zwave_n =
        Zwave.parse_frame(zwave_work, FRAME, EMBED_SIZEOF(FRAME), EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, zwave_n);

    static const embed_u8 ACK_ONLY[1] = {ZWAVE_ACK};
    zwave_n = Zwave.parse_frame(zwave_work, ACK_ONLY, 1, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, zwave_n);
}

// A frame that has not fully arrived asks for more octets and not failing.
void test_parse_waits_for_the_rest(void)
{
    static const embed_u8 FRAME[5] = {ZWAVE_SOF, 0x03, 0x00, 0x15, 0xE9};
    int zwave_n = Zwave.parse_frame(zwave_work, FRAME, 0, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(0, zwave_n);
    for (embed_u16 have = 1; have < EMBED_SIZEOF(FRAME); have++)
    {
        int short_n = Zwave.parse_frame(zwave_work, FRAME, have, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
        TEST_ASSERT_EQUAL_INT(0, short_n);
    }
    zwave_n = Zwave.parse_frame(zwave_work, FRAME, EMBED_SIZEOF(FRAME), EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(5, zwave_n);
}

// A LEN below 3 cannot cover Type + Command + Checksum, and one past the configured data maximum is
// implausible: both are refused before any octet past the header is read.
void test_parse_rejects_an_out_of_range_len(void)
{
    for (embed_u8 len = 0; len < 3; len++)
    {
        const embed_u8 frame[4] = {ZWAVE_SOF, len, 0x00, 0x00};
        int zwave_n =
            Zwave.parse_frame(zwave_work, frame, EMBED_SIZEOF(frame), EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
        TEST_ASSERT_EQUAL_INT(-1, zwave_n);
    }
    const embed_u8 too_long[4] = {ZWAVE_SOF, (embed_u8)(PROTOCORE_ZWAVE_MAX_DATA + 4), 0x00, 0x00};
    int zwave_n =
        Zwave.parse_frame(zwave_work, too_long, EMBED_SIZEOF(too_long), EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, zwave_n);
}

// The Serial API's single-octet flow control: ACK 0x06, NAK 0x15, CAN 0x18, each distinct from the
// others and from SOF.
void test_control_octets(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, ZWAVE_SOF);
    TEST_ASSERT_EQUAL_HEX8(0x06, ZWAVE_ACK);
    TEST_ASSERT_EQUAL_HEX8(0x15, ZWAVE_NAK);
    TEST_ASSERT_EQUAL_HEX8(0x18, ZWAVE_CAN);

    embed_bool zwave_ok = Zwave.is_ack(zwave_work, ZWAVE_ACK);
    TEST_ASSERT_TRUE(zwave_ok);
    zwave_ok = Zwave.is_nak(zwave_work, ZWAVE_NAK);
    TEST_ASSERT_TRUE(zwave_ok);
    zwave_ok = Zwave.is_can(zwave_work, ZWAVE_CAN);
    TEST_ASSERT_TRUE(zwave_ok);

    zwave_ok = Zwave.is_ack(zwave_work, ZWAVE_NAK);
    TEST_ASSERT_FALSE(zwave_ok);
    zwave_ok = Zwave.is_ack(zwave_work, ZWAVE_CAN);
    TEST_ASSERT_FALSE(zwave_ok);
    zwave_ok = Zwave.is_nak(zwave_work, ZWAVE_ACK);
    TEST_ASSERT_FALSE(zwave_ok);
    zwave_ok = Zwave.is_can(zwave_work, ZWAVE_ACK);
    TEST_ASSERT_FALSE(zwave_ok);
    zwave_ok = Zwave.is_ack(zwave_work, ZWAVE_SOF);
    TEST_ASSERT_FALSE(zwave_ok);

    embed_u8 out[2] = {0xAA, 0xAA};
    embed_u16 zwave_value = Zwave.build_ack(zwave_work, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(1, zwave_value);
    TEST_ASSERT_EQUAL_HEX8(ZWAVE_ACK, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0xAA, out[1]); // one octet written, no more
    zwave_value = Zwave.build_ack(zwave_work, out, 0);
    TEST_ASSERT_EQUAL_UINT16(0, zwave_value);
    zwave_value = Zwave.build_ack(zwave_work, EMBED_NULL, 1);
    TEST_ASSERT_EQUAL_UINT16(0, zwave_value);
}

// Build refuses a data length past the configured maximum, a null buffer, a null payload with a
// non-zero length, and a buffer one octet short of the exact frame.
void test_build_bounds(void)
{
    embed_u8 data[PROTOCORE_ZWAVE_MAX_DATA + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (data), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(data)));
    embed_u8 out[PROTOCORE_ZWAVE_MAX_DATA + 8];

    embed_u16 zwave_value =
        Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x01, data, PROTOCORE_ZWAVE_MAX_DATA + 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, zwave_value);
    zwave_value =
        Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x01, data, PROTOCORE_ZWAVE_MAX_DATA, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(PROTOCORE_ZWAVE_MAX_DATA + 5), zwave_value);
    zwave_value = Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x01, data, 4, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, zwave_value);
    zwave_value = Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x01, EMBED_NULL, 4, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, zwave_value);
    zwave_value = Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x01, data, 4, out, 8);
    TEST_ASSERT_EQUAL_UINT16(0, zwave_value); // needs 9
    zwave_value = Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x01, data, 4, out, 9);
    TEST_ASSERT_EQUAL_UINT16(9, zwave_value);
}

// Every out parameter is optional: a caller that only wants to know a frame arrived passes none.
void test_parse_accepts_null_out_parameters(void)
{
    static const embed_u8 FRAME[5] = {ZWAVE_SOF, 0x03, 0x00, 0x15, 0xE9};
    int zwave_n =
        Zwave.parse_frame(zwave_work, FRAME, EMBED_SIZEOF(FRAME), EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(5, zwave_n);
    zwave_n = Zwave.parse_frame(zwave_work, EMBED_NULL, 5, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(0, zwave_n);
}
