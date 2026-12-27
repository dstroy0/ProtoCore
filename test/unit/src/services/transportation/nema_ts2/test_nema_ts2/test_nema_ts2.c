// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NEMA TS 2 traffic-cabinet SDLC frame codec
// (services/transportation/nema_ts2/nema_ts2.h).
//
// The load-bearing case is test_x25_check_value_frames_the_fcs. The FCS is the HDLC/X.25 CRC-16,
// whose published catalogue check value - the CRC of the ASCII octets "123456789" - is 0x906E. A
// frame whose address, control, frame type and data spell exactly those nine octets must therefore
// carry 6E 90 as its FCS. Thus one assertion pins both the CRC parameters and the low-octet-first
// transmission order.
//
// test_hdlc_good_fcs_residue is the same check from the receiver's side: RFC 1662 sec C.2 states
// that running the FCS over the frame INCLUDING its transmitted FCS yields 0xF0B8, "the complement
// of 0x0F47", and 0x0F47 is what this engine reports because its final stage already applies the
// 0xFFFF output XOR.
//
// The NEMA TS 2 standard itself is not obtainable here. Thus the frame-type numbering is asserted only
// as the relation the module documents (a status frame is its command frame plus 128), not against a
// published table.

#include "memoria_operor/memoria_operor.h"
#include "services/transportation/nema_ts2/nema_ts2.h"
#include "shared/crc/crc.h"

#include <unity.h>

static embed_u8 crc_work[16]; // the borrow an entry takes; Crc never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u32 x25_of(const embed_u8 *d, embed_word n)
{
    CrcV.args.params = &PROTOCORE_CRC16_X25;
    CrcV.args.data = d;
    CrcV.args.len = n;
    Crc.compute(crc_work);
    return CrcV.value;
}

// The nine ASCII octets the CRC catalogue publishes a check value for, laid out as a TS 2 frame:
// address '1', control '2', frame type '3', data "456789". Its FCS is therefore 0x906E, low octet
// first on the wire.
void test_x25_check_value_frames_the_fcs(void)
{
    static const embed_u8 DATA[6] = {'4', '5', '6', '7', '8', '9'};
    static const embed_u8 WANT[11] = {'1', '2', '3', '4', '5', '6', '7', '8', '9', 0x6E, 0x90};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT),
                           protocore_nema_ts2_build('1', '2', '3', DATA, EMBED_SIZEOF(DATA), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // and the helper on its own reports the same published check value
    TEST_ASSERT_EQUAL_HEX16(0x906Eu, protocore_nema_ts2_crc(WANT, 9));
}

// RFC 1662 sec C.2: the FCS taken over the frame plus its own transmitted FCS is a fixed value. Only
// the correct parameters and the correct low-octet-first order produce it.
void test_hdlc_good_fcs_residue(void)
{
    static const embed_u8 DATA[4] = {0x01, 0x02, 0x03, 0x04};
    embed_u8 out[16];
    embed_word n = protocore_nema_ts2_build(0x0A, 0x11, NEMA_TS2_FT_CMD_LOADSWITCH, DATA, EMBED_SIZEOF(DATA), out,
                                            EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(9u, n);
    TEST_ASSERT_EQUAL_HEX16(0x0F47u, (embed_u16)x25_of(out, n));

    // a swap of the two FCS octets destroys the residue. Thus the order of the octets matters
    embed_u8 swapped[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (swapped), .src = (out), .bytes = (n));
    embed_u8 t = swapped[n - 2];
    swapped[n - 2] = swapped[n - 1];
    swapped[n - 1] = t;
    TEST_ASSERT_NOT_EQUAL(0x0F47u, (embed_u16)x25_of(swapped, n));
}

// The frame is [address][control][frame_type][data...][FCS lo][FCS hi], and parse recovers all four.
void test_build_parse_round_trip(void)
{
    static const embed_u8 DATA[8] = {0xFF, 0x00, 0x80, 0x7F, 0x55, 0xAA, 0x01, 0xFE};
    embed_u8 out[32];
    NemaTs2Frame f;

    embed_word n =
        protocore_nema_ts2_build(0x03, 0x13, NEMA_TS2_FT_DETECTOR, DATA, EMBED_SIZEOF(DATA), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(3u + EMBED_SIZEOF(DATA) + 2u, n);
    TEST_ASSERT_EQUAL_HEX8(0x03, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x13, out[1]);
    TEST_ASSERT_EQUAL_HEX8(NEMA_TS2_FT_DETECTOR, out[2]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out + 3, EMBED_SIZEOF(DATA));

    TEST_ASSERT_TRUE(protocore_nema_ts2_parse(out, n, &f));
    TEST_ASSERT_EQUAL_HEX8(0x03, f.address);
    TEST_ASSERT_EQUAL_HEX8(0x13, f.control);
    TEST_ASSERT_EQUAL_HEX8(NEMA_TS2_FT_DETECTOR, f.frame_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(DATA), f.data_len);
    TEST_ASSERT_EQUAL_PTR(out + 3, f.data); // aliases the input, never copied
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, f.data, EMBED_SIZEOF(DATA));
}

// A CRC-16 detects every single-bit error, which is the whole reason the cabinet bus carries one.
void test_parse_refuses_any_single_bit_error(void)
{
    static const embed_u8 DATA[5] = {0x10, 0x20, 0x30, 0x40, 0x50};
    embed_u8 good[16];
    embed_u8 bad[16];
    NemaTs2Frame f;

    embed_word n =
        protocore_nema_ts2_build(0x01, 0x02, NEMA_TS2_FT_CMD_MMU, DATA, EMBED_SIZEOF(DATA), good, EMBED_SIZEOF(good));
    TEST_ASSERT_EQUAL_UINT(10u, n);

    for (embed_word i = 0; i < n; i++)
    {
        for (int bit = 0; bit < 8; bit++)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
            bad[i] ^= (embed_u8)(1u << bit);
            TEST_ASSERT_FALSE(protocore_nema_ts2_parse(bad, n, &f));
        }
    }
}

// Fewer than address + control + frame type + a two-octet FCS is not a frame at all.
void test_parse_refuses_short_frames(void)
{
    embed_u8 out[16];
    NemaTs2Frame f;
    embed_word n = protocore_nema_ts2_build(0x01, 0x02, NEMA_TS2_FT_CMD_MMU, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(5u, n);

    for (embed_word shorter = 0; shorter < 5; shorter++)
    {
        TEST_ASSERT_FALSE(protocore_nema_ts2_parse(out, shorter, &f));
    }
    TEST_ASSERT_FALSE(protocore_nema_ts2_parse(EMBED_NULL, n, &f));
    TEST_ASSERT_FALSE(protocore_nema_ts2_parse(out, n, EMBED_NULL));
}

// A frame with no data is the shortest legal one: five octets, and no data pointer to follow.
void test_zero_length_data_frame(void)
{
    embed_u8 out[16];
    NemaTs2Frame f;
    embed_word n = protocore_nema_ts2_build(0x02, 0x33, NEMA_TS2_FT_CMD_MMU, EMBED_NULL, 0, out, EMBED_SIZEOF(out));

    TEST_ASSERT_EQUAL_UINT(5u, n);
    TEST_ASSERT_TRUE(protocore_nema_ts2_parse(out, n, &f));
    TEST_ASSERT_EQUAL_HEX8(0x02, f.address);
    TEST_ASSERT_EQUAL_HEX8(0x33, f.control);
    TEST_ASSERT_EQUAL_HEX8(NEMA_TS2_FT_CMD_MMU, f.frame_type);
    TEST_ASSERT_EQUAL_UINT(0u, f.data_len);
    TEST_ASSERT_NULL(f.data);
}

// A buffer that cannot hold the whole frame produces nothing, and a null data pointer is legal only
// at length zero.
void test_build_bounds(void)
{
    static const embed_u8 DATA[4] = {1, 2, 3, 4};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(0u, protocore_nema_ts2_build(0, 0, 0, DATA, EMBED_SIZEOF(DATA), out, 8)); // needs 9
    TEST_ASSERT_EQUAL_UINT(9u, protocore_nema_ts2_build(0, 0, 0, DATA, EMBED_SIZEOF(DATA), out, 9));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_nema_ts2_build(0, 0, 0, DATA, EMBED_SIZEOF(DATA), EMBED_NULL, 16));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_nema_ts2_build(0, 0, 0, EMBED_NULL, 4, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(5u, protocore_nema_ts2_build(0, 0, 0, EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
}

// An empty span folds nothing into the register. Thus the FCS is the init through the output stage:
// 0xFFFF reflected is 0xFFFF, XORed with 0xFFFF gives 0.
void test_crc_of_an_empty_span(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0000u, protocore_nema_ts2_crc(EMBED_NULL, 0));
}

// A status frame is its command frame plus 128 - the TS 2 convention the module documents.
void test_frame_type_response_offset(void)
{
    TEST_ASSERT_EQUAL_INT(NEMA_TS2_FT_CMD_LOADSWITCH + 128, NEMA_TS2_FT_STATUS_LOADSWITCH);
    TEST_ASSERT_NOT_EQUAL(NEMA_TS2_FT_CMD_MMU, NEMA_TS2_FT_DETECTOR);
    TEST_ASSERT_NOT_EQUAL(NEMA_TS2_FT_CMD_LOADSWITCH, NEMA_TS2_FT_CMD_MMU);
}
