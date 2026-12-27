// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Modbus Plus HDLC frame codec (services/fieldbus/mbplus/mbplus.h).
//
// The frame check sequence is CRC-16/X-25, the HDLC FCS of ISO/IEC 13239, cataloged by the CRC
// RevEng catalogue as CRC-16/IBM-SDLC:
//
// ```
//   width=16 poly=0x1021 init=0xffff refin=true refout=true xorout=0xffff check=0x906e
// ```
//
// test_published_check_value pins the catalogue's own check value, the CRC of the ASCII string
// "123456789". A reflected CRC is the one implementations most often get wrong in exactly the way
// a round-trip test cannot see, because building and checking with the same wrong polynomial still
// agrees with itself. Thus this single published number is what makes the codec interoperable.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/mbplus/mbplus.h"

#include <unity.h>

static embed_u8 mbplus_work[16]; // the borrow an entry takes; Mbplus never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// CRC RevEng catalogue, CRC-16/IBM-SDLC: check=0x906e over the nine ASCII digits "123456789".
void test_published_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    MbplusV.crc_args.bytes = CHECK;
    MbplusV.crc_args.len = EMBED_SIZEOF(CHECK);
    Mbplus.crc(mbplus_work);
    TEST_ASSERT_EQUAL_HEX16(0x906Eu, MbplusV.value);
    // init=0xffff and xorout=0xffff cancel over an empty message.
    MbplusV.crc_args.bytes = CHECK;
    MbplusV.crc_args.len = 0;
    Mbplus.crc(mbplus_work);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, MbplusV.value);
}

// ISO/IEC 13239 fixes the HDLC flag octet, and a Modbus Plus segment carries stations 1..64.
void test_published_constants(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x7Eu, MBPLUS_FLAG); // 0111 1110
    TEST_ASSERT_EQUAL_UINT8(64u, MBPLUS_MAX_STATION);
    TEST_ASSERT_EQUAL_HEX8(0x00u, MBPLUS_CTRL_DATA);
    TEST_ASSERT_EQUAL_HEX8(0x01u, MBPLUS_CTRL_TOKEN);
}

// A frame is 7E, address, control, payload, CRC low octet, CRC high octet, 7E, and the CRC covers
// the address through the last payload octet, not the flags.
void test_frame_layout(void)
{
    static const embed_u8 PAYLOAD[3] = {0x03, 0x00, 0x01}; // a Modbus read-holding-registers stub
    embed_u8 out[16];
    MbplusV.build_args.address = 5;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = EMBED_SIZEOF(PAYLOAD);
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    embed_word n = MbplusV.n;
    TEST_ASSERT_EQUAL_size_t(9u, n); // 1 + 1 + 1 + 3 + 2 + 1

    TEST_ASSERT_EQUAL_HEX8(0x7Eu, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x05u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[2]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, out + 3, EMBED_SIZEOF(PAYLOAD));
    TEST_ASSERT_EQUAL_HEX8(0x7Eu, out[8]);

    MbplusV.crc_args.bytes = out + 1;
    MbplusV.crc_args.len = 5;
    Mbplus.crc(mbplus_work);
    embed_u16 crc = MbplusV.value;                 // address + control + payload
    TEST_ASSERT_EQUAL_HEX8((embed_u8)crc, out[6]); // low octet first, the HDLC order
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(crc >> 8), out[7]);

    MbPlusFrame f;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
    MbplusV.parse_args.frame = out;
    MbplusV.parse_args.len = n;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_TRUE(MbplusV.ok);
    TEST_ASSERT_EQUAL_HEX8(5u, f.address);
    TEST_ASSERT_EQUAL_HEX8(MBPLUS_CTRL_DATA, f.control);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PAYLOAD), f.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, f.payload, EMBED_SIZEOF(PAYLOAD));
}

// A token pass carries no payload: flags, address, control, CRC, flag.
void test_token_frame_has_no_payload(void)
{
    embed_u8 out[16];
    MbplusV.build_args.address = 1;
    MbplusV.build_args.control = MBPLUS_CTRL_TOKEN;
    MbplusV.build_args.payload = EMBED_NULL;
    MbplusV.build_args.payload_len = 0;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    embed_word n = MbplusV.n;
    TEST_ASSERT_EQUAL_size_t(6u, n);
    TEST_ASSERT_EQUAL_HEX8(MBPLUS_CTRL_TOKEN, out[2]);

    MbPlusFrame f;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
    MbplusV.parse_args.frame = out;
    MbplusV.parse_args.len = n;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_TRUE(MbplusV.ok);
    TEST_ASSERT_EQUAL_HEX8(1u, f.address);
    TEST_ASSERT_EQUAL_HEX8(MBPLUS_CTRL_TOKEN, f.control);
    TEST_ASSERT_EQUAL_size_t(0u, f.payload_len);
    TEST_ASSERT_NULL(f.payload);
}

// Every address, control and payload length survives build then parse unchanged.
void test_round_trip(void)
{
    static const embed_u8 PAYLOAD[8] = {0x7E, 0x00, 0xFF, 0x7D, 0x5E, 0x01, 0x02, 0x03};
    for (embed_u8 addr = 1; addr <= MBPLUS_MAX_STATION; addr++)
    {
        for (embed_word len = 0; len <= EMBED_SIZEOF(PAYLOAD); len += 4)
        {
            embed_u8 frame[24];
            MbplusV.build_args.address = addr;
            MbplusV.build_args.control = MBPLUS_CTRL_DATA;
            MbplusV.build_args.payload = len ? PAYLOAD : EMBED_NULL;
            MbplusV.build_args.payload_len = len;
            MbplusV.build_args.out = frame;
            MbplusV.build_args.cap = EMBED_SIZEOF(frame);
            Mbplus.build(mbplus_work);
            embed_word n = MbplusV.n;
            TEST_ASSERT_EQUAL_size_t(len + 6u, n);

            MbPlusFrame f;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
            MbplusV.parse_args.frame = frame;
            MbplusV.parse_args.len = n;
            MbplusV.parse_args.out = &f;
            Mbplus.parse(mbplus_work);
            TEST_ASSERT_TRUE(MbplusV.ok);
            TEST_ASSERT_EQUAL_HEX8(addr, f.address);
            TEST_ASSERT_EQUAL_size_t(len, f.payload_len);
            if (len)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, f.payload, len);
            }
        }
    }
}

// A single-bit change in the address, control, payload or CRC breaks the check and the frame is
// dropped. This is the whole reason the data link carries a CRC-16 and not a parity octet.
void test_single_bit_corruption_is_refused(void)
{
    static const embed_u8 PAYLOAD[4] = {0x11, 0x22, 0x33, 0x44};
    embed_u8 frame[16];
    MbplusV.build_args.address = 9;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = EMBED_SIZEOF(PAYLOAD);
    MbplusV.build_args.out = frame;
    MbplusV.build_args.cap = EMBED_SIZEOF(frame);
    Mbplus.build(mbplus_work);
    embed_word len = MbplusV.n;

    for (embed_word i = 1; i + 1 < len; i++) // everything between the two flags
    {
        for (int bit = 0; bit < 8; bit++)
        {
            embed_u8 bad[16];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (len));
            bad[i] ^= (embed_u8)(1u << bit);
            MbPlusFrame f;
            MbplusV.parse_args.frame = bad;
            MbplusV.parse_args.len = len;
            MbplusV.parse_args.out = &f;
            Mbplus.parse(mbplus_work);
            TEST_ASSERT_FALSE(MbplusV.ok);
        }
    }
}

// Both flags must be present, and a frame shorter than flag/address/control/CRC/flag is refused.
void test_parse_rejects_bad_framing(void)
{
    static const embed_u8 PAYLOAD[2] = {0xAA, 0xBB};
    embed_u8 frame[16];
    MbplusV.build_args.address = 3;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = EMBED_SIZEOF(PAYLOAD);
    MbplusV.build_args.out = frame;
    MbplusV.build_args.cap = EMBED_SIZEOF(frame);
    Mbplus.build(mbplus_work);
    embed_word len = MbplusV.n;
    MbPlusFrame f;
    MbplusV.parse_args.frame = frame;
    MbplusV.parse_args.len = len;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_TRUE(MbplusV.ok);

    embed_u8 bad[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (len));
    bad[0] = 0x00;
    MbplusV.parse_args.frame = bad;
    MbplusV.parse_args.len = len;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_FALSE(MbplusV.ok); // no opening flag

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (len));
    bad[len - 1] = 0x00;
    MbplusV.parse_args.frame = bad;
    MbplusV.parse_args.len = len;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_FALSE(MbplusV.ok); // no closing flag

    MbplusV.parse_args.frame = frame;
    MbplusV.parse_args.len = 5;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_FALSE(MbplusV.ok); // shorter than the smallest frame
    MbplusV.parse_args.frame = EMBED_NULL;
    MbplusV.parse_args.len = len;
    MbplusV.parse_args.out = &f;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_FALSE(MbplusV.ok);
    MbplusV.parse_args.frame = frame;
    MbplusV.parse_args.len = len;
    MbplusV.parse_args.out = EMBED_NULL;
    Mbplus.parse(mbplus_work);
    TEST_ASSERT_FALSE(MbplusV.ok);
}

// The token walks 1, 2, ... max, then back to 1. Thus N steps from any station return to it and no
// station is ever skipped or visited twice in one lap.
void test_token_ring_rotation(void)
{
    static const embed_u8 MAX_STATIONS[3] = {1, 8, MBPLUS_MAX_STATION};
    for (embed_word m = 0; m < EMBED_SIZEOF(MAX_STATIONS) / EMBED_SIZEOF(MAX_STATIONS[0]); m++)
    {
        embed_u8 max = MAX_STATIONS[m];
        for (embed_u8 start = 1; start <= max; start++)
        {
            embed_u8 seen[MBPLUS_MAX_STATION + 1];
            EMBED_CALL(memor.set, MemoriaCfg, .dst = (seen), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(seen)));
            embed_u8 at = start;
            for (embed_u8 step = 0; step < max; step++)
            {
                TEST_ASSERT_TRUE(at >= 1 && at <= max);
                TEST_ASSERT_EQUAL_UINT8(0u, seen[at]); // no station twice in one lap
                seen[at] = 1;
                MbplusV.next_token_args.current = at;
                MbplusV.next_token_args.max_station = max;
                Mbplus.next_token(mbplus_work);
                at = MbplusV.value;
            }
            TEST_ASSERT_EQUAL_UINT8(start, at); // a full lap returns the token to its start
        }
    }

    // The wrap itself, and the fail-safe when no station is active.
    MbplusV.next_token_args.current = 1;
    MbplusV.next_token_args.max_station = MBPLUS_MAX_STATION;
    Mbplus.next_token(mbplus_work);
    TEST_ASSERT_EQUAL_UINT8(2u, MbplusV.value);
    MbplusV.next_token_args.current = MBPLUS_MAX_STATION;
    MbplusV.next_token_args.max_station = MBPLUS_MAX_STATION;
    Mbplus.next_token(mbplus_work);
    TEST_ASSERT_EQUAL_UINT8(1u, MbplusV.value);
    MbplusV.next_token_args.current = 0;
    MbplusV.next_token_args.max_station = 0;
    Mbplus.next_token(mbplus_work);
    TEST_ASSERT_EQUAL_UINT8(1u, MbplusV.value);
    // A station above the segment's highest active one hands the token back to the first.
    MbplusV.next_token_args.current = 50;
    MbplusV.next_token_args.max_station = 8;
    Mbplus.next_token(mbplus_work);
    TEST_ASSERT_EQUAL_UINT8(1u, MbplusV.value);
}

// Station 0 and station 65 are off the segment, and a buffer that cannot hold the whole frame
// yields 0 and not a frame with no closing flag.
void test_build_refuses_bad_arguments(void)
{
    static const embed_u8 PAYLOAD[2] = {0xAA, 0xBB};
    embed_u8 out[16];

    MbplusV.build_args.address = 0;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbplusV.n);
    MbplusV.build_args.address = 1;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(8u, MbplusV.n);
    MbplusV.build_args.address = 64;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(8u, MbplusV.n);
    MbplusV.build_args.address = 65;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbplusV.n);

    MbplusV.build_args.address = 1;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = 7;
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbplusV.n);
    MbplusV.build_args.address = 1;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = PAYLOAD;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = EMBED_NULL;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbplusV.n);
    MbplusV.build_args.address = 1;
    MbplusV.build_args.control = MBPLUS_CTRL_DATA;
    MbplusV.build_args.payload = EMBED_NULL;
    MbplusV.build_args.payload_len = 2;
    MbplusV.build_args.out = out;
    MbplusV.build_args.cap = EMBED_SIZEOF(out);
    Mbplus.build(mbplus_work);
    TEST_ASSERT_EQUAL_size_t(0u, MbplusV.n);
}
