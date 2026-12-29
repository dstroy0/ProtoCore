// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Zigbee EZSP / ASH framing codec (services/radio/zigbee/zigbee.h).
//
// test_ug101_rst_frame is the load-bearing case: the RST frame is the first thing a host ever sends
// an EmberZNet NCP, Silicon Labs UG101 prints it as C0 38 BC 7E, and the CRC half of that constant
// is derived here from the CRC-16/IBM-3740 definition step by step and not from this codec's
// output. test_crc16_catalog_check_value pins the same CRC to the check value the CRC catalogue
// publishes. Thus a wrong polynomial, init or bit order fails before any framing is examined.

#include "memoria_operor/memoria_operor.h"
#include "services/radio/zigbee/zigbee.h"

#include <unity.h>

static embed_u8 zigbee_work[16]; // the borrow an entry takes; Zigbee never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The nine ASCII octets every CRC catalogue entry publishes its check value over.
static const embed_u8 CHECK9[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

// CRC-16/IBM-3740 (poly 0x1021, init 0xFFFF, unreflected, no final XOR): check value 0x29B1.
void test_crc16_catalog_check_value(void)
{
    embed_u16 zigbee_value = Zigbee.ash_crc16(zigbee_work, CHECK9, EMBED_SIZEOF(CHECK9));
    TEST_ASSERT_EQUAL_HEX16(0x29B1u, zigbee_value);
}

// UG101: the RST frame carries control byte 0xC0 and no payload. Thus it goes out as C0 38 BC 7E.
//
// The CRC over the single octet 0xC0, from the definition (init 0xFFFF, XOR the octet into the high
// half, then eight shift-and-conditional-XOR-0x1021 steps):
//
// ```
//   0xFFFF ^ 0xC000                = 0x3FFF
//   <<1                            = 0x7FFE
//   <<1                            = 0xFFFC
//   <<1 = 0xFFF8 ^ 0x1021          = 0xEFD9
//   <<1 = 0xDFB2 ^ 0x1021          = 0xCF93
//   <<1 = 0x9F26 ^ 0x1021          = 0x8F07
//   <<1 = 0x1E0E ^ 0x1021          = 0x0E2F
//   <<1                            = 0x1C5E
//   <<1                            = 0x38BC
// ```
//
// and the CRC is sent most significant byte first: 38 BC.
void test_ug101_rst_frame(void)
{
    static const embed_u8 WANT[4] = {ASH_RST, 0x38, 0xBC, ASH_FLAG};
    embed_u16 zigbee_value = Zigbee.ash_crc16(zigbee_work, WANT, 1);
    TEST_ASSERT_EQUAL_HEX16(0x38BCu, zigbee_value);

    embed_u8 out[16];
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, ASH_RST, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(4, zigbee_value);
    TEST_ASSERT_EQUAL_MEMORY(WANT, out, 4);
}

// Append one octet with ASH stuffing. Thus a hand-built frame can be laid out octet by octet.
static void stuff(embed_u8 *out, embed_u16 *p, embed_u8 b)
{
    if (b == 0x7E || b == 0x7D || b == 0x11 || b == 0x13 || b == 0x18 || b == 0x1A)
    {
        out[(*p)++] = ASH_ESCAPE;
        out[(*p)++] = (embed_u8)(b ^ 0x20);
        return;
    }
    out[(*p)++] = b;
}

// The CRC covers the control byte then the payload, and rides most significant octet first. A frame
// hand-built that way decodes; the same frame with the two CRC octets swapped does not.
void test_crc_covers_control_then_payload_msb_first(void)
{
    static const embed_u8 JOINED[4] = {0x42, 0x01, 0x02, 0x03};
    embed_u16 zigbee_value = Zigbee.ash_crc16(zigbee_work, JOINED, EMBED_SIZEOF(JOINED));
    const embed_u16 crc = zigbee_value;
    TEST_ASSERT_TRUE((embed_u8)(crc >> 8) != (embed_u8)(crc & 0xFF)); // the swap has to be observable

    embed_u8 good[32];
    embed_u16 g = 0;
    for (embed_word i = 0; i < EMBED_SIZEOF(JOINED); i++)
    {
        stuff(good, &g, JOINED[i]);
    }
    stuff(good, &g, (embed_u8)(crc >> 8));
    stuff(good, &g, (embed_u8)(crc & 0xFF));
    good[g++] = ASH_FLAG;

    embed_u8 control = 0;
    embed_u8 back[32];
    embed_u16 back_len = 0;
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, good, g, &control, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT((int)g, zigbee_n);
    TEST_ASSERT_EQUAL_HEX8(0x42, control);
    TEST_ASSERT_EQUAL_UINT16(3, back_len);
    TEST_ASSERT_EQUAL_MEMORY(JOINED + 1, back, 3);

    embed_u8 swapped[32];
    embed_u16 s = 0;
    for (embed_word i = 0; i < EMBED_SIZEOF(JOINED); i++)
    {
        stuff(swapped, &s, JOINED[i]);
    }
    stuff(swapped, &s, (embed_u8)(crc & 0xFF));
    stuff(swapped, &s, (embed_u8)(crc >> 8));
    swapped[s++] = ASH_FLAG;
    zigbee_n = Zigbee.ash_frame_decode(zigbee_work, swapped, s, &control, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(-1, zigbee_n);

    // And the encoder lays out the same octets the hand-built frame does.
    embed_u8 out[32];
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x42, JOINED + 1, 3, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(g, zigbee_value);
    TEST_ASSERT_EQUAL_MEMORY(good, out, g);
}

// UG101 reserves six octets, each escaped as 0x7D followed by the octet XOR 0x20:
//
// ```
//   7E -> 7D 5E   7D -> 7D 5D   11 -> 7D 31   13 -> 7D 33   18 -> 7D 38   1A -> 7D 3A
// ```
void test_reserved_octets_are_escaped(void)
{
    static const embed_u8 RESERVED[6] = {0x7E, 0x7D, 0x11, 0x13, 0x18, 0x1A};
    static const embed_u8 WANT[12] = {0x7D, 0x5E, 0x7D, 0x5D, 0x7D, 0x31, 0x7D, 0x33, 0x7D, 0x38, 0x7D, 0x3A};

    embed_u8 out[48];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, 0x00, RESERVED, EMBED_SIZEOF(RESERVED), out, EMBED_SIZEOF(out));
    const embed_u16 n = zigbee_value;
    TEST_ASSERT_TRUE(n > 13);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[0]); // the control byte, not reserved
    TEST_ASSERT_EQUAL_MEMORY(WANT, out + 1, 12);
    TEST_ASSERT_EQUAL_HEX8(ASH_FLAG, out[n - 1]);
    for (embed_u16 i = 0; i + 1 < n; i++)
    {
        TEST_ASSERT_TRUE(out[i] != ASH_FLAG); // the delimiter appears exactly once, at the end
    }
}

// Encode then decode returns the control byte and the payload unchanged.
void test_frame_round_trip(void)
{
    static const embed_u8 PAYLOAD[8] = {0x7E, 0x00, 0x7D, 0x11, 0x13, 0x18, 0x1A, 0xFF};
    embed_u8 frame[64];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, 0x25, PAYLOAD, EMBED_SIZEOF(PAYLOAD), frame, EMBED_SIZEOF(frame));
    const embed_u16 n = zigbee_value;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 control = 0;
    embed_u8 back[64];
    embed_u16 back_len = 0;
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, frame, n, &control, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT((int)n, zigbee_n);
    TEST_ASSERT_EQUAL_HEX8(0x25, control);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(PAYLOAD), back_len);
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, back, EMBED_SIZEOF(PAYLOAD));
}

// A zero-length payload is a whole frame: control + CRC + flag, and it decodes back to zero bytes.
void test_empty_payload_round_trip(void)
{
    embed_u8 frame[16];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, ASH_RSTACK, EMBED_NULL, 0, frame, EMBED_SIZEOF(frame));
    const embed_u16 n = zigbee_value;
    TEST_ASSERT_EQUAL_UINT16(4, n);

    embed_u8 control = 0;
    embed_u8 back[16];
    embed_u16 back_len = 0xFFFF;
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, frame, n, &control, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(4, zigbee_n);
    TEST_ASSERT_EQUAL_HEX8(ASH_RSTACK, control);
    TEST_ASSERT_EQUAL_UINT16(0, back_len);
}

// One flipped bit anywhere in the frame body must fail the CRC.
void test_decode_rejects_a_corrupted_frame(void)
{
    static const embed_u8 PAYLOAD[5] = {0x00, 0x01, 0x02, 0x03, 0x04};
    embed_u8 frame[32];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, 0x35, PAYLOAD, EMBED_SIZEOF(PAYLOAD), frame, EMBED_SIZEOF(frame));
    const embed_u16 n = zigbee_value;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 control = 0;
    embed_u8 back[32];
    embed_u16 back_len = 0;
    for (embed_u16 i = 0; i + 1 < n; i++)
    {
        embed_u8 bad[32];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (n));
        bad[i] = (embed_u8)(bad[i] ^ 0x01);
        if (bad[i] == ASH_FLAG || bad[i] == ASH_ESCAPE)
        {
            continue; // a flip onto a delimiter changes the framing, not the CRC
        }
        int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, bad, n, &control, back, EMBED_SIZEOF(back), &back_len);
        TEST_ASSERT_EQUAL_INT(-1, zigbee_n);
    }
}

// Framing faults are told apart from "need more bytes": no flag yet is 0, a broken frame is -1.
void test_decode_framing_faults(void)
{
    embed_u8 control = 0;
    embed_u8 back[64];
    embed_u16 back_len = 0;

    static const embed_u8 NO_FLAG[4] = {0xC0, 0x38, 0xBC, 0x00};
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, NO_FLAG, EMBED_SIZEOF(NO_FLAG), &control, back,
                                           EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(0, zigbee_n);
    zigbee_n = Zigbee.ash_frame_decode(zigbee_work, NO_FLAG, 0, &control, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(0, zigbee_n);

    static const embed_u8 DANGLING[3] = {0xC0, ASH_ESCAPE, ASH_FLAG};
    zigbee_n = Zigbee.ash_frame_decode(zigbee_work, DANGLING, EMBED_SIZEOF(DANGLING), &control, back,
                                       EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(-1, zigbee_n);

    // Two octets cannot hold a control byte plus a two-octet CRC.
    static const embed_u8 TOO_SHORT[3] = {0xC0, 0x38, ASH_FLAG};
    zigbee_n = Zigbee.ash_frame_decode(zigbee_work, TOO_SHORT, EMBED_SIZEOF(TOO_SHORT), &control, back,
                                       EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(-1, zigbee_n);
}

// A payload larger than the caller's buffer is refused, not truncated into it.
void test_decode_refuses_a_short_payload_buffer(void)
{
    static const embed_u8 PAYLOAD[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 frame[32];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, 0x01, PAYLOAD, EMBED_SIZEOF(PAYLOAD), frame, EMBED_SIZEOF(frame));
    const embed_u16 n = zigbee_value;

    embed_u8 control = 0;
    embed_u8 small[4];
    embed_u16 back_len = 0;
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, frame, n, &control, small, EMBED_SIZEOF(small), &back_len);
    TEST_ASSERT_EQUAL_INT(-1, zigbee_n);
}

// The decoder consumes exactly up to and including the first flag, leaving the next frame in place.
void test_decode_consumes_one_frame_from_a_stream(void)
{
    static const embed_u8 A[2] = {0xAA, 0xBB};
    static const embed_u8 B[3] = {0x01, 0x02, 0x03};
    embed_u8 stream[64];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, 0x10, A, EMBED_SIZEOF(A), stream, EMBED_SIZEOF(stream));
    const embed_u16 na = zigbee_value;
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x20, B, EMBED_SIZEOF(B), stream + na,
                                           (embed_u16)(EMBED_SIZEOF(stream) - na));
    const embed_u16 nb = zigbee_value;
    TEST_ASSERT_TRUE(na > 0 && nb > 0);

    embed_u8 control = 0;
    embed_u8 back[32];
    embed_u16 back_len = 0;
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, stream, (embed_u16)(na + nb), &control, back,
                                           EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT((int)na, zigbee_n);
    TEST_ASSERT_EQUAL_HEX8(0x10, control);
    TEST_ASSERT_EQUAL_MEMORY(A, back, EMBED_SIZEOF(A));

    zigbee_n = Zigbee.ash_frame_decode(zigbee_work, stream + na, nb, &control, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT((int)nb, zigbee_n);
    TEST_ASSERT_EQUAL_HEX8(0x20, control);
    TEST_ASSERT_EQUAL_MEMORY(B, back, EMBED_SIZEOF(B));
}

// Encode refuses a payload past the configured maximum, a null payload with a length, and a buffer
// one octet short of the exact frame.
void test_encode_bounds(void)
{
    embed_u8 big[PROTOCORE_ZIGBEE_MAX_DATA + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x41), .bytes = (EMBED_SIZEOF(big)));
    embed_u8 out[PROTOCORE_ZIGBEE_MAX_DATA * 2 + 8];
    embed_u16 zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x00, big, EMBED_SIZEOF(big), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, zigbee_value);
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x00, EMBED_NULL, 4, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, zigbee_value);
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x00, big, 4, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, zigbee_value);

    static const embed_u8 SMALL[4] = {1, 2, 3, 4};
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x00, SMALL, EMBED_SIZEOF(SMALL), out, EMBED_SIZEOF(out));
    const embed_u16 exact = zigbee_value;
    TEST_ASSERT_TRUE(exact >= 8); // control + 4 payload + CRC(2) + flag
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x00, SMALL, EMBED_SIZEOF(SMALL), out, (embed_u16)(exact - 1));
    TEST_ASSERT_EQUAL_UINT16(0, zigbee_value);
    zigbee_value = Zigbee.ash_frame_encode(zigbee_work, 0x00, SMALL, EMBED_SIZEOF(SMALL), out, exact);
    TEST_ASSERT_EQUAL_UINT16(exact, zigbee_value);
}

// A null raw pointer is reported as "nothing to frame yet", never dereferenced.
void test_decode_null_input(void)
{
    embed_u8 back[8];
    embed_u16 back_len = 0;
    int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, EMBED_NULL, 8, EMBED_NULL, back, EMBED_SIZEOF(back), &back_len);
    TEST_ASSERT_EQUAL_INT(0, zigbee_n);
}

// A buffer that is short of the frame gets no part of it, whatever octet comes at its end. The payload has octets with
// an escape and octets with none.
void test_encode_refuses_each_short_buffer(void)
{
    static const embed_u8 MIXED[6] = {0x01, 0x7E, 0x02, 0x11, 0x7D, 0x03};
    static const embed_u8 CONTROLS[2] = {0x00, 0x7E};
    for (embed_word at = 0u; at < EMBED_SIZEOF(CONTROLS); at++)
    {
        for (embed_u16 size = 0u; size <= EMBED_SIZEOF(MIXED); size++)
        {
            embed_u8 out[32];
            const embed_u16 whole =
                Zigbee.ash_frame_encode(zigbee_work, CONTROLS[at], MIXED, size, out, EMBED_SIZEOF(out));
            TEST_ASSERT_TRUE(whole > 0u);
            for (embed_u16 cap = 0u; cap < whole; cap++)
            {
                TEST_ASSERT_EQUAL_UINT16(0u, Zigbee.ash_frame_encode(zigbee_work, CONTROLS[at], MIXED, size, out, cap));
            }
        }
    }
}

// A frame of more octets than a frame can have is a fault, and a caller can leave out the control and the length.
void test_decode_a_long_frame_and_no_place_for_the_answers(void)
{
    embed_u8 raw[PROTOCORE_ZIGBEE_MAX_DATA + 5];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = raw, .val = (embed_u8)0x41, .bytes = EMBED_SIZEOF(raw));
    raw[EMBED_SIZEOF(raw) - 1u] = 0x7E;
    embed_u8 back[PROTOCORE_ZIGBEE_MAX_DATA];
    TEST_ASSERT_EQUAL_INT(-1, Zigbee.ash_frame_decode(zigbee_work, raw, EMBED_SIZEOF(raw), EMBED_NULL, back,
                                                      EMBED_SIZEOF(back), EMBED_NULL));

    static const embed_u8 PAYLOAD[2] = {0x55, 0x66};
    embed_u8 out[16];
    const embed_u16 whole =
        Zigbee.ash_frame_encode(zigbee_work, 0x25, PAYLOAD, EMBED_SIZEOF(PAYLOAD), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(
        whole, Zigbee.ash_frame_decode(zigbee_work, out, whole, EMBED_NULL, back, EMBED_SIZEOF(back), EMBED_NULL));
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, back, EMBED_SIZEOF(PAYLOAD));
}
