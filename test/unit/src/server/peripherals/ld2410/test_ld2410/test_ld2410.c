// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HLK-LD2410 mmWave radar codec (server/peripherals/ld2410/ld2410.h).
//
// The source document is the "HLK-LD2410 Human presence sensing module - Serial communication protocol" of Hi-Link,
// V1.02. It prints whole frames in hex. Sec 2.2.1 has the enable-configuration command and its ACK, and 2.2.2 has
// end configuration. Sec 2.2.5 and 2.2.6 have engineering mode on and off, and 2.2.11 has restart. Sec 2.3.2 has one
// normal-mode report frame and one engineering-mode report frame.
//
// test_v102_published_report_frames is the most important case. Those two report frames are the only published
// octets that put a value in each field of the payload at once. The case decodes them field by field. Thus it proves
// that the offsets, the little-endian distances and the engineering block are where the document puts them.

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/ld2410/ld2410.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// V1.02 sec 2.3.2, "Report data in normal working mode":
//
// ```
//   F4 F3 F2 F1 | 0D 00 | 02 AA 02 51 00 00 00 00 3B 00 00 55 00 | F8 F7 F6 F5
// ```
//
// The payload follows Table 9 and Table 11. It has data type 0x02, head 0xAA, the target state, the 2-octet moving
// distance and the moving energy. Then it has the 2-octet stationary distance, the stationary energy, and the 2-octet
// detection distance. Then it has tail 0x55 and check 0x00. Distances are little-endian. Thus 51 00 is 0x0051 = 81 cm.
static const embed_u8 BASIC[23] = {0xF4, 0xF3, 0xF2, 0xF1, 0x0D, 0x00, 0x02, 0xAA, 0x02, 0x51, 0x00, 0x00,
                                   0x00, 0x00, 0x3B, 0x00, 0x00, 0x55, 0x00, 0xF8, 0xF7, 0xF6, 0xF5};

// V1.02 sec 2.3.2, "Report data in engineering mode":
//
// ```
//   F4 F3 F2 F1 | 23 00 | 01 AA 03 1E 00 3C 00 00 39 00 00 08 08
//                         3C 22 05 03 03 04 03 06 05
//                         00 00 39 10 13 06 06 08 04
//                         03 05 55 00 | F8 F7 F6 F5
// ```
//
// Table 13 appends the two maximum gate numbers, nine moving gate energies, nine stationary gate
// energies and the retained octets to the basic payload.
static const embed_u8 ENGINEERING[45] = {0xF4, 0xF3, 0xF2, 0xF1, 0x23, 0x00, 0x01, 0xAA, 0x03, 0x1E, 0x00, 0x3C,
                                         0x00, 0x00, 0x39, 0x00, 0x00, 0x08, 0x08, 0x3C, 0x22, 0x05, 0x03, 0x03,
                                         0x04, 0x03, 0x06, 0x05, 0x00, 0x00, 0x39, 0x10, 0x13, 0x06, 0x06, 0x08,
                                         0x04, 0x03, 0x05, 0x55, 0x00, 0xF8, 0xF7, 0xF6, 0xF5};

void test_v102_published_report_frames(void)
{
    Ld2410Report r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(r)));
    Ld2410.parse_report_args.frame = BASIC;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, r.engineering);
    TEST_ASSERT_EQUAL_UINT8(LD2410_STATE_STATIC, r.state); // 0x02, Table 12 "Stationary target"
    TEST_ASSERT_EQUAL_UINT16(81u, r.moving_cm);            // 0x0051
    TEST_ASSERT_EQUAL_UINT8(0u, r.moving_energy);
    TEST_ASSERT_EQUAL_UINT16(0u, r.static_cm);
    TEST_ASSERT_EQUAL_UINT8(0x3Bu, r.static_energy); // 59
    TEST_ASSERT_EQUAL_UINT16(0u, r.detect_cm);
    // no engineering block in a 0x02 frame
    TEST_ASSERT_EQUAL_UINT8(0u, r.max_moving_gate);
    TEST_ASSERT_EQUAL_UINT8(0u, r.max_static_gate);
    TEST_ASSERT_EQUAL_UINT8(0u, r.light);
    TEST_ASSERT_EQUAL_UINT8(0u, r.out_pin);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(r)));
    Ld2410.parse_report_args.frame = ENGINEERING;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(ENGINEERING);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, r.engineering);
    TEST_ASSERT_EQUAL_UINT8(LD2410_STATE_BOTH, r.state); // 0x03
    TEST_ASSERT_EQUAL_UINT16(30u, r.moving_cm);          // 0x001E
    TEST_ASSERT_EQUAL_UINT8(0x3Cu, r.moving_energy);     // 60
    TEST_ASSERT_EQUAL_UINT16(0u, r.static_cm);
    TEST_ASSERT_EQUAL_UINT8(0x39u, r.static_energy); // 57
    TEST_ASSERT_EQUAL_UINT16(0u, r.detect_cm);
    TEST_ASSERT_EQUAL_UINT8(8u, r.max_moving_gate);
    TEST_ASSERT_EQUAL_UINT8(8u, r.max_static_gate);
    static const embed_u8 MOVING[LD2410_MAX_GATES] = {0x3C, 0x22, 0x05, 0x03, 0x03, 0x04, 0x03, 0x06, 0x05};
    static const embed_u8 STATIC[LD2410_MAX_GATES] = {0x00, 0x00, 0x39, 0x10, 0x13, 0x06, 0x06, 0x08, 0x04};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MOVING, r.moving_gate_energy, LD2410_MAX_GATES);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(STATIC, r.static_gate_energy, LD2410_MAX_GATES);
    TEST_ASSERT_EQUAL_UINT8(0x03u, r.light);
    TEST_ASSERT_EQUAL_UINT8(0x05u, r.out_pin);

    // The document's own consistency check: the reported moving energy is gate 0's, and the
    // stationary energy is the largest gate's, which is gate 2 at 0x39.
    TEST_ASSERT_EQUAL_UINT8(r.moving_energy, r.moving_gate_energy[0]);
    TEST_ASSERT_EQUAL_UINT8(r.static_energy, r.static_gate_energy[2]);
}

// Table 8: the intra-frame length is 0x0D for a basic frame and 0x23 for an engineering one, and
// the whole frame is 4 + 2 + length + 4.
void test_v102_frame_lengths(void)
{
    TEST_ASSERT_EQUAL_size_t(4u + 2u + 0x0Du + 4u, EMBED_SIZEOF(BASIC));
    TEST_ASSERT_EQUAL_size_t(4u + 2u + 0x23u + 4u, EMBED_SIZEOF(ENGINEERING));
    TEST_ASSERT_EQUAL_UINT8(0x0Du, BASIC[4]);
    TEST_ASSERT_EQUAL_UINT8(0x23u, ENGINEERING[4]);
    TEST_ASSERT_TRUE(EMBED_SIZEOF(ENGINEERING) <= LD2410_FRAME_MAX);
}

// Table 12 assigns 0x00 no target, 0x01 moving, 0x02 stationary, 0x03 both. Presence follows the
// state and the distance helper picks the field the state names.
void test_v102_target_state_drives_presence_and_distance(void)
{
    Ld2410Report r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(r)));
    r.moving_cm = 111u;
    r.static_cm = 222u;

    r.state = LD2410_STATE_NONE;
    Ld2410.present_args.r = &r;
    Ld2410.present(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.distance_cm_args.r = &r;
    Ld2410.distance_cm(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_UINT16(0u, Ld2410.cm);

    r.state = LD2410_STATE_MOVING;
    Ld2410.present_args.r = &r;
    Ld2410.present(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    Ld2410.distance_cm_args.r = &r;
    Ld2410.distance_cm(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_UINT16(111u, Ld2410.cm);

    r.state = LD2410_STATE_STATIC;
    Ld2410.present_args.r = &r;
    Ld2410.present(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    Ld2410.distance_cm_args.r = &r;
    Ld2410.distance_cm(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_UINT16(222u, Ld2410.cm);

    // Both targets present: the sensor tracks the moving target.
    r.state = LD2410_STATE_BOTH;
    Ld2410.present_args.r = &r;
    Ld2410.present(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    Ld2410.distance_cm_args.r = &r;
    Ld2410.distance_cm(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_UINT16(111u, Ld2410.cm);

    Ld2410.present_args.r = EMBED_NULL;
    Ld2410.present(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.distance_cm_args.r = EMBED_NULL;
    Ld2410.distance_cm(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_UINT16(0u, Ld2410.cm);
}

// Each guard of sec 2.3.1: the frame header, a length equal to the buffer, the footer, the data-type octet,
// the 0xAA head and the 0x55 tail.
void test_malformed_report_frames_are_refused(void)
{
    Ld2410Report r;
    embed_u8 bad[EMBED_SIZEOF(ENGINEERING)];

    Ld2410.parse_report_args.frame = EMBED_NULL;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.parse_report_args.frame = BASIC;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = EMBED_NULL;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.parse_report_args.frame = BASIC;
    Ld2410.parse_report_args.len = 22u;
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok); // length disagrees with the buffer
    Ld2410.parse_report_args.frame = BASIC;
    Ld2410.parse_report_args.len = 12u;
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok); // shorter than the smallest frame

    for (embed_word k = 0; k < 4u; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
        bad[k] ^= 0xFFu; // header octet
        Ld2410.parse_report_args.frame = bad;
        Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
        Ld2410.parse_report_args.out = &r;
        Ld2410.parse_report(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
        bad[19u + k] ^= 0xFFu; // footer octet
        Ld2410.parse_report_args.frame = bad;
        Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
        Ld2410.parse_report_args.out = &r;
        Ld2410.parse_report(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
    bad[6] = 0x03u; // Table 10 defines only 0x01 and 0x02
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
    bad[6] = 0x01u; // engineering type with the basic length
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (ENGINEERING), .bytes = (EMBED_SIZEOF(ENGINEERING)));
    bad[6] = 0x02u; // basic type with the engineering length
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(ENGINEERING);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
    bad[7] = 0x00u; // intra-frame head marker
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
    bad[17] = 0x00u; // tail
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (ENGINEERING), .bytes = (EMBED_SIZEOF(ENGINEERING)));
    bad[39] = 0x00u; // engineering tail
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(ENGINEERING);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
    bad[4] = 0x0Cu; // the length no longer frames the buffer
    Ld2410.parse_report_args.frame = bad;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
}

// The reassembler must find a frame in a stream that starts mid-noise, and must not report one
// until the last octet arrived.
static void feed_noise(Ld2410Stream *s, Ld2410Report *r)
{
    static const embed_u8 NOISE[] = {0x00, 0xF4, 0xF3, 0x11, 0xFF, 0xF4, 0x00, 0x5A};
    for (embed_word i = 0; i < EMBED_SIZEOF(NOISE); i++)
    {
        Ld2410.stream_push_args.s = s;
        Ld2410.stream_push_args.byte = NOISE[i];
        Ld2410.stream_push_args.out = r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
}

void test_stream_resyncs_past_noise_and_reports_once(void)
{
    Ld2410Stream s;
    Ld2410Report r;
    Ld2410.stream_reset_args.s = &s;
    Ld2410.stream_reset(protocore_ld2410_span());

    feed_noise(&s, &r);
    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(BASIC); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = BASIC[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE_MESSAGE(Ld2410.ok, "reported before the last octet");
    }
    Ld2410.stream_push_args.s = &s;
    Ld2410.stream_push_args.byte = BASIC[EMBED_SIZEOF(BASIC) - 1u];
    Ld2410.stream_push_args.out = &r;
    Ld2410.stream_push(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT16(81u, r.moving_cm);
    TEST_ASSERT_EQUAL_UINT8(LD2410_STATE_STATIC, r.state);

    // The stream is back in sync for the next frame, also for a different frame kind.
    feed_noise(&s, &r);
    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(ENGINEERING); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = ENGINEERING[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    Ld2410.stream_push_args.s = &s;
    Ld2410.stream_push_args.byte = ENGINEERING[EMBED_SIZEOF(ENGINEERING) - 1u];
    Ld2410.stream_push_args.out = &r;
    Ld2410.stream_push(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, r.engineering);
    TEST_ASSERT_EQUAL_UINT16(30u, r.moving_cm);
}

// A header partly repeated inside the noise must not desynchronize the search: F4 F3 F2 F1 has
// distinct octets. Thus a false start restarts the match at most at the first one.
void test_stream_handles_a_partial_header_before_the_real_one(void)
{
    Ld2410Stream s;
    Ld2410Report r;
    Ld2410.stream_reset_args.s = &s;
    Ld2410.stream_reset(protocore_ld2410_span());

    static const embed_u8 PARTIAL[] = {0xF4, 0xF3, 0xF2, 0xF4, 0xF4, 0xF3};
    for (embed_word i = 0; i < EMBED_SIZEOF(PARTIAL); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = PARTIAL[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(BASIC); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = BASIC[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    Ld2410.stream_push_args.s = &s;
    Ld2410.stream_push_args.byte = BASIC[EMBED_SIZEOF(BASIC) - 1u];
    Ld2410.stream_push_args.out = &r;
    Ld2410.stream_push(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT16(81u, r.moving_cm);
}

// The reassembler drops a length field larger than its buffer, and does not write past the buffer. The stream then
// decodes the next real frame.
void test_stream_drops_an_absurd_length_and_recovers(void)
{
    Ld2410Stream s;
    Ld2410Report r;
    Ld2410.stream_reset_args.s = &s;
    Ld2410.stream_reset(protocore_ld2410_span());

    static const embed_u8 OVERSIZE[6] = {0xF4, 0xF3, 0xF2, 0xF1, 0xFF, 0xFF};
    for (embed_word i = 0; i < EMBED_SIZEOF(OVERSIZE); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = OVERSIZE[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    TEST_ASSERT_EQUAL_UINT16(0u, s.pos);
    TEST_ASSERT_EQUAL_UINT8(0u, s.phase);

    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(BASIC); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = BASIC[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    Ld2410.stream_push_args.s = &s;
    Ld2410.stream_push_args.byte = BASIC[EMBED_SIZEOF(BASIC) - 1u];
    Ld2410.stream_push_args.out = &r;
    Ld2410.stream_push(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
}

// The reassembler drops a frame whose body fails the parser. It then finds the next frame, and does not stop on the
// bad one.
void test_stream_drops_a_bad_frame_and_keeps_going(void)
{
    Ld2410Stream s;
    Ld2410Report r;
    embed_u8 bad[EMBED_SIZEOF(BASIC)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (BASIC), .bytes = (EMBED_SIZEOF(BASIC)));
    bad[7] = 0x00u; // no 0xAA head marker

    Ld2410.stream_reset_args.s = &s;
    Ld2410.stream_reset(protocore_ld2410_span());
    for (embed_word i = 0; i < EMBED_SIZEOF(bad); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = bad[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(BASIC); i++)
    {
        Ld2410.stream_push_args.s = &s;
        Ld2410.stream_push_args.byte = BASIC[i];
        Ld2410.stream_push_args.out = &r;
        Ld2410.stream_push(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }
    Ld2410.stream_push_args.s = &s;
    Ld2410.stream_push_args.byte = BASIC[EMBED_SIZEOF(BASIC) - 1u];
    Ld2410.stream_push_args.out = &r;
    Ld2410.stream_push(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
}

// V1.02 sec 2.2: every command frame the document prints, octet for octet.
void test_v102_published_command_frames(void)
{
    embed_u8 buf[24];

    // 2.2.1 enable configuration: word 0x00FF, value 0x0001
    static const embed_u8 ENABLE[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xFF,
                                        0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_config_enable_args.buf = buf;
    Ld2410.cmd_config_enable_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_config_enable(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(14u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ENABLE, buf, 14u);

    // 2.2.2 end configuration: word 0x00FE, no value
    static const embed_u8 END[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0xFE, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_config_end_args.buf = buf;
    Ld2410.cmd_config_end_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_config_end(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(12u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(END, buf, 12u);

    // 2.2.5 enable engineering mode: word 0x0062
    static const embed_u8 ENG_ON[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0x62, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_engineering_args.buf = buf;
    Ld2410.cmd_engineering_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_engineering_args.on = EMBED_TRUE;
    Ld2410.cmd_engineering(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(12u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ENG_ON, buf, 12u);

    // 2.2.6 close engineering mode: word 0x0063
    static const embed_u8 ENG_OFF[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0x63, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_engineering_args.buf = buf;
    Ld2410.cmd_engineering_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_engineering_args.on = EMBED_FALSE;
    Ld2410.cmd_engineering(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(12u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ENG_OFF, buf, 12u);

    // 2.2.11 restart the module: word 0x00A3
    static const embed_u8 RESTART[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0xA3, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_restart_args.buf = buf;
    Ld2410.cmd_restart_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_restart(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(12u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RESTART, buf, 12u);
}

// The LD2410B extends the same envelope. Its commands follow the identical Table 2 layout: header,
// little-endian frame data length of (2 + value octets), little-endian command word, value, MFR.
void test_ld2410b_command_frames_follow_the_same_envelope(void)
{
    embed_u8 buf[24];

    // Bluetooth on / off: word 0x00A4, value 0x0001 / 0x0000
    static const embed_u8 BT_ON[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xA4,
                                       0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01};
    static const embed_u8 BT_OFF[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xA4,
                                        0x00, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_bluetooth_args.buf = buf;
    Ld2410.cmd_bluetooth_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_bluetooth_args.on = EMBED_TRUE;
    Ld2410.cmd_bluetooth(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(14u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BT_ON, buf, 14u);
    Ld2410.cmd_bluetooth_args.buf = buf;
    Ld2410.cmd_bluetooth_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_bluetooth_args.on = EMBED_FALSE;
    Ld2410.cmd_bluetooth(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(14u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BT_OFF, buf, 14u);

    // Get MAC: word 0x00A5, value 0x0001
    static const embed_u8 MAC[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xA5,
                                     0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_get_mac_args.buf = buf;
    Ld2410.cmd_get_mac_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_get_mac(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(14u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MAC, buf, 14u);

    // Set Bluetooth password: word 0x00A9, six octets in natural order. The factory default is the
    // ASCII "HiLink" = 48 69 4C 69 6E 6B.
    static const embed_u8 PWD[18] = {0xFD, 0xFC, 0xFB, 0xFA, 0x08, 0x00, 0xA9, 0x00, 0x48,
                                     0x69, 0x4C, 0x69, 0x6E, 0x6B, 0x04, 0x03, 0x02, 0x01};
    Ld2410.cmd_set_bt_password_args.buf = buf;
    Ld2410.cmd_set_bt_password_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_set_bt_password_args.password = "HiLink";
    Ld2410.cmd_set_bt_password(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(18u, Ld2410.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PWD, buf, 18u);
    Ld2410.cmd_set_bt_password_args.buf = buf;
    Ld2410.cmd_set_bt_password_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_set_bt_password_args.password = EMBED_NULL;
    Ld2410.cmd_set_bt_password(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
}

// Every command encoder writes nothing into a buffer that cannot hold the whole frame.
void test_command_encoders_fail_closed(void)
{
    embed_u8 buf[24];
    Ld2410.cmd_config_enable_args.buf = EMBED_NULL;
    Ld2410.cmd_config_enable_args.cap = EMBED_SIZEOF(buf);
    Ld2410.cmd_config_enable(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_config_enable_args.buf = buf;
    Ld2410.cmd_config_enable_args.cap = 13u;
    Ld2410.cmd_config_enable(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_config_enable_args.buf = buf;
    Ld2410.cmd_config_enable_args.cap = 14u;
    Ld2410.cmd_config_enable(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(14u, Ld2410.n);
    Ld2410.cmd_config_end_args.buf = buf;
    Ld2410.cmd_config_end_args.cap = 11u;
    Ld2410.cmd_config_end(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_config_end_args.buf = buf;
    Ld2410.cmd_config_end_args.cap = 12u;
    Ld2410.cmd_config_end(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(12u, Ld2410.n);
    Ld2410.cmd_engineering_args.buf = buf;
    Ld2410.cmd_engineering_args.cap = 11u;
    Ld2410.cmd_engineering_args.on = EMBED_TRUE;
    Ld2410.cmd_engineering(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_restart_args.buf = buf;
    Ld2410.cmd_restart_args.cap = 11u;
    Ld2410.cmd_restart(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_bluetooth_args.buf = buf;
    Ld2410.cmd_bluetooth_args.cap = 13u;
    Ld2410.cmd_bluetooth_args.on = EMBED_TRUE;
    Ld2410.cmd_bluetooth(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_get_mac_args.buf = buf;
    Ld2410.cmd_get_mac_args.cap = 13u;
    Ld2410.cmd_get_mac(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
    Ld2410.cmd_set_bt_password_args.buf = buf;
    Ld2410.cmd_set_bt_password_args.cap = 17u;
    Ld2410.cmd_set_bt_password_args.password = "HiLink";
    Ld2410.cmd_set_bt_password(protocore_ld2410_span());
    TEST_ASSERT_EQUAL_size_t(0u, Ld2410.n);
}

// V1.02 Table 5: the command word of an ACK is the command word of the request with 0x0100 set. A 2-octet status
// follows it. The case decodes the two published ACKs.
void test_v102_published_ack_frames(void)
{
    // 2.2.1 enable-configuration ACK: status 0, protocol version 0x0001, buffer size 0x0040
    static const embed_u8 ENABLE_ACK[18] = {0xFD, 0xFC, 0xFB, 0xFA, 0x08, 0x00, 0xFF, 0x01, 0x00,
                                            0x00, 0x01, 0x00, 0x40, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410Ack a;
    Ld2410.parse_ack_args.frame = ENABLE_ACK;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(ENABLE_ACK);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_HEX16(0x01FFu, a.command); // 0x00FF | 0x0100
    TEST_ASSERT_EQUAL_HEX16(0x0000u, a.status);
    Ld2410.ack_ok_args.ack = &a;
    Ld2410.ack_ok(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_size_t(4u, a.payload_len);
    static const embed_u8 PAYLOAD[4] = {0x01, 0x00, 0x40, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, a.payload, 4u);

    // 2.2.2 end-configuration ACK: status 0, no further data
    static const embed_u8 END_ACK[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xFE,
                                         0x01, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410.parse_ack_args.frame = END_ACK;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(END_ACK);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_HEX16(0x01FEu, a.command);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, a.status);
    TEST_ASSERT_EQUAL_size_t(0u, a.payload_len);
    TEST_ASSERT_NULL(a.payload);
    Ld2410.ack_ok_args.ack = &a;
    Ld2410.ack_ok(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);

    // "0 success, 1 failure": a non-zero status is not an accepted command.
    embed_u8 fail[14];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (fail), .src = (END_ACK), .bytes = (EMBED_SIZEOF(END_ACK)));
    fail[8] = 0x01u;
    Ld2410.parse_ack_args.frame = fail;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(fail);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0001u, a.status);
    Ld2410.ack_ok_args.ack = &a;
    Ld2410.ack_ok(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.ack_ok_args.ack = EMBED_NULL;
    Ld2410.ack_ok(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
}

// The get-MAC reply is command word 0x01A5 with six address octets after the status. The document
// does not print one. Thus the octets below are arbitrary and the property asserted is that they come
// back in wire order. Only a successful reply to that word yields a MAC at all.
void test_get_mac_ack_yields_the_address(void)
{
    static const embed_u8 MAC_ACK[20] = {0xFD, 0xFC, 0xFB, 0xFA, 0x0A, 0x00, 0xA5, 0x01, 0x00, 0x00,
                                         0x8F, 0x27, 0x2E, 0x1A, 0xCB, 0x36, 0x04, 0x03, 0x02, 0x01};
    Ld2410Ack a;
    embed_u8 mac[6] = {0};
    Ld2410.parse_ack_args.frame = MAC_ACK;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(MAC_ACK);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_HEX16(0x01A5u, a.command);
    TEST_ASSERT_EQUAL_size_t(6u, a.payload_len);
    Ld2410.ack_mac_args.ack = &a;
    Ld2410.ack_mac_args.mac = mac;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    static const embed_u8 WANT[6] = {0x8F, 0x27, 0x2E, 0x1A, 0xCB, 0x36};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, mac, 6u);

    // A failed get-MAC, a different command word, and a short payload all yield nothing.
    embed_u8 bad[20];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (MAC_ACK), .bytes = (EMBED_SIZEOF(MAC_ACK)));
    bad[8] = 0x01u; // status failure
    Ld2410.parse_ack_args.frame = bad;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(bad);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    Ld2410.ack_mac_args.ack = &a;
    Ld2410.ack_mac_args.mac = mac;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (MAC_ACK), .bytes = (EMBED_SIZEOF(MAC_ACK)));
    bad[6] = 0xA4u; // the Bluetooth-enable ACK, not get-MAC
    Ld2410.parse_ack_args.frame = bad;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(bad);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    Ld2410.ack_mac_args.ack = &a;
    Ld2410.ack_mac_args.mac = mac;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    Ld2410.ack_mac_args.ack = EMBED_NULL;
    Ld2410.ack_mac_args.mac = mac;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.ack_mac_args.ack = &a;
    Ld2410.ack_mac_args.mac = EMBED_NULL;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    // A MAC is six octets. Thus a payload of five, or a length with no payload, gives no MAC.
    a.command = 0x01A5u;
    a.status = 0u;
    a.payload = MAC_ACK + 10;
    a.payload_len = 5u;
    Ld2410.ack_mac_args.ack = &a;
    Ld2410.ack_mac_args.mac = mac;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    a.payload = EMBED_NULL;
    a.payload_len = 6u;
    Ld2410.ack_mac(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
}

// Table 4: header, an intra-frame length that frames the buffer exactly, and the MFR footer. An
// ACK also carries at least the command word and the status. Thus its length is at least 4.
void test_malformed_ack_frames_are_refused(void)
{
    static const embed_u8 GOOD[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xFE,
                                      0x01, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01};
    Ld2410Ack a;
    embed_u8 bad[14];

    Ld2410.parse_ack_args.frame = EMBED_NULL;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.parse_ack_args.frame = GOOD;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
    Ld2410.parse_ack_args.out = EMBED_NULL;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410.parse_ack_args.frame = GOOD;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    Ld2410.parse_ack_args.frame = GOOD;
    Ld2410.parse_ack_args.len = 13u;
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok); // shorter than the smallest ACK

    for (embed_word k = 0; k < 4u; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (GOOD), .bytes = (EMBED_SIZEOF(GOOD)));
        bad[k] ^= 0xFFu;
        Ld2410.parse_ack_args.frame = bad;
        Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
        Ld2410.parse_ack_args.out = &a;
        Ld2410.parse_ack(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (GOOD), .bytes = (EMBED_SIZEOF(GOOD)));
        bad[10u + k] ^= 0xFFu;
        Ld2410.parse_ack_args.frame = bad;
        Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
        Ld2410.parse_ack_args.out = &a;
        Ld2410.parse_ack(protocore_ld2410_span());
        TEST_ASSERT_FALSE(Ld2410.ok);
    }

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (GOOD), .bytes = (EMBED_SIZEOF(GOOD)));
    bad[4] = 0x03u; // below the command word plus status
    Ld2410.parse_ack_args.frame = bad;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (GOOD), .bytes = (EMBED_SIZEOF(GOOD)));
    bad[4] = 0x06u; // a length the buffer cannot hold
    Ld2410.parse_ack_args.frame = bad;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(GOOD);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);

    // A report frame is not an ACK: the two envelopes never accept each other's frames.
    Ld2410.parse_ack_args.frame = BASIC;
    Ld2410.parse_ack_args.len = EMBED_SIZEOF(BASIC);
    Ld2410.parse_ack_args.out = &a;
    Ld2410.parse_ack(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    Ld2410Report r;
    Ld2410.parse_report_args.frame = GOOD;
    Ld2410.parse_report_args.len = EMBED_SIZEOF(GOOD);
    Ld2410.parse_report_args.out = &r;
    Ld2410.parse_report(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
}

// ---- the UART binding: begin, poll, last, set_engineering and restart ----------------------------------------------
// native_ld2410 builds the bus arm. The host UART seam records each write, and gives the preload queue to each read.
// The environment native_ld2410_nobus builds the arm with no bus, where each entry reports that nothing is there.

static const Ld2410Report *uart_last(void)
{
    Ld2410.last(protocore_ld2410_span());
    return Ld2410.report;
}

static embed_bool uart_poll(void)
{
    Ld2410.poll(protocore_ld2410_span());
    return Ld2410.ok;
}

// Begin opens the UART. Each poll takes the bytes that arrived, and a whole report frame becomes the last report. A
// frame split over two reads is one report.
void test_poll_takes_report_frames_off_the_uart(void)
{
    Ld2410.begin_args.rx_pin = -1;
    Ld2410.begin_args.tx_pin = -1;
    Ld2410.begin(protocore_ld2410_span());
#if PROTOCORE_HAS_BUS
    protocore_bus_host_reset();
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_NULL(uart_last());
    TEST_ASSERT_FALSE(uart_poll()); // nothing arrived

    protocore_bus_host_preload(BASIC, EMBED_SIZEOF(BASIC));
    TEST_ASSERT_TRUE(uart_poll());
    TEST_ASSERT_NOT_NULL(uart_last());
    TEST_ASSERT_EQUAL_UINT8(0u, uart_last()->engineering);
    TEST_ASSERT_EQUAL_UINT16(81u, uart_last()->moving_cm); // 51 00 in the published frame

    protocore_bus_host_preload(ENGINEERING, 20u);
    TEST_ASSERT_FALSE(uart_poll());
    TEST_ASSERT_EQUAL_UINT8(0u, uart_last()->engineering); // the earlier report stands
    protocore_bus_host_preload(ENGINEERING + 20, EMBED_SIZEOF(ENGINEERING) - 20u);
    TEST_ASSERT_TRUE(uart_poll());
    TEST_ASSERT_EQUAL_UINT8(1u, uart_last()->engineering);
    protocore_bus_host_reset();
#else
    TEST_ASSERT_FALSE(Ld2410.ok); // the call opened no UART
    TEST_ASSERT_FALSE(uart_poll());
    TEST_ASSERT_NULL(uart_last());
#endif
}

// V1.02 sec 2.2: a change of configuration is three frames on the wire. The enable frame opens the window, the frame of
// the change follows, and the end frame closes the window.
void test_set_engineering_and_restart_send_three_frames(void)
{
    static const embed_u8 ENABLE[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xFF,
                                        0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01};
    static const embed_u8 ENGINEERING_ON[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0x62, 0x00, 0x04, 0x03, 0x02, 0x01};
    static const embed_u8 RESTART[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0xA3, 0x00, 0x04, 0x03, 0x02, 0x01};
    static const embed_u8 END[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0xFE, 0x00, 0x04, 0x03, 0x02, 0x01};

    Ld2410.begin_args.rx_pin = -1;
    Ld2410.begin_args.tx_pin = -1;
    Ld2410.begin(protocore_ld2410_span());
#if PROTOCORE_HAS_BUS
    protocore_bus_host_reset();
    Ld2410.set_engineering_args.on = EMBED_TRUE;
    Ld2410.set_engineering(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT32(3u, protocore_bus_host_count());
    embed_u32 len = 0u;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ENABLE, protocore_bus_host_txn_bytes(0u, &len), EMBED_SIZEOF(ENABLE));
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(ENABLE), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ENGINEERING_ON, protocore_bus_host_txn_bytes(1u, &len), EMBED_SIZEOF(ENGINEERING_ON));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(END, protocore_bus_host_txn_bytes(2u, &len), EMBED_SIZEOF(END));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_LD2410_UART, protocore_bus_host_txn_at(0u)->target);

    protocore_bus_host_reset();
    Ld2410.restart(protocore_ld2410_span());
    TEST_ASSERT_TRUE(Ld2410.ok);
    TEST_ASSERT_EQUAL_UINT32(3u, protocore_bus_host_count());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RESTART, protocore_bus_host_txn_bytes(1u, &len), EMBED_SIZEOF(RESTART));

    // A write that the UART does not take fails the change.
    protocore_bus_host_reset();
    protocore_bus_host_fail_next(1u);
    Ld2410.set_engineering(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
    protocore_bus_host_reset();
#else
    (void)ENABLE;
    (void)ENGINEERING_ON;
    (void)RESTART;
    (void)END;
    Ld2410.set_engineering_args.on = EMBED_TRUE;
    Ld2410.set_engineering(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok); // there is nowhere to send the frames
    Ld2410.restart(protocore_ld2410_span());
    TEST_ASSERT_FALSE(Ld2410.ok);
#endif
}
