// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Waveshare HMMD mmWave radar codec (server/peripherals/hmmd/hmmd.h).
//
// The vendor publishes no protocol document for the S3KM1110. Thus the cases of the report use the layout that the
// header of the module gives. The frame starts with F4 F3 F2 F1 and a little-endian length of 35. Then come detect(1),
// distance(2) and 16 gate energies(2 each), and the end is F8 F7 F6 F5.
//
// The cases of the command use a published document. The HMMD has the frames of the LD2410. The document "HLK-LD2410
// Serial communication protocol" V1.02 of Hi-Link prints the envelope in Tables 2 and 3. Sec 2.2.1 and 2.2.2 print the
// frames of the open and the close command. The case test_ld2410_v102_published_command_envelope compares the encoder
// with those octets. An encoder with a wrong length or a wrong order of octets cannot give them.

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/hmmd/hmmd.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// Lay a report frame down from the fields, per the layout the header states. Little-endian
// throughout; @p out must hold PROTOCORE_HMMD_FRAME_MAX octets.
static void build_report(embed_u8 *out, embed_u8 detected, embed_u16 distance_cm, const embed_u16 *gates)
{
    static const embed_u8 HDR[4] = {0xF4, 0xF3, 0xF2, 0xF1};
    static const embed_u8 FTR[4] = {0xF8, 0xF7, 0xF6, 0xF5};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (HDR), .bytes = (4u));
    out[4] = (embed_u8)(PROTOCORE_HMMD_REPORT_LEN & 0xFFu);
    out[5] = (embed_u8)(PROTOCORE_HMMD_REPORT_LEN >> 8);
    out[6] = detected;
    out[7] = (embed_u8)(distance_cm & 0xFFu);
    out[8] = (embed_u8)(distance_cm >> 8);
    for (int i = 0; i < PROTOCORE_HMMD_GATES; i++)
    {
        out[9 + 2 * i] = (embed_u8)(gates[i] & 0xFFu);
        out[10 + 2 * i] = (embed_u8)(gates[i] >> 8);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + 41), .src = (FTR), .bytes = (4u));
}

static const embed_u16 GATES[PROTOCORE_HMMD_GATES] = {0x0000, 0x0001, 0x0102, 0x00FF, 0x0100, 0x1234, 0xFFFF, 0x00AA,
                                                      0x5500, 0x0007, 0x0008, 0x0009, 0x000A, 0x000B, 0x000C, 0xBEEF};

// The stated payload is 1 + 2 + 16*2 = 35 octets, and the whole frame is 4 + 2 + 35 + 4 = 45.
void test_declared_frame_geometry(void)
{
    TEST_ASSERT_EQUAL_INT(16, PROTOCORE_HMMD_GATES);
    TEST_ASSERT_EQUAL_INT(1 + 2 + 16 * 2, PROTOCORE_HMMD_REPORT_LEN);
    TEST_ASSERT_EQUAL_INT(4 + 2 + PROTOCORE_HMMD_REPORT_LEN + 4, PROTOCORE_HMMD_FRAME_MAX);
}

// Each field comes back with its value: the detection flag, the little-endian distance, and all sixteen
// little-endian gate energies. The two octets of some energies are different.
void test_report_fields_round_trip(void)
{
    embed_u8 frame[PROTOCORE_HMMD_FRAME_MAX];
    build_report(frame, 0x01u, 0x0123u, GATES);

    HmmdReport r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(r)));
    Hmmd.parse_report_args.frame = frame;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(frame);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, r.detected);
    TEST_ASSERT_EQUAL_UINT16(0x0123u, r.distance_cm);
    for (int i = 0; i < PROTOCORE_HMMD_GATES; i++)
    {
        TEST_ASSERT_EQUAL_UINT16(GATES[i], r.gate_energy[i]);
    }

    // The distance is little-endian: swapping its two octets reads a different distance.
    embed_u8 swapped[PROTOCORE_HMMD_FRAME_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (swapped), .src = (frame), .bytes = (EMBED_SIZEOF(frame)));
    swapped[7] = frame[8];
    swapped[8] = frame[7];
    Hmmd.parse_report_args.frame = swapped;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(swapped);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT16(0x2301u, r.distance_cm);
}

// Header: the detection flag is a flag. Thus only the set value reports a target; anything else is
// "no target" and not a truthy count.
void test_detection_flag_is_exactly_one(void)
{
    embed_u8 frame[PROTOCORE_HMMD_FRAME_MAX];
    HmmdReport r;

    build_report(frame, 0x01u, 250u, GATES);
    Hmmd.parse_report_args.frame = frame;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(frame);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, r.detected);
    Hmmd.present_args.r = &r;
    Hmmd.present(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    Hmmd.distance_cm_args.r = &r;
    Hmmd.distance_cm(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_UINT16(250u, Hmmd.cm);

    build_report(frame, 0x00u, 250u, GATES);
    Hmmd.parse_report_args.frame = frame;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(frame);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, r.detected);
    Hmmd.present_args.r = &r;
    Hmmd.present(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    // no target means no distance, whatever the payload carried
    Hmmd.distance_cm_args.r = &r;
    Hmmd.distance_cm(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_UINT16(0u, Hmmd.cm);

    build_report(frame, 0x02u, 250u, GATES);
    Hmmd.parse_report_args.frame = frame;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(frame);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, r.detected);
    Hmmd.present_args.r = &r;
    Hmmd.present(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);

    Hmmd.present_args.r = EMBED_NULL;
    Hmmd.present(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.distance_cm_args.r = EMBED_NULL;
    Hmmd.distance_cm(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_UINT16(0u, Hmmd.cm);
}

// The parser checks the header, the footer and the length of a frame. The case breaks each of the three, and the parser
// must refuse each frame.
void test_malformed_report_frames_are_refused(void)
{
    embed_u8 good[PROTOCORE_HMMD_FRAME_MAX];
    embed_u8 bad[PROTOCORE_HMMD_FRAME_MAX];
    HmmdReport r;
    build_report(good, 1u, 100u, GATES);
    Hmmd.parse_report_args.frame = good;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);

    Hmmd.parse_report_args.frame = EMBED_NULL;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.parse_report_args.frame = good;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_report_args.out = EMBED_NULL;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    // this module emits exactly one report length. Thus a shorter or longer buffer is not one
    Hmmd.parse_report_args.frame = good;
    Hmmd.parse_report_args.len = PROTOCORE_HMMD_FRAME_MAX - 1u;
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.parse_report_args.frame = good;
    Hmmd.parse_report_args.len = 0u;
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);

    for (embed_word k = 0; k < 4u; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
        bad[k] ^= 0xFFu; // header octet
        Hmmd.parse_report_args.frame = bad;
        Hmmd.parse_report_args.len = EMBED_SIZEOF(bad);
        Hmmd.parse_report_args.out = &r;
        Hmmd.parse_report(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
        bad[41u + k] ^= 0xFFu; // footer octet
        Hmmd.parse_report_args.frame = bad;
        Hmmd.parse_report_args.len = EMBED_SIZEOF(bad);
        Hmmd.parse_report_args.out = &r;
        Hmmd.parse_report(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
    bad[4] = 34u; // an intra-frame length other than 35
    Hmmd.parse_report_args.frame = bad;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(bad);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
    bad[5] = 0x01u; // 35 in the low octet plus 0x0100 in the high one
    Hmmd.parse_report_args.frame = bad;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(bad);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
}

// The reassembler must find a frame in a stream that starts with noise. It must report only at the last octet, and it
// must then be ready for the next frame.
void test_stream_resyncs_past_noise_and_reports_once(void)
{
    static const embed_u8 NOISE[] = {0x00, 0xF4, 0xF3, 0x11, 0xFF, 0xF4, 0x00, 0x5A};
    embed_u8 frame[PROTOCORE_HMMD_FRAME_MAX];
    HmmdStream s;
    HmmdReport r;
    build_report(frame, 1u, 0x0321u, GATES);
    Hmmd.stream_reset_args.s = &s;
    Hmmd.stream_reset(protocore_hmmd_span());

    for (int round = 0; round < 2; round++)
    {
        for (embed_word i = 0; i < EMBED_SIZEOF(NOISE); i++)
        {
            Hmmd.stream_push_args.s = &s;
            Hmmd.stream_push_args.byte = NOISE[i];
            Hmmd.stream_push_args.out = &r;
            Hmmd.stream_push(protocore_hmmd_span());
            TEST_ASSERT_FALSE(Hmmd.ok);
        }
        for (embed_word i = 0; i + 1u < EMBED_SIZEOF(frame); i++)
        {
            Hmmd.stream_push_args.s = &s;
            Hmmd.stream_push_args.byte = frame[i];
            Hmmd.stream_push_args.out = &r;
            Hmmd.stream_push(protocore_hmmd_span());
            TEST_ASSERT_FALSE_MESSAGE(Hmmd.ok, "reported before the last octet");
        }
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = frame[EMBED_SIZEOF(frame) - 1u];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_TRUE(Hmmd.ok);
        TEST_ASSERT_EQUAL_UINT16(0x0321u, r.distance_cm);
        TEST_ASSERT_EQUAL_UINT8(1u, r.detected);
    }
}

// The header octets are distinct. Thus a false start restarts the match at most at the first octet
// and the real frame right behind it is still found.
void test_stream_handles_a_partial_header_before_the_real_one(void)
{
    static const embed_u8 PARTIAL[] = {0xF4, 0xF3, 0xF2, 0xF4, 0xF4, 0xF3};
    embed_u8 frame[PROTOCORE_HMMD_FRAME_MAX];
    HmmdStream s;
    HmmdReport r;
    build_report(frame, 1u, 77u, GATES);
    Hmmd.stream_reset_args.s = &s;
    Hmmd.stream_reset(protocore_hmmd_span());

    for (embed_word i = 0; i < EMBED_SIZEOF(PARTIAL); i++)
    {
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = PARTIAL[i];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }
    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(frame); i++)
    {
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = frame[i];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }
    Hmmd.stream_push_args.s = &s;
    Hmmd.stream_push_args.byte = frame[EMBED_SIZEOF(frame) - 1u];
    Hmmd.stream_push_args.out = &r;
    Hmmd.stream_push(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT16(77u, r.distance_cm);
}

// The stream drops a frame whose length is past the buffer, and writes no octet past the buffer. It then decodes the
// next good frame.
void test_stream_drops_an_absurd_length_and_recovers(void)
{
    static const embed_u8 OVERSIZE[6] = {0xF4, 0xF3, 0xF2, 0xF1, 0xFF, 0xFF};
    embed_u8 frame[PROTOCORE_HMMD_FRAME_MAX];
    HmmdStream s;
    HmmdReport r;
    build_report(frame, 1u, 42u, GATES);
    Hmmd.stream_reset_args.s = &s;
    Hmmd.stream_reset(protocore_hmmd_span());

    for (embed_word i = 0; i < EMBED_SIZEOF(OVERSIZE); i++)
    {
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = OVERSIZE[i];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }
    TEST_ASSERT_EQUAL_UINT16(0u, s.pos);
    TEST_ASSERT_EQUAL_UINT8(0u, s.phase);

    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(frame); i++)
    {
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = frame[i];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }
    Hmmd.stream_push_args.s = &s;
    Hmmd.stream_push_args.byte = frame[EMBED_SIZEOF(frame) - 1u];
    Hmmd.stream_push_args.out = &r;
    Hmmd.stream_push(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT16(42u, r.distance_cm);
}

// The stream drops a frame with a bad body. The reassembler then finds the next good frame.
void test_stream_drops_a_bad_frame_and_keeps_going(void)
{
    embed_u8 good[PROTOCORE_HMMD_FRAME_MAX];
    embed_u8 bad[PROTOCORE_HMMD_FRAME_MAX];
    HmmdStream s;
    HmmdReport r;
    build_report(good, 1u, 55u, GATES);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
    bad[44] = 0x00u; // broken footer

    Hmmd.stream_reset_args.s = &s;
    Hmmd.stream_reset(protocore_hmmd_span());
    for (embed_word i = 0; i < EMBED_SIZEOF(bad); i++)
    {
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = bad[i];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }
    for (embed_word i = 0; i + 1u < EMBED_SIZEOF(good); i++)
    {
        Hmmd.stream_push_args.s = &s;
        Hmmd.stream_push_args.byte = good[i];
        Hmmd.stream_push_args.out = &r;
        Hmmd.stream_push(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }
    Hmmd.stream_push_args.s = &s;
    Hmmd.stream_push_args.byte = good[EMBED_SIZEOF(good) - 1u];
    Hmmd.stream_push_args.out = &r;
    Hmmd.stream_push(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_UINT16(55u, r.distance_cm);
}

void test_stream_null_arguments_are_refused(void)
{
    HmmdStream s;
    HmmdReport r;
    Hmmd.stream_reset_args.s = &s;
    Hmmd.stream_reset(protocore_hmmd_span());
    Hmmd.stream_push_args.s = EMBED_NULL;
    Hmmd.stream_push_args.byte = 0xF4u;
    Hmmd.stream_push_args.out = &r;
    Hmmd.stream_push(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.stream_push_args.s = &s;
    Hmmd.stream_push_args.byte = 0xF4u;
    Hmmd.stream_push_args.out = EMBED_NULL;
    Hmmd.stream_push(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.stream_reset_args.s = EMBED_NULL;
    Hmmd.stream_reset(protocore_hmmd_span()); // must not fault
}

// HLK-LD2410 Serial communication protocol V1.02, Tables 2 and 3. A frame starts with FD FC FB FA. Then comes a
// little-endian length of 2 octets, the count of the command word and its value. The command word is also
// little-endian. The value follows, and MFR 04 03 02 01 is the end. Sec 2.2.1 prints the whole frame of the open
// command, and sec 2.2.2 the one of the close command.
void test_ld2410_v102_published_command_envelope(void)
{
    embed_u8 buf[32];

    // 2.2.1: word 0x00FF, value 0x0001. Thus the frame data length is 4
    static const embed_u8 OPEN[14] = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xFF,
                                      0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01};
    Hmmd.cmd_open_args.buf = buf;
    Hmmd.cmd_open_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_open(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(14u, Hmmd.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(OPEN, buf, 14u);

    // 2.2.2: word 0x00FE, no value. Thus the frame data length is 2
    static const embed_u8 CLOSE[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0xFE, 0x00, 0x04, 0x03, 0x02, 0x01};
    Hmmd.cmd_close_args.buf = buf;
    Hmmd.cmd_close_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_close(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(12u, Hmmd.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CLOSE, buf, 12u);
}

// The named encoders are the same envelope with the header's command words: firmware 0x0000,
// serial 0x0011, config 0x0008, register 0x0002.
void test_named_command_words(void)
{
    embed_u8 buf[32];

    static const embed_u8 FIRMWARE[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01};
    Hmmd.cmd_read_firmware_args.buf = buf;
    Hmmd.cmd_read_firmware_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_read_firmware(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(12u, Hmmd.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FIRMWARE, buf, 12u);

    static const embed_u8 SERIAL[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0x11, 0x00, 0x04, 0x03, 0x02, 0x01};
    Hmmd.cmd_read_serial_args.buf = buf;
    Hmmd.cmd_read_serial_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_read_serial(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(12u, Hmmd.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SERIAL, buf, 12u);

    static const embed_u8 CONFIG[12] = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0x08, 0x00, 0x04, 0x03, 0x02, 0x01};
    Hmmd.cmd_read_config_args.buf = buf;
    Hmmd.cmd_read_config_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_read_config(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(12u, Hmmd.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CONFIG, buf, 12u);

    // The register selector goes out with no change, and the length of the frame data counts it.
    static const embed_u8 SEL[3] = {0xAA, 0xBB, 0xCC};
    static const embed_u8 REGISTER[15] = {0xFD, 0xFC, 0xFB, 0xFA, 0x05, 0x00, 0x02, 0x00,
                                          0xAA, 0xBB, 0xCC, 0x04, 0x03, 0x02, 0x01};
    Hmmd.cmd_read_register_args.buf = buf;
    Hmmd.cmd_read_register_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_read_register_args.value = SEL;
    Hmmd.cmd_read_register_args.vlen = EMBED_SIZEOF(SEL);
    Hmmd.cmd_read_register(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(15u, Hmmd.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REGISTER, buf, 15u);
}

// The length of the frame data is always 2, for the command word, plus the octets of the value. The whole frame has 10
// octets more. The case uses each length of a value that the encoder accepts.
void test_command_length_field_tracks_the_value(void)
{
    static const embed_u8 VALUE[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                       0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    embed_u8 buf[32];
    for (embed_word vlen = 0u; vlen <= EMBED_SIZEOF(VALUE); vlen++)
    {
        Hmmd.cmd_build_args.buf = buf;
        Hmmd.cmd_build_args.cap = EMBED_SIZEOF(buf);
        Hmmd.cmd_build_args.word = 0x1234u;
        Hmmd.cmd_build_args.value = vlen ? VALUE : EMBED_NULL;
        Hmmd.cmd_build_args.vlen = vlen;
        Hmmd.cmd_build(protocore_hmmd_span());
        embed_word n = Hmmd.n;
        TEST_ASSERT_EQUAL_size_t(12u + vlen, n);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)((2u + vlen) & 0xFFu), buf[4]);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)((2u + vlen) >> 8), buf[5]);
        TEST_ASSERT_EQUAL_HEX8(0x34u, buf[6]); // command word, little-endian
        TEST_ASSERT_EQUAL_HEX8(0x12u, buf[7]);
        if (vlen)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(VALUE, buf + 8, vlen);
        }
        static const embed_u8 MFR[4] = {0x04, 0x03, 0x02, 0x01};
        TEST_ASSERT_EQUAL_HEX8_ARRAY(MFR, buf + 8 + vlen, 4u);
    }
}

void test_command_builder_fails_closed(void)
{
    embed_u8 buf[32];
    static const embed_u8 VALUE[2] = {0x01, 0x00};
    Hmmd.cmd_build_args.buf = EMBED_NULL;
    Hmmd.cmd_build_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_build_args.word = 0x00FFu;
    Hmmd.cmd_build_args.value = VALUE;
    Hmmd.cmd_build_args.vlen = 2u;
    Hmmd.cmd_build(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = 13u;
    Hmmd.cmd_build_args.word = 0x00FFu;
    Hmmd.cmd_build_args.value = VALUE;
    Hmmd.cmd_build_args.vlen = 2u;
    Hmmd.cmd_build(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n); // needs 14
    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = 14u;
    Hmmd.cmd_build_args.word = 0x00FFu;
    Hmmd.cmd_build_args.value = VALUE;
    Hmmd.cmd_build_args.vlen = 2u;
    Hmmd.cmd_build(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(14u, Hmmd.n);
    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_build_args.word = 0x00FFu;
    Hmmd.cmd_build_args.value = EMBED_NULL;
    Hmmd.cmd_build_args.vlen = 2u;
    Hmmd.cmd_build(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n); // no value to copy
    Hmmd.cmd_open_args.buf = buf;
    Hmmd.cmd_open_args.cap = 13u;
    Hmmd.cmd_open(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
    Hmmd.cmd_close_args.buf = buf;
    Hmmd.cmd_close_args.cap = 11u;
    Hmmd.cmd_close(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
    Hmmd.cmd_read_firmware_args.buf = buf;
    Hmmd.cmd_read_firmware_args.cap = 11u;
    Hmmd.cmd_read_firmware(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
    Hmmd.cmd_read_serial_args.buf = buf;
    Hmmd.cmd_read_serial_args.cap = 11u;
    Hmmd.cmd_read_serial(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
    Hmmd.cmd_read_config_args.buf = buf;
    Hmmd.cmd_read_config_args.cap = 11u;
    Hmmd.cmd_read_config(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
    Hmmd.cmd_read_register_args.buf = buf;
    Hmmd.cmd_read_register_args.cap = 11u;
    Hmmd.cmd_read_register_args.value = EMBED_NULL;
    Hmmd.cmd_read_register_args.vlen = 0u;
    Hmmd.cmd_read_register(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(0u, Hmmd.n);
}

// An ACK rides the same envelope. Thus a frame this codec built is a frame this codec parses: the
// command word comes back and everything after it is the payload.
void test_ack_decodes_the_command_word_and_payload(void)
{
    embed_u8 buf[32];
    HmmdAck a;

    // The open command as its own echo: word 0x00FF, two payload octets.
    Hmmd.cmd_open_args.buf = buf;
    Hmmd.cmd_open_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_open(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(14u, Hmmd.n);
    Hmmd.parse_ack_args.frame = buf;
    Hmmd.parse_ack_args.len = 14u;
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_HEX16(0x00FFu, a.command);
    TEST_ASSERT_EQUAL_size_t(2u, a.payload_len);
    TEST_ASSERT_EQUAL_HEX8(0x01u, a.payload[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, a.payload[1]);

    // A word-only frame has no payload at all.
    Hmmd.cmd_close_args.buf = buf;
    Hmmd.cmd_close_args.cap = EMBED_SIZEOF(buf);
    Hmmd.cmd_close(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(12u, Hmmd.n);
    Hmmd.parse_ack_args.frame = buf;
    Hmmd.parse_ack_args.len = 12u;
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_EQUAL_HEX16(0x00FEu, a.command);
    TEST_ASSERT_EQUAL_size_t(0u, a.payload_len);
    TEST_ASSERT_NULL(a.payload);

    // Header: the reply matches on the low octet. Thus this family's convention of setting bit 8 in
    // the reply still matches the request it answers.
    Hmmd.ack_matches_args.ack = &a;
    Hmmd.ack_matches_args.word = 0x00FEu;
    Hmmd.ack_matches(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    Hmmd.ack_matches_args.ack = &a;
    Hmmd.ack_matches_args.word = 0x01FEu;
    Hmmd.ack_matches(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);
    Hmmd.ack_matches_args.ack = &a;
    Hmmd.ack_matches_args.word = 0x00FFu;
    Hmmd.ack_matches(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.ack_matches_args.ack = EMBED_NULL;
    Hmmd.ack_matches_args.word = 0x00FEu;
    Hmmd.ack_matches(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
}

// The ACK envelope's own guards: header, the declared length framing the buffer exactly, the
// footer, and a length that at least covers the command word.
void test_malformed_ack_frames_are_refused(void)
{
    embed_u8 good[14];
    embed_u8 bad[14];
    HmmdAck a;
    Hmmd.cmd_open_args.buf = good;
    Hmmd.cmd_open_args.cap = EMBED_SIZEOF(good);
    Hmmd.cmd_open(protocore_hmmd_span());
    TEST_ASSERT_EQUAL_size_t(14u, Hmmd.n);
    Hmmd.parse_ack_args.frame = good;
    Hmmd.parse_ack_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_TRUE(Hmmd.ok);

    Hmmd.parse_ack_args.frame = EMBED_NULL;
    Hmmd.parse_ack_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.parse_ack_args.frame = good;
    Hmmd.parse_ack_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_ack_args.out = EMBED_NULL;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    Hmmd.parse_ack_args.frame = good;
    Hmmd.parse_ack_args.len = 11u;
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok); // shorter than the smallest ACK
    Hmmd.parse_ack_args.frame = good;
    Hmmd.parse_ack_args.len = 13u;
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok); // the declared length overruns

    for (embed_word k = 0; k < 4u; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
        bad[k] ^= 0xFFu;
        Hmmd.parse_ack_args.frame = bad;
        Hmmd.parse_ack_args.len = EMBED_SIZEOF(bad);
        Hmmd.parse_ack_args.out = &a;
        Hmmd.parse_ack(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
        bad[10u + k] ^= 0xFFu;
        Hmmd.parse_ack_args.frame = bad;
        Hmmd.parse_ack_args.len = EMBED_SIZEOF(bad);
        Hmmd.parse_ack_args.out = &a;
        Hmmd.parse_ack(protocore_hmmd_span());
        TEST_ASSERT_FALSE(Hmmd.ok);
    }

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
    bad[4] = 0x01u; // below the two octets of the command word
    Hmmd.parse_ack_args.frame = bad;
    Hmmd.parse_ack_args.len = EMBED_SIZEOF(bad);
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
    bad[4] = 0x06u; // a length the buffer cannot hold
    Hmmd.parse_ack_args.frame = bad;
    Hmmd.parse_ack_args.len = EMBED_SIZEOF(bad);
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);

    // The report and command envelopes never accept each other's frames.
    embed_u8 report[PROTOCORE_HMMD_FRAME_MAX];
    build_report(report, 1u, 10u, GATES);
    Hmmd.parse_ack_args.frame = report;
    Hmmd.parse_ack_args.len = EMBED_SIZEOF(report);
    Hmmd.parse_ack_args.out = &a;
    Hmmd.parse_ack(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
    HmmdReport r;
    Hmmd.parse_report_args.frame = good;
    Hmmd.parse_report_args.len = EMBED_SIZEOF(good);
    Hmmd.parse_report_args.out = &r;
    Hmmd.parse_report(protocore_hmmd_span());
    TEST_ASSERT_FALSE(Hmmd.ok);
}

// ---- the UART binding: begin, poll and last ------------------------------------------------------------------------
// native_hmmd builds the bus arm. The host UART seam gives the preload queue to each read. The environment
// native_hmmd_nobus builds the arm with no bus, where each entry reports that nothing is there.

static const HmmdReport *uart_last(void)
{
    Hmmd.last(protocore_hmmd_span());
    return Hmmd.report;
}

static embed_bool uart_poll(void)
{
    Hmmd.poll(protocore_hmmd_span());
    return Hmmd.ok;
}

// Begin opens the UART. Each poll takes the bytes that arrived, and a whole report frame becomes the last report. A
// frame split over two reads is one report.
void test_poll_takes_report_frames_off_the_uart(void)
{
    Hmmd.begin_args.rx_pin = -1;
    Hmmd.begin_args.tx_pin = -1;
    Hmmd.begin(protocore_hmmd_span());
#if PROTOCORE_HAS_BUS
    embed_u8 frame[PROTOCORE_HMMD_FRAME_MAX];
    protocore_bus_host_reset();
    TEST_ASSERT_TRUE(Hmmd.ok);
    TEST_ASSERT_NULL(uart_last());
    TEST_ASSERT_FALSE(uart_poll()); // nothing arrived

    build_report(frame, 1u, 120u, GATES);
    protocore_bus_host_preload(frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_TRUE(uart_poll());
    TEST_ASSERT_NOT_NULL(uart_last());
    TEST_ASSERT_EQUAL_UINT16(120u, uart_last()->distance_cm);

    build_report(frame, 1u, 55u, GATES);
    protocore_bus_host_preload(frame, 20u);
    TEST_ASSERT_FALSE(uart_poll());
    TEST_ASSERT_EQUAL_UINT16(120u, uart_last()->distance_cm); // the earlier report stands
    protocore_bus_host_preload(frame + 20, EMBED_SIZEOF(frame) - 20u);
    TEST_ASSERT_TRUE(uart_poll());
    TEST_ASSERT_EQUAL_UINT16(55u, uart_last()->distance_cm);
    protocore_bus_host_reset();
#else
    TEST_ASSERT_FALSE(Hmmd.ok); // the call opened no UART
    TEST_ASSERT_FALSE(uart_poll());
    TEST_ASSERT_NULL(uart_last());
#endif
}
