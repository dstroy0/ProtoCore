// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IEEE C37.118.2 synchrophasor frame codec (services/energy/c37118/c37118.h).
//
// The main case is test_crc_ccitt_published_check_value. C37.118.2 checks each frame with CRC-CCITT
// (poly 0x1021, init 0xFFFF, unreflected, no final mask). The published check value of this CRC is
// 0x29B1, the CRC of the nine ASCII octets "123456789". Each CHK assertion below depends on that
// one number. A CHK that agrees only with itself proves nothing to a PDC on the other end of
// the wire. No wrong polynomial gives 0x29B1 by accident.
//
// The frame layout of the standard gives the field positions: SYNC(2) FRAMESIZE(2) IDCODE(2) SOC(4)
// FRACSEC(4) DATA(n) CHK(2). Each multi-octet field is in network order. SYNC byte 0 is 0xAA, and
// byte 1 is (type << 4) | version. Table 6 of C37.118.2-2011 gives the STAT bit assignments.

#include "services/energy/c37118/c37118.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The published check value for CRC-16/IBM-3740, the parameter set that C37.118 calls CRC-CCITT.
void test_crc_ccitt_published_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    TEST_ASSERT_EQUAL_HEX16(0x29B1u, protocore_c37118_crc(CHECK, EMBED_SIZEOF(CHECK)));
    // init 0xFFFF. Thus the CRC of the empty message is the initial register, and not 0.
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, protocore_c37118_crc(CHECK, 0));
}

// A Command frame is the shortest complete frame that the standard defines: the 14-octet header, a
// 2-octet DATA word, and the CHK. Each octet position below comes from the frame layout.
void test_command_frame_field_layout(void)
{
    embed_u8 buf[64];
    embed_word n =
        protocore_c37118_build_command(buf, EMBED_SIZEOF(buf), 0x0007u, 0x11223344u, 0x00A0B0C0u, C37118_CMD_DATA_ON);

    TEST_ASSERT_EQUAL_UINT(18u, n); // C37118_MIN_FRAME (16) + the 2-octet command word
    TEST_ASSERT_EQUAL_HEX8(0xAAu, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x42u, buf[1]); // (C37118_TYPE_CMD << 4) | C37118_VERSION_2011
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[2]); // FRAMESIZE = 18, big-endian
    TEST_ASSERT_EQUAL_HEX8(0x12u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]); // IDCODE
    TEST_ASSERT_EQUAL_HEX8(0x07u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0x11u, buf[6]); // SOC
    TEST_ASSERT_EQUAL_HEX8(0x22u, buf[7]);
    TEST_ASSERT_EQUAL_HEX8(0x33u, buf[8]);
    TEST_ASSERT_EQUAL_HEX8(0x44u, buf[9]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[10]); // FRACSEC
    TEST_ASSERT_EQUAL_HEX8(0xA0u, buf[11]);
    TEST_ASSERT_EQUAL_HEX8(0xB0u, buf[12]);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, buf[13]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[14]); // DATA: the command word
    TEST_ASSERT_EQUAL_HEX8(0x02u, buf[15]);

    // CHK covers each octet before it, and the build writes it big-endian.
    embed_u16 chk = protocore_c37118_crc(buf, 16);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(chk >> 8), buf[16]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)chk, buf[17]);
}

// Build then parse returns every header field unchanged, for each frame type the SYNC nibble names.
void test_frame_round_trip(void)
{
    static const embed_u8 TYPES[] = {C37118_TYPE_DATA, C37118_TYPE_HEADER, C37118_TYPE_CFG1,
                                     C37118_TYPE_CFG2, C37118_TYPE_CMD,    C37118_TYPE_CFG3};
    static const embed_u8 PAYLOAD[5] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01};

    for (embed_word i = 0; i < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); i++)
    {
        embed_u8 buf[64];
        C37118Frame f;
        embed_word n = protocore_c37118_build_frame(buf, EMBED_SIZEOF(buf), TYPES[i], C37118_VERSION_2011, 0xBEEFu,
                                                    0x5F5E1000u, 0x00FFFFFFu, PAYLOAD, EMBED_SIZEOF(PAYLOAD));
        TEST_ASSERT_EQUAL_UINT(16u + EMBED_SIZEOF(PAYLOAD), n);
        TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
        TEST_ASSERT_EQUAL_UINT8(TYPES[i], f.type);
        TEST_ASSERT_EQUAL_UINT8(C37118_VERSION_2011, f.version);
        TEST_ASSERT_EQUAL_UINT16(n, f.framesize);
        TEST_ASSERT_EQUAL_HEX16(0xBEEFu, f.idcode);
        TEST_ASSERT_EQUAL_HEX32(0x5F5E1000u, f.soc);
        TEST_ASSERT_EQUAL_HEX32(0x00FFFFFFu, f.fracsec);
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PAYLOAD), f.data_len);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(PAYLOAD, f.data, EMBED_SIZEOF(PAYLOAD));
    }

    // The version nibble goes through independently of the type field.
    embed_u8 buf[32];
    C37118Frame f;
    embed_word n = protocore_c37118_build_frame(buf, EMBED_SIZEOF(buf), C37118_TYPE_DATA, C37118_VERSION_2005, 1u, 0u,
                                                0u, EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_UINT(16u, n);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
    TEST_ASSERT_EQUAL_UINT8(C37118_VERSION_2005, f.version);
    TEST_ASSERT_EQUAL_UINT(0u, f.data_len);
}

// Every command code the standard assigns survives the trip; the parse refuses a non-Command frame.
void test_command_word_round_trip(void)
{
    static const embed_u16 CMDS[] = {C37118_CMD_DATA_OFF,  C37118_CMD_DATA_ON,   C37118_CMD_SEND_HDR,
                                     C37118_CMD_SEND_CFG1, C37118_CMD_SEND_CFG2, C37118_CMD_SEND_CFG3};
    for (embed_word i = 0; i < EMBED_SIZEOF(CMDS) / EMBED_SIZEOF(CMDS[0]); i++)
    {
        embed_u8 buf[32];
        C37118Frame f;
        embed_u16 got = 0;
        embed_word n = protocore_c37118_build_command(buf, EMBED_SIZEOF(buf), 42u, 0u, 0u, CMDS[i]);
        TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
        TEST_ASSERT_EQUAL_UINT8(C37118_TYPE_CMD, f.type);
        TEST_ASSERT_TRUE(protocore_c37118_parse_command(&f, &got));
        TEST_ASSERT_EQUAL_HEX16(CMDS[i], got);
    }

    embed_u8 data[32];
    C37118Frame df;
    embed_u16 cmd = 0;
    embed_word n = protocore_c37118_build_frame(data, EMBED_SIZEOF(data), C37118_TYPE_DATA, C37118_VERSION_2011, 1u, 0u,
                                                0u, (const embed_u8 *)"\x00\x02", 2);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(data, n, &df));
    TEST_ASSERT_FALSE(protocore_c37118_parse_command(&df, &cmd));
}

// A single flipped bit anywhere in the frame fails the CHK. The CHK is in the frame for this purpose.
void test_parse_rejects_a_corrupted_frame(void)
{
    embed_u8 buf[32];
    C37118Frame f;
    embed_word n = protocore_c37118_build_command(buf, EMBED_SIZEOF(buf), 7u, 0x11223344u, 0u, C37118_CMD_DATA_ON);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));

    for (embed_word i = 0; i < n; i++)
    {
        embed_u8 saved = buf[i];
        buf[i] = (embed_u8)(saved ^ 0x01u);
        if (i == 2 || i == 3)
        {
            buf[i] = saved; // FRAMESIZE is a length. Thus a flip there is a case of a short frame
            continue;
        }
        TEST_ASSERT_FALSE_MESSAGE(protocore_c37118_parse_frame(buf, n, &f), "flipped octet parsed as valid");
        buf[i] = saved;
    }
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f)); // restored
}

// The parse refuses a frame before its CHK when the SYNC leader cannot describe a complete frame. It
// does the same for the length in the buffer and for the FRAMESIZE field.
void test_parse_rejects_malformed_framing(void)
{
    embed_u8 buf[32];
    C37118Frame f;
    embed_word n = protocore_c37118_build_command(buf, EMBED_SIZEOF(buf), 7u, 0u, 0u, C37118_CMD_DATA_ON);

    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(buf, n - 1, &f)); // not fully buffered
    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(buf, C37118_MIN_FRAME - 1, &f));
    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(EMBED_NULL, n, &f));
    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(buf, n, EMBED_NULL));

    embed_u8 bad_sync = buf[0];
    buf[0] = 0xAB;
    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(buf, n, &f));
    buf[0] = bad_sync;

    buf[2] = 0x00; // FRAMESIZE below the 16-octet minimum
    buf[3] = 0x0Fu;
    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(buf, n, &f));
    buf[2] = 0xFFu; // FRAMESIZE past the end of the buffer
    buf[3] = 0xFFu;
    TEST_ASSERT_FALSE(protocore_c37118_parse_frame(buf, n, &f));
}

// A buffer that cannot hold the whole frame writes nothing and reports 0.
void test_build_refuses_an_undersized_buffer(void)
{
    embed_u8 buf[64];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_c37118_build_frame(buf, C37118_MIN_FRAME - 1, C37118_TYPE_DATA,
                                                            C37118_VERSION_2011, 1u, 0u, 0u, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_c37118_build_command(buf, 17u, 1u, 0u, 0u, C37118_CMD_DATA_ON));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_c37118_build_frame(EMBED_NULL, EMBED_SIZEOF(buf), C37118_TYPE_DATA,
                                                            C37118_VERSION_2011, 1u, 0u, 0u, EMBED_NULL, 0));
    // A payload length needs a payload pointer.
    TEST_ASSERT_EQUAL_UINT(0u, protocore_c37118_build_frame(buf, EMBED_SIZEOF(buf), C37118_TYPE_DATA,
                                                            C37118_VERSION_2011, 1u, 0u, 0u, EMBED_NULL, 4));
    TEST_ASSERT_EQUAL_UINT(18u, protocore_c37118_build_command(buf, 18u, 1u, 0u, 0u, C37118_CMD_DATA_ON));
}

// FRAMESIZE is a 16-bit field. Thus a frame over 65535 octets is a refusal, whatever room the caller has. The build
// refuses on the size alone and never reads the payload.
void test_build_refuses_a_frame_over_the_size_field(void)
{
    embed_u8 buf[C37118_MIN_FRAME];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_c37118_build_frame(buf, (embed_word)-1, C37118_TYPE_DATA, C37118_VERSION_2011,
                                                            1u, 0u, 0u, buf, 0x10000u));
}

// A command needs a frame, the command type and the two octets of its word. The word goes out only to a caller that
// gives a place for it.
void test_parse_command_needs_a_whole_command_frame(void)
{
    embed_u8 buf[32];
    C37118Frame f;
    embed_u16 cmd = 0xEEEEu;
    TEST_ASSERT_FALSE(protocore_c37118_parse_command(EMBED_NULL, &cmd));

    embed_word n = protocore_c37118_build_frame(buf, EMBED_SIZEOF(buf), C37118_TYPE_CMD, C37118_VERSION_2011, 1u, 0u,
                                                0u, (const embed_u8 *)"\x00", 1);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
    TEST_ASSERT_FALSE(protocore_c37118_parse_command(&f, &cmd));
    TEST_ASSERT_EQUAL_HEX16(0xEEEEu, cmd);

    n = protocore_c37118_build_command(buf, EMBED_SIZEOF(buf), 1u, 0u, 0u, C37118_CMD_DATA_ON);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
    TEST_ASSERT_TRUE(protocore_c37118_parse_command(&f, EMBED_NULL));
}

// --- the DATA frame STAT word (C37.118.2-2011 Table 6) --------------------------------------------

// Build a data frame whose payload is the 16-bit STAT word, then decode it.
static void decode_stat(embed_u16 stat, C37118Stat *out)
{
    embed_u8 buf[32];
    embed_u8 payload[2];
    C37118Frame f;
    payload[0] = (embed_u8)(stat >> 8);
    payload[1] = (embed_u8)stat;
    embed_word n = protocore_c37118_build_frame(buf, EMBED_SIZEOF(buf), C37118_TYPE_DATA, C37118_VERSION_2011, 1u, 0u,
                                                0u, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
    TEST_ASSERT_TRUE(protocore_c37118_decode_stat(&f, out));
    TEST_ASSERT_EQUAL_HEX16(stat, out->raw);
}

// Table 6 gives bit 15 to "data invalid", bit 14 to "PMU error", and bit 13 to "PMU sync". Thus an
// all-zero STAT is the healthy PMU, and each of those three reads inverted from its raw bit.
void test_stat_all_zero_is_a_healthy_pmu(void)
{
    C37118Stat s;
    decode_stat(0x0000u, &s);
    TEST_ASSERT_TRUE(s.data_valid);
    TEST_ASSERT_FALSE(s.pmu_error);
    TEST_ASSERT_TRUE(s.in_sync);
    TEST_ASSERT_FALSE(s.sorted_by_arrival);
    TEST_ASSERT_FALSE(s.trigger);
    TEST_ASSERT_FALSE(s.config_change);
    TEST_ASSERT_FALSE(s.data_modified);
    TEST_ASSERT_EQUAL_UINT8(0u, s.time_quality);
    TEST_ASSERT_EQUAL_UINT8(C37118_UNLOCKED_UNDER_10S, s.unlocked_time);
    TEST_ASSERT_EQUAL_UINT8(C37118_TRIGGER_MANUAL, s.trigger_reason);
}

// Every bit set: the inverted three go false and every field saturates at its width.
void test_stat_all_ones(void)
{
    C37118Stat s;
    decode_stat(0xFFFFu, &s);
    TEST_ASSERT_FALSE(s.data_valid);
    TEST_ASSERT_TRUE(s.pmu_error);
    TEST_ASSERT_FALSE(s.in_sync);
    TEST_ASSERT_TRUE(s.sorted_by_arrival);
    TEST_ASSERT_TRUE(s.trigger);
    TEST_ASSERT_TRUE(s.config_change);
    TEST_ASSERT_TRUE(s.data_modified);
    TEST_ASSERT_EQUAL_UINT8(7u, s.time_quality);      // bits 8-6
    TEST_ASSERT_EQUAL_UINT8(3u, s.unlocked_time);     // bits 5-4
    TEST_ASSERT_EQUAL_UINT8(0x0Fu, s.trigger_reason); // bits 3-0
}

// One bit at a time: each flag moves alone. Thus no two share a mask.
void test_stat_flags_are_independent(void)
{
    C37118Stat s;

    decode_stat(0x8000u, &s);
    TEST_ASSERT_FALSE(s.data_valid);
    TEST_ASSERT_FALSE(s.pmu_error);
    TEST_ASSERT_TRUE(s.in_sync);

    decode_stat(0x4000u, &s);
    TEST_ASSERT_TRUE(s.data_valid);
    TEST_ASSERT_TRUE(s.pmu_error);

    decode_stat(0x2000u, &s);
    TEST_ASSERT_FALSE(s.in_sync);
    TEST_ASSERT_TRUE(s.data_valid);

    decode_stat(0x1000u, &s);
    TEST_ASSERT_TRUE(s.sorted_by_arrival);

    decode_stat(0x0800u, &s);
    TEST_ASSERT_TRUE(s.trigger);
    TEST_ASSERT_FALSE(s.config_change);

    decode_stat(0x0400u, &s);
    TEST_ASSERT_TRUE(s.config_change);
    TEST_ASSERT_FALSE(s.trigger);

    decode_stat(0x0200u, &s);
    TEST_ASSERT_TRUE(s.data_modified);
}

// The three multi-bit fields, each read at its own shift: time quality at bit 6, unlocked time at
// bit 4, trigger reason in the low nibble.
void test_stat_multi_bit_fields(void)
{
    C37118Stat s;

    decode_stat((embed_u16)(5u << 6), &s);
    TEST_ASSERT_EQUAL_UINT8(5u, s.time_quality);
    TEST_ASSERT_EQUAL_UINT8(0u, s.unlocked_time);
    TEST_ASSERT_EQUAL_UINT8(0u, s.trigger_reason);

    decode_stat((embed_u16)(C37118_UNLOCKED_100_1000S << 4), &s);
    TEST_ASSERT_EQUAL_UINT8(C37118_UNLOCKED_100_1000S, s.unlocked_time);
    TEST_ASSERT_EQUAL_UINT8(0u, s.time_quality);
    TEST_ASSERT_EQUAL_UINT8(0u, s.trigger_reason);

    decode_stat((embed_u16)C37118_TRIGGER_DFDT, &s);
    TEST_ASSERT_EQUAL_UINT8(C37118_TRIGGER_DFDT, s.trigger_reason);
    TEST_ASSERT_EQUAL_UINT8(0u, s.unlocked_time);

    // All three at once, still separate: quality 3, unlocked over 1000 s, frequency trigger.
    decode_stat((embed_u16)((3u << 6) | (C37118_UNLOCKED_OVER_1000S << 4) | C37118_TRIGGER_FREQ), &s);
    TEST_ASSERT_EQUAL_UINT8(3u, s.time_quality);
    TEST_ASSERT_EQUAL_UINT8(C37118_UNLOCKED_OVER_1000S, s.unlocked_time);
    TEST_ASSERT_EQUAL_UINT8(C37118_TRIGGER_FREQ, s.trigger_reason);
}

// STAT only exists in a data frame, and only when the payload actually carries the word.
void test_stat_is_refused_outside_a_data_frame(void)
{
    embed_u8 buf[32];
    C37118Frame f;
    C37118Stat s;

    embed_word n = protocore_c37118_build_command(buf, EMBED_SIZEOF(buf), 1u, 0u, 0u, C37118_CMD_DATA_ON);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
    TEST_ASSERT_FALSE(protocore_c37118_decode_stat(&f, &s));

    static const embed_u8 ONE[1] = {0x55};
    n = protocore_c37118_build_frame(buf, EMBED_SIZEOF(buf), C37118_TYPE_DATA, C37118_VERSION_2011, 1u, 0u, 0u, ONE, 1);
    TEST_ASSERT_TRUE(protocore_c37118_parse_frame(buf, n, &f));
    TEST_ASSERT_FALSE(protocore_c37118_decode_stat(&f, &s)); // a 1-octet payload is not a STAT word
    TEST_ASSERT_FALSE(protocore_c37118_decode_stat(EMBED_NULL, &s));
    TEST_ASSERT_FALSE(protocore_c37118_decode_stat(&f, EMBED_NULL));
}
