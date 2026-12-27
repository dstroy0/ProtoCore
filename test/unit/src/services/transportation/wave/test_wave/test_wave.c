// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IEEE 1609 WAVE codec (services/transportation/wave/wave.h).
//
// IEEE 1609.2 and 1609.3 are standards for sale, and this project does not have them. Thus the
// expectations below come from the P-encoded PSID rule of the module. The count of leading 1 bits in
// the first octet gives the total length. The other bits are the high bits of the value. The
// derivation is beside each vector. The other cases are PROPERTIES of each correct codec.
//
// test_psid_round_trip_over_every_accepted_value is the main case, and it needs no spec at all. Each
// PSID that the encoder accepts must decode back to itself. No peer can route a frame whose PSID does
// not survive that. This case holds the encoder to the 28-bit ceiling.

#include "memoria_operor/memoria_operor.h"
#include "services/transportation/wave/wave.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The four length classes, at both ends of each.
//
//   0xxxxxxx                            1 octet,  0        .. 0x7F
//   10xxxxxx xxxxxxxx                   2 octets, 0x80     .. 0x3FFF
//   110xxxxx xxxxxxxx xxxxxxxx          3 octets, 0x4000   .. 0x1FFFFF
//   1110xxxx xxxxxxxx xxxxxxxx xxxxxxxx 4 octets, 0x200000 .. 0xFFFFFFF
//
// So 0x3FFF is 10 111111 11111111 = BF FF, and 0x1FFFFF is 110 11111 11111111 11111111 = DF FF FF.
void test_psid_p_encoding_boundaries(void)
{
    struct
    {
        embed_u32 psid;
        embed_word n;
        embed_u8 want[4];
    } static const CASES[] = {
        {0x00000000u, 1, {0x00, 0, 0, 0}},          {0x0000007Fu, 1, {0x7F, 0, 0, 0}},
        {0x00000080u, 2, {0x80, 0x80, 0, 0}},       {0x00003FFFu, 2, {0xBF, 0xFF, 0, 0}},
        {0x00004000u, 3, {0xC0, 0x40, 0x00, 0}},    {0x001FFFFFu, 3, {0xDF, 0xFF, 0xFF, 0}},
        {0x00200000u, 4, {0xE0, 0x20, 0x00, 0x00}}, {0x0FFFFFFFu, 4, {0xEF, 0xFF, 0xFF, 0xFF}},
    };

    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 out[4];
        TEST_ASSERT_EQUAL_UINT(CASES[i].n, protocore_wave_encode_psid(CASES[i].psid, out, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(CASES[i].want, out, CASES[i].n);
    }
}

// The decoder must give back each value that the encoder accepts, unchanged. It must read exactly the
// octets that the encoder wrote. No receiver can recover an accepted value that does not survive.
void test_psid_round_trip_over_every_accepted_value(void)
{
    static const embed_u32 PSID[] = {
        0x00000000u, 0x00000001u, 0x00000020u, 0x0000007Fu, 0x00000080u, 0x000000FFu, 0x00003FFFu, 0x00004000u,
        0x00008002u, 0x00008003u, 0x001FFFFFu, 0x00200000u, 0x08000000u, 0x0FFFFFFFu, 0x10000000u, 0xFFFFFFFFu,
    };

    for (embed_word i = 0; i < EMBED_SIZEOF(PSID) / EMBED_SIZEOF(PSID[0]); i++)
    {
        embed_u8 buf[4];
        embed_u32 got = 0xA5A5A5A5u;
        embed_word n = protocore_wave_encode_psid(PSID[i], buf, EMBED_SIZEOF(buf));
        if (n == 0)
        {
            continue; // refused as unrepresentable, which is a legal answer
        }
        TEST_ASSERT_EQUAL_UINT_MESSAGE(n, protocore_wave_decode_psid(buf, n, &got), "decode length");
        TEST_ASSERT_EQUAL_HEX32(PSID[i], got);
    }
}

// A truncated encoding, a first octet in no length class, and null arguments are all refused.
void test_psid_decode_refuses_malformed_input(void)
{
    static const embed_u8 TWO[2] = {0x80, 0x80};
    static const embed_u8 THREE[3] = {0xC0, 0x40, 0x00};
    static const embed_u8 FOUR[4] = {0xE0, 0x20, 0x00, 0x00};
    static const embed_u8 NO_CLASS[4] = {0xF0, 0x00, 0x00, 0x00};
    embed_u32 psid = 0;

    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(TWO, 1, &psid));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(THREE, 2, &psid));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(FOUR, 3, &psid));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(NO_CLASS, 4, &psid));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(TWO, 0, &psid));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(EMBED_NULL, 2, &psid));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_decode_psid(TWO, 2, EMBED_NULL));
}

// An encode into a buffer one octet short of its length class writes nothing.
void test_psid_encode_bounds(void)
{
    embed_u8 out[4];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_encode_psid(0x7Fu, out, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_encode_psid(0x80u, out, 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_encode_psid(0x4000u, out, 2));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_encode_psid(0x200000u, out, 3));
    TEST_ASSERT_EQUAL_UINT(4u, protocore_wave_encode_psid(0x200000u, out, 4));

    // A frame with room for the version octet only has no room for the PSID.
    embed_u8 frame[1];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wsmp_build(0x20u, EMBED_NULL, 0u, frame, EMBED_SIZEOF(frame)));
}

// A WSMP data frame is the version octet, the P-encoded PSID, a one-octet length, then the payload.
void test_wsmp_frame_layout(void)
{
    static const embed_u8 PL[3] = {0x11, 0x22, 0x33};
    static const embed_u8 WANT[6] = {WSMP_VERSION, 0x20, 0x03, 0x11, 0x22, 0x33};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT),
                           protocore_wsmp_build(WAVE_PSID_BSM, PL, EMBED_SIZEOF(PL), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // a three-octet PSID pushes the length octet out by two, and no other field moves
    static const embed_u8 WANT_SPAT[8] = {WSMP_VERSION, 0xC0, 0x80, 0x02, 0x03, 0x11, 0x22, 0x33};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT_SPAT),
                           protocore_wsmp_build(WAVE_PSID_SPAT, PL, EMBED_SIZEOF(PL), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_SPAT, out, EMBED_SIZEOF(WANT_SPAT));
}

// Every PSID width and every payload length round trips through build then parse.
void test_wsmp_round_trip(void)
{
    static const embed_u32 PSID[4] = {WAVE_PSID_BSM, 0x00000080u, WAVE_PSID_SPAT, 0x00200000u};
    embed_u8 payload[255];
    embed_u8 out[300];
    WsmpFrame f;
    for (embed_word i = 0; i < EMBED_SIZEOF(payload); i++)
    {
        payload[i] = (embed_u8)(i * 7u);
    }

    for (embed_word p = 0; p < 4; p++)
    {
        for (embed_word len = 0; len <= EMBED_SIZEOF(payload); len += 51)
        {
            embed_word n = protocore_wsmp_build(PSID[p], len ? payload : EMBED_NULL, len, out, EMBED_SIZEOF(out));
            TEST_ASSERT_TRUE(n > 0);
            TEST_ASSERT_TRUE(protocore_wsmp_parse(out, n, &f));
            TEST_ASSERT_EQUAL_HEX32(PSID[p], f.psid);
            TEST_ASSERT_EQUAL_UINT(len, f.payload_len);
            if (len)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, f.payload, len);
            }
            else
            {
                TEST_ASSERT_NULL(f.payload);
            }
        }
    }
}

// The version lives in the low nibble of the first octet; anything else is not a WSMP frame.
void test_wsmp_parse_checks_the_version(void)
{
    static const embed_u8 PL[2] = {0xAA, 0xBB};
    embed_u8 out[16];
    WsmpFrame f;
    embed_word n = protocore_wsmp_build(WAVE_PSID_BSM, PL, EMBED_SIZEOF(PL), out, EMBED_SIZEOF(out));

    TEST_ASSERT_TRUE(protocore_wsmp_parse(out, n, &f));

    // the high nibble is a subtype, and the parse does not check it. Thus only the low nibble may fail it
    out[0] = (embed_u8)(0xF0 | WSMP_VERSION);
    TEST_ASSERT_TRUE(protocore_wsmp_parse(out, n, &f));
    out[0] = (embed_u8)(0xF0 | (WSMP_VERSION + 1));
    TEST_ASSERT_FALSE(protocore_wsmp_parse(out, n, &f));
}

// The parse refuses a frame cut short at any point, and a frame whose length runs past its octets. It
// does not give the caller a payload pointer past the end of the buffer.
void test_wsmp_parse_refuses_truncation(void)
{
    static const embed_u8 PL[4] = {1, 2, 3, 4};
    embed_u8 out[16];
    WsmpFrame f;
    embed_word n = protocore_wsmp_build(WAVE_PSID_SPAT, PL, EMBED_SIZEOF(PL), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(9u, n); // version + 3-octet PSID + length + 4 payload

    for (embed_word shorter = 0; shorter < n; shorter++)
    {
        TEST_ASSERT_FALSE(protocore_wsmp_parse(out, shorter, &f));
    }
    TEST_ASSERT_FALSE(protocore_wsmp_parse(EMBED_NULL, n, &f));
    TEST_ASSERT_FALSE(protocore_wsmp_parse(out, n, EMBED_NULL));

    // a declared length longer than what is present
    out[4] = 5;
    TEST_ASSERT_FALSE(protocore_wsmp_parse(out, n, &f));
}

// The WSM length is one octet. Thus the build refuses a payload past 255, and does not wrap it to a short one.
void test_wsmp_payload_length_is_one_octet(void)
{
    embed_u8 payload[256];
    embed_u8 out[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(payload)));

    TEST_ASSERT_TRUE(protocore_wsmp_build(WAVE_PSID_BSM, payload, 255, out, EMBED_SIZEOF(out)) > 0);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wsmp_build(WAVE_PSID_BSM, payload, 256, out, EMBED_SIZEOF(out)));
}

// A buffer too small for the header or the payload produces nothing.
void test_wsmp_build_bounds(void)
{
    static const embed_u8 PL[4] = {1, 2, 3, 4};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(0u, protocore_wsmp_build(WAVE_PSID_BSM, PL, EMBED_SIZEOF(PL), out, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wsmp_build(WAVE_PSID_BSM, PL, EMBED_SIZEOF(PL), out, 6)); // needs 7
    TEST_ASSERT_EQUAL_UINT(7u, protocore_wsmp_build(WAVE_PSID_BSM, PL, EMBED_SIZEOF(PL), out, 7));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_wsmp_build(WAVE_PSID_BSM, PL, EMBED_SIZEOF(PL), EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wsmp_build(WAVE_PSID_BSM, EMBED_NULL, 4, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(3u, protocore_wsmp_build(WAVE_PSID_BSM, EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
}

// The 1609.2 envelope is protocolVersion then contentType, then the payload it wraps.
void test_1609dot2_envelope(void)
{
    static const embed_u8 PL[3] = {0xCA, 0xFE, 0x01};
    static const embed_u8 WANT[5] = {WAVE_16092_VERSION, WAVE_16092_SIGNED, 0xCA, 0xFE, 0x01};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), protocore_wave_1609dot2_wrap(WAVE_16092_SIGNED, PL, EMBED_SIZEOF(PL),
                                                                            out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // the unsecured content type differs. Thus a peer can tell a signed frame from an unsigned one
    TEST_ASSERT_EQUAL_UINT(
        5u, protocore_wave_1609dot2_wrap(WAVE_16092_UNSECURED, PL, EMBED_SIZEOF(PL), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(WAVE_16092_UNSECURED, out[1]);
    TEST_ASSERT_NOT_EQUAL(WAVE_16092_UNSECURED, WAVE_16092_SIGNED);

    // an empty payload is the bare two-octet header
    TEST_ASSERT_EQUAL_UINT(2u,
                           protocore_wave_1609dot2_wrap(WAVE_16092_UNSECURED, EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(WAVE_16092_VERSION, out[0]);
}

// The envelope refuses a buffer that cannot hold header plus payload, and a null payload above
// length zero.
void test_1609dot2_bounds(void)
{
    static const embed_u8 PL[3] = {1, 2, 3};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_wave_1609dot2_wrap(WAVE_16092_SIGNED, PL, EMBED_SIZEOF(PL), out, 4)); // needs 5
    TEST_ASSERT_EQUAL_UINT(5u, protocore_wave_1609dot2_wrap(WAVE_16092_SIGNED, PL, EMBED_SIZEOF(PL), out, 5));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_wave_1609dot2_wrap(WAVE_16092_SIGNED, PL, EMBED_SIZEOF(PL), EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_wave_1609dot2_wrap(WAVE_16092_SIGNED, EMBED_NULL, 3, out, EMBED_SIZEOF(out)));
}

// A WSMP frame carries a 1609.2-wrapped payload. A J2735 message reaches the radio this way. The
// envelope must come back out of the frame byte for byte.
void test_wsmp_carries_a_1609dot2_envelope(void)
{
    static const embed_u8 BSM[4] = {0x01, 0x4B, 0x4B, 0x4B};
    embed_u8 secured[16];
    embed_u8 frame[32];
    WsmpFrame f;

    embed_word s =
        protocore_wave_1609dot2_wrap(WAVE_16092_SIGNED, BSM, EMBED_SIZEOF(BSM), secured, EMBED_SIZEOF(secured));
    TEST_ASSERT_EQUAL_UINT(6u, s);

    embed_word n = protocore_wsmp_build(WAVE_PSID_BSM, secured, s, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_EQUAL_UINT(3u + s, n);
    TEST_ASSERT_TRUE(protocore_wsmp_parse(frame, n, &f));
    TEST_ASSERT_EQUAL_HEX32(WAVE_PSID_BSM, f.psid);
    TEST_ASSERT_EQUAL_UINT(s, f.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(secured, f.payload, s);
    TEST_ASSERT_EQUAL_HEX8(WAVE_16092_VERSION, f.payload[0]);
    TEST_ASSERT_EQUAL_HEX8(WAVE_16092_SIGNED, f.payload[1]);
}
