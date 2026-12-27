// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NXP PN532 frame codec (server/peripherals/pn532/pn532.h).
//
// Expected bytes come from the PN532 User Manual UM0701-02 rev 02. Section 6.2.1.1 gives the normal
// information frame and its two checksum relations. Sections 6.2.1.3 and 6.2.1.4 give ACK and NACK,
// and 6.2.1.5 gives the error frame. The manual also prints two worked GetFirmwareVersion frames:
// the command in section 6.2.1.6 and the response in section 7.2.9.
//
// test_um0701_getfirmwareversion_frames is the main case. The manual publishes those two byte strings
// verbatim. The codec makes them again octet for octet, with LEN, LCS and DCS. Thus the codec agrees
// with a real part and not only with itself.

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/pn532/pn532.h"

#include <unity.h>

static embed_u8 pn532_work[16]; // the borrow an entry takes; Pn532 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// UM0701-02 section 6.2.1.6, "All the following frames are the same for the PN532's point of view
// (GetFirmwareVersion)":  00 FF 02 FE D4 02 2A, with the 0x00 preamble and postamble around it.
//
// ```
//   LEN  = 2    (TFI + PD0)
//   LCS  = 0xFE since section 6.2.1.1 requires lower byte of [LEN + LCS] = 0x00
//   DCS  = 0x2A since lower byte of [TFI + PD0 + DCS] = [0xD4 + 0x02 + DCS] = 0x00
// ```
//
// UM0701-02 section 7.2.9 prints the response with preamble and postamble:
//
// ```
//   00 00 FF 06 FA D5 03 32 01 05 07 E9 00
//   LEN = 6, LCS = 0xFA, and 0xD5+0x03+0x32+0x01+0x05+0x07 = 0x118. Thus DCS = 0xE9.
// ```
static const embed_u8 CMD[9] = {0x00, 0x00, 0xFF, 0x02, 0xFE, 0xD4, 0x02, 0x2A, 0x00};
static const embed_u8 RSP[13] = {0x00, 0x00, 0xFF, 0x06, 0xFA, 0xD5, 0x03, 0x32, 0x01, 0x05, 0x07, 0xE9, 0x00};

void test_um0701_getfirmwareversion_frames(void)
{
    // the command frame, built from its command code alone
    static const embed_u8 GET_FIRMWARE_VERSION[1] = {0x02};
    embed_u8 out[32];
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = GET_FIRMWARE_VERSION;
    Pn532V.build_frame_args.len = 1;
    Pn532V.build_frame_args.out = out;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(out);
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(CMD), Pn532V.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CMD, out, EMBED_SIZEOF(CMD));

    // the response frame, framed and checked
    embed_u8 tfi = 0;
    const embed_u8 *pdata = EMBED_NULL;
    embed_u8 pdata_len = 0;
    Pn532V.parse_frame_args.raw = RSP;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(RSP);
    Pn532V.parse_frame_args.tfi = &tfi;
    Pn532V.parse_frame_args.pdata = &pdata;
    Pn532V.parse_frame_args.pdata_len = &pdata_len;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT((int)EMBED_SIZEOF(RSP), Pn532V.n);
    TEST_ASSERT_EQUAL_HEX8(PN532_TFI_PN532, tfi);
    TEST_ASSERT_EQUAL_UINT8(5, pdata_len);

    // section 7.2.2: PD0 is the response code 0x03, then IC 0x32, Ver, Rev, Support.
    static const embed_u8 WANT[5] = {0x03, 0x32, 0x01, 0x05, 0x07};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, pdata, EMBED_SIZEOF(WANT));

    // A caller that wants only the frame length gives no out places.
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT((int)EMBED_SIZEOF(RSP), Pn532V.n);

    // The start code is 00 FF. Thus a second octet of 01 is a refusal.
    embed_u8 bad_start[EMBED_SIZEOF(RSP)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad_start, .src = RSP, .bytes = EMBED_SIZEOF(RSP));
    bad_start[1] = 0x01u;
    Pn532V.parse_frame_args.raw = bad_start;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    // and a build from those five bytes gives the published frame again.
    Pn532V.build_frame_args.tfi = PN532_TFI_PN532;
    Pn532V.build_frame_args.data = WANT;
    Pn532V.build_frame_args.len = 5;
    Pn532V.build_frame_args.out = out;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(out);
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(RSP), Pn532V.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RSP, out, EMBED_SIZEOF(RSP));
}

// Section 6.2.1.1: TFI is D4h host -> PN532 and D5h PN532 -> host.
void test_frame_identifiers(void)
{
    TEST_ASSERT_EQUAL_HEX8(0xD4, PN532_TFI_HOST);
    TEST_ASSERT_EQUAL_HEX8(0xD5, PN532_TFI_PN532);
}

// Section 6.2.1.3, ACK frame: 00 00 FF 00 FF 00.
void test_ack_frame(void)
{
    static const embed_u8 ACK[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    embed_u8 out[6];
    Pn532V.build_ack_args.out = out;
    Pn532V.build_ack_args.cap = EMBED_SIZEOF(out);
    Pn532.build_ack(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(6, Pn532V.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ACK, out, EMBED_SIZEOF(ACK));
    Pn532V.is_ack_args.raw = ACK;
    Pn532V.is_ack_args.len = EMBED_SIZEOF(ACK);
    Pn532.is_ack(pn532_work);
    TEST_ASSERT_TRUE(Pn532V.ok);

    // five bytes are the same as the head of a longer frame
    Pn532V.is_ack_args.raw = ACK;
    Pn532V.is_ack_args.len = 5;
    Pn532.is_ack(pn532_work);
    TEST_ASSERT_FALSE(Pn532V.ok);
    Pn532V.is_ack_args.raw = EMBED_NULL;
    Pn532V.is_ack_args.len = 6;
    Pn532.is_ack(pn532_work);
    TEST_ASSERT_FALSE(Pn532V.ok);
    Pn532V.build_ack_args.out = out;
    Pn532V.build_ack_args.cap = 5;
    Pn532.build_ack(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(0, Pn532V.len);
    Pn532V.build_ack_args.out = EMBED_NULL;
    Pn532V.build_ack_args.cap = 6;
    Pn532.build_ack(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(0, Pn532V.len);
}

// Section 6.2.1.4, NACK frame: 00 00 FF FF 00 00. It shares the ACK's first three bytes and asks
// for a retransmission and does not confirm. Thus a reader that takes it as an ACK loses the response.
void test_nack_is_not_an_ack(void)
{
    static const embed_u8 NACK[6] = {0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00};
    Pn532V.is_ack_args.raw = NACK;
    Pn532V.is_ack_args.len = EMBED_SIZEOF(NACK);
    Pn532.is_ack(pn532_work);
    TEST_ASSERT_FALSE(Pn532V.ok);
    // nor is it an information frame: LEN + LCS is 0xFF, and not 0x00.
    Pn532V.parse_frame_args.raw = NACK;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(NACK);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);
}

// An ACK is not an information frame either: LEN 0x00 with LCS 0xFF fails the length checksum.
void test_ack_is_not_an_information_frame(void)
{
    static const embed_u8 ACK[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    Pn532V.parse_frame_args.raw = ACK;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(ACK);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);
}

// Section 6.2.1.5, error frame: 00 00 FF 01 FF 7F 81 00. LEN 1 carries the TFI alone (0x7F, the
// application-level error code) and no PData, and 0x7F + 0x81 = 0x100 satisfies the DCS relation.
void test_um0701_error_frame(void)
{
    static const embed_u8 ERR[8] = {0x00, 0x00, 0xFF, 0x01, 0xFF, 0x7F, 0x81, 0x00};
    embed_u8 tfi = 0;
    embed_u8 pdata_len = 0xFF;
    Pn532V.parse_frame_args.raw = ERR;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(ERR);
    Pn532V.parse_frame_args.tfi = &tfi;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = &pdata_len;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(8, Pn532V.n);
    TEST_ASSERT_EQUAL_HEX8(0x7F, tfi);
    TEST_ASSERT_EQUAL_UINT8(0, pdata_len);
}

// Build then parse returns the payload unchanged, at every length the build accepts.
void test_round_trip(void)
{
    embed_u8 payload[PROTOCORE_PN532_MAX_DATA];
    for (embed_u8 i = 0; i < EMBED_SIZEOF(payload); i++)
    {
        payload[i] = (embed_u8)(0x10 + i);
    }
    for (embed_u8 len = 0; len <= PROTOCORE_PN532_MAX_DATA; len++)
    {
        embed_u8 frame[8 + PROTOCORE_PN532_MAX_DATA];
        Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
        Pn532V.build_frame_args.data = payload;
        Pn532V.build_frame_args.len = len;
        Pn532V.build_frame_args.out = frame;
        Pn532V.build_frame_args.cap = EMBED_SIZEOF(frame);
        Pn532.build_frame(pn532_work);
        const embed_u16 n = Pn532V.len;
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(8 + len), n);

        embed_u8 tfi = 0;
        const embed_u8 *pdata = EMBED_NULL;
        embed_u8 got = 0xFF;
        Pn532V.parse_frame_args.raw = frame;
        Pn532V.parse_frame_args.len = n;
        Pn532V.parse_frame_args.tfi = &tfi;
        Pn532V.parse_frame_args.pdata = &pdata;
        Pn532V.parse_frame_args.pdata_len = &got;
        Pn532.parse_frame(pn532_work);
        TEST_ASSERT_EQUAL_INT((int)n, Pn532V.n);
        TEST_ASSERT_EQUAL_HEX8(PN532_TFI_HOST, tfi);
        TEST_ASSERT_EQUAL_UINT8(len, got);
        if (len)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, pdata, len);
        }
    }
}

// A frame that has not fully arrived gives 0, "ask for more bytes", and never -1. A -1 makes a
// stream reader drop a frame that only spans two reads.
void test_incomplete_frame_asks_for_more(void)
{
    for (embed_u16 n = 0; n < (embed_u16)EMBED_SIZEOF(RSP); n++)
    {
        // index 0..1 of a partial frame is still a legal preamble. Thus every prefix is "more needed"
        Pn532V.parse_frame_args.raw = RSP;
        Pn532V.parse_frame_args.len = n;
        Pn532V.parse_frame_args.tfi = EMBED_NULL;
        Pn532V.parse_frame_args.pdata = EMBED_NULL;
        Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
        Pn532.parse_frame(pn532_work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, Pn532V.n, "prefix");
    }
    Pn532V.parse_frame_args.raw = EMBED_NULL;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(RSP);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(0, Pn532V.n);
}

// The parse checks each field of the frame, and a violation gives -1. A reader that looks for the
// next frame must know "not a frame here" from "not enough bytes yet".
void test_malformed_frames_are_refused(void)
{
    embed_u8 bad[EMBED_SIZEOF(RSP)];

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RSP), .bytes = (EMBED_SIZEOF(RSP)));
    bad[0] = 0x01; // preamble
    Pn532V.parse_frame_args.raw = bad;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(bad);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RSP), .bytes = (EMBED_SIZEOF(RSP)));
    bad[2] = 0xFE; // start code 00 FF
    Pn532V.parse_frame_args.raw = bad;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(bad);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RSP), .bytes = (EMBED_SIZEOF(RSP)));
    bad[4] = 0xFB; // LCS: 0x06 + 0xFB != 0x00
    Pn532V.parse_frame_args.raw = bad;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(bad);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RSP), .bytes = (EMBED_SIZEOF(RSP)));
    bad[11] = 0xE8; // DCS one off
    Pn532V.parse_frame_args.raw = bad;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(bad);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RSP), .bytes = (EMBED_SIZEOF(RSP)));
    bad[7] ^= 0x01; // a PData byte, which DCS covers
    Pn532V.parse_frame_args.raw = bad;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(bad);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    // LEN 0 has no room for the TFI section 6.2.1.1 requires. LCS keeps the relation.
    static const embed_u8 EMPTY[8] = {0x00, 0x00, 0xFF, 0x00, 0x00, 0xD5, 0x2B, 0x00};
    Pn532V.parse_frame_args.raw = EMPTY;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(EMPTY);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);
}

// The parse refuses a length past the bound of this build at the header. Thus the reader does not
// wait for bytes that never make a frame.
void test_over_length_is_refused(void)
{
    // LEN 20, LCS 0xEC keeps LEN + LCS == 0. Thus only the length itself is out of range.
    static const embed_u8 LONG[8] = {0x00, 0x00, 0xFF, 20, 0xEC, 0xD5, 0x03, 0x00};
    Pn532V.parse_frame_args.raw = LONG;
    Pn532V.parse_frame_args.len = EMBED_SIZEOF(LONG);
    Pn532V.parse_frame_args.tfi = EMBED_NULL;
    Pn532V.parse_frame_args.pdata = EMBED_NULL;
    Pn532V.parse_frame_args.pdata_len = EMBED_NULL;
    Pn532.parse_frame(pn532_work);
    TEST_ASSERT_EQUAL_INT(-1, Pn532V.n);

    embed_u8 payload[PROTOCORE_PN532_MAX_DATA + 1];
    embed_u8 out[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(payload)));
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = payload;
    Pn532V.build_frame_args.len = PROTOCORE_PN532_MAX_DATA + 1;
    Pn532V.build_frame_args.out = out;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(out);
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(0, Pn532V.len);
}

// The build writes a frame whole or not at all. A null payload with a non-zero length is a caller
// bug, and the build does not copy unknown octets for it.
void test_build_refuses_bad_arguments(void)
{
    embed_u8 out[32];
    static const embed_u8 DATA[2] = {0x02, 0x03};
    out[0] = 0xAA;
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = DATA;
    Pn532V.build_frame_args.len = 2;
    Pn532V.build_frame_args.out = EMBED_NULL;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(out);
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(0, Pn532V.len);
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = DATA;
    Pn532V.build_frame_args.len = 2;
    Pn532V.build_frame_args.out = out;
    Pn532V.build_frame_args.cap = 9;
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(0, Pn532V.len);
    TEST_ASSERT_EQUAL_HEX8(0xAA, out[0]); // untouched
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = EMBED_NULL;
    Pn532V.build_frame_args.len = 2;
    Pn532V.build_frame_args.out = out;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(out);
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(0, Pn532V.len);
    // a null payload with zero length is the empty frame, which is legal
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = EMBED_NULL;
    Pn532V.build_frame_args.len = 0;
    Pn532V.build_frame_args.out = out;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(out);
    Pn532.build_frame(pn532_work);
    TEST_ASSERT_EQUAL_UINT16(8, Pn532V.len);
}
