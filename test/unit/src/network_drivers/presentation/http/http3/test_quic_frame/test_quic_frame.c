// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for QUIC frame coding (network_drivers/presentation/http/http3/quic_frame.h).
//
// RFC 9000 sec 19 has one figure for each frame with its fields in order, and Table 3 has each type value. In
// sec 19.8, the three low bits of the STREAM type give the fields of the frame: OFF (0x04), LEN (0x02) and FIN
// (0x01). A parser that reads one of them wrong finds each later frame of the packet at a wrong offset. The
// varint values are the samples of RFC 9000 Appendix A.1. Thus the octets come from the RFC.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"

#include <unity.h>

static embed_u8 quic_frame_work[16]; // the borrow an entry takes; QuicFrame never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_out[64];

// RFC 9000 sec 19 Table 3: the type value of each frame.
void test_rfc9000_frame_type_table(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, QUIC_FT_PADDING);
    TEST_ASSERT_EQUAL_HEX8(0x01, QUIC_FT_PING);
    TEST_ASSERT_EQUAL_HEX8(0x02, QUIC_FT_ACK);
    TEST_ASSERT_EQUAL_HEX8(0x03, QUIC_FT_ACK_ECN);
    TEST_ASSERT_EQUAL_HEX8(0x04, QUIC_FT_RESET_STREAM);
    TEST_ASSERT_EQUAL_HEX8(0x05, QUIC_FT_STOP_SENDING);
    TEST_ASSERT_EQUAL_HEX8(0x06, QUIC_FT_CRYPTO);
    TEST_ASSERT_EQUAL_HEX8(0x07, QUIC_FT_NEW_TOKEN);
    TEST_ASSERT_EQUAL_HEX8(0x08, QUIC_FT_STREAM);
    TEST_ASSERT_EQUAL_HEX8(0x10, QUIC_FT_MAX_DATA);
    TEST_ASSERT_EQUAL_HEX8(0x11, QUIC_FT_MAX_STREAM_DATA);
    TEST_ASSERT_EQUAL_HEX8(0x12, QUIC_FT_MAX_STREAMS_BIDI);
    TEST_ASSERT_EQUAL_HEX8(0x13, QUIC_FT_MAX_STREAMS_UNI);
    TEST_ASSERT_EQUAL_HEX8(0x14, QUIC_FT_DATA_BLOCKED);
    TEST_ASSERT_EQUAL_HEX8(0x15, QUIC_FT_STREAM_DATA_BLOCKED);
    TEST_ASSERT_EQUAL_HEX8(0x16, QUIC_FT_STREAMS_BLOCKED_BIDI);
    TEST_ASSERT_EQUAL_HEX8(0x17, QUIC_FT_STREAMS_BLOCKED_UNI);
    TEST_ASSERT_EQUAL_HEX8(0x18, QUIC_FT_NEW_CONNECTION_ID);
    TEST_ASSERT_EQUAL_HEX8(0x19, QUIC_FT_RETIRE_CONNECTION_ID);
    TEST_ASSERT_EQUAL_HEX8(0x1a, QUIC_FT_PATH_CHALLENGE);
    TEST_ASSERT_EQUAL_HEX8(0x1b, QUIC_FT_PATH_RESPONSE);
    TEST_ASSERT_EQUAL_HEX8(0x1c, QUIC_FT_CONNECTION_CLOSE);
    TEST_ASSERT_EQUAL_HEX8(0x1d, QUIC_FT_CONNECTION_CLOSE_APP);
    TEST_ASSERT_EQUAL_HEX8(0x1e, QUIC_FT_HANDSHAKE_DONE);
    // sec 19.8: the STREAM type bits
    TEST_ASSERT_EQUAL_HEX8(0x01, QUIC_STREAM_FIN);
    TEST_ASSERT_EQUAL_HEX8(0x02, QUIC_STREAM_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x04, QUIC_STREAM_OFF);
}

// sec 19.1, sec 19.2 and sec 19.20: PADDING, PING and HANDSHAKE_DONE have a type varint alone.
void test_rfc9000_single_octet_frames(void)
{
    QuicFrameHeader f;
    embed_word quic_frame_n = QuicFrame.build_ping(quic_frame_work, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(1u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX8(0x01, g_out[0]);
    quic_frame_n = QuicFrame.parse(quic_frame_work, g_out, 1, &f);
    TEST_ASSERT_EQUAL_UINT(1u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_PING, f.type);

    quic_frame_n = QuicFrame.build_handshake_done(quic_frame_work, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(1u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX8(0x1e, g_out[0]);
    quic_frame_n = QuicFrame.parse(quic_frame_work, g_out, 1, &f);
    TEST_ASSERT_EQUAL_UINT(1u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_HANDSHAKE_DONE, f.type);

    // sec 19.1: n PADDING frames are n zero octets, and the parser takes one at a time
    static const embed_u8 ZEROS[5] = {0, 0, 0, 0, 0};
    quic_frame_n = QuicFrame.build_padding(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 5);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(ZEROS, g_out, 5);
    quic_frame_n = QuicFrame.parse(quic_frame_work, g_out, 5, &f);
    TEST_ASSERT_EQUAL_UINT(1u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_PADDING, f.type);
}

// sec 19.3 Figure 25: Type 0x02..0x03, Largest Acknowledged, ACK Delay, ACK Range Count, First ACK
// Range. The values are samples of RFC 9000 Appendix A.1: 15,293 is 0x7bbd, and 37 is 0x25.
void test_rfc9000_ack_frame_fields(void)
{
    static const embed_u8 WANT[6] = {0x02, 0x7b, 0xbd, 0x25, 0x00, 0x01};
    QuicFrameHeader f;
    embed_word quic_frame_n = QuicFrame.build_ack(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 15293u, 37u, 1u);
    TEST_ASSERT_EQUAL_UINT(6u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 6);

    quic_frame_n = QuicFrame.parse(quic_frame_work, WANT, EMBED_SIZEOF(WANT), &f);
    TEST_ASSERT_EQUAL_UINT(6u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_ACK, f.type);
    TEST_ASSERT_EQUAL_HEX64(15293u, f.ack.largest);
    TEST_ASSERT_EQUAL_HEX64(37u, f.ack.delay);
    TEST_ASSERT_EQUAL_HEX64(0u, f.ack.range_count);
    TEST_ASSERT_EQUAL_HEX64(1u, f.ack.first_range);
}

// sec 19.3.1: each ACK Range is a Gap and an ACK Range Length. Thus two varints for each range end the frame. sec
// 19.3.2: type 0x03 has three ECN counts more.
void test_rfc9000_ack_ranges_and_ecn_are_consumed(void)
{
    // largest 10, delay 0, range count 2, first range 1, then (gap, len) twice
    static const embed_u8 WITH_RANGES[9] = {0x02, 0x0a, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00};
    QuicFrameHeader f;
    embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, WITH_RANGES, EMBED_SIZEOF(WITH_RANGES), &f);
    TEST_ASSERT_EQUAL_UINT(9u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(2u, f.ack.range_count);
    TEST_ASSERT_EQUAL_HEX64(1u, f.ack.first_range);

    // ACK_ECN: no ranges, then ECT0 / ECT1 / CE
    static const embed_u8 WITH_ECN[8] = {0x03, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    quic_frame_n = QuicFrame.parse(quic_frame_work, WITH_ECN, EMBED_SIZEOF(WITH_ECN), &f);
    TEST_ASSERT_EQUAL_UINT(8u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_ACK_ECN, f.type);
    TEST_ASSERT_EQUAL_HEX64(10u, f.ack.largest);

    // The same octets with type 0x02 end before the ECN counts. Thus the type gives the start of the next frame.
    static const embed_u8 NO_ECN[8] = {0x02, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    quic_frame_n = QuicFrame.parse(quic_frame_work, NO_ECN, EMBED_SIZEOF(NO_ECN), &f);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
}

// sec 19.6 Figure 30: Type 0x06, Offset, Length, Crypto Data. The data points into the packet buffer of the caller.
void test_rfc9000_crypto_frame(void)
{
    static const embed_u8 DATA[3] = {0xAB, 0xCD, 0xEF};
    static const embed_u8 WANT[7] = {0x06, 0x7b, 0xbd, 0x03, 0xAB, 0xCD, 0xEF};
    QuicFrameHeader f;
    embed_word quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 15293u, DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_UINT(7u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 7);

    quic_frame_n = QuicFrame.parse(quic_frame_work, WANT, EMBED_SIZEOF(WANT), &f);
    TEST_ASSERT_EQUAL_UINT(7u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_CRYPTO, f.type);
    TEST_ASSERT_EQUAL_HEX64(15293u, f.crypto.offset);
    TEST_ASSERT_EQUAL_HEX64(3u, f.crypto.length);
    TEST_ASSERT_EQUAL_PTR(&WANT[4], f.crypto.data);
}

// RFC 9000 sec 19.8: "The OFF bit (0x04) in the frame type is set to indicate that there is an Offset field present",
// "The LEN bit (0x02) ... a Length field present. If this bit is set to 0 ... the Stream Data field extends to
// the end of the packet", "The FIN bit (0x01) indicates that the frame marks the end of the stream."
void test_rfc9000_stream_frame_type_bits(void)
{
    QuicFrameHeader f;

    // LEN only: 0x08 | 0x02 = 0x0a, then id, length, data
    static const embed_u8 LEN_ONLY[5] = {0x0a, 0x04, 0x02, 'h', 'i'};
    embed_word quic_frame_n = QuicFrame.build_stream(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 4u, 0u,
                                                     (const embed_u8 *)"hi", 2, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(LEN_ONLY, g_out, 5);
    quic_frame_n = QuicFrame.parse(quic_frame_work, LEN_ONLY, EMBED_SIZEOF(LEN_ONLY), &f);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(0x0au, f.type);
    TEST_ASSERT_EQUAL_HEX64(4u, f.stream.id);
    TEST_ASSERT_EQUAL_HEX64(0u, f.stream.offset);
    TEST_ASSERT_EQUAL_HEX64(2u, f.stream.length);
    TEST_ASSERT_EQUAL_HEX8(0, f.stream.fin);
    TEST_ASSERT_EQUAL_MEMORY("hi", f.stream.data, 2);

    // OFF | LEN | FIN = 0x08 | 0x04 | 0x02 | 0x01 = 0x0f. Thus the Offset is between the ID and the Length.
    static const embed_u8 ALL_BITS[6] = {0x0f, 0x04, 0x08, 0x02, 'h', 'i'};
    quic_frame_n = QuicFrame.build_stream(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 4u, 8u, (const embed_u8 *)"hi",
                                          2, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(6u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(ALL_BITS, g_out, 6);
    quic_frame_n = QuicFrame.parse(quic_frame_work, ALL_BITS, EMBED_SIZEOF(ALL_BITS), &f);
    TEST_ASSERT_EQUAL_UINT(6u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(0x0fu, f.type);
    TEST_ASSERT_EQUAL_HEX64(8u, f.stream.offset);
    TEST_ASSERT_EQUAL_HEX64(2u, f.stream.length);
    TEST_ASSERT_EQUAL_HEX8(1, f.stream.fin);

    // LEN clear: the Stream Data goes to the end of the input
    static const embed_u8 NO_LEN[5] = {0x08, 0x04, 'a', 'b', 'c'};
    quic_frame_n = QuicFrame.parse(quic_frame_work, NO_LEN, EMBED_SIZEOF(NO_LEN), &f);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(4u, f.stream.id);
    TEST_ASSERT_EQUAL_HEX64(0u, f.stream.offset);
    TEST_ASSERT_EQUAL_HEX64(3u, f.stream.length);
    TEST_ASSERT_EQUAL_HEX8(0, f.stream.fin);
    TEST_ASSERT_EQUAL_MEMORY("abc", f.stream.data, 3);

    // FIN alone, with no data: sec 19.8 has a frame of no length that ends the stream
    static const embed_u8 FIN_ONLY[2] = {0x09, 0x04};
    quic_frame_n = QuicFrame.parse(quic_frame_work, FIN_ONLY, EMBED_SIZEOF(FIN_ONLY), &f);
    TEST_ASSERT_EQUAL_UINT(2u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(0u, f.stream.length);
    TEST_ASSERT_EQUAL_HEX8(1, f.stream.fin);
}

// sec 19.9 Figure 33: Type 0x10 then Maximum Data. 1,048,576 needs the 30-bit varint form, and the first two bits
// of that form are 10. Thus its octets are 0x80 0x10 0x00 0x00.
void test_rfc9000_max_data(void)
{
    static const embed_u8 WANT[5] = {0x10, 0x80, 0x10, 0x00, 0x00};
    QuicFrameHeader f;
    embed_word quic_frame_n = QuicFrame.build_max_data(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 1048576u);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 5);
    quic_frame_n = QuicFrame.parse(quic_frame_work, WANT, EMBED_SIZEOF(WANT), &f);
    TEST_ASSERT_EQUAL_UINT(5u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_MAX_DATA, f.type);
    TEST_ASSERT_EQUAL_HEX64(1048576u, f.max_data.max);
}

// sec 19.19 Figure 43: Error Code, [Frame Type], Reason Phrase Length, Reason Phrase. The application form, type
// 0x1d, has no Frame Type. Thus the two forms differ by one varint at the same offset.
void test_rfc9000_connection_close_variants(void)
{
    QuicFrameHeader f;

    // The transport form: 0x1c, PROTOCOL_VIOLATION (0x0a), and the type of the frame at fault, CRYPTO (0x06)
    static const embed_u8 TRANSPORT[6] = {0x1c, 0x0a, 0x06, 0x02, 'n', 'o'};
    embed_word quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, g_out, EMBED_SIZEOF(g_out), EMBED_FALSE,
                                                               QUIC_ERR_PROTOCOL_VIOLATION, QUIC_FT_CRYPTO, "no", 2);
    TEST_ASSERT_EQUAL_UINT(6u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(TRANSPORT, g_out, 6);
    quic_frame_n = QuicFrame.parse(quic_frame_work, TRANSPORT, EMBED_SIZEOF(TRANSPORT), &f);
    TEST_ASSERT_EQUAL_UINT(6u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_CONNECTION_CLOSE, f.type);
    TEST_ASSERT_EQUAL_HEX8(0, f.close.app);
    TEST_ASSERT_EQUAL_HEX64(0x0au, f.close.error_code);
    TEST_ASSERT_EQUAL_HEX64(0x06u, f.close.frame_type);
    TEST_ASSERT_EQUAL_HEX64(2u, f.close.reason_len);
    TEST_ASSERT_EQUAL_MEMORY("no", f.close.reason, 2);

    // The application form: 0x1d, and an application error code. 0x0100 needs the 14-bit varint form, and the first
    // two bits of that form are 01. Thus its octets are 0x41 0x00.
    static const embed_u8 APP[4] = {0x1d, 0x41, 0x00, 0x00};
    quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, g_out, EMBED_SIZEOF(g_out), EMBED_TRUE, 0x0100u,
                                                    QUIC_FT_CRYPTO, EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_UINT(4u, quic_frame_n);
    TEST_ASSERT_EQUAL_MEMORY(APP, g_out, 4);
    quic_frame_n = QuicFrame.parse(quic_frame_work, APP, EMBED_SIZEOF(APP), &f);
    TEST_ASSERT_EQUAL_UINT(4u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_CONNECTION_CLOSE_APP, f.type);
    TEST_ASSERT_EQUAL_HEX8(1, f.close.app);
    TEST_ASSERT_EQUAL_HEX64(0x0100u, f.close.error_code);
    TEST_ASSERT_EQUAL_HEX64(0u, f.close.frame_type);
    TEST_ASSERT_EQUAL_HEX64(0u, f.close.reason_len);
}

// sec 20.1: the transport error codes that this module names.
void test_rfc9000_transport_error_codes(void)
{
    TEST_ASSERT_EQUAL_HEX64(0x00u, (embed_u64)QUIC_ERR_NO_ERROR);
    TEST_ASSERT_EQUAL_HEX64(0x01u, (embed_u64)QUIC_ERR_INTERNAL);
    TEST_ASSERT_EQUAL_HEX64(0x03u, (embed_u64)QUIC_ERR_FLOW_CONTROL);
    TEST_ASSERT_EQUAL_HEX64(0x04u, (embed_u64)QUIC_ERR_STREAM_LIMIT);
    TEST_ASSERT_EQUAL_HEX64(0x07u, (embed_u64)QUIC_ERR_FRAME_ENCODING);
    TEST_ASSERT_EQUAL_HEX64(0x0au, (embed_u64)QUIC_ERR_PROTOCOL_VIOLATION);
    TEST_ASSERT_EQUAL_HEX64(0x0cu, (embed_u64)QUIC_ERR_APPLICATION);
    // RFC 9001 sec 4.8: the code of a TLS alert is 0x0100 plus the alert description
    TEST_ASSERT_EQUAL_HEX64(0x0100u, (embed_u64)QUIC_ERR_CRYPTO_BASE);
}

// sec 12.4: the parser steps past each frame that the server does not act on, by the fields of that frame. Thus it
// finds the next frame at the right offset. Each length below is the count of octets in the figure.
void test_rfc9000_unhandled_frames_consume_their_shape(void)
{
    struct
    {
        const embed_u8 *buf;
        embed_word len;
        embed_u64 type;
    } static const CASES[] = {
        // 19.4 RESET_STREAM: Stream ID, Application Error Code, Final Size
        {(const embed_u8 *)"\x04\x04\x00\x0a", 4, 0x04},
        // 19.5 STOP_SENDING: Stream ID, Application Error Code
        {(const embed_u8 *)"\x05\x04\x00", 3, 0x05},
        // 19.7 NEW_TOKEN: Token Length then the token
        {(const embed_u8 *)"\x07\x02\xaa\xbb", 4, 0x07},
        // 19.10 MAX_STREAM_DATA: Stream ID, Maximum Stream Data
        {(const embed_u8 *)"\x11\x04\x40\x64", 4, 0x11},
        // 19.11 MAX_STREAMS (bidi / uni): Maximum Streams
        {(const embed_u8 *)"\x12\x10", 2, 0x12},
        {(const embed_u8 *)"\x13\x10", 2, 0x13},
        // 19.12 DATA_BLOCKED: Maximum Data
        {(const embed_u8 *)"\x14\x10", 2, 0x14},
        // 19.13 STREAM_DATA_BLOCKED: Stream ID, Maximum Stream Data
        {(const embed_u8 *)"\x15\x04\x10", 3, 0x15},
        // 19.14 STREAMS_BLOCKED (bidi / uni): Maximum Streams
        {(const embed_u8 *)"\x16\x10", 2, 0x16},
        {(const embed_u8 *)"\x17\x10", 2, 0x17},
        // 19.16 RETIRE_CONNECTION_ID: Sequence Number
        {(const embed_u8 *)"\x19\x01", 2, 0x19},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        QuicFrameHeader f;
        embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, CASES[i].buf, CASES[i].len, &f);
        TEST_ASSERT_EQUAL_UINT(CASES[i].len, quic_frame_n);
        TEST_ASSERT_EQUAL_HEX64(CASES[i].type, f.type);
    }
}

// sec 19.15 Figure 39: two varints, a Length of 8 bits, the Connection ID, and a Stateless Reset Token of 128 bits.
// The Length of this frame is no varint. sec 19.17 and sec 19.18: PATH_CHALLENGE and PATH_RESPONSE have 64 bits of
// data.
void test_rfc9000_fixed_width_frames(void)
{
    embed_u8 buf[24];
    QuicFrameHeader f;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));
    buf[0] = QUIC_FT_NEW_CONNECTION_ID;
    buf[1] = 0x01; // Sequence Number
    buf[2] = 0x00; // the lowest ID that stays
    buf[3] = 0x04; // Length: a 4-octet connection id, then 16 octets of reset token
    embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, buf, EMBED_SIZEOF(buf), &f);
    TEST_ASSERT_EQUAL_UINT(24u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_NEW_CONNECTION_ID, f.type);
    TEST_ASSERT_EQUAL_UINT64(1u, f.new_id.sequence);
    TEST_ASSERT_EQUAL_UINT64(0u, f.new_id.retire);
    TEST_ASSERT_EQUAL_UINT8(4u, f.new_id.id_len);
    TEST_ASSERT_EQUAL_PTR(buf + 4, f.new_id.id);

    embed_u8 path[9];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (path), .val = (embed_u8)(0x5a), .bytes = (EMBED_SIZEOF(path)));
    path[0] = QUIC_FT_PATH_CHALLENGE;
    quic_frame_n = QuicFrame.parse(quic_frame_work, path, EMBED_SIZEOF(path), &f);
    TEST_ASSERT_EQUAL_UINT(9u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_PATH_CHALLENGE, f.type);
    path[0] = QUIC_FT_PATH_RESPONSE;
    quic_frame_n = QuicFrame.parse(quic_frame_work, path, EMBED_SIZEOF(path), &f);
    TEST_ASSERT_EQUAL_UINT(9u, quic_frame_n);
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_PATH_RESPONSE, f.type);
}

// The parser gives 0 for a frame that says it is longer than the packet. sec 12.4: the caller then reports a
// FRAME_ENCODING_ERROR.
void test_truncated_frames_are_refused(void)
{
    QuicFrameHeader f;
    struct
    {
        const embed_u8 *buf;
        embed_word len;
    } static const BAD[] = {
        // A CRYPTO frame, a STREAM frame and a CONNECTION_CLOSE frame have 1 of the 5 octets that they name.
        // An ACK frame ends behind its first field, and one names a range that is absent. A NEW_TOKEN frame
        // has 1 of 4 octets, a NEW_CONNECTION_ID frame has no token, and a PATH_CHALLENGE frame has 3 of 8.
        // A MAX_DATA frame has no value. The last type is unknown.
        {(const embed_u8 *)"\x06\x00\x05\x61", 4},
        {(const embed_u8 *)"\x0a\x04\x05\x61", 4},
        {(const embed_u8 *)"\x1c\x00\x00\x05\x61", 5},
        {(const embed_u8 *)"\x02\x0a", 2},
        {(const embed_u8 *)"\x02\x0a\x00\x01\x01", 5},
        {(const embed_u8 *)"\x07\x04\xaa", 3},
        {(const embed_u8 *)"\x18\x01\x00\x04\x01\x02", 6},
        {(const embed_u8 *)"\x1a\x00\x00\x00", 4},
        {(const embed_u8 *)"\x10", 1},
        {(const embed_u8 *)"\x30", 1},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, BAD[i].buf, BAD[i].len, &f);
        TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    }
    embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, g_out, 0, &f);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
}

// A builder gives 0 where the frame does not fit, and never a part of a frame.
void test_builders_refuse_a_short_destination(void)
{
    static const embed_u8 DATA[5] = {1, 2, 3, 4, 5};
    embed_word quic_frame_n = QuicFrame.build_ping(quic_frame_work, g_out, 0);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_handshake_done(quic_frame_work, g_out, 0);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_padding(quic_frame_work, g_out, 4, 5);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, g_out, 3, 15293u, 37u, 1u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_crypto(quic_frame_work, g_out, 4, 0, DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_stream(quic_frame_work, g_out, 4, 4u, 0, DATA, EMBED_SIZEOF(DATA), EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_max_data(quic_frame_work, g_out, 1, 1048576u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
    quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, g_out, 3, EMBED_FALSE, 0, 0, "reason", 6);
    TEST_ASSERT_EQUAL_UINT(0u, quic_frame_n);
}

// sec 19.3.1: a range that goes below packet number zero is a FRAME_ENCODING_ERROR.
void test_rfc9000_ack_range_below_zero_is_refused(void)
{
    QuicFrameHeader f;
    static const embed_u8 FIRST[5] = {0x02, 0x03, 0x00, 0x00, 0x04};              // first range 4 from largest 3
    static const embed_u8 GAP[7] = {0x02, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00};    // smallest 1, and the gap needs 2
    static const embed_u8 LENGTH[7] = {0x02, 0x05, 0x00, 0x01, 0x01, 0x00, 0x03}; // the next range ends at 2
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, FIRST, EMBED_SIZEOF(FIRST), &f));
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, GAP, EMBED_SIZEOF(GAP), &f));
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, LENGTH, EMBED_SIZEOF(LENGTH), &f));
}

// sec 19.3.1: the gap and the length are each one less than the packets that they are for.
void test_rfc9000_ack_with_ranges(void)
{
    // 10, 9 and 8 came, 7 and 6 did not, 5 came, 4 did not, 3 came.
    static const embed_u8 WANT[9] = {0x02, 0x0a, 0x00, 0x02, 0x02, 0x01, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_UINT(9u, QuicFrame.build_ack_ranges(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 10u, 0xA7u));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 9);
    QuicFrameHeader f;
    TEST_ASSERT_EQUAL_UINT(9u, QuicFrame.parse(quic_frame_work, WANT, EMBED_SIZEOF(WANT), &f));
    TEST_ASSERT_EQUAL_PTR(WANT + 5, f.ack.ranges);
    TEST_ASSERT_EQUAL_UINT(4u, f.ack.ranges_len);

    TEST_ASSERT_EQUAL_UINT(5u, QuicFrame.build_ack_ranges(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 0u, 1u));
    TEST_ASSERT_EQUAL_UINT(
        5u, QuicFrame.build_ack_ranges(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 63u, 0xFFFFFFFFFFFFFFFFull));
    for (embed_word cap = 0u; cap < 9u; cap++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_ack_ranges(quic_frame_work, g_out, cap, 10u, 0xA7u));
    }
}

// sec 19.4, 19.5, 19.10, 19.11, 19.17 and 19.18, each with the fields in the order of its figure.
void test_rfc9000_stream_control_frames(void)
{
    QuicFrameHeader f;
    static const embed_u8 RESET[4] = {0x04, 0x08, 0x25, 0x07};
    TEST_ASSERT_EQUAL_UINT(4u, QuicFrame.build_reset_stream(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 8u, 37u, 7u));
    TEST_ASSERT_EQUAL_MEMORY(RESET, g_out, 4);
    TEST_ASSERT_EQUAL_UINT(4u, QuicFrame.parse(quic_frame_work, RESET, 4, &f));
    TEST_ASSERT_EQUAL_UINT64(8u, f.stream_ctl.id);
    TEST_ASSERT_EQUAL_UINT64(37u, f.stream_ctl.value);
    TEST_ASSERT_EQUAL_UINT64(7u, f.stream_ctl.size);

    static const embed_u8 STOP[3] = {0x05, 0x08, 0x25};
    TEST_ASSERT_EQUAL_UINT(3u, QuicFrame.build_stop_sending(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 8u, 37u));
    TEST_ASSERT_EQUAL_MEMORY(STOP, g_out, 3);
    TEST_ASSERT_EQUAL_UINT(3u, QuicFrame.parse(quic_frame_work, STOP, 3, &f));
    TEST_ASSERT_EQUAL_UINT64(8u, f.stream_ctl.id);
    TEST_ASSERT_EQUAL_UINT64(37u, f.stream_ctl.value);

    static const embed_u8 LIMIT[4] = {0x11, 0x04, 0x7b, 0xbd};
    TEST_ASSERT_EQUAL_UINT(4u, QuicFrame.parse(quic_frame_work, LIMIT, 4, &f));
    TEST_ASSERT_EQUAL_UINT64(4u, f.stream_ctl.id);
    TEST_ASSERT_EQUAL_UINT64(15293u, f.stream_ctl.value);

    static const embed_u8 BIDI[2] = {0x12, 0x25};
    static const embed_u8 UNI[2] = {0x13, 0x25};
    TEST_ASSERT_EQUAL_UINT(2u,
                           QuicFrame.build_max_streams(quic_frame_work, g_out, EMBED_SIZEOF(g_out), EMBED_FALSE, 37u));
    TEST_ASSERT_EQUAL_MEMORY(BIDI, g_out, 2);
    TEST_ASSERT_EQUAL_UINT(2u,
                           QuicFrame.build_max_streams(quic_frame_work, g_out, EMBED_SIZEOF(g_out), EMBED_TRUE, 37u));
    TEST_ASSERT_EQUAL_MEMORY(UNI, g_out, 2);

    static const embed_u8 PATH[9] = {0x1b, 1, 2, 3, 4, 5, 6, 7, 8};
    TEST_ASSERT_EQUAL_UINT(9u, QuicFrame.build_path_response(quic_frame_work, g_out, EMBED_SIZEOF(g_out), PATH + 1));
    TEST_ASSERT_EQUAL_MEMORY(PATH, g_out, 9);
    TEST_ASSERT_EQUAL_UINT(9u, QuicFrame.parse(quic_frame_work, PATH, 9, &f));
    TEST_ASSERT_EQUAL_PTR(PATH + 1, f.path.data);
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, PATH, 8, &f));

    static const embed_u8 ASK[9] = {0x1a, 1, 2, 3, 4, 5, 6, 7, 8};
    TEST_ASSERT_EQUAL_UINT(9u, QuicFrame.build_path_challenge(quic_frame_work, g_out, EMBED_SIZEOF(g_out), ASK + 1));
    TEST_ASSERT_EQUAL_MEMORY(ASK, g_out, 9);
    static const embed_u8 RETIRE[3] = {0x19, 0x40, 0x41};
    TEST_ASSERT_EQUAL_UINT(3u, QuicFrame.build_retire_id(quic_frame_work, g_out, EMBED_SIZEOF(g_out), 0x41u));
    TEST_ASSERT_EQUAL_MEMORY(RETIRE, g_out, 3);
}

// A builder gives 0 when the frame does not fit, and a cut frame does not parse.
void test_stream_control_frames_without_room(void)
{
    QuicFrameHeader f;
    static const embed_u8 RESET[4] = {0x04, 0x08, 0x25, 0x07};
    for (embed_word cap = 0u; cap < 4u; cap++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_reset_stream(quic_frame_work, g_out, cap, 8u, 37u, 7u));
        TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, RESET, cap, &f));
    }
    for (embed_word cap = 0u; cap < 3u; cap++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_stop_sending(quic_frame_work, g_out, cap, 8u, 37u));
    }
    for (embed_word cap = 0u; cap < 2u; cap++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_max_streams(quic_frame_work, g_out, cap, EMBED_TRUE, 37u));
    }
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_path_response(quic_frame_work, g_out, 8, RESET));
}

// The frame of @p len octets at @p frame parses whole, and no shorter part of it parses.
static void expect_whole_only(const embed_u8 *frame, embed_word len)
{
    QuicFrameHeader f;
    TEST_ASSERT_EQUAL_UINT(len, QuicFrame.parse(quic_frame_work, frame, len, &f));
    for (embed_word cut = 0u; cut < len; cut++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, frame, cut, &f));
    }
}

// No part of the @p len octets at @p frame parses as a frame.
static void expect_refused(const embed_u8 *frame, embed_word len)
{
    QuicFrameHeader f;
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.parse(quic_frame_work, frame, len, &f));
}

// RFC 9000 sec 12.4: a frame does not go past the end of its packet. Thus a cut at any octet makes it an error.
void test_each_frame_is_refused_at_each_cut(void)
{
    static const embed_u8 ack_ecn[] = {0x03, 0x14, 0x00, 0x01, 0x02, 0x01, 0x03, 0x05, 0x06, 0x07};
    static const embed_u8 crypto[] = {0x06, 0x01, 0x02, 0xaa, 0xbb};
    static const embed_u8 stream[] = {0x0f, 0x04, 0x01, 0x02, 0xaa, 0xbb};
    static const embed_u8 max_data[] = {0x10, 0x40, 0x64};
    static const embed_u8 close[] = {0x1c, 0x07, 0x06, 0x02, 'n', 'o'};
    static const embed_u8 close_app[] = {0x1d, 0x07, 0x02, 'n', 'o'};
    static const embed_u8 max_streams[] = {0x12, 0x05};
    static const embed_u8 reset_stream[] = {0x04, 0x04, 0x01, 0x02};
    static const embed_u8 stop_sending[] = {0x05, 0x04, 0x01};
    static const embed_u8 new_token[] = {0x07, 0x02, 0xaa, 0xbb};
    static const embed_u8 new_cid[] = {0x18, 0x02, 0x01, 0x01, 0xaa, 0,  1,  2,  3,  4, 5,
                                       6,    7,    8,    9,    10,   11, 12, 13, 14, 15};
    static const embed_u8 path[] = {0x1a, 1, 2, 3, 4, 5, 6, 7, 8};
    expect_whole_only(ack_ecn, EMBED_SIZEOF(ack_ecn));
    expect_whole_only(crypto, EMBED_SIZEOF(crypto));
    expect_whole_only(stream, EMBED_SIZEOF(stream));
    expect_whole_only(max_data, EMBED_SIZEOF(max_data));
    expect_whole_only(close, EMBED_SIZEOF(close));
    expect_whole_only(close_app, EMBED_SIZEOF(close_app));
    expect_whole_only(max_streams, EMBED_SIZEOF(max_streams));
    expect_whole_only(reset_stream, EMBED_SIZEOF(reset_stream));
    expect_whole_only(stop_sending, EMBED_SIZEOF(stop_sending));
    expect_whole_only(new_token, EMBED_SIZEOF(new_token));
    expect_whole_only(new_cid, EMBED_SIZEOF(new_cid));
    expect_whole_only(path, EMBED_SIZEOF(path));
}

// RFC 9000 sec 19.6 and sec 19.8: data does not end above 2^62-1. Sec 19.7: a token is not empty. Sec 19.11 and sec
// 19.14: a count of streams is 2^60 at most. Each one is a FRAME_ENCODING_ERROR.
void test_a_value_past_its_limit_is_refused(void)
{
    static const embed_u8 crypto_end[] = {0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0xaa};
    static const embed_u8 stream_end[] = {0x0e, 0x04, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0xaa};
    static const embed_u8 empty_token[] = {0x07, 0x00, 0xaa};
    expect_refused(crypto_end, EMBED_SIZEOF(crypto_end));
    expect_refused(stream_end, EMBED_SIZEOF(stream_end));
    expect_refused(empty_token, EMBED_SIZEOF(empty_token));

    static const embed_u8 counts[] = {QUIC_FT_MAX_STREAMS_BIDI, QUIC_FT_MAX_STREAMS_UNI, QUIC_FT_STREAMS_BLOCKED_BIDI,
                                      QUIC_FT_STREAMS_BLOCKED_UNI};
    for (embed_word i = 0u; i < EMBED_SIZEOF(counts); i++)
    {
        // 2^60 as a varint of 8 octets, and then the value above it
        embed_u8 frame[] = {counts[i], 0xd0, 0, 0, 0, 0, 0, 0, 0};
        expect_whole_only(frame, EMBED_SIZEOF(frame));
        frame[8] = 1u;
        expect_refused(frame, EMBED_SIZEOF(frame));
    }
    // DATA_BLOCKED and RETIRE_CONNECTION_ID have no such limit.
    static const embed_u8 data_blocked[] = {0x14, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    static const embed_u8 retire[] = {0x19, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    expect_whole_only(data_blocked, EMBED_SIZEOF(data_blocked));
    expect_whole_only(retire, EMBED_SIZEOF(retire));
}

// RFC 9000 sec 19.15: a connection ID has 1 to 20 octets. The second varint, which retires older IDs, is not above the
// sequence number.
void test_a_wrong_new_connection_id_is_refused(void)
{
    embed_u8 frame[4u + 21u + 16u] = {0x18, 0x02, 0x02, 20u};
    expect_whole_only(frame, EMBED_SIZEOF(frame) - 1u);
    frame[3] = 21u;
    expect_refused(frame, EMBED_SIZEOF(frame));
    frame[3] = 0u;
    expect_refused(frame, EMBED_SIZEOF(frame));
    frame[3] = 1u;
    frame[2] = 0x03;
    expect_refused(frame, EMBED_SIZEOF(frame));
}

// Each builder writes its frame where the room is exact, and writes no frame where the room is smaller.
void test_each_builder_is_refused_at_each_smaller_room(void)
{
    static const embed_u8 data[2] = {0xaa, 0xbb};
    static const embed_u8 path[PROTOCORE_QUIC_PATH_DATA_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};
    enum
    {
        BUILDERS = 16
    };
    embed_word whole[BUILDERS] = {0};
    for (embed_word room = EMBED_SIZEOF(g_out) + 1u; room > 0u; room--)
    {
        const embed_word cap = room - 1u;
        const embed_word built[BUILDERS] = {
            QuicFrame.build_ping(quic_frame_work, g_out, cap),
            QuicFrame.build_handshake_done(quic_frame_work, g_out, cap),
            QuicFrame.build_ack(quic_frame_work, g_out, cap, 9u, 0u, 1u),
            QuicFrame.build_ack_ranges(quic_frame_work, g_out, cap, 9u, 0x0du),
            QuicFrame.build_crypto(quic_frame_work, g_out, cap, 1u, data, EMBED_SIZEOF(data)),
            QuicFrame.build_stream(quic_frame_work, g_out, cap, 4u, 1u, data, EMBED_SIZEOF(data), EMBED_TRUE),
            QuicFrame.build_stream(quic_frame_work, g_out, cap, 4u, 0u, EMBED_NULL, 0u, EMBED_FALSE),
            QuicFrame.build_max_data(quic_frame_work, g_out, cap, 100u),
            QuicFrame.build_max_streams(quic_frame_work, g_out, cap, EMBED_TRUE, 5u),
            QuicFrame.build_reset_stream(quic_frame_work, g_out, cap, 4u, 1u, 2u),
            QuicFrame.build_stop_sending(quic_frame_work, g_out, cap, 4u, 1u),
            QuicFrame.build_path_response(quic_frame_work, g_out, cap, path),
            QuicFrame.build_path_challenge(quic_frame_work, g_out, cap, path),
            QuicFrame.build_retire_id(quic_frame_work, g_out, cap, 5u),
            QuicFrame.build_connection_close(quic_frame_work, g_out, cap, EMBED_FALSE, 7u, 6u, "no", 2u),
            QuicFrame.build_connection_close(quic_frame_work, g_out, cap, EMBED_TRUE, 7u, 0u, EMBED_NULL, 0u)};
        for (embed_word i = 0u; i < BUILDERS; i++)
        {
            whole[i] = cap == EMBED_SIZEOF(g_out) ? built[i] : whole[i];
            TEST_ASSERT_NOT_EQUAL(0u, whole[i]);
            TEST_ASSERT_EQUAL_UINT(cap >= whole[i] ? whole[i] : 0u, built[i]);
        }
    }
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_padding(quic_frame_work, g_out, 4u, 5u));
    TEST_ASSERT_EQUAL_UINT(0u, QuicFrame.build_crypto(quic_frame_work, g_out, 2u, 1u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(3u, QuicFrame.build_crypto(quic_frame_work, g_out, 3u, 1u, EMBED_NULL, 0u));
}
