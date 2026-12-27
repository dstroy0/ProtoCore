// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for HTTP/2 binary framing
// (network_drivers/presentation/http/http2/h2_frame.h).
//
// RFC 9113 sec 3.4 prints the client connection preface as 24 octets in hex notation, and sec 4.1
// fixes the 9-octet frame header as Length(24) Type(8) Flags(8) Reserved(1) Stream Identifier(31).
// test_rfc9113_preface_octets and test_rfc9113_frame_header_layout are the load-bearing pair: the
// first is a byte string the RFC itself publishes, the second places every header field at the
// offset the figure gives it. Thus a field written one byte over is a failure and not a frame the
// peer silently rejects. Every SETTINGS bound below is the initial value or the legal range that
// sec 6.5.2 states in words.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_out[64];

// RFC 9113 sec 3.4: "The client connection preface starts with a sequence of 24 octets, which in hex
// notation is: 0x505249202a20485454502f322e300d0a0d0a534d0d0a0d0a".
void test_rfc9113_preface_octets(void)
{
    static const embed_u8 WANT[24] = {0x50, 0x52, 0x49, 0x20, 0x2a, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x32,
                                      0x2e, 0x30, 0x0d, 0x0a, 0x0d, 0x0a, 0x53, 0x4d, 0x0d, 0x0a, 0x0d, 0x0a};
    TEST_ASSERT_EQUAL_UINT(24u, (unsigned)H2_PREFACE_LEN);
    TEST_ASSERT_EQUAL_UINT(24u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (H2_PREFACE), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_MEMORY(WANT, H2_PREFACE, 24);
}

// RFC 9113 sec 4.1: Length(24), Type(8), Flags(8), Reserved(1), Stream Identifier(31), in that order
// and big-endian. The values chosen here make the nine header octets read 01..09. Thus a field at the
// wrong offset moves a byte that is easy to name.
void test_rfc9113_frame_header_layout(void)
{
    static const embed_u8 WANT[9] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};
    TEST_ASSERT_EQUAL_UINT(9u, (H2FrameV.write_args.buf = g_out, H2FrameV.write_args.cap = EMBED_SIZEOF(g_out),
                                H2FrameV.write_args.length = 0x010203u, H2FrameV.write_args.type = 0x04,
                                H2FrameV.write_args.flags = 0x05, H2FrameV.write_args.stream_id = 0x06070809u,
                                H2Frame.write_header(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 9);

    H2FrameHeader h;
    TEST_ASSERT_TRUE((H2FrameV.parse_args.buf = WANT, H2FrameV.parse_args.len = EMBED_SIZEOF(WANT),
                      H2Frame.parse_header(EMBED_NULL), *(&h) = H2FrameV.header, H2FrameV.ok));
    TEST_ASSERT_EQUAL_HEX32(0x010203u, h.length);
    TEST_ASSERT_EQUAL_HEX8(0x04, h.type);
    TEST_ASSERT_EQUAL_HEX8(0x05, h.flags);
    TEST_ASSERT_EQUAL_HEX32(0x06070809u, h.stream_id);
}

// sec 4.1: the reserved bit "MUST remain unset (0x00) when sending and MUST be ignored when
// receiving". Thus it is masked out of a written id and off a read one.
void test_rfc9113_reserved_bit(void)
{
    static const embed_u8 WITH_R[9] = {0, 0, 0, H2_DATA, 0, 0x80, 0x00, 0x00, 0x01};
    H2FrameHeader h;
    TEST_ASSERT_TRUE((H2FrameV.parse_args.buf = WITH_R, H2FrameV.parse_args.len = EMBED_SIZEOF(WITH_R),
                      H2Frame.parse_header(EMBED_NULL), *(&h) = H2FrameV.header, H2FrameV.ok));
    TEST_ASSERT_EQUAL_HEX32(1u, h.stream_id);

    TEST_ASSERT_EQUAL_UINT(9u, (H2FrameV.write_args.buf = g_out, H2FrameV.write_args.cap = EMBED_SIZEOF(g_out),
                                H2FrameV.write_args.length = 0, H2FrameV.write_args.type = H2_DATA,
                                H2FrameV.write_args.flags = 0, H2FrameV.write_args.stream_id = 0x80000001u,
                                H2Frame.write_header(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[5]);
    TEST_ASSERT_EQUAL_HEX8(0x01, g_out[8]);
}

// sec 4.1: Length is 24 bits. Thus 2^24-1 is the largest it can carry and anything wider has no
// representation. A destination shorter than the fixed header holds none of it.
void test_rfc9113_length_is_24_bits(void)
{
    TEST_ASSERT_EQUAL_UINT(9u, (H2FrameV.write_args.buf = g_out, H2FrameV.write_args.cap = EMBED_SIZEOF(g_out),
                                H2FrameV.write_args.length = 0xFFFFFFu, H2FrameV.write_args.type = H2_DATA,
                                H2FrameV.write_args.flags = 0, H2FrameV.write_args.stream_id = 1,
                                H2Frame.write_header(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out[1]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out[2]);
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.write_args.buf = g_out, H2FrameV.write_args.cap = EMBED_SIZEOF(g_out),
                                H2FrameV.write_args.length = 0x1000000u, H2FrameV.write_args.type = H2_DATA,
                                H2FrameV.write_args.flags = 0, H2FrameV.write_args.stream_id = 1,
                                H2Frame.write_header(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.write_args.buf = g_out, H2FrameV.write_args.cap = 8,
                                H2FrameV.write_args.length = 0, H2FrameV.write_args.type = H2_DATA,
                                H2FrameV.write_args.flags = 0, H2FrameV.write_args.stream_id = 1,
                                H2Frame.write_header(EMBED_NULL), H2FrameV.n));

    H2FrameHeader h;
    TEST_ASSERT_FALSE((H2FrameV.parse_args.buf = g_out, H2FrameV.parse_args.len = 8, H2Frame.parse_header(EMBED_NULL),
                       *(&h) = H2FrameV.header, H2FrameV.ok));
}

// RFC 9113 sec 6.5.2 states each initial value in words: HEADER_TABLE_SIZE 4,096; ENABLE_PUSH 1;
// INITIAL_WINDOW_SIZE 2^16-1 = 65,535; MAX_FRAME_SIZE 2^14 = 16,384; MAX_CONCURRENT_STREAMS and
// MAX_HEADER_LIST_SIZE unlimited, which this module spells as the all-ones 32-bit value.
void test_rfc9113_settings_initial_values(void)
{
    H2Settings s;
    (H2FrameV.settings_args.s = &s, H2Frame.settings_defaults(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(4096u, s.header_table_size);
    TEST_ASSERT_EQUAL_UINT32(1u, s.enable_push);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, s.max_concurrent_streams);
    TEST_ASSERT_EQUAL_UINT32(65535u, s.initial_window_size);
    TEST_ASSERT_EQUAL_UINT32(16384u, s.max_frame_size);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, s.max_header_list_size);
}

// sec 6.5: a Setting is a 16-bit Identifier and a 32-bit Value. Thus a payload that is not a multiple
// of six octets is malformed. An identifier this endpoint does not know is ignored, not refused.
void test_rfc9113_settings_payload_shape(void)
{
    H2Settings s;
    (H2FrameV.settings_args.s = &s, H2Frame.settings_defaults(EMBED_NULL));

    static const embed_u8 ODD[5] = {0, 1, 0, 0, 0};
    TEST_ASSERT_FALSE((H2FrameV.settings_args.payload = ODD, H2FrameV.settings_args.len = EMBED_SIZEOF(ODD),
                       H2FrameV.settings_args.s = &s, H2Frame.parse_settings(EMBED_NULL), H2FrameV.ok));

    // id 0x1 = 8192, then an unknown id 0xabcd
    static const embed_u8 PAY[12] = {0x00, 0x01, 0x00, 0x00, 0x20, 0x00, 0xab, 0xcd, 0xde, 0xad, 0xbe, 0xef};
    TEST_ASSERT_TRUE((H2FrameV.settings_args.payload = PAY, H2FrameV.settings_args.len = EMBED_SIZEOF(PAY),
                      H2FrameV.settings_args.s = &s, H2Frame.parse_settings(EMBED_NULL), H2FrameV.ok));
    TEST_ASSERT_EQUAL_UINT32(8192u, s.header_table_size);
    TEST_ASSERT_EQUAL_UINT32(1u, s.enable_push); // untouched by the unknown entry

    TEST_ASSERT_TRUE((H2FrameV.settings_args.payload = PAY, H2FrameV.settings_args.len = 0,
                      H2FrameV.settings_args.s = &s, H2Frame.parse_settings(EMBED_NULL),
                      H2FrameV.ok)); // an empty SETTINGS is legal
}

// sec 6.5.2 draws three bounds in words, and each is tested at the value on either side of it:
//
// ```
//   ENABLE_PUSH           "Any value other than 0 or 1 MUST be treated as a connection error"
//   INITIAL_WINDOW_SIZE   "Values above the maximum flow-control window size of 2^31-1 MUST be
//                          treated as a connection error"
//   MAX_FRAME_SIZE        "MUST be between this initial value [2^14] and the maximum allowed frame
//                          size (2^24-1 or 16,777,215 octets), inclusive"
// ```
void test_rfc9113_settings_bounds(void)
{
    struct
    {
        embed_u16 id;
        embed_u32 val;
        embed_bool want;
    } static const CASES[] = {
        {H2_SETTINGS_ENABLE_PUSH, 0, EMBED_TRUE},
        {H2_SETTINGS_ENABLE_PUSH, 1, EMBED_TRUE},
        {H2_SETTINGS_ENABLE_PUSH, 2, EMBED_FALSE},
        {H2_SETTINGS_INITIAL_WINDOW_SIZE, 0x7FFFFFFFu, EMBED_TRUE},
        {H2_SETTINGS_INITIAL_WINDOW_SIZE, 0x80000000u, EMBED_FALSE},
        {H2_SETTINGS_MAX_FRAME_SIZE, 16383u, EMBED_FALSE},
        {H2_SETTINGS_MAX_FRAME_SIZE, 16384u, EMBED_TRUE},
        {H2_SETTINGS_MAX_FRAME_SIZE, 16777215u, EMBED_TRUE},
        {H2_SETTINGS_MAX_FRAME_SIZE, 16777216u, EMBED_FALSE},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 pay[6];
        H2Settings s;
        (H2FrameV.settings_args.s = &s, H2Frame.settings_defaults(EMBED_NULL));
        pay[0] = (embed_u8)(CASES[i].id >> 8);
        pay[1] = (embed_u8)CASES[i].id;
        pay[2] = (embed_u8)(CASES[i].val >> 24);
        pay[3] = (embed_u8)(CASES[i].val >> 16);
        pay[4] = (embed_u8)(CASES[i].val >> 8);
        pay[5] = (embed_u8)CASES[i].val;
        TEST_ASSERT_EQUAL_INT(CASES[i].want,
                              (H2FrameV.settings_args.payload = pay, H2FrameV.settings_args.len = EMBED_SIZEOF(pay),
                               H2FrameV.settings_args.s = &s, H2Frame.parse_settings(EMBED_NULL), H2FrameV.ok));
    }
}

// sec 6.5: SETTINGS is type 0x04 on stream 0. What the builder writes, the parser reads.
void test_rfc9113_settings_round_trip(void)
{
    static const embed_u16 IDS[3] = {H2_SETTINGS_MAX_CONCURRENT_STREAMS, H2_SETTINGS_INITIAL_WINDOW_SIZE,
                                     H2_SETTINGS_MAX_FRAME_SIZE};
    static const embed_u32 VALS[3] = {100u, 1048576u, 16384u};
    embed_word n = (H2FrameV.build_settings_args.buf = g_out, H2FrameV.build_settings_args.cap = EMBED_SIZEOF(g_out),
                    H2FrameV.build_settings_args.ids = IDS, H2FrameV.build_settings_args.vals = VALS,
                    H2FrameV.build_settings_args.n = 3, H2Frame.build_settings(EMBED_NULL), H2FrameV.n);
    TEST_ASSERT_EQUAL_UINT(9u + 18u, n);

    H2FrameHeader h;
    TEST_ASSERT_TRUE((H2FrameV.parse_args.buf = g_out, H2FrameV.parse_args.len = n, H2Frame.parse_header(EMBED_NULL),
                      *(&h) = H2FrameV.header, H2FrameV.ok));
    TEST_ASSERT_EQUAL_HEX8(H2_SETTINGS, h.type);
    TEST_ASSERT_EQUAL_HEX8(0x00, h.flags);
    TEST_ASSERT_EQUAL_HEX32(0u, h.stream_id);
    TEST_ASSERT_EQUAL_UINT32(18u, h.length);

    H2Settings s;
    (H2FrameV.settings_args.s = &s, H2Frame.settings_defaults(EMBED_NULL));
    TEST_ASSERT_TRUE((H2FrameV.settings_args.payload = g_out + 9, H2FrameV.settings_args.len = h.length,
                      H2FrameV.settings_args.s = &s, H2Frame.parse_settings(EMBED_NULL), H2FrameV.ok));
    TEST_ASSERT_EQUAL_UINT32(100u, s.max_concurrent_streams);
    TEST_ASSERT_EQUAL_UINT32(1048576u, s.initial_window_size);
    TEST_ASSERT_EQUAL_UINT32(16384u, s.max_frame_size);
}

// sec 6.5: the ACK is an empty SETTINGS frame with the ACK flag (0x01) on stream 0.
void test_rfc9113_settings_ack_bytes(void)
{
    static const embed_u8 WANT[9] = {0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_UINT(9u, (H2FrameV.ack_args.buf = g_out, H2FrameV.ack_args.cap = EMBED_SIZEOF(g_out),
                                H2Frame.build_settings_ack(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 9);
}

// sec 6.9: WINDOW_UPDATE is type 0x08 with Length 0x04, and its payload is one reserved bit plus an
// unsigned 31-bit Window Size Increment. Thus the top bit of the increment never reaches the wire.
void test_rfc9113_window_update_bytes(void)
{
    static const embed_u8 WANT[13] = {0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x7F, 0xFF, 0xFF, 0xFF};
    TEST_ASSERT_EQUAL_UINT(13u, (H2FrameV.window_args.buf = g_out, H2FrameV.window_args.cap = EMBED_SIZEOF(g_out),
                                 H2FrameV.window_args.stream_id = 1u, H2FrameV.window_args.increment = 0xFFFFFFFFu,
                                 H2Frame.build_window_update(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 13);
}

// sec 6.4: RST_STREAM is type 0x03 with a 32-bit Error Code, on the stream it resets. sec 7 assigns
// CANCEL the code 0x08.
void test_rfc9113_rst_stream_bytes(void)
{
    static const embed_u8 WANT[13] = {0x00, 0x00, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x08};
    TEST_ASSERT_EQUAL_UINT(13u, (H2FrameV.rst_args.buf = g_out, H2FrameV.rst_args.cap = EMBED_SIZEOF(g_out),
                                 H2FrameV.rst_args.stream_id = 3u, H2FrameV.rst_args.error = H2_CANCEL,
                                 H2Frame.build_rst_stream(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 13);
    TEST_ASSERT_EQUAL_HEX32(0x08u, (embed_u32)H2_CANCEL);
}

// sec 6.8: GOAWAY is type 0x07 on stream 0, and its payload is a reserved bit plus a 31-bit
// Last-Stream-ID followed by a 32-bit Error Code. sec 7 assigns ENHANCE_YOUR_CALM the code 0x0b.
void test_rfc9113_goaway_bytes(void)
{
    static const embed_u8 WANT[17] = {0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x0B};
    TEST_ASSERT_EQUAL_UINT(17u, (H2FrameV.goaway_args.buf = g_out, H2FrameV.goaway_args.cap = EMBED_SIZEOF(g_out),
                                 H2FrameV.goaway_args.last_stream_id = 0x8000000Fu,
                                 H2FrameV.goaway_args.error = H2_ENHANCE_YOUR_CALM, H2Frame.build_goaway(EMBED_NULL),
                                 H2FrameV.n));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 17);
}

// sec 6.7: PING carries 8 octets of opaque data on stream 0, and a response sets the ACK flag and
// echoes those same 8 octets unchanged.
void test_rfc9113_ping_ack_echoes_the_payload(void)
{
    static const embed_u8 OPAQUE[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
    static const embed_u8 WANT[9] = {0x00, 0x00, 0x08, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_UINT(17u, (H2FrameV.ping_args.buf = g_out, H2FrameV.ping_args.cap = EMBED_SIZEOF(g_out),
                                 H2FrameV.ping_args.opaque = OPAQUE, H2Frame.build_ping_ack(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, 9);
    TEST_ASSERT_EQUAL_MEMORY(OPAQUE, g_out + 9, 8);
}

// sec 6.2: HEADERS is type 0x01; END_HEADERS (0x04) says the field block ends here and END_STREAM
// (0x01) that the message does. sec 6.1: DATA is type 0x00 and carries the content itself.
void test_rfc9113_headers_and_data(void)
{
    static const embed_u8 BLOCK[3] = {0x88, 0x0F, 0x0D};
    H2FrameHeader h;

    embed_word n = (H2FrameV.headers_args.buf = g_out, H2FrameV.headers_args.cap = EMBED_SIZEOF(g_out),
                    H2FrameV.headers_args.stream_id = 5u, H2FrameV.headers_args.block = BLOCK,
                    H2FrameV.headers_args.block_len = EMBED_SIZEOF(BLOCK),
                    H2FrameV.headers_args.end_stream = EMBED_FALSE, H2Frame.build_headers(EMBED_NULL), H2FrameV.n);
    TEST_ASSERT_EQUAL_UINT(12u, n);
    TEST_ASSERT_TRUE((H2FrameV.parse_args.buf = g_out, H2FrameV.parse_args.len = n, H2Frame.parse_header(EMBED_NULL),
                      *(&h) = H2FrameV.header, H2FrameV.ok));
    TEST_ASSERT_EQUAL_HEX8(H2_HEADERS, h.type);
    TEST_ASSERT_EQUAL_HEX8(H2_FLAG_END_HEADERS, h.flags);
    TEST_ASSERT_EQUAL_HEX32(5u, h.stream_id);
    TEST_ASSERT_EQUAL_UINT32(3u, h.length);
    TEST_ASSERT_EQUAL_MEMORY(BLOCK, g_out + 9, 3);

    n = (H2FrameV.headers_args.buf = g_out, H2FrameV.headers_args.cap = EMBED_SIZEOF(g_out),
         H2FrameV.headers_args.stream_id = 5u, H2FrameV.headers_args.block = BLOCK,
         H2FrameV.headers_args.block_len = EMBED_SIZEOF(BLOCK), H2FrameV.headers_args.end_stream = EMBED_TRUE,
         H2Frame.build_headers(EMBED_NULL), H2FrameV.n);
    TEST_ASSERT_TRUE((H2FrameV.parse_args.buf = g_out, H2FrameV.parse_args.len = n, H2Frame.parse_header(EMBED_NULL),
                      *(&h) = H2FrameV.header, H2FrameV.ok));
    TEST_ASSERT_EQUAL_HEX8(H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, h.flags);

    n = (H2FrameV.data_args.buf = g_out, H2FrameV.data_args.cap = EMBED_SIZEOF(g_out),
         H2FrameV.data_args.stream_id = 7u, H2FrameV.data_args.data = (const embed_u8 *)"hi",
         H2FrameV.data_args.data_len = 2, H2FrameV.data_args.end_stream = EMBED_TRUE, H2Frame.build_data(EMBED_NULL),
         H2FrameV.n);
    TEST_ASSERT_EQUAL_UINT(11u, n);
    TEST_ASSERT_TRUE((H2FrameV.parse_args.buf = g_out, H2FrameV.parse_args.len = n, H2Frame.parse_header(EMBED_NULL),
                      *(&h) = H2FrameV.header, H2FrameV.ok));
    TEST_ASSERT_EQUAL_HEX8(H2_DATA, h.type);
    TEST_ASSERT_EQUAL_HEX8(H2_FLAG_END_STREAM, h.flags);
    TEST_ASSERT_EQUAL_UINT32(2u, h.length);
    TEST_ASSERT_EQUAL_MEMORY("hi", g_out + 9, 2);

    // an empty DATA frame is only a header
    n = (H2FrameV.data_args.buf = g_out, H2FrameV.data_args.cap = EMBED_SIZEOF(g_out),
         H2FrameV.data_args.stream_id = 7u, H2FrameV.data_args.data = EMBED_NULL, H2FrameV.data_args.data_len = 0,
         H2FrameV.data_args.end_stream = EMBED_TRUE, H2Frame.build_data(EMBED_NULL), H2FrameV.n);
    TEST_ASSERT_EQUAL_UINT(9u, n);
}

// A destination that cannot hold the whole frame yields 0 and not a partial one, since a
// truncated frame on the wire desynchronizes the peer's parser for the rest of the connection.
void test_builders_refuse_a_short_destination(void)
{
    static const embed_u8 OPAQUE[8] = {0};
    static const embed_u16 ID = H2_SETTINGS_ENABLE_PUSH;
    static const embed_u32 VAL = 0;
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.build_settings_args.buf = g_out, H2FrameV.build_settings_args.cap = 14,
                                H2FrameV.build_settings_args.ids = &ID, H2FrameV.build_settings_args.vals = &VAL,
                                H2FrameV.build_settings_args.n = 1, H2Frame.build_settings(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.ack_args.buf = g_out, H2FrameV.ack_args.cap = 8,
                                H2Frame.build_settings_ack(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.window_args.buf = g_out, H2FrameV.window_args.cap = 12,
                                H2FrameV.window_args.stream_id = 1, H2FrameV.window_args.increment = 1,
                                H2Frame.build_window_update(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u,
                           (H2FrameV.rst_args.buf = g_out, H2FrameV.rst_args.cap = 12, H2FrameV.rst_args.stream_id = 1,
                            H2FrameV.rst_args.error = H2_NO_ERROR, H2Frame.build_rst_stream(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.goaway_args.buf = g_out, H2FrameV.goaway_args.cap = 16,
                                H2FrameV.goaway_args.last_stream_id = 1, H2FrameV.goaway_args.error = H2_NO_ERROR,
                                H2Frame.build_goaway(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.ping_args.buf = g_out, H2FrameV.ping_args.cap = 16,
                                H2FrameV.ping_args.opaque = OPAQUE, H2Frame.build_ping_ack(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(0u, (H2FrameV.data_args.buf = g_out, H2FrameV.data_args.cap = 10,
                                H2FrameV.data_args.stream_id = 1, H2FrameV.data_args.data = (const embed_u8 *)"xx",
                                H2FrameV.data_args.data_len = 2, H2FrameV.data_args.end_stream = EMBED_FALSE,
                                H2Frame.build_data(EMBED_NULL), H2FrameV.n));
    TEST_ASSERT_EQUAL_UINT(
        0u, (H2FrameV.headers_args.buf = g_out, H2FrameV.headers_args.cap = 10, H2FrameV.headers_args.stream_id = 1,
             H2FrameV.headers_args.block = (const embed_u8 *)"xx", H2FrameV.headers_args.block_len = 2,
             H2FrameV.headers_args.end_stream = EMBED_FALSE, H2Frame.build_headers(EMBED_NULL), H2FrameV.n));
}

// RFC 9113 sec 6 assigns each frame type its octet and sec 7 each error condition its 32-bit code.
// These are the numbers a peer compares against. Thus they are pinned here and not left to a
// header edit to change quietly.
void test_rfc9113_registry_values(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x00, H2_DATA);
    TEST_ASSERT_EQUAL_HEX8(0x01, H2_HEADERS);
    TEST_ASSERT_EQUAL_HEX8(0x02, H2_PRIORITY);
    TEST_ASSERT_EQUAL_HEX8(0x03, H2_RST_STREAM);
    TEST_ASSERT_EQUAL_HEX8(0x04, H2_SETTINGS);
    TEST_ASSERT_EQUAL_HEX8(0x05, H2_PUSH_PROMISE);
    TEST_ASSERT_EQUAL_HEX8(0x06, H2_PING);
    TEST_ASSERT_EQUAL_HEX8(0x07, H2_GOAWAY);
    TEST_ASSERT_EQUAL_HEX8(0x08, H2_WINDOW_UPDATE);
    TEST_ASSERT_EQUAL_HEX8(0x09, H2_CONTINUATION);

    TEST_ASSERT_EQUAL_HEX32(0x00u, (embed_u32)H2_NO_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x01u, (embed_u32)H2_PROTOCOL_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x02u, (embed_u32)H2_INTERNAL_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x03u, (embed_u32)H2_FLOW_CONTROL_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x04u, (embed_u32)H2_SETTINGS_TIMEOUT);
    TEST_ASSERT_EQUAL_HEX32(0x05u, (embed_u32)H2_STREAM_CLOSED);
    TEST_ASSERT_EQUAL_HEX32(0x06u, (embed_u32)H2_FRAME_SIZE_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x07u, (embed_u32)H2_REFUSED_STREAM);
    TEST_ASSERT_EQUAL_HEX32(0x08u, (embed_u32)H2_CANCEL);
    TEST_ASSERT_EQUAL_HEX32(0x09u, (embed_u32)H2_COMPRESSION_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x0au, (embed_u32)H2_CONNECT_ERROR);
    TEST_ASSERT_EQUAL_HEX32(0x0bu, (embed_u32)H2_ENHANCE_YOUR_CALM);
    TEST_ASSERT_EQUAL_HEX32(0x0cu, (embed_u32)H2_INADEQUATE_SECURITY);
    TEST_ASSERT_EQUAL_HEX32(0x0du, (embed_u32)H2_HTTP_1_1_REQUIRED);

    // sec 6.5.2 / sec 6.5: the SETTINGS identifiers are 16-bit wire values
    TEST_ASSERT_EQUAL_HEX16(0x01, H2_SETTINGS_HEADER_TABLE_SIZE);
    TEST_ASSERT_EQUAL_HEX16(0x02, H2_SETTINGS_ENABLE_PUSH);
    TEST_ASSERT_EQUAL_HEX16(0x03, H2_SETTINGS_MAX_CONCURRENT_STREAMS);
    TEST_ASSERT_EQUAL_HEX16(0x04, H2_SETTINGS_INITIAL_WINDOW_SIZE);
    TEST_ASSERT_EQUAL_HEX16(0x05, H2_SETTINGS_MAX_FRAME_SIZE);
    TEST_ASSERT_EQUAL_HEX16(0x06, H2_SETTINGS_MAX_HEADER_LIST_SIZE);
}
