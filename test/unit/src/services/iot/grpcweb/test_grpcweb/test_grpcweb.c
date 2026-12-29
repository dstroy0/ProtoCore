// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the gRPC-Web framing codec (services/iot/grpcweb/grpcweb.h).
//
// The governing documents are the gRPC project's own, not IETF RFCs: PROTOCOL-HTTP2.md publishes the
// frame grammar "Length-Prefixed-Message -> Compressed-Flag Message-Length Message" with
// Message-Length "encoded as 4 byte unsigned integer (big endian)", and PROTOCOL-WEB.md publishes
// the 8th (MSB) bit of the 1st gRPC frame byte as 0 for data and 1 for trailers, spelled out as
// "10000000b: an uncompressed trailer" and "10000001b: a compressed trailer". The trailer-section
// itself is RFC 9112 sec 7.1.2 field-lines, which PROTOCOL-WEB.md requires to carry lower-case names.
//
// test_message_length_is_four_octets_big_endian is load-bearing: a 258-octet Message pins all four
// octets of the published big-endian length field, and an implementation that writes it in any other
// width or order desynchronizes the stream on the very first frame.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/iot/grpcweb/grpcweb.h"

#include <unity.h>

static embed_u8 grpcweb_work[16]; // the borrow an entry takes; GrpcWeb never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_buf[1024];

static embed_word frame_message(const embed_u8 *body, embed_word len, embed_bool compressed)
{
    GrpcWebV.out.buf = g_buf;
    GrpcWebV.out.cap = EMBED_SIZEOF(g_buf);
    GrpcWebV.msg.body = body;
    GrpcWebV.msg.body_len = len;
    GrpcWebV.msg.compressed = compressed;
    GrpcWeb.frame_message(grpcweb_work);
    return GrpcWebV.n;
}

static embed_word frame_trailers(embed_i32 status, const char *message)
{
    GrpcWebV.out.buf = g_buf;
    GrpcWebV.out.cap = EMBED_SIZEOF(g_buf);
    GrpcWebV.trailers.status = status;
    GrpcWebV.trailers.message = message;
    GrpcWeb.frame_trailers(grpcweb_work);
    return GrpcWebV.n;
}

static embed_bool parse(const embed_u8 *data, embed_word len)
{
    GrpcWebV.in.data = data;
    GrpcWebV.in.len = len;
    GrpcWeb.parse(grpcweb_work);
    return GrpcWebV.ok;
}

// PROTOCOL-HTTP2.md "Requests": Compressed-Flag is 1 byte, Message-Length is 4 bytes big endian.
// 258 = 0x00000102. Thus the four octets are 00 00 00 01 02 and not the little-endian spelling.
void test_message_length_is_four_octets_big_endian(void)
{
    static embed_u8 body[258];
    for (embed_word i = 0; i < EMBED_SIZEOF(body); i++)
    {
        body[i] = (embed_u8)i;
    }
    TEST_ASSERT_EQUAL_UINT(5u, (unsigned)PROTOCORE_GRPCWEB_PREFIX_LEN);
    TEST_ASSERT_EQUAL_UINT(5u + 258u, frame_message(body, EMBED_SIZEOF(body), EMBED_FALSE));
    TEST_ASSERT_TRUE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[0]); // Compressed-Flag 0
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x01, g_buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x02, g_buf[4]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(body, g_buf + 5, EMBED_SIZEOF(body));

    // The same octets read back give the length again.
    TEST_ASSERT_TRUE(parse(g_buf, 5 + EMBED_SIZEOF(body)));
    TEST_ASSERT_EQUAL_UINT(258u, GrpcWebV.parsed.body_len);
    TEST_ASSERT_EQUAL_UINT(5u + 258u, GrpcWebV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(body, GrpcWebV.parsed.body, EMBED_SIZEOF(body));
}

// PROTOCOL-HTTP2.md: "Compressed-Flag -> 0 / 1 ; encoded as 1 byte unsigned integer", bit 0 of the
// frame byte, with the MSB left clear on a data frame.
void test_compressed_flag_is_bit_zero_of_the_frame_byte(void)
{
    static const embed_u8 BODY[3] = {0x0a, 0x0b, 0x0c};
    TEST_ASSERT_EQUAL_HEX8(0x01, PROTOCORE_GRPCWEB_COMPRESSED);

    TEST_ASSERT_EQUAL_UINT(8u, frame_message(BODY, EMBED_SIZEOF(BODY), EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[0]);
    TEST_ASSERT_TRUE(parse(g_buf, 8));
    TEST_ASSERT_FALSE(GrpcWebV.parsed.compressed);
    TEST_ASSERT_FALSE(GrpcWebV.parsed.trailers);

    TEST_ASSERT_EQUAL_UINT(8u, frame_message(BODY, EMBED_SIZEOF(BODY), EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX8(0x01, g_buf[0]);
    TEST_ASSERT_TRUE(parse(g_buf, 8));
    TEST_ASSERT_TRUE(GrpcWebV.parsed.compressed);
    TEST_ASSERT_FALSE(GrpcWebV.parsed.trailers);
}

// PROTOCOL-WEB.md, "Message framing": the 8th (MSB) bit of the 1st gRPC frame byte is 0 for data and
// 1 for trailers, and the two published spellings are 10000000b and 10000001b.
void test_msb_of_the_frame_byte_is_the_trailers_bit(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x80, PROTOCORE_GRPCWEB_TRAILERS);

    static const embed_u8 UNCOMPRESSED_TRAILER[6] = {0x80, 0x00, 0x00, 0x00, 0x01, 'x'};
    TEST_ASSERT_TRUE(parse(UNCOMPRESSED_TRAILER, EMBED_SIZEOF(UNCOMPRESSED_TRAILER)));
    TEST_ASSERT_TRUE(GrpcWebV.parsed.trailers);
    TEST_ASSERT_FALSE(GrpcWebV.parsed.compressed);
    TEST_ASSERT_EQUAL_HEX8(0x80, GrpcWebV.parsed.flags);

    static const embed_u8 COMPRESSED_TRAILER[6] = {0x81, 0x00, 0x00, 0x00, 0x01, 'x'};
    TEST_ASSERT_TRUE(parse(COMPRESSED_TRAILER, EMBED_SIZEOF(COMPRESSED_TRAILER)));
    TEST_ASSERT_TRUE(GrpcWebV.parsed.trailers);
    TEST_ASSERT_TRUE(GrpcWebV.parsed.compressed);
    TEST_ASSERT_EQUAL_HEX8(0x81, GrpcWebV.parsed.flags);

    // A build stamps the same MSB.
    TEST_ASSERT_TRUE(frame_trailers(0, EMBED_NULL) > 0);
    TEST_ASSERT_EQUAL_HEX8(0x80, g_buf[0]);
}

// PROTOCOL-WEB.md "HTTP wire protocols" item 2: the trailers in the last length-prefixed message
// "must always use lower-case names", laid out as RFC 9112 sec 7.1.2 `*( field-line CRLF )`, and
// PROTOCOL-HTTP2.md "Responses" names the two fields grpc-status and grpc-message.
void test_trailer_section_is_lower_case_field_lines(void)
{
    static const char WANT[] = "grpc-status:0\r\ngrpc-message:ok\r\n";
    const embed_word want_len = EMBED_SIZEOF(WANT) - 1;
    TEST_ASSERT_EQUAL_UINT(5u + want_len, frame_trailers(0, "ok"));
    TEST_ASSERT_TRUE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x80, g_buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[3]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)want_len, g_buf[4]);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_buf + 5, want_len);

    // A null or empty Status-Message omits the whole grpc-message line.
    static const char ONLY_STATUS[] = "grpc-status:5\r\n";
    TEST_ASSERT_EQUAL_UINT(5u + EMBED_SIZEOF(ONLY_STATUS) - 1, frame_trailers(5, EMBED_NULL));
    TEST_ASSERT_EQUAL_MEMORY(ONLY_STATUS, g_buf + 5, EMBED_SIZEOF(ONLY_STATUS) - 1);
    TEST_ASSERT_EQUAL_UINT(5u + EMBED_SIZEOF(ONLY_STATUS) - 1, frame_trailers(5, ""));
    TEST_ASSERT_EQUAL_MEMORY(ONLY_STATUS, g_buf + 5, EMBED_SIZEOF(ONLY_STATUS) - 1);
}

// PROTOCOL-HTTP2.md "Responses": `Status -> "grpc-status" 1*DIGIT`. The values are the gRPC status
// code registry. Thus each is written as decimal digits with no leading zero and read back exactly.
void test_status_round_trips_the_published_code_values(void)
{
    // The gRPC status codes, by name and number, as the project publishes them.
    static const embed_i32 CODE[] = {
        0,  // OK
        1,  // CANCELLED
        2,  // UNKNOWN
        3,  // INVALID_ARGUMENT
        4,  // DEADLINE_EXCEEDED
        5,  // NOT_FOUND
        7,  // PERMISSION_DENIED
        12, // UNIMPLEMENTED
        14, // UNAVAILABLE
        16, // UNAUTHENTICATED
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CODE) / EMBED_SIZEOF(CODE[0]); i++)
    {
        const embed_word total = frame_trailers(CODE[i], "why");
        TEST_ASSERT_TRUE(total > 0);
        TEST_ASSERT_TRUE(parse(g_buf, total));
        TEST_ASSERT_TRUE(GrpcWebV.parsed.trailers);

        GrpcWebV.in.data = GrpcWebV.parsed.body;
        GrpcWebV.in.len = GrpcWebV.parsed.body_len;
        GrpcWeb.trailers_status(grpcweb_work);
        TEST_ASSERT_TRUE(GrpcWebV.ok);
        TEST_ASSERT_EQUAL_INT32(CODE[i], GrpcWebV.i32);
    }
    // 1*DIGIT: two digits are written without a leading zero.
    TEST_ASSERT_TRUE(frame_trailers(12, EMBED_NULL) > 0);
    TEST_ASSERT_EQUAL_MEMORY("grpc-status:12\r\n", g_buf + 5, 16);
}

// Status-Message is Percent-Encoded on the wire (PROTOCOL-HTTP2.md "Responses"). Thus the read hands
// back the field-value slice as it stands, ending at the field-line's CR.
void test_message_slice_stays_percent_encoded(void)
{
    static const char SECTION[] = "grpc-status:2\r\ngrpc-message:not%20found\r\n";
    GrpcWebV.in.data = (const embed_u8 *)SECTION;
    GrpcWebV.in.len = EMBED_SIZEOF(SECTION) - 1;
    GrpcWeb.trailers_message(grpcweb_work);
    TEST_ASSERT_TRUE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_UINT(11u, GrpcWebV.text_len);
    TEST_ASSERT_EQUAL_MEMORY("not%20found", GrpcWebV.text, 11);
    // The slice points into the caller's octets and not a copy: "grpc-status:2\r\n" is 15
    // octets and "grpc-message:" is 13. Thus the field-value starts at offset 28.
    TEST_ASSERT_EQUAL_PTR(SECTION + 28, GrpcWebV.text);

    GrpcWeb.trailers_status(grpcweb_work);
    TEST_ASSERT_TRUE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_INT32(2, GrpcWebV.i32);
}

// A field-name is only a field-name at the start of a field-line (RFC 9112 sec 5). Thus the same text
// inside another field's value is not read as the Status.
void test_a_key_inside_a_value_is_not_a_field_name(void)
{
    static const char SECTION[] = "grpc-message:see grpc-status:9\r\n";
    GrpcWebV.in.data = (const embed_u8 *)SECTION;
    GrpcWebV.in.len = EMBED_SIZEOF(SECTION) - 1;
    GrpcWeb.trailers_status(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_INT32(0, GrpcWebV.i32);

    // A section with no Status at all, and one whose value is not 1*DIGIT.
    static const char NONE[] = "grpc-message:x\r\n";
    GrpcWebV.in.data = (const embed_u8 *)NONE;
    GrpcWebV.in.len = EMBED_SIZEOF(NONE) - 1;
    GrpcWeb.trailers_status(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);

    static const char NOT_A_DIGIT[] = "grpc-status:x\r\n";
    GrpcWebV.in.data = (const embed_u8 *)NOT_A_DIGIT;
    GrpcWebV.in.len = EMBED_SIZEOF(NOT_A_DIGIT) - 1;
    GrpcWeb.trailers_status(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);

    GrpcWebV.in.data = (const embed_u8 *)NOT_A_DIGIT;
    GrpcWebV.in.len = EMBED_SIZEOF(NOT_A_DIGIT) - 1;
    GrpcWeb.trailers_message(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
    TEST_ASSERT_NULL(GrpcWebV.text);
    TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.text_len);
}

// A Message of zero octets is a legal frame: the bare 5-octet prefix with Message-Length 0.
void test_empty_message_is_a_bare_prefix(void)
{
    TEST_ASSERT_EQUAL_UINT(5u, frame_message(EMBED_NULL, 0, EMBED_FALSE));
    TEST_ASSERT_TRUE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_buf[4]);
    TEST_ASSERT_TRUE(parse(g_buf, 5));
    TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.parsed.body_len);
    TEST_ASSERT_EQUAL_UINT(5u, GrpcWebV.n);
}

// A frame is decodable only once the prefix and the whole Message are buffered: the codec never
// reports a Message it has not yet seen every octet of.
void test_parse_waits_for_the_whole_message(void)
{
    static const embed_u8 BODY[4] = {1, 2, 3, 4};
    const embed_word total = frame_message(BODY, EMBED_SIZEOF(BODY), EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(9u, total);
    for (embed_word have = 0; have < total; have++)
    {
        TEST_ASSERT_FALSE(parse(g_buf, have));
        TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.n);
    }
    TEST_ASSERT_TRUE(parse(g_buf, total));
    TEST_ASSERT_FALSE(parse(EMBED_NULL, total));
}

// A response is zero or more data frames then the trailers frame, and the octet count each parse
// reports is what advances the reader to the next one.
void test_a_stream_walks_frame_by_frame(void)
{
    static const embed_u8 A[2] = {0xaa, 0xbb};
    static const embed_u8 B[1] = {0xcc};
    embed_u8 stream[64];
    embed_word n = 0;

    n += frame_message(A, EMBED_SIZEOF(A), EMBED_FALSE);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (stream), .src = (g_buf), .bytes = (n));
    embed_word part = frame_message(B, EMBED_SIZEOF(B), EMBED_TRUE);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (stream + n), .src = (g_buf), .bytes = (part));
    n += part;
    part = frame_trailers(0, EMBED_NULL);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (stream + n), .src = (g_buf), .bytes = (part));
    n += part;

    embed_word off = 0;
    TEST_ASSERT_TRUE(parse(stream + off, n - off));
    TEST_ASSERT_FALSE(GrpcWebV.parsed.trailers);
    TEST_ASSERT_EQUAL_UINT(2u, GrpcWebV.parsed.body_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(A, GrpcWebV.parsed.body, 2);
    off += GrpcWebV.n;

    TEST_ASSERT_TRUE(parse(stream + off, n - off));
    TEST_ASSERT_TRUE(GrpcWebV.parsed.compressed);
    TEST_ASSERT_EQUAL_UINT(1u, GrpcWebV.parsed.body_len);
    off += GrpcWebV.n;

    TEST_ASSERT_TRUE(parse(stream + off, n - off));
    TEST_ASSERT_TRUE(GrpcWebV.parsed.trailers);
    off += GrpcWebV.n;
    TEST_ASSERT_EQUAL_UINT(n, off);
}

// A caller-set frame byte is written through untouched. Thus a flag combination the codec has no named
// constant for still reaches the wire.
void test_frame_writes_the_given_frame_byte(void)
{
    static const embed_u8 BODY[1] = {0x7f};
    GrpcWebV.out.buf = g_buf;
    GrpcWebV.out.cap = EMBED_SIZEOF(g_buf);
    GrpcWebV.msg.body = BODY;
    GrpcWebV.msg.body_len = 1;
    GrpcWebV.msg.flags = 0x81;
    GrpcWeb.frame(grpcweb_work);
    TEST_ASSERT_TRUE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_UINT(6u, GrpcWebV.n);
    TEST_ASSERT_EQUAL_HEX8(0x81, g_buf[0]);
}

// A builder that cannot fit the whole frame writes nothing and says so.
// A Status-Message has a percent sign in front of each octet that is not text. A raw CR LF in it starts a second line.
// The reader then takes the status of that line.
void test_a_message_with_a_raw_control_octet_is_refused(void)
{
    static const char *const BAD[] = {"no\r\ngrpc-status:0", "tab\there", "\x7f", "caf\xc3\xa9"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, frame_trailers(13, BAD[i]));
        TEST_ASSERT_FALSE(GrpcWebV.ok);
    }
    TEST_ASSERT_TRUE(frame_trailers(13, "no%0D%0A ~!") > 0);
}

// Each step of a trailers frame needs its room: the status line, the name of the message, its text, and the last CR LF.
void test_a_trailers_frame_with_no_room_for_its_message_is_refused(void)
{
    const embed_word whole = frame_trailers(5, "why");
    TEST_ASSERT_EQUAL_UINT(5u + 15u + 18u, whole);
    for (embed_word cap = 0; cap < whole; cap++)
    {
        GrpcWebV.out.buf = g_buf;
        GrpcWebV.out.cap = cap;
        GrpcWebV.trailers.status = 5;
        GrpcWebV.trailers.message = "why";
        GrpcWeb.frame_trailers(grpcweb_work);
        TEST_ASSERT_FALSE(GrpcWebV.ok);
        TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.n);
    }
    GrpcWebV.out.buf = EMBED_NULL;
    GrpcWebV.out.cap = EMBED_SIZEOF(g_buf);
    GrpcWeb.frame_trailers(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
}

// A status is 1*DIGIT. A section with no digit has no status, and a number past 32 bits reads as the largest one.
void test_the_reads_of_a_trailer_section_have_their_limits(void)
{
    static const struct
    {
        const char *section;
        embed_bool ok;
        embed_i32 status;
    } CASES[] = {
        {"grpc-status:99999999999999999999\r\n", EMBED_TRUE, 2147483647},
        {"grpc-status:7", EMBED_TRUE, 7},
        {"grpc-status:", EMBED_FALSE, 0},
        {"grpc-status:/", EMBED_FALSE, 0},
        {"grpc-status::", EMBED_FALSE, 0},
        {"grpc-status:3/", EMBED_TRUE, 3},
        {"grpc-statu", EMBED_FALSE, 0},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        GrpcWebV.in.data = (const embed_u8 *)CASES[i].section;
        GrpcWebV.in.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = CASES[i].section, .cap = 64u);
        GrpcWeb.trailers_status(grpcweb_work);
        TEST_ASSERT_EQUAL_MESSAGE(CASES[i].ok, GrpcWebV.ok, CASES[i].section);
        TEST_ASSERT_EQUAL_INT32(CASES[i].status, GrpcWebV.i32);
    }
    static const char *const ENDS[] = {"grpc-message:abc", "grpc-message:abc\n", "grpc-message:abc\r\n"};
    for (embed_word i = 0; i < EMBED_SIZEOF(ENDS) / EMBED_SIZEOF(ENDS[0]); i++)
    {
        GrpcWebV.in.data = (const embed_u8 *)ENDS[i];
        GrpcWebV.in.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ENDS[i], .cap = 64u);
        GrpcWeb.trailers_message(grpcweb_work);
        TEST_ASSERT_TRUE(GrpcWebV.ok);
        TEST_ASSERT_EQUAL_UINT(3u, GrpcWebV.text_len);
    }
    GrpcWebV.in.data = EMBED_NULL;
    GrpcWeb.trailers_status(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
    GrpcWeb.trailers_message(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
}

void test_builders_refuse_a_short_buffer(void)
{
    static const embed_u8 BODY[4] = {1, 2, 3, 4};
    embed_u8 small[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(small)));

    GrpcWebV.out.buf = small;
    GrpcWebV.out.cap = 8; // one short of the prefix plus four octets
    GrpcWebV.msg.body = BODY;
    GrpcWebV.msg.body_len = EMBED_SIZEOF(BODY);
    GrpcWebV.msg.compressed = EMBED_FALSE;
    GrpcWeb.frame_message(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.n);
    TEST_ASSERT_EQUAL_HEX8(0xAA, small[0]);

    // A trailers frame that cannot even hold its prefix.
    GrpcWebV.out.buf = small;
    GrpcWebV.out.cap = 4;
    GrpcWebV.trailers.status = 0;
    GrpcWebV.trailers.message = EMBED_NULL;
    GrpcWeb.frame_trailers(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.n);

    // Room for the prefix but not the whole grpc-status line.
    GrpcWebV.out.cap = 8;
    GrpcWeb.frame_trailers(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.n);

    // A body with no octets behind it, and a null destination.
    GrpcWebV.out.buf = g_buf;
    GrpcWebV.out.cap = EMBED_SIZEOF(g_buf);
    GrpcWebV.msg.body = EMBED_NULL;
    GrpcWebV.msg.body_len = 4;
    GrpcWeb.frame_message(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);

    GrpcWebV.out.buf = EMBED_NULL;
    GrpcWebV.msg.body = BODY;
    GrpcWeb.frame_message(grpcweb_work);
    TEST_ASSERT_FALSE(GrpcWebV.ok);
}

// A negative Status has no 1*DIGIT spelling. Thus the trailers frame is refused and not written
// with a sign the grammar does not allow.
void test_a_negative_status_is_refused(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, frame_trailers(-1, EMBED_NULL));
    TEST_ASSERT_FALSE(GrpcWebV.ok);
}

// Message-Length has 32 bits. A sum with the length wraps in 32 bits, and the reader must refuse it on each target.
void test_a_message_length_near_two_to_the_32_is_refused(void)
{
    static const embed_u8 FRAME[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFC, 0x01, 0x02, 0x03};
    TEST_ASSERT_FALSE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_UINT(0u, GrpcWebV.n);
}
