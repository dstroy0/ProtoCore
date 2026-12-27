// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the STOMP 1.2 frame codec (services/iot/stomp/stomp.h).
//
// The specification prints one full ERROR frame with a content-length of 170, and test_published_error_frame reads it.
// The specification also prints the frames SEND and CONNECT and the one with repeated headers
// (stomp.github.io/stomp-specification-1.2.html). Its headings have no numbers. The section numbers here are those of
// the module.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/iot/stomp/stomp.h"

#include <unity.h>

static embed_u8 stomp_work[16]; // the borrow an entry takes; Stomp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static StompFrame g_frame;
static char g_out[512];

// Parse len octets and return whether the frame was complete.
static embed_bool parse(const char *in, embed_word len)
{
    StompV.frame = &g_frame;
    StompV.buf.in = in;
    StompV.buf.len = len;
    Stomp.parse(stomp_work);
    return StompV.ok;
}

// The first entry named name, or EMBED_NULL.
static const char *header(const char *name, embed_word *out_len)
{
    StompV.frame = &g_frame;
    StompV.lookup.name = name;
    Stomp.header(stomp_work);
    *out_len = StompV.value_len;
    return StompV.ok ? StompV.value : EMBED_NULL;
}

// STOMP 1.2 "ERROR": the specification prints this whole frame. Its body has the 170 octets of the header, from
// "The message:" to the last newline. The blank lines and the colon in it do not end it.
void test_published_error_frame(void)
{
    static const char FRAME[] = "ERROR\n"
                                "receipt-id:message-12345\n"
                                "content-type:text/plain\n"
                                "content-length:170\n"
                                "message:malformed frame received\n"
                                "\n"
                                "The message:\n"
                                "-----\n"
                                "MESSAGE\n"
                                "destined:/queue/a\n"
                                "receipt:message-12345\n"
                                "\n"
                                "Hello queue a!\n"
                                "-----\n"
                                "Did not contain a destination header, which is REQUIRED\n"
                                "for message propagation.\n";
    // sizeof counts the NUL at the end, and that NUL is the EMBED_NULL octet of the frame (sec 9).
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_UINT(5u, g_frame.command_len);
    TEST_ASSERT_EQUAL_MEMORY("ERROR", g_frame.command, 5);
    TEST_ASSERT_EQUAL_UINT(4u, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(170u, g_frame.body_len);
    TEST_ASSERT_EQUAL_MEMORY("The message:", g_frame.body, 12);
    TEST_ASSERT_EQUAL_MEMORY("for message propagation.\n", g_frame.body + 170 - 25, 25);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FRAME), StompV.consumed);

    embed_word n = 0;
    const char *v = header("content-length", &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT(3u, n);
    TEST_ASSERT_EQUAL_MEMORY("170", v, 3);
}

// STOMP 1.2 "Header receipt" prints this SEND frame. With no content-length the body runs to the
// EMBED_NULL octet (sec 4.3.1), which here is the string's own terminator.
void test_published_send_frame(void)
{
    static const char FRAME[] = "SEND\n"
                                "destination:/queue/a\n"
                                "receipt:message-12345\n"
                                "\n"
                                "hello queue a";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_MEMORY("SEND", g_frame.command, 4);
    TEST_ASSERT_EQUAL_UINT(4u, g_frame.command_len);
    TEST_ASSERT_EQUAL_UINT(2u, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(13u, g_frame.body_len);
    TEST_ASSERT_EQUAL_MEMORY("hello queue a", g_frame.body, 13);

    embed_word n = 0;
    const char *v = header("destination", &n);
    TEST_ASSERT_EQUAL_UINT(8u, n);
    TEST_ASSERT_EQUAL_MEMORY("/queue/a", v, 8);

    v = header("receipt", &n);
    TEST_ASSERT_EQUAL_UINT(13u, n);
    TEST_ASSERT_EQUAL_MEMORY("message-12345", v, 13);
}

// STOMP 1.2 "Repeated Header Entries" prints this MESSAGE frame. The first entry gives the value of the header foo.
void test_repeated_header_first_entry_wins(void)
{
    static const char FRAME[] = "MESSAGE\n"
                                "foo:World\n"
                                "foo:Hello\n"
                                "\n";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_UINT(2u, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(0u, g_frame.body_len);

    embed_word n = 0;
    const char *v = header("foo", &n);
    TEST_ASSERT_EQUAL_UINT(5u, n);
    TEST_ASSERT_EQUAL_MEMORY("World", v, 5);
}

// STOMP 1.2 "CONNECT or STOMP Frame" prints this frame; a CONNECT carries headers and no body.
void test_published_connect_frame(void)
{
    static const char FRAME[] = "CONNECT\n"
                                "accept-version:1.2\n"
                                "host:stomp.github.org\n"
                                "\n";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_MEMORY("CONNECT", g_frame.command, 7);
    TEST_ASSERT_EQUAL_UINT(2u, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(0u, g_frame.body_len);

    embed_word n = 0;
    TEST_ASSERT_EQUAL_MEMORY("1.2", header("accept-version", &n), 3);
    TEST_ASSERT_EQUAL_UINT(3u, n);
}

// A build writes `command EOL *( header EOL ) EOL body EMBED_NULL` (sec 9), the EOL a bare LF. The SEND
// frame above, rebuilt octet for octet.
void test_build_emits_the_published_send_frame(void)
{
    static const char WANT[] = "SEND\n"
                               "destination:/queue/a\n"
                               "receipt:message-12345\n"
                               "\n"
                               "hello queue a";
    static const char *const NAMES[] = {"destination", "receipt"};
    static const char *const VALUES[] = {"/queue/a", "message-12345"};

    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.build_args.command = "SEND";
    StompV.build_args.header_names = NAMES;
    StompV.build_args.header_values = VALUES;
    StompV.build_args.header_count = 2;
    StompV.build_args.body = "hello queue a";
    StompV.build_args.body_len = 13;
    Stomp.build(stomp_work);

    TEST_ASSERT_TRUE(StompV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), StompV.n); // the count has the EMBED_NULL octet
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// A built frame with no headers and no body is `command LF LF EMBED_NULL`.
void test_build_minimal_frame(void)
{
    static const char WANT[] = "DISCONNECT\n\n";
    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.build_args.command = "DISCONNECT";
    StompV.build_args.header_names = EMBED_NULL;
    StompV.build_args.header_values = EMBED_NULL;
    StompV.build_args.header_count = 0;
    StompV.build_args.body = EMBED_NULL;
    StompV.build_args.body_len = 0;
    Stomp.build(stomp_work);

    TEST_ASSERT_TRUE(StompV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), StompV.n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// Sec 4.1 Value Encoding: "\r" is CR, "\n" is LF, "\c" is colon and "\\" is backslash. A build writes these escapes
// in each header-name and header-value. Thus a colon in a name does not end the name for the peer.
void test_build_escapes_a_header(void)
{
    static const char WANT[] = "SEND\n"
                               "a\\cb:x\\ny\n"
                               "\n";
    static const char *const NAMES[] = {"a:b"};
    static const char *const VALUES[] = {"x\ny"};

    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.build_args.command = "SEND";
    StompV.build_args.header_names = NAMES;
    StompV.build_args.header_values = VALUES;
    StompV.build_args.header_count = 1;
    StompV.build_args.body = EMBED_NULL;
    StompV.build_args.body_len = 0;
    Stomp.build(stomp_work);

    TEST_ASSERT_TRUE(StompV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), StompV.n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// Build a frame of @p command with one header entry into the first @p cap octets of g_out.
static embed_bool build_one(const char *command, const char *name, const char *value, embed_word cap)
{
    const char *const names[] = {name};
    const char *const values[] = {value};
    StompV.buf.out = g_out;
    StompV.buf.cap = cap;
    StompV.build_args.command = command;
    StompV.build_args.header_names = names;
    StompV.build_args.header_values = values;
    StompV.build_args.header_count = 1;
    StompV.build_args.body = "hi";
    StompV.build_args.body_len = 2;
    Stomp.build(stomp_work);
    TEST_ASSERT_EQUAL(StompV.ok, StompV.n != 0u);
    return StompV.ok;
}

// Sec 4.1: the frames CONNECT and CONNECTED have no escapes. An octet that ends the entry for the peer gets a refusal
// there, because it adds an entry that the caller did not write.
void test_a_connect_frame_has_no_escapes(void)
{
    static const char CONNECT[] = "CONNECT\nhost:a:b\\c\n\nhi";
    static const char CONNECTED[] = "CONNECTED\nhost:a:b\\c\n\nhi";
    TEST_ASSERT_TRUE(build_one("CONNECT", "host", "a:b\\c", EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_MEMORY(CONNECT, g_out, EMBED_SIZEOF(CONNECT));
    TEST_ASSERT_TRUE(build_one("CONNECTED", "host", "a:b\\c", EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_MEMORY(CONNECTED, g_out, EMBED_SIZEOF(CONNECTED));
    TEST_ASSERT_FALSE(build_one("CONNECT", "host", "a\nlogin:x", EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(build_one("CONNECT", "ho:st", "a", EMBED_SIZEOF(g_out)));
}

// A command with an EOL, or with no octet, is another frame for the peer.
void test_build_refuses_a_command_that_is_no_line(void)
{
    TEST_ASSERT_FALSE(build_one("", "a", "b", EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(build_one("SEND\nx", "a", "b", EMBED_SIZEOF(g_out)));
}

// Sec 4.1: a CR and a backslash have an escape each, as an LF and a colon do.
void test_build_escapes_a_cr_and_a_backslash(void)
{
    static const char WANT[] = "SEND\na\\\\b:c\\rd\n\nhi";
    TEST_ASSERT_TRUE(build_one("SEND", "a\\b", "c\rd", EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// Each buffer shorter than the frame gets a refusal, and the exact one takes the frame.
void test_build_at_each_length_of_the_buffer(void)
{
    static const char ESCAPED[] = "SEND\na\\cb:x\\ny\n\nhi";
    static const char RAW[] = "CONNECT\nhost:a\n\nhi";
    for (embed_word cap = 1u; cap < EMBED_SIZEOF(ESCAPED); cap++)
    {
        TEST_ASSERT_FALSE(build_one("SEND", "a:b", "x\ny", cap));
    }
    TEST_ASSERT_TRUE(build_one("SEND", "a:b", "x\ny", EMBED_SIZEOF(ESCAPED)));
    TEST_ASSERT_EQUAL_MEMORY(ESCAPED, g_out, EMBED_SIZEOF(ESCAPED));
    for (embed_word cap = 1u; cap < EMBED_SIZEOF(RAW); cap++)
    {
        TEST_ASSERT_FALSE(build_one("CONNECT", "host", "a", cap));
    }
    TEST_ASSERT_TRUE(build_one("CONNECT", "host", "a", EMBED_SIZEOF(RAW)));
}

// Sec 4.3.1 applies to each frame. A content-length behind the last entry that the frame keeps also sizes the body.
void test_a_content_length_past_the_kept_headers_sizes_the_body(void)
{
    static const char TAIL[] = "content-length:3\n\na\0b";
    char frame[5u + 4u * PROTOCORE_STOMP_MAX_HEADERS + EMBED_SIZEOF(TAIL)];
    embed_word at = 5u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame, .src = "SEND\n", .bytes = 5u);
    for (embed_u32 k = 0u; k < PROTOCORE_STOMP_MAX_HEADERS; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + at, .src = "a:b\n", .bytes = 4u);
        at += 4u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + at, .src = TAIL, .bytes = EMBED_SIZEOF(TAIL));
    TEST_ASSERT_TRUE(parse(frame, EMBED_SIZEOF(frame)));
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_STOMP_MAX_HEADERS, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(3u, g_frame.body_len);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(frame), StompV.consumed);
}

// A count that is empty, that has another octet than a digit, or that passes an embed_word, fails the frame. A count
// past the octets that are here leaves the frame for later.
void test_a_content_length_that_is_no_count(void)
{
    static const char *const BAD[] = {
        "SEND\ncontent-length:\n\n", "SEND\ncontent-length:1/\n\na", "SEND\ncontent-length:1;\n\na",
        "SEND\ncontent-length:99999999999999999999999\n\na", "SEND\ncontent-length:9\n\na"};
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = BAD[k], .cap = MMGR_CARCER_MAX);
        TEST_ASSERT_FALSE_MESSAGE(parse(BAD[k], len + 1u), BAD[k]);
        TEST_ASSERT_EQUAL_UINT(0u, StompV.consumed);
    }
    TEST_ASSERT_FALSE(parse("SEND", 4u));   // no EOL after the command
    TEST_ASSERT_FALSE(parse("SEND\n", 5u)); // no blank line and no EMBED_NULL
}

// An unescape stops at the end of the buffer, and a text with no escape stays as it is.
void test_unescape_stops_at_the_end_of_the_buffer(void)
{
    StompV.buf.in = "abc";
    StompV.buf.len = 3u;
    StompV.buf.out = g_out;
    StompV.buf.cap = 2u;
    Stomp.unescape(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    StompV.buf.cap = 3u;
    Stomp.unescape(stomp_work);
    TEST_ASSERT_TRUE(StompV.ok);
    TEST_ASSERT_EQUAL_MEMORY("abc", g_out, 3u);
}

// Each call with an absent operand gives a refusal.
void test_a_missing_operand_is_a_refusal(void)
{
    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.buf.in = EMBED_NULL;
    StompV.buf.len = 0u;
    Stomp.unescape(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    StompV.buf.in = "a";
    StompV.buf.len = 1u;
    StompV.buf.out = EMBED_NULL;
    Stomp.unescape(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);

    TEST_ASSERT_FALSE(parse(EMBED_NULL, 0u));
    StompV.frame = EMBED_NULL;
    StompV.buf.in = "a";
    Stomp.parse(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    StompV.lookup.name = "a";
    Stomp.header(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    embed_word len = 0u;
    TEST_ASSERT_NULL(header(EMBED_NULL, &len));

    TEST_ASSERT_FALSE(build_one("SEND", EMBED_NULL, "b", EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(build_one("SEND", "a", EMBED_NULL, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(build_one("SEND", "a", "b", 0u));
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.build_args.header_names = (const char *const[]){"a"};
    StompV.build_args.header_values = EMBED_NULL;
    Stomp.build(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    StompV.build_args.header_count = 0u;
    StompV.build_args.body = EMBED_NULL;
    Stomp.build(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
}

// Sec 4.1: the four escapes, in the direction of a read.
void test_unescape_the_four_transformations(void)
{
    static const char IN[] = "\\r\\n\\c\\\\";
    static const char WANT[] = {'\r', '\n', ':', '\\'};

    StompV.buf.in = IN;
    StompV.buf.len = EMBED_SIZEOF(IN) - 1;
    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    Stomp.unescape(stomp_work);

    TEST_ASSERT_TRUE(StompV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), StompV.n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, EMBED_SIZEOF(WANT));
}

// Sec 4.1: "Undefined escape sequences such as \t ... MUST be treated as a fatal protocol error."
// A backslash at the end has no second octet, and it gets the same refusal.
void test_unescape_rejects_an_undefined_escape(void)
{
    static const char BAD[] = "a\\tb";
    StompV.buf.in = BAD;
    StompV.buf.len = EMBED_SIZEOF(BAD) - 1;
    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    Stomp.unescape(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, StompV.n);

    static const char TRAILING[] = "ab\\";
    StompV.buf.in = TRAILING;
    StompV.buf.len = EMBED_SIZEOF(TRAILING) - 1;
    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    Stomp.unescape(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
}

// Sec 9: EOL = [CR] LF. The same frame written with CRLF line endings parses to the same slices,
// the CR trimmed off each line.
void test_eol_accepts_an_optional_cr(void)
{
    static const char FRAME[] = "SEND\r\n"
                                "destination:/queue/a\r\n"
                                "\r\n"
                                "hi";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_UINT(4u, g_frame.command_len);
    TEST_ASSERT_EQUAL_MEMORY("SEND", g_frame.command, 4);
    TEST_ASSERT_EQUAL_UINT(1u, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(8u, g_frame.headers[0].value_len);
    TEST_ASSERT_EQUAL_MEMORY("/queue/a", g_frame.headers[0].value, 8);
    TEST_ASSERT_EQUAL_UINT(2u, g_frame.body_len);
}

// Sec 5.4: a heart-beat is a lone EOL. Sec 9 permits EOLs behind a frame. The parse steps over them before the next
// command, and it counts them in consumed.
void test_leading_eols_are_consumed(void)
{
    static const char FRAME[] = "\n\r\n"
                                "SEND\n"
                                "\n";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_UINT(4u, g_frame.command_len);
    TEST_ASSERT_EQUAL_MEMORY("SEND", g_frame.command, 4);
    TEST_ASSERT_EQUAL_UINT(0u, g_frame.body_len);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FRAME), StompV.consumed);
}

// Sec 4.3.1: with a content-length, the body can have EMBED_NULL octets. Here it has three octets, and the middle one
// is a EMBED_NULL.
void test_content_length_reads_null_octets(void)
{
    static const char FRAME[] = "SEND\n"
                                "content-length:3\n"
                                "\n"
                                "a\0b";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_UINT(3u, g_frame.body_len);
    TEST_ASSERT_EQUAL_MEMORY("a\0b", g_frame.body, 3);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FRAME), StompV.consumed);
}

// A content-length that does not lead to the EMBED_NULL octet of the frame describes another frame. Thus the parse
// refuses it.
void test_content_length_must_land_on_the_null(void)
{
    static const char FRAME[] = "SEND\n"
                                "content-length:2\n"
                                "\n"
                                "abc";
    TEST_ASSERT_FALSE(parse(FRAME, EMBED_SIZEOF(FRAME)));

    static const char BAD_DIGITS[] = "SEND\n"
                                     "content-length:x\n"
                                     "\n";
    TEST_ASSERT_FALSE(parse(BAD_DIGITS, EMBED_SIZEOF(BAD_DIGITS)));
}

// The EMBED_NULL octet is not here yet. Thus no frame is complete, and the parse consumes no octet.
void test_incomplete_frame_is_refused(void)
{
    static const char PARTIAL[] = "SEND\ndestination:/queue/a\n\nhello";
    TEST_ASSERT_FALSE(parse(PARTIAL, EMBED_SIZEOF(PARTIAL) - 1)); // the terminator withheld
    TEST_ASSERT_EQUAL_UINT(0u, StompV.consumed);

    static const char NO_HEADER_EOL[] = "SEND\ndestination";
    TEST_ASSERT_FALSE(parse(NO_HEADER_EOL, EMBED_SIZEOF(NO_HEADER_EOL) - 1));

    TEST_ASSERT_FALSE(parse("", 0));
}

// Sec 9: header = header-name ":" header-value. A line of the header block with no colon is no header entry. Thus the
// parse refuses the frame.
void test_header_without_a_colon_is_refused(void)
{
    static const char FRAME[] = "SEND\n"
                                "destination\n"
                                "\n";
    TEST_ASSERT_FALSE(parse(FRAME, EMBED_SIZEOF(FRAME)));
}

// Sec 5.4: a sender with nothing to send "MUST send an end-of-line (EOL)". Such octets are a heart-beat, and the parse
// reports no frame.
void test_only_eols_is_not_a_frame(void)
{
    static const char BEAT[] = "\n\r\n\n";
    TEST_ASSERT_FALSE(parse(BEAT, EMBED_SIZEOF(BEAT) - 1));
    TEST_ASSERT_EQUAL_UINT(0u, StompV.consumed);
}

// A lookup that names no entry reports nothing and not the previous find.
void test_header_lookup_misses(void)
{
    static const char FRAME[] = "SEND\n"
                                "destination:/queue/a\n"
                                "\n";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    embed_word n = 1;
    TEST_ASSERT_NULL(header("receipt", &n));
    TEST_ASSERT_EQUAL_UINT(0u, n);
    TEST_ASSERT_NULL(header("destinations", &n));
    TEST_ASSERT_NULL(header("destinatiom", &n)); // the same length
}

// A buffer that cannot hold the whole frame and its EMBED_NULL gets a refusal. A part of a STOMP frame is another frame
// for the peer.
void test_build_refuses_a_short_buffer(void)
{
    static const char *const NAMES[] = {"destination"};
    static const char *const VALUES[] = {"/queue/a"};
    char small[16];

    StompV.buf.out = small;
    StompV.buf.cap = EMBED_SIZEOF(small);
    StompV.build_args.command = "SEND";
    StompV.build_args.header_names = NAMES;
    StompV.build_args.header_values = VALUES;
    StompV.build_args.header_count = 1;
    StompV.build_args.body = EMBED_NULL;
    StompV.build_args.body_len = 0;
    Stomp.build(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, StompV.n);
}

// A null command, a null output buffer, or a header count with no arrays behind it, are each
// reported and not written through.
void test_build_refuses_missing_arguments(void)
{
    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.build_args.command = EMBED_NULL;
    StompV.build_args.header_count = 0;
    StompV.build_args.body = EMBED_NULL;
    StompV.build_args.body_len = 0;
    Stomp.build(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);

    StompV.build_args.command = "SEND";
    StompV.buf.out = EMBED_NULL;
    Stomp.build(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);

    StompV.buf.out = g_out;
    StompV.build_args.header_names = EMBED_NULL;
    StompV.build_args.header_values = EMBED_NULL;
    StompV.build_args.header_count = 1;
    Stomp.build(stomp_work);
    TEST_ASSERT_FALSE(StompV.ok);
}

// The header entries of a frame are parts of the buffer of the caller.
void test_parse_slices_the_source(void)
{
    static const char FRAME[] = "SEND\n"
                                "destination:/queue/a\n"
                                "\n"
                                "hi";
    TEST_ASSERT_TRUE(parse(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_TRUE(g_frame.command >= FRAME && g_frame.command < FRAME + EMBED_SIZEOF(FRAME));
    TEST_ASSERT_TRUE(g_frame.headers[0].name >= FRAME && g_frame.headers[0].name < FRAME + EMBED_SIZEOF(FRAME));
    TEST_ASSERT_TRUE(g_frame.body >= FRAME && g_frame.body < FRAME + EMBED_SIZEOF(FRAME));
}

// The parse of a built frame gives the same command, entries and body, where no value has an octet with an escape.
void test_build_parse_round_trip(void)
{
    static const char *const NAMES[] = {"id", "destination", "ack"};
    static const char *const VALUES[] = {"0", "/queue/foo", "client"};

    StompV.buf.out = g_out;
    StompV.buf.cap = EMBED_SIZEOF(g_out);
    StompV.build_args.command = "SUBSCRIBE";
    StompV.build_args.header_names = NAMES;
    StompV.build_args.header_values = VALUES;
    StompV.build_args.header_count = 3;
    StompV.build_args.body = EMBED_NULL;
    StompV.build_args.body_len = 0;
    Stomp.build(stomp_work);
    TEST_ASSERT_TRUE(StompV.ok);
    const embed_word n = StompV.n;

    TEST_ASSERT_TRUE(parse(g_out, n));
    TEST_ASSERT_EQUAL_UINT(9u, g_frame.command_len);
    TEST_ASSERT_EQUAL_MEMORY("SUBSCRIBE", g_frame.command, 9);
    TEST_ASSERT_EQUAL_UINT(3u, g_frame.header_count);
    TEST_ASSERT_EQUAL_UINT(n, StompV.consumed);
    for (embed_word i = 0; i < 3; i++)
    {
        embed_word len = 0;
        const char *v = header(NAMES[i], &len);
        TEST_ASSERT_NOT_NULL(v);
        TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (VALUES[i]), .cap = MMGR_CARCER_MAX),
                               len);
        TEST_ASSERT_EQUAL_MEMORY(VALUES[i], v, len);
    }
}
