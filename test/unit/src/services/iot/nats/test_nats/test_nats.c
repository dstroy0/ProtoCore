// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NATS client protocol codec (services/iot/nats/nats.h).
//
// NATS has no RFC. The source is the client protocol reference of the NATS project ("NATS Protocol", docs.nats.io). It
// prints a syntax line and examples for each operation. Each text of these cases is one of those examples, with the
// byte counts of the document.
//
// The cases test_published_pub_examples and test_published_hpub_examples check the counts #bytes, #header bytes and
// #total bytes. A reader finds the end of a message with these counts. Thus a count that is off by one puts the whole
// connection out of step.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/iot/nats/nats.h"

#include <unity.h>

static embed_u8 nats_work[16]; // the borrow an entry takes; Nats never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_out[256];

static void bind_out(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_out)));
    NatsV.out.buf = g_out;
    NatsV.out.cap = EMBED_SIZEOF(g_out);
}

// Compare the built operation against the reference's example, the reported length included.
static void expect(const char *want)
{
    TEST_ASSERT_TRUE_MESSAGE(NatsV.ok, want);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX),
                                   NatsV.n, want);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(
        want, g_out, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX), want);
}

static embed_bool parse(const char *wire, embed_word len)
{
    NatsV.in.buf = wire;
    NatsV.in.len = len;
    Nats.parse(nats_work);
    return NatsV.ok;
}

// NATS Protocol, PUB: `PUB <subject> [reply-to] <#bytes><CRLF>[payload]<CRLF>`. The document has these examples:
//
// ```
//   PUB FOO 11\r\nHello NATS!\r\n
//   PUB FRONT.DOOR JOKE.22 11\r\nKnock Knock\r\n
//   PUB NOTIFY 0\r\n\r\n
// ```
void test_published_pub_examples(void)
{
    bind_out();
    NatsV.publish.subject = "FOO";
    NatsV.publish.reply_to = EMBED_NULL;
    NatsV.publish.payload = (const embed_u8 *)"Hello NATS!";
    NatsV.publish.payload_len = 11;
    Nats.pub(nats_work);
    expect("PUB FOO 11\r\nHello NATS!\r\n");

    bind_out();
    NatsV.publish.subject = "FRONT.DOOR";
    NatsV.publish.reply_to = "JOKE.22";
    NatsV.publish.payload = (const embed_u8 *)"Knock Knock";
    NatsV.publish.payload_len = 11;
    Nats.pub(nats_work);
    expect("PUB FRONT.DOOR JOKE.22 11\r\nKnock Knock\r\n");

    bind_out();
    NatsV.publish.subject = "NOTIFY";
    NatsV.publish.reply_to = EMBED_NULL;
    NatsV.publish.payload = EMBED_NULL;
    NatsV.publish.payload_len = 0;
    Nats.pub(nats_work);
    expect("PUB NOTIFY 0\r\n\r\n");
}

// NATS Protocol, HPUB: `HPUB <subject> [reply-to] <#header bytes> <#total bytes><CRLF>[headers]
// <CRLF><CRLF>[payload]<CRLF>`. The count #header bytes has the header section with the CR LF CR LF at its
// end. The count #total bytes also has the payload. Thus the examples have 22 33 and 45 56:
//
// ```
//   HPUB FOO 22 33\r\nNATS/1.0\r\nBar: Baz\r\n\r\nHello NATS!\r\n
//   HPUB FRONT.DOOR JOKE.22 45 56\r\nNATS/1.0\r\nBREAKFAST: donut\r\nLUNCH: burger\r\n\r\nKnock Knock\r\n
//   HPUB NOTIFY 22 22\r\nNATS/1.0\r\nBar: Baz\r\n\r\n\r\n
// ```
void test_published_hpub_examples(void)
{
    static const char H1[] = "NATS/1.0\r\nBar: Baz\r\n\r\n";
    static const char H2[] = "NATS/1.0\r\nBREAKFAST: donut\r\nLUNCH: burger\r\n\r\n";
    // "NATS/1.0" 8 + CRLF 2 + "Bar: Baz" 8 + CRLF 2 + CRLF 2 = 22, the count the example prints.
    TEST_ASSERT_EQUAL_UINT(22u, EMBED_SIZEOF(H1) - 1);
    // 8 + 2 + "BREAKFAST: donut" 16 + 2 + "LUNCH: burger" 13 + 2 + 2 = 45.
    TEST_ASSERT_EQUAL_UINT(45u, EMBED_SIZEOF(H2) - 1);

    bind_out();
    NatsV.publish.subject = "FOO";
    NatsV.publish.reply_to = EMBED_NULL;
    NatsV.publish.payload = (const embed_u8 *)"Hello NATS!";
    NatsV.publish.payload_len = 11;
    NatsV.headers.block = H1;
    NatsV.headers.bytes = EMBED_SIZEOF(H1) - 1;
    Nats.hpub(nats_work);
    expect("HPUB FOO 22 33\r\nNATS/1.0\r\nBar: Baz\r\n\r\nHello NATS!\r\n");

    bind_out();
    NatsV.publish.subject = "FRONT.DOOR";
    NatsV.publish.reply_to = "JOKE.22";
    NatsV.publish.payload = (const embed_u8 *)"Knock Knock";
    NatsV.publish.payload_len = 11;
    NatsV.headers.block = H2;
    NatsV.headers.bytes = EMBED_SIZEOF(H2) - 1;
    Nats.hpub(nats_work);
    expect("HPUB FRONT.DOOR JOKE.22 45 56\r\nNATS/1.0\r\nBREAKFAST: donut\r\nLUNCH: burger\r\n\r\nKnock Knock\r\n");

    // A header-only message: #total bytes equals #header bytes.
    bind_out();
    NatsV.publish.subject = "NOTIFY";
    NatsV.publish.reply_to = EMBED_NULL;
    NatsV.publish.payload = EMBED_NULL;
    NatsV.publish.payload_len = 0;
    NatsV.headers.block = H1;
    NatsV.headers.bytes = EMBED_SIZEOF(H1) - 1;
    Nats.hpub(nats_work);
    expect("HPUB NOTIFY 22 22\r\nNATS/1.0\r\nBar: Baz\r\n\r\n\r\n");
}

// NATS Protocol, SUB: `SUB <subject> [queue group] <sid><CRLF>`, with the examples
//   SUB FOO 1\r\n
//   SUB BAR G1 44\r\n
void test_published_sub_examples(void)
{
    bind_out();
    NatsV.subscription.subject = "FOO";
    NatsV.subscription.queue_group = EMBED_NULL;
    NatsV.subscription.sid = "1";
    Nats.sub(nats_work);
    expect("SUB FOO 1\r\n");

    bind_out();
    NatsV.subscription.subject = "BAR";
    NatsV.subscription.queue_group = "G1";
    NatsV.subscription.sid = "44";
    Nats.sub(nats_work);
    expect("SUB BAR G1 44\r\n");
}

// NATS Protocol, UNSUB: `UNSUB <sid> [max_msgs]<CRLF>`, with the examples
//   UNSUB 1\r\n
//   UNSUB 1 5\r\n
void test_published_unsub_examples(void)
{
    bind_out();
    NatsV.subscription.sid = "1";
    NatsV.subscription.with_max = EMBED_FALSE;
    NatsV.subscription.max_msgs = 5; // ignored while with_max is clear
    Nats.unsub(nats_work);
    expect("UNSUB 1\r\n");

    bind_out();
    NatsV.subscription.with_max = EMBED_TRUE;
    Nats.unsub(nats_work);
    expect("UNSUB 1 5\r\n");
}

// NATS Protocol, PING/PONG: `PING<CRLF>` and `PONG<CRLF>`, and CONNECT:
// `CONNECT {"option_name":option_value,...}<CRLF>`.
void test_ping_pong_and_connect(void)
{
    bind_out();
    Nats.ping(nats_work);
    expect("PING\r\n");

    bind_out();
    Nats.pong(nats_work);
    expect("PONG\r\n");

    bind_out();
    NatsV.client.options = "{\"verbose\":false,\"pedantic\":false,\"lang\":\"c\"}";
    Nats.connect(nats_work);
    expect("CONNECT {\"verbose\":false,\"pedantic\":false,\"lang\":\"c\"}\r\n");
}

// NATS Protocol, MSG: `MSG <subject> <sid> [reply-to] <#bytes><CRLF>[payload]<CRLF>`, with the
// examples
//   MSG FOO.BAR 9 11\r\nHello World\r\n
//   MSG FOO.BAR 9 GREETING.34 11\r\nHello World\r\n
void test_published_msg_examples(void)
{
    static const char WIRE[] = "MSG FOO.BAR 9 11\r\nHello World\r\n";
    TEST_ASSERT_TRUE(parse(WIRE, EMBED_SIZEOF(WIRE) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_MSG, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(7u, NatsV.msg.subject_len);
    TEST_ASSERT_EQUAL_MEMORY("FOO.BAR", NatsV.msg.subject, 7);
    TEST_ASSERT_EQUAL_UINT(1u, NatsV.msg.sid_len);
    TEST_ASSERT_EQUAL_MEMORY("9", NatsV.msg.sid, 1);
    TEST_ASSERT_NULL(NatsV.msg.reply_to);
    TEST_ASSERT_EQUAL_UINT(0u, NatsV.msg.reply_to_len);
    TEST_ASSERT_EQUAL_UINT(11u, NatsV.msg.payload_len);
    TEST_ASSERT_EQUAL_MEMORY("Hello World", NatsV.msg.payload, 11);
    TEST_ASSERT_NULL(NatsV.msg.headers);
    TEST_ASSERT_EQUAL_UINT(0u, NatsV.msg.header_bytes);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WIRE) - 1, NatsV.consumed);

    static const char WITH_REPLY[] = "MSG FOO.BAR 9 GREETING.34 11\r\nHello World\r\n";
    TEST_ASSERT_TRUE(parse(WITH_REPLY, EMBED_SIZEOF(WITH_REPLY) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_MSG, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(11u, NatsV.msg.reply_to_len);
    TEST_ASSERT_EQUAL_MEMORY("GREETING.34", NatsV.msg.reply_to, 11);
    TEST_ASSERT_EQUAL_UINT(11u, NatsV.msg.payload_len);
    TEST_ASSERT_EQUAL_MEMORY("Hello World", NatsV.msg.payload, 11);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WITH_REPLY) - 1, NatsV.consumed);
}

// NATS Protocol, HMSG: `HMSG <subject> <sid> [reply-to] <#header bytes> <#total bytes><CRLF>
// [headers]<CRLF><CRLF>[payload]<CRLF>`. The document has this example:
//
// ```
//   HMSG FOO.BAR 9 BAZ.69 34 45\r\nNATS/1.0\r\nFoodGroup: vegetable\r\n\r\nHello World\r\n
// ```
//
// Its header section has 8+2 + 20+2 + 2 = 34 octets, and the payload has 45 - 34 = 11.
void test_published_hmsg_example(void)
{
    static const char WIRE[] = "HMSG FOO.BAR 9 BAZ.69 34 45\r\nNATS/1.0\r\nFoodGroup: vegetable\r\n\r\nHello World\r\n";
    TEST_ASSERT_TRUE(parse(WIRE, EMBED_SIZEOF(WIRE) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_MSG, NatsV.msg.op);
    TEST_ASSERT_EQUAL_MEMORY("FOO.BAR", NatsV.msg.subject, 7);
    TEST_ASSERT_EQUAL_MEMORY("9", NatsV.msg.sid, 1);
    TEST_ASSERT_EQUAL_UINT(6u, NatsV.msg.reply_to_len);
    TEST_ASSERT_EQUAL_MEMORY("BAZ.69", NatsV.msg.reply_to, 6);
    TEST_ASSERT_EQUAL_UINT(34u, NatsV.msg.header_bytes);
    TEST_ASSERT_EQUAL_MEMORY("NATS/1.0\r\nFoodGroup: vegetable\r\n\r\n", NatsV.msg.headers, 34);
    TEST_ASSERT_EQUAL_UINT(11u, NatsV.msg.payload_len);
    TEST_ASSERT_EQUAL_MEMORY("Hello World", NatsV.msg.payload, 11);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WIRE) - 1, NatsV.consumed);

    // The same message with the optional reply-to left off.
    static const char NO_REPLY[] = "HMSG FOO.BAR 9 34 45\r\nNATS/1.0\r\nFoodGroup: vegetable\r\n\r\nHello World\r\n";
    TEST_ASSERT_TRUE(parse(NO_REPLY, EMBED_SIZEOF(NO_REPLY) - 1));
    TEST_ASSERT_NULL(NatsV.msg.reply_to);
    TEST_ASSERT_EQUAL_UINT(34u, NatsV.msg.header_bytes);
    TEST_ASSERT_EQUAL_UINT(11u, NatsV.msg.payload_len);
}

// The operations of the server that have no payload, and INFO and -ERR with their arguments.
void test_control_line_only_operations(void)
{
    TEST_ASSERT_TRUE(parse("PING\r\n", 6));
    TEST_ASSERT_EQUAL_INT(NATS_OP_PING, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(6u, NatsV.consumed);

    TEST_ASSERT_TRUE(parse("PONG\r\n", 6));
    TEST_ASSERT_EQUAL_INT(NATS_OP_PONG, NatsV.msg.op);

    TEST_ASSERT_TRUE(parse("+OK\r\n", 5));
    TEST_ASSERT_EQUAL_INT(NATS_OP_OK, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(5u, NatsV.consumed);

    // -ERR <error message>: the reference's own answer to an operation the server does not know.
    static const char ERR[] = "-ERR 'Unknown Protocol Operation'\r\n";
    TEST_ASSERT_TRUE(parse(ERR, EMBED_SIZEOF(ERR) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_ERR, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(28u, NatsV.msg.arg_len);
    TEST_ASSERT_EQUAL_MEMORY("'Unknown Protocol Operation'", NatsV.msg.arg, 28);

    // INFO {"option_name":option_value,...}
    static const char INFO[] = "INFO {\"server_id\":\"x\",\"version\":\"2.9.0\"}\r\n";
    TEST_ASSERT_TRUE(parse(INFO, EMBED_SIZEOF(INFO) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_INFO, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(35u, NatsV.msg.arg_len);
    TEST_ASSERT_EQUAL_MEMORY("{\"server_id\":\"x\",\"version\":\"2.9.0\"}", NatsV.msg.arg, 35);

    // The decoder takes the whole control line of an operation that it does not know, and reports it. Thus the caller
    // can answer with -ERR 'Unknown Protocol Operation'.
    TEST_ASSERT_TRUE(parse("FOOBAR baz\r\n", 12));
    TEST_ASSERT_EQUAL_INT(NATS_OP_UNKNOWN, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(12u, NatsV.consumed);
}

// Protocol conventions, Field Delimiter: "a space or a tab" delimits fields and "repeated whitespace"
// counts as one delimiter. Thus these lines name the same message.
void test_repeated_whitespace_is_one_delimiter(void)
{
    static const char TABS[] = "MSG\tFOO.BAR \t 9   11\r\nHello World\r\n";
    TEST_ASSERT_TRUE(parse(TABS, EMBED_SIZEOF(TABS) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_MSG, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(7u, NatsV.msg.subject_len);
    TEST_ASSERT_EQUAL_MEMORY("FOO.BAR", NatsV.msg.subject, 7);
    TEST_ASSERT_EQUAL_UINT(1u, NatsV.msg.sid_len);
    TEST_ASSERT_EQUAL_UINT(11u, NatsV.msg.payload_len);
    TEST_ASSERT_EQUAL_MEMORY("Hello World", NatsV.msg.payload, 11);
}

// A parse gives true only when the buffer has the whole operation. That is the control line, and for a MSG also the
// payload and the CR LF after it.
void test_parse_waits_for_the_whole_operation(void)
{
    static const char WIRE[] = "MSG FOO.BAR 9 11\r\nHello World\r\n";
    const embed_word total = EMBED_SIZEOF(WIRE) - 1;
    for (embed_word have = 0; have < total; have++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse(WIRE, have), WIRE);
        TEST_ASSERT_EQUAL_UINT(0u, NatsV.consumed);
    }
    TEST_ASSERT_TRUE(parse(WIRE, total));
    TEST_ASSERT_EQUAL_UINT(total, NatsV.consumed);

    // A stream of two operations walks one at a time by the octets each reports.
    static const char TWO[] = "PING\r\nMSG a 1 2\r\nhi\r\n";
    embed_word off = 0;
    TEST_ASSERT_TRUE(parse(TWO + off, EMBED_SIZEOF(TWO) - 1 - off));
    TEST_ASSERT_EQUAL_INT(NATS_OP_PING, NatsV.msg.op);
    off += NatsV.consumed;
    TEST_ASSERT_TRUE(parse(TWO + off, EMBED_SIZEOF(TWO) - 1 - off));
    TEST_ASSERT_EQUAL_INT(NATS_OP_MSG, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(2u, NatsV.msg.payload_len);
    TEST_ASSERT_EQUAL_MEMORY("hi", NatsV.msg.payload, 2);
    off += NatsV.consumed;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TWO) - 1, off);

    TEST_ASSERT_FALSE(parse(EMBED_NULL, 8));
}

// The parse refuses a control line whose fields do not fit the grammar, and it gives no part of it.
void test_malformed_control_lines_are_refused(void)
{
    static const char *const BAD[] = {
        "MSG FOO.BAR 9\r\n",                 // no #bytes field
        "MSG FOO.BAR\r\n",                   // no sid and no #bytes
        "MSG FOO.BAR 9 x\r\n",               // #bytes is not a decimal run
        "MSG FOO.BAR 9 a b 11\r\nHello\r\n", // one field too many
        "HMSG FOO.BAR 9 34\r\n",             // one length field short
        "HMSG FOO.BAR 9 45 34\r\nxx\r\n",    // #header bytes above #total bytes
        "MSG FOO.BAR 9 99\r\nshort\r\n",     // #bytes past what is buffered
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(
            parse(BAD[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX)), BAD[i]);
        TEST_ASSERT_EQUAL_UINT(0u, NatsV.consumed);
    }
}

// An operation that does not fit gives 0 octets. An operation with no value for a necessary argument gives 0 also.
void test_builders_fail_closed(void)
{
    char small[8];
    NatsV.out.buf = small;
    NatsV.out.cap = EMBED_SIZEOF(small);
    NatsV.publish.subject = "FOO";
    NatsV.publish.reply_to = EMBED_NULL;
    NatsV.publish.payload = (const embed_u8 *)"Hello NATS!";
    NatsV.publish.payload_len = 11;
    Nats.pub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, NatsV.n);

    bind_out();
    NatsV.publish.subject = EMBED_NULL;
    Nats.pub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);

    bind_out();
    NatsV.publish.subject = "FOO";
    NatsV.publish.payload = EMBED_NULL;
    NatsV.publish.payload_len = 4; // octets promised but not lent
    Nats.pub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);

    bind_out();
    NatsV.out.buf = EMBED_NULL;
    Nats.ping(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);

    bind_out();
    NatsV.client.options = EMBED_NULL;
    Nats.connect(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);

    bind_out();
    NatsV.subscription.subject = "FOO";
    NatsV.subscription.queue_group = EMBED_NULL;
    NatsV.subscription.sid = EMBED_NULL;
    Nats.sub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);

    // An HPUB with no header section is not an HPUB.
    bind_out();
    NatsV.publish.subject = "FOO";
    NatsV.publish.payload = EMBED_NULL;
    NatsV.publish.payload_len = 0;
    NatsV.headers.block = EMBED_NULL;
    NatsV.headers.bytes = 22;
    Nats.hpub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);
    NatsV.headers.block = "NATS/1.0\r\n\r\n";
    NatsV.headers.bytes = 0;
    Nats.hpub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);
}

// #bytes is written as decimal digits with no padding. Thus a payload past nine octets is a multi-digit
// field the parser reads back as the same count.
void test_byte_counts_render_and_read_as_decimal(void)
{
    static embed_u8 payload[1234];
    static char wire[2048];
    for (embed_word i = 0; i < EMBED_SIZEOF(payload); i++)
    {
        payload[i] = (embed_u8)('a' + (i % 26));
    }

    NatsV.out.buf = wire;
    NatsV.out.cap = EMBED_SIZEOF(wire);
    NatsV.publish.subject = "FOO";
    NatsV.publish.reply_to = EMBED_NULL;
    NatsV.publish.payload = payload;
    NatsV.publish.payload_len = EMBED_SIZEOF(payload);
    Nats.pub(nats_work);
    TEST_ASSERT_TRUE(NatsV.ok);
    // "PUB FOO 1234\r\n" has 14 octets in front of the payload, and the CR LF after it has 2.
    TEST_ASSERT_EQUAL_UINT(14u + 1234u + 2u, NatsV.n);
    TEST_ASSERT_EQUAL_MEMORY("PUB FOO 1234\r\n", wire, 14);
    TEST_ASSERT_EQUAL_MEMORY(payload, wire + 14, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_MEMORY("\r\n", wire + 14 + EMBED_SIZEOF(payload), 2);

    // The parse of a MSG gives the same count.
    static char msg[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msg), .src = ("MSG FOO 9 1234\r\n"), .bytes = (16));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msg + 16), .src = (payload), .bytes = (EMBED_SIZEOF(payload)));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msg + 16 + EMBED_SIZEOF(payload)), .src = ("\r\n"), .bytes = (2));
    TEST_ASSERT_TRUE(parse(msg, 16 + EMBED_SIZEOF(payload) + 2));
    TEST_ASSERT_EQUAL_UINT(1234u, NatsV.msg.payload_len);
    TEST_ASSERT_EQUAL_MEMORY(payload, NatsV.msg.payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_UINT(16u + 1234u + 2u, NatsV.consumed);
}

// Protocol conventions: the names of the operations have no case.
void test_an_operation_name_has_no_case(void)
{
    static const char MSG[] = "msg a 1 2\r\nhi\r\n";
    static const char PING[] = "Ping\r\n";
    TEST_ASSERT_TRUE(parse(MSG, EMBED_SIZEOF(MSG) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_MSG, NatsV.msg.op);
    TEST_ASSERT_TRUE(parse(PING, EMBED_SIZEOF(PING) - 1));
    TEST_ASSERT_EQUAL_INT(NATS_OP_PING, NatsV.msg.op);
    // A name that only starts as an operation is another name.
    TEST_ASSERT_TRUE(parse("PINGS\r\n", 7u));
    TEST_ASSERT_EQUAL_INT(NATS_OP_UNKNOWN, NatsV.msg.op);
    TEST_ASSERT_TRUE(parse("PING \r\n", 7u));
    TEST_ASSERT_EQUAL_INT(NATS_OP_PING, NatsV.msg.op);
    TEST_ASSERT_TRUE(parse("INFO\t{}\r\n", 9u));
    TEST_ASSERT_EQUAL_INT(NATS_OP_INFO, NatsV.msg.op);
    TEST_ASSERT_EQUAL_UINT(2u, NatsV.msg.arg_len);
}

// A count that wraps in 64 bits or in 32 bits gives a small number, and the reader must not take that number. A count
// that does not agree with the CR LF behind the octets is wrong too.
void test_a_count_that_does_not_agree_is_refused(void)
{
    static const char *const BAD[] = {
        "MSG a 1 18446744073709551618\r\nhi\r\n",
        "MSG a 1 99999999999999999999999\r\nhi\r\n",
        "MSG a 1 /\r\nhi\r\n",
        "MSG a 1 1\r\nhi\r\n",
        "MSG a 1 1\r\nh\rx\r\n",
        "HMSG a 1 x 2\r\nhi\r\n",
        "HMSG a 1 0 x\r\nhi\r\n",
        "HMSG a 1 0 1\r\nhi\r\n",
        "HMSG a 1 0 2\r\nhi",
        "HMSG a 1 0 2\r\n",
        "HMSG a 1 r 0 2 9\r\nhi\r\n",
        "MSG \r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(
            parse(BAD[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX)), BAD[i]);
        TEST_ASSERT_EQUAL_UINT(0u, NatsV.consumed);
    }
}

// Each builder, with the text of the caller in each field that takes one.
#define BUILDERS 7
static embed_bool build_one(embed_word which, const char *field, embed_word cap)
{
    bind_out();
    NatsV.out.cap = cap;
    NatsV.client.options = "{}";
    NatsV.publish =
        (NatsPublishArgs){.subject = "s", .reply_to = "r", .payload = (const embed_u8 *)"p", .payload_len = 1u};
    NatsV.headers = (NatsHeadersArgs){.block = "NATS/1.0\r\n\r\n", .bytes = 12u};
    NatsV.subscription =
        (NatsSubscriptionArgs){.subject = "s", .queue_group = "q", .sid = "1", .max_msgs = 5u, .with_max = EMBED_TRUE};
    switch (which)
    {
    case 0:
        NatsV.publish.subject = field;
        Nats.pub(nats_work);
        break;
    case 1:
        NatsV.publish.reply_to = field;
        Nats.pub(nats_work);
        break;
    case 2:
        NatsV.publish.subject = field;
        Nats.hpub(nats_work);
        break;
    case 3:
        NatsV.publish.reply_to = field;
        Nats.hpub(nats_work);
        break;
    case 4:
        NatsV.subscription.subject = field;
        Nats.sub(nats_work);
        break;
    case 5:
        NatsV.subscription.queue_group = field;
        Nats.sub(nats_work);
        break;
    default:
        NatsV.subscription.sid = field;
        Nats.unsub(nats_work);
        break;
    }
    return NatsV.ok;
}

// A field with a delimiter moves the fields behind it, and a field with CR LF puts a second operation on the wire. Each
// builder refuses such a field, an empty field, and each buffer that is too small.
void test_builders_refuse_a_field_that_breaks_the_line(void)
{
    static const char *const BAD[] = {"", "a b", "a\tb", "a\rb", "a\nb", "a 0\r\n\r\nPUB x"};
    for (embed_word which = 0u; which < BUILDERS; which++)
    {
        for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
        {
            TEST_ASSERT_FALSE_MESSAGE(build_one(which, BAD[i], EMBED_SIZEOF(g_out)), BAD[i]);
            TEST_ASSERT_EQUAL_UINT(0u, NatsV.n);
        }
        TEST_ASSERT_TRUE(build_one(which, "ok", EMBED_SIZEOF(g_out)));
        const embed_word need = NatsV.n;
        for (embed_word cap = 0u; cap <= need; cap++)
        {
            TEST_ASSERT_EQUAL(cap == need, build_one(which, "ok", cap));
        }
    }
    bind_out();
    NatsV.client.options = "{}\r\nPUB x 0";
    Nats.connect(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);
}

// Each builder refuses an absent operand that it needs.
void test_builders_refuse_each_absent_operand(void)
{
    for (embed_word which = 0u; which < BUILDERS; which++)
    {
        // The optional fields of a PUB, an HPUB and a SUB can be absent.
        const embed_bool optional = which == 1u || which == 3u || which == 5u;
        TEST_ASSERT_EQUAL(optional, build_one(which, EMBED_NULL, EMBED_SIZEOF(g_out)));
    }
    void (*const EACH[])(const embed_u8 *) = {Nats.connect, Nats.pub,  Nats.hpub, Nats.sub,
                                              Nats.unsub,   Nats.ping, Nats.pong};
    for (embed_word i = 0; i < EMBED_SIZEOF(EACH) / EMBED_SIZEOF(EACH[0]); i++)
    {
        TEST_ASSERT_TRUE(build_one(0u, "ok", EMBED_SIZEOF(g_out)));
        NatsV.out.buf = EMBED_NULL;
        EACH[i](nats_work);
        TEST_ASSERT_FALSE(NatsV.ok);
    }
    TEST_ASSERT_TRUE(build_one(2u, "ok", EMBED_SIZEOF(g_out)));
    NatsV.publish.payload = EMBED_NULL;
    Nats.hpub(nats_work);
    TEST_ASSERT_FALSE(NatsV.ok);
}
