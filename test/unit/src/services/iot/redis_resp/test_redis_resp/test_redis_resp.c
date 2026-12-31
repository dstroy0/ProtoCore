// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the RESP codec (services/iot/redis_resp/redis_resp.h).
//
// RESP carries no RFC. The standard is the Redis project's "Redis serialization protocol specification". Its per-type
// sections print the wire encoding of each example. Every expected string below is one of those printed examples.
//
// The main case is test_sending_commands_to_a_redis_server. The specification's own worked exchange says that the
// client sends `LLEN mylist` as `*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n` "as a whole". An encoder that gets a single
// length prefix wrong sends a command that the server cannot parse at all.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/iot/redis_resp/redis_resp.h"

#include <unity.h>

static embed_u8 redis_resp_work[16]; // the borrow an entry takes; Resp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// This build has no Unity double assertions. Thus the case compares a Number by hand.
static void assert_near(double want, double got, double eps, const char *what)
{
    const double d = (want > got) ? (want - got) : (got - want);
    TEST_ASSERT_TRUE_MESSAGE(d <= eps, what);
}

static char g_out[256];

static embed_word encode(const char *const *argv, embed_word argc, const embed_word *argv_len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_out)));
    RespV.command.argv = argv;
    RespV.command.argv_len = argv_len;
    RespV.command.argc = argc;
    RespV.out.buf = g_out;
    RespV.out.cap = EMBED_SIZEOF(g_out);
    Resp.encode_command(redis_resp_work);
    return RespV.n;
}

static embed_bool parse(const char *wire, embed_word len)
{
    RespV.wire.buf = (const embed_u8 *)wire;
    RespV.wire.len = len;
    Resp.parse_reply(redis_resp_work);
    return RespV.ok;
}

static embed_bool parse_z(const char *wire)
{
    return parse(wire, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (wire), .cap = MMGR_CARCER_MAX));
}

// The section on commands to a Redis server: the client sends only bulk strings in one array, the command's name first.
// The specification's own exchange for `LLEN mylist` is `*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n`.
void test_sending_commands_to_a_redis_server(void)
{
    static const char *const ARGV[2] = {"LLEN", "mylist"};
    static const char WANT[] = "*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n";
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT) - 1, encode(ARGV, 2, EMBED_NULL));
    TEST_ASSERT_TRUE(RespV.ok);
    TEST_ASSERT_EQUAL_STRING(WANT, g_out);

    // The server's reply to it, the Integers example `:48293\r\n`.
    TEST_ASSERT_TRUE(parse_z(":48293\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_INTEGER, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(48293, RespV.reply.ival);
    TEST_ASSERT_EQUAL_UINT(8u, RespV.n);
}

// An argument with a NUL or a CR is still one bulk string, because the length prefix delimits it. Thus the explicit
// per-argument lengths carry binary data that the NUL-terminated form cannot carry.
void test_binary_safe_arguments(void)
{
    static const char BINARY[] = {'a', '\0', '\r', '\n', 'b'};
    static const char *const ARGV[3] = {"SET", "k", BINARY};
    static const embed_word LENS[3] = {3, 1, EMBED_SIZEOF(BINARY)};
    static const char WANT[] = "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$5\r\na\0\r\nb\r\n";
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT) - 1, encode(ARGV, 3, LENS));
    TEST_ASSERT_TRUE(RespV.ok);
    TEST_ASSERT_EQUAL_MEMORY(WANT, g_out, EMBED_SIZEOF(WANT) - 1);

    // A zero-length argument is `$0\r\n\r\n`, the empty bulk string of the specification.
    static const char *const EMPTY[2] = {"ECHO", ""};
    TEST_ASSERT_EQUAL_UINT(20u, encode(EMPTY, 2, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("*2\r\n$4\r\nECHO\r\n$0\r\n\r\n", g_out);
}

// "Simple strings": `+OK\r\n`, five bytes. "Simple errors": `-Error message\r\n`, with the printed
// examples `-ERR unknown command 'asdf'` and `-WRONGTYPE Operation against a key holding the wrong
// kind of value`. Both carry the line itself, the CRLF excluded.
void test_simple_strings_and_errors(void)
{
    TEST_ASSERT_TRUE(parse_z("+OK\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_SIMPLE_STRING, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(2u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("OK", RespV.reply.str, 2);
    TEST_ASSERT_EQUAL_UINT(5u, RespV.n);

    TEST_ASSERT_TRUE(parse_z("-Error message\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_SIMPLE_ERROR, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(13u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("Error message", RespV.reply.str, 13);

    TEST_ASSERT_TRUE(parse_z("-ERR unknown command 'asdf'\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_SIMPLE_ERROR, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(26u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("ERR unknown command 'asdf'", RespV.reply.str, 26);

    static const char WRONGTYPE[] = "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";
    // The message is the line less the leading '-' and the CRLF at the end. Thus three of the octets that the literal
    // holds, plus the NUL that sizeof counts.
    TEST_ASSERT_TRUE(parse(WRONGTYPE, EMBED_SIZEOF(WRONGTYPE) - 1));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WRONGTYPE) - 4, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("WRONGTYPE Operation", RespV.reply.str, 19);
}

// "Integers": `:[<+|->]<value>\r\n`, a signed base-10 64-bit value. `:0\r\n` and `:1000\r\n` are the
// printed examples; the limits are the range the type guarantees.
void test_integers(void)
{
    struct
    {
        const char *wire;
        embed_i64 value;
    } static const CASES[] = {
        {":0\r\n", 0},
        {":1000\r\n", 1000},
        {":-1\r\n", -1},
        {":9223372036854775807\r\n", 9223372036854775807ll},
        {":-9223372036854775808\r\n", (-9223372036854775807ll - 1)},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(parse_z(CASES[i].wire), CASES[i].wire);
        TEST_ASSERT_EQUAL_INT(RESP_INTEGER, RespV.reply.type);
        TEST_ASSERT_EQUAL_INT64_MESSAGE(CASES[i].value, RespV.reply.ival, CASES[i].wire);
        TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (CASES[i].wire), .cap = MMGR_CARCER_MAX),
                               RespV.n);
    }
    // The parser refuses a value that is not a base-10 run, and does not read it as zero.
    TEST_ASSERT_FALSE(parse_z(":12x\r\n"));
    TEST_ASSERT_FALSE(parse_z(":\r\n"));
}

// "Bulk strings": `$<length>\r\n<data>\r\n`. Thus "hello" is `$5\r\nhello\r\n` and the empty string is
// `$0\r\n\r\n`. "Null bulk strings": `$-1\r\n`.
void test_bulk_strings(void)
{
    TEST_ASSERT_TRUE(parse_z("$5\r\nhello\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_BULK_STRING, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(5u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("hello", RespV.reply.str, 5);
    TEST_ASSERT_EQUAL_UINT(11u, RespV.n);

    TEST_ASSERT_TRUE(parse_z("$0\r\n\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_BULK_STRING, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(0u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_UINT(6u, RespV.n);

    TEST_ASSERT_TRUE(parse_z("$-1\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_NULL, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(5u, RespV.n);

    // Bulk strings are binary safe: a CRLF inside the body is data, and the length is what ends it.
    static const char EMBEDDED[] = "$4\r\na\r\nb\r\n";
    TEST_ASSERT_TRUE(parse(EMBEDDED, EMBED_SIZEOF(EMBEDDED) - 1));
    TEST_ASSERT_EQUAL_INT(RESP_BULK_STRING, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(4u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("a\r\nb", RespV.reply.str, 4);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(EMBEDDED) - 1, RespV.n);

    // The terminator has to sit where the length puts it, and the whole body has to be in the buffer.
    TEST_ASSERT_FALSE(parse_z("$5\r\nhelloXX"));
    TEST_ASSERT_FALSE(parse_z("$5\r\nhel\r\n"));
    TEST_ASSERT_FALSE(parse_z("$-2\r\n")); // only -1 is the Null bulk string
}

// "Arrays": `*<number-of-elements>\r\n<element-1>...<element-n>`. Thus `*0\r\n` is empty and
// `*2\r\n$5\r\nhello\r\n$5\r\nworld\r\n` is two bulk strings. The header alone is one parse, and the
// caller walks the elements from the octets behind it. "Null arrays": `*-1\r\n`.
void test_arrays_walk_element_by_element(void)
{
    TEST_ASSERT_TRUE(parse_z("*0\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_ARRAY, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(0, RespV.reply.count);
    TEST_ASSERT_EQUAL_UINT(4u, RespV.n);

    TEST_ASSERT_TRUE(parse_z("*-1\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_NULL, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(5u, RespV.n);
    // The Null array is the length -1 exactly; no other negative count has an encoding.
    TEST_ASSERT_FALSE(parse_z("*-2\r\n"));

    static const char TWO[] = "*2\r\n$5\r\nhello\r\n$5\r\nworld\r\n";
    embed_word off = 0;
    TEST_ASSERT_TRUE(parse(TWO + off, EMBED_SIZEOF(TWO) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_ARRAY, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(2, RespV.reply.count);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(TWO + off, EMBED_SIZEOF(TWO) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("hello", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(TWO + off, EMBED_SIZEOF(TWO) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("world", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TWO) - 1, off);

    // The specification's array of three integers, `*3\r\n:1\r\n:2\r\n:3\r\n`.
    static const char THREE[] = "*3\r\n:1\r\n:2\r\n:3\r\n";
    off = 0;
    TEST_ASSERT_TRUE(parse(THREE, EMBED_SIZEOF(THREE) - 1));
    TEST_ASSERT_EQUAL_INT64(3, RespV.reply.count);
    off += RespV.n;
    for (embed_i64 want = 1; want <= 3; want++)
    {
        TEST_ASSERT_TRUE(parse(THREE + off, EMBED_SIZEOF(THREE) - 1 - off));
        TEST_ASSERT_EQUAL_INT(RESP_INTEGER, RespV.reply.type);
        TEST_ASSERT_EQUAL_INT64(want, RespV.reply.ival);
        off += RespV.n;
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(THREE) - 1, off);

    // All of the aggregate RESP types support nested values. This is the specification's nested example. One array
    // holds two arrays: three integers, and a simple string with an error.
    static const char NESTED[] = "*2\r\n*3\r\n:1\r\n:2\r\n:3\r\n*2\r\n+Hello\r\n-World\r\n";
    off = 0;
    TEST_ASSERT_TRUE(parse(NESTED, EMBED_SIZEOF(NESTED) - 1));
    TEST_ASSERT_EQUAL_INT64(2, RespV.reply.count);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(NESTED + off, EMBED_SIZEOF(NESTED) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_ARRAY, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(3, RespV.reply.count);
    off += RespV.n;
    for (int i = 0; i < 3; i++)
    {
        TEST_ASSERT_TRUE(parse(NESTED + off, EMBED_SIZEOF(NESTED) - 1 - off));
        off += RespV.n;
    }
    TEST_ASSERT_TRUE(parse(NESTED + off, EMBED_SIZEOF(NESTED) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_ARRAY, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(2, RespV.reply.count);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(NESTED + off, EMBED_SIZEOF(NESTED) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_SIMPLE_STRING, RespV.reply.type);
    TEST_ASSERT_EQUAL_MEMORY("Hello", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(NESTED + off, EMBED_SIZEOF(NESTED) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_SIMPLE_ERROR, RespV.reply.type);
    TEST_ASSERT_EQUAL_MEMORY("World", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(NESTED) - 1, off);

    // "Null elements in arrays": the specification's `*3\r\n$5\r\nhello\r\n$-1\r\n$5\r\nworld\r\n`.
    static const char WITH_NULL[] = "*3\r\n$5\r\nhello\r\n$-1\r\n$5\r\nworld\r\n";
    off = 0;
    TEST_ASSERT_TRUE(parse(WITH_NULL, EMBED_SIZEOF(WITH_NULL) - 1));
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(WITH_NULL + off, EMBED_SIZEOF(WITH_NULL) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_BULK_STRING, RespV.reply.type);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(WITH_NULL + off, EMBED_SIZEOF(WITH_NULL) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_NULL, RespV.reply.type);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(WITH_NULL + off, EMBED_SIZEOF(WITH_NULL) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("world", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WITH_NULL) - 1, off);
}

// The RESP3 simple types: "Nulls" `_\r\n`, "Booleans" `#<t|f>\r\n`, "Big numbers"
// `([+|-]<number>\r\n` with the printed example, and "Doubles" `,1.23\r\n`, `,10\r\n`, `,inf\r\n`,
// `,-inf\r\n`, `,nan\r\n`.
void test_resp3_simple_types(void)
{
    TEST_ASSERT_TRUE(parse_z("_\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_NULL, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(3u, RespV.n);

    TEST_ASSERT_TRUE(parse_z("#t\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_BOOLEAN, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(1, RespV.reply.ival);
    TEST_ASSERT_TRUE(parse_z("#f\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_BOOLEAN, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(0, RespV.reply.ival);
    // Only 't' and 'f' are Booleans.
    TEST_ASSERT_FALSE(parse_z("#x\r\n"));
    TEST_ASSERT_FALSE(parse_z("#true\r\n"));

    static const char BIG[] = "(3492890328409238509324850943850943825024385\r\n";
    TEST_ASSERT_TRUE(parse(BIG, EMBED_SIZEOF(BIG) - 1));
    TEST_ASSERT_EQUAL_INT(RESP_BIG_NUMBER, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(43u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("3492890328409238509324850943850943825024385", RespV.reply.str, 43);

    TEST_ASSERT_TRUE(parse_z(",1.23\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_DOUBLE, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(4u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("1.23", RespV.reply.str, 4);
    assert_near(1.23, RespV.reply.dval, 1e-12, "Resp.reply.dval");

    TEST_ASSERT_TRUE(parse_z(",10\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_DOUBLE, RespV.reply.type);
    assert_near(10.0, RespV.reply.dval, 1e-12, "Resp.reply.dval");

    // 1.5e3 is 1500 by the definition of the exponent part.
    TEST_ASSERT_TRUE(parse_z(",1.5e3\r\n"));
    assert_near(1500.0, RespV.reply.dval, 1e-9, "Resp.reply.dval");
    TEST_ASSERT_TRUE(parse_z(",-2.5E-2\r\n"));
    assert_near(-0.025, RespV.reply.dval, 1e-12, "Resp.reply.dval");

    TEST_ASSERT_TRUE(parse_z(",inf\r\n"));
    TEST_ASSERT_TRUE(RespV.reply.dval > 1e308);
    TEST_ASSERT_TRUE(parse_z(",-inf\r\n"));
    TEST_ASSERT_TRUE(RespV.reply.dval < -1e308);
    TEST_ASSERT_TRUE(parse_z(",nan\r\n"));
    TEST_ASSERT_TRUE(RespV.reply.dval != RespV.reply.dval); // NaN is the only value unequal to itself
}

// "Bulk errors": `!<length>\r\n<error>\r\n`, with the printed example `!21\r\nSYNTAX invalid syntax \r\n`. "Verbatim
// strings": `=<length>\r\n<encoding>:<data>\r\n`, with `=15\r\ntxt:Some string\r\n`. The three-byte encoding and its
// colon are part of the counted length.
void test_bulk_errors_and_verbatim_strings(void)
{
    TEST_ASSERT_TRUE(parse_z("!21\r\nSYNTAX invalid syntax\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_BULK_ERROR, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(21u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("SYNTAX invalid syntax", RespV.reply.str, 21);
    TEST_ASSERT_EQUAL_UINT(28u, RespV.n);

    TEST_ASSERT_TRUE(parse_z("=15\r\ntxt:Some string\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_VERBATIM_STRING, RespV.reply.type);
    TEST_ASSERT_EQUAL_UINT(15u, RespV.reply.str_len);
    TEST_ASSERT_EQUAL_MEMORY("txt:Some string", RespV.reply.str, 15);
    // "Exactly three (3) bytes represent the data's encoding", then the colon separator.
    TEST_ASSERT_EQUAL_MEMORY("txt", RespV.reply.str, 3);
    TEST_ASSERT_EQUAL_CHAR(':', RespV.reply.str[3]);
    TEST_ASSERT_EQUAL_UINT(22u, RespV.n);

    // Neither type has a negative-length form: only `$-1` is a Null.
    TEST_ASSERT_FALSE(parse_z("!-1\r\n"));
    TEST_ASSERT_FALSE(parse_z("=-1\r\n"));
}

// "Maps": `%<number-of-entries>\r\n<key-1><value-1>...`. Thus the specification's
// `%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n` is two entries and therefore four children.
void test_maps_report_two_children_per_entry(void)
{
    static const char MAP[] = "%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n";
    embed_word off = 0;
    TEST_ASSERT_TRUE(parse(MAP, EMBED_SIZEOF(MAP) - 1));
    TEST_ASSERT_EQUAL_INT(RESP_MAP, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(4, RespV.reply.count);
    off += RespV.n;

    TEST_ASSERT_TRUE(parse(MAP + off, EMBED_SIZEOF(MAP) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("first", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(MAP + off, EMBED_SIZEOF(MAP) - 1 - off));
    TEST_ASSERT_EQUAL_INT64(1, RespV.reply.ival);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(MAP + off, EMBED_SIZEOF(MAP) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("second", RespV.reply.str, 6);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(MAP + off, EMBED_SIZEOF(MAP) - 1 - off));
    TEST_ASSERT_EQUAL_INT64(2, RespV.reply.ival);
    off += RespV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(MAP) - 1, off);

    TEST_ASSERT_TRUE(parse_z("%0\r\n"));
    TEST_ASSERT_EQUAL_INT(RESP_MAP, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(0, RespV.reply.count);
    TEST_ASSERT_FALSE(parse_z("%-1\r\n")); // a Map has no null form
}

// The encoding of "Sets" (~) and "Pushes" (>) is the encoding of Arrays, with a different first byte only. Thus the
// header reports the element count, and the children follow.
void test_sets_and_pushes(void)
{
    static const char SET[] = "~3\r\n+orange\r\n+apple\r\n#t\r\n";
    embed_word off = 0;
    TEST_ASSERT_TRUE(parse(SET, EMBED_SIZEOF(SET) - 1));
    TEST_ASSERT_EQUAL_INT(RESP_SET, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(3, RespV.reply.count);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(SET + off, EMBED_SIZEOF(SET) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("orange", RespV.reply.str, 6);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(SET + off, EMBED_SIZEOF(SET) - 1 - off));
    TEST_ASSERT_EQUAL_MEMORY("apple", RespV.reply.str, 5);
    off += RespV.n;
    TEST_ASSERT_TRUE(parse(SET + off, EMBED_SIZEOF(SET) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_BOOLEAN, RespV.reply.type);
    off += RespV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SET) - 1, off);

    static const char PUSH[] = ">4\r\n+pubsub\r\n+message\r\n+somechannel\r\n+this is the message\r\n";
    off = 0;
    TEST_ASSERT_TRUE(parse(PUSH, EMBED_SIZEOF(PUSH) - 1));
    TEST_ASSERT_EQUAL_INT(RESP_PUSH, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(4, RespV.reply.count);
    off += RespV.n;
    for (int i = 0; i < 4; i++)
    {
        TEST_ASSERT_TRUE(parse(PUSH + off, EMBED_SIZEOF(PUSH) - 1 - off));
        TEST_ASSERT_EQUAL_INT(RESP_SIMPLE_STRING, RespV.reply.type);
        off += RespV.n;
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PUSH) - 1, off);
}

// The Attributes type (|) is the only first byte in the table that this parser does not carry. The parser refuses any
// first byte outside the table, and does not guess at it.
void test_unknown_first_bytes_are_refused(void)
{
    TEST_ASSERT_FALSE(parse_z("|1\r\n+key-popularity\r\n"));
    static const char *const BAD[] = {"?1\r\n", "@x\r\n", "1\r\n", " \r\n", "\r\n\r\n"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse_z(BAD[i]), BAD[i]);
        TEST_ASSERT_EQUAL_UINT(0u, RespV.n);
    }
}

// A parse reports true only when the whole value is in the buffer. Thus the parser waits for a value split across two
// reads, and does not decode half of it.
void test_parse_waits_for_the_whole_value(void)
{
    static const char WIRE[] = "$5\r\nhello\r\n";
    const embed_word total = EMBED_SIZEOF(WIRE) - 1;
    for (embed_word have = 0; have < total; have++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse(WIRE, have), WIRE);
        TEST_ASSERT_EQUAL_UINT(0u, RespV.n);
    }
    TEST_ASSERT_TRUE(parse(WIRE, total));
    TEST_ASSERT_EQUAL_UINT(total, RespV.n);

    // A header line with no CRLF yet is not a value either.
    TEST_ASSERT_FALSE(parse_z("+PARTIAL"));
    TEST_ASSERT_FALSE(parse(EMBED_NULL, 8));
}

// An encode that cannot fit the whole command reports 0 octets and not a truncated array, which
// a server would read as a different command.
void test_encode_fails_closed(void)
{
    static const char *const ARGV[2] = {"LLEN", "mylist"};
    char small[16];
    RespV.command.argv = ARGV;
    RespV.command.argv_len = EMBED_NULL;
    RespV.command.argc = 2;
    RespV.out.buf = small;
    RespV.out.cap = EMBED_SIZEOF(small); // the command needs 26 plus a NUL
    Resp.encode_command(redis_resp_work);
    TEST_ASSERT_FALSE(RespV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, RespV.n);

    // The encoder refuses an argument array with a hole in it.
    static const char *const HOLE[2] = {"LLEN", EMBED_NULL};
    TEST_ASSERT_EQUAL_UINT(0u, encode(HOLE, 2, EMBED_NULL));
    TEST_ASSERT_FALSE(RespV.ok);

    // No arguments at all is not a command.
    TEST_ASSERT_EQUAL_UINT(0u, encode(ARGV, 0, EMBED_NULL));
    TEST_ASSERT_FALSE(RespV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, encode(EMBED_NULL, 2, EMBED_NULL));
    TEST_ASSERT_FALSE(RespV.ok);

    RespV.command.argv = ARGV;
    RespV.command.argc = 2;
    RespV.out.buf = EMBED_NULL;
    RespV.out.cap = EMBED_SIZEOF(g_out);
    Resp.encode_command(redis_resp_work);
    TEST_ASSERT_FALSE(RespV.ok);
    RespV.out.buf = g_out;
    RespV.out.cap = 0;
    Resp.encode_command(redis_resp_work);
    TEST_ASSERT_FALSE(RespV.ok);
}

// A command of many arguments keeps the array count and every length prefix in step. A pipeline of several commands in
// one write depends on that.
void test_multi_argument_command(void)
{
    static const char *const ARGV[5] = {"HSET", "myhash", "field1", "value1", "x"};
    static const char WANT[] = "*5\r\n$4\r\nHSET\r\n$6\r\nmyhash\r\n$6\r\nfield1\r\n$6\r\nvalue1\r\n$1\r\nx\r\n";
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT) - 1, encode(ARGV, 5, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING(WANT, g_out);

    // The encoded command reads back as an Array header of five bulk strings.
    embed_word off = 0;
    TEST_ASSERT_TRUE(parse(g_out + off, EMBED_SIZEOF(WANT) - 1 - off));
    TEST_ASSERT_EQUAL_INT(RESP_ARRAY, RespV.reply.type);
    TEST_ASSERT_EQUAL_INT64(5, RespV.reply.count);
    off += RespV.n;
    for (embed_word i = 0; i < 5; i++)
    {
        TEST_ASSERT_TRUE(parse(g_out + off, EMBED_SIZEOF(WANT) - 1 - off));
        TEST_ASSERT_EQUAL_INT(RESP_BULK_STRING, RespV.reply.type);
        TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ARGV[i]), .cap = MMGR_CARCER_MAX),
                               RespV.reply.str_len);
        TEST_ASSERT_EQUAL_MEMORY(ARGV[i], RespV.reply.str,
                                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ARGV[i]), .cap = MMGR_CARCER_MAX));
        off += RespV.n;
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT) - 1, off);
}

// "Integers": the sign is optional, and both signs are legal. A value past 64 bits has no Integers form.
void test_an_integer_has_a_sign_and_a_bound(void)
{
    TEST_ASSERT_TRUE(parse_z(":+5\r\n"));
    TEST_ASSERT_EQUAL_INT64(5, RespV.reply.ival);
    static const char *const BAD[] = {":-\r\n",
                                      ":+\r\n",
                                      ":+-5\r\n",
                                      ":/\r\n",
                                      ":9223372036854775808\r\n",
                                      ":-9223372036854775809\r\n",
                                      ":18446744073709551617\r\n",
                                      ":99999999999999999999999\r\n"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse_z(BAD[i]), BAD[i]);
        TEST_ASSERT_EQUAL_UINT(0u, RespV.n);
    }
}

// A length past 64 bits wraps to 1 in the first of these, and the reader must not take the octet that follows. The
// others have no number, or a count that no reply can have.
void test_a_length_that_is_no_length_is_refused(void)
{
    static const char *const BAD[] = {"$18446744073709551617\r\nx\r\n",
                                      "$x\r\n\r\n",
                                      "$-2\r\n\r\n",
                                      "$1\r\nxyz\r\n",
                                      "$1\r\nx\ry\r\n",
                                      "*x\r\n",
                                      "*-2\r\n",
                                      "~-1\r\n",
                                      "%x\r\n",
                                      "%4611686018427387904\r\n"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse_z(BAD[i]), BAD[i]);
        TEST_ASSERT_EQUAL_UINT(0u, RespV.n);
    }
    TEST_ASSERT_TRUE(parse_z("%4611686018427387903\r\n"));
    TEST_ASSERT_EQUAL_INT64(9223372036854775807ll - 1, RespV.reply.count);
}

// "Verbatim strings": exactly three octets of encoding and a colon come first.
void test_a_verbatim_string_needs_its_encoding(void)
{
    TEST_ASSERT_TRUE(parse_z("=4\r\nmkd:\r\n"));
    TEST_ASSERT_FALSE(parse_z("=3\r\ntxt\r\n"));
    TEST_ASSERT_FALSE(parse_z("=5\r\ntext:\r\n"));
}

// "Doubles": the signs, the fraction, the exponent and the three special forms, in each letter case.
void test_doubles_in_each_form(void)
{
    struct
    {
        const char *wire;
        double value;
    } static const CASES[] = {
        {",+1.5\r\n", 1.5},    {",-1.5\r\n", -1.5},     {",25e-1\r\n", 2.5},
        {",25E+1\r\n", 250.0}, {",0e9999999\r\n", 0.0}, {",1e-9999999\r\n", 0.0},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(parse_z(CASES[i].wire), CASES[i].wire);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(&CASES[i].value, &RespV.reply.dval, EMBED_SIZEOF(RespV.reply.dval),
                                         CASES[i].wire);
    }
    TEST_ASSERT_TRUE(parse_z(",+INF\r\n"));
    TEST_ASSERT_TRUE(RespV.reply.dval > 1e308);
    TEST_ASSERT_TRUE(parse_z(",9e9999999\r\n"));
    TEST_ASSERT_TRUE(RespV.reply.dval > 1e308);
    static const char *const BAD[] = {",\r\n",     ", 1\r\n",   ",+\r\n",    ",.\r\n",  ",abc\r\n",
                                      ",1.5x\r\n", ",1e\r\n",   ",1e+\r\n",  ",in\r\n", ",infx\r\n",
                                      ",1 2\r\n",  ",0x10\r\n", ",-nan\r\n", ",xyz\r\n"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse_z(BAD[i]), BAD[i]);
        TEST_ASSERT_EQUAL_UINT(0u, RespV.n);
    }
}

// Each capacity below the size of the command and its NUL gives no command. An argument length near the end of
// embed_word must not wrap the bound.
void test_encode_refuses_each_short_buffer(void)
{
    static const char *const ARGV[2] = {"LLEN", "mylist"};
    static const char WANT[] = "*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n";
    char out[EMBED_SIZEOF(WANT)];
    RespV.command.argv = ARGV;
    RespV.command.argv_len = EMBED_NULL;
    RespV.command.argc = 2;
    RespV.out.buf = out;
    for (embed_word cap = 1u; cap <= EMBED_SIZEOF(out); cap++)
    {
        RespV.out.cap = cap;
        Resp.encode_command(redis_resp_work);
        TEST_ASSERT_EQUAL(cap == EMBED_SIZEOF(out), RespV.ok);
    }
    TEST_ASSERT_EQUAL_STRING(WANT, out);

    static const embed_word HUGE_LEN[2] = {4u, PROTOCORE_WORD_MAX - 1u};
    char wide[64];
    RespV.command.argv_len = HUGE_LEN;
    RespV.out.buf = wide;
    RespV.out.cap = EMBED_SIZEOF(wide);
    Resp.encode_command(redis_resp_work);
    TEST_ASSERT_FALSE(RespV.ok);
}
