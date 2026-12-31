// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the zero-heap JSON writer and top-level reader
// (network_drivers/presentation/codec/json/json.h).
//
// RFC 8259 sec 7 gives the G clef U+1D11E as the surrogate pair "\uD834\uDD1E". The case test_rfc8259_g_clef_surrogate
// reads it: a correct reader gives the four octets of RFC 3629 for that code point. The writer builds the object that
// RFC 8259 sec 13 prints.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/presentation/codec/json/json.h"

#include <unity.h>

static embed_u8 json_work[16]; // the borrow an entry takes; Json never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_buf[512];
static protocore_json_writer g_w;

// Bind the writer to the shared buffer and return it. Thus each case reads as one build.
static protocore_json_writer *wr(void)
{
    JsonV.init_args.w = &g_w;
    JsonV.init_args.buf = g_buf;
    JsonV.init_args.cap = EMBED_SIZEOF(g_buf);
    Json.init(json_work);
    return &g_w;
}

// RFC 8259 sec 13 prints this object verbatim. The whitespace between tokens is insignificant
// (sec 2). Thus the writer's output is the same member order and the same values with none of it.
static const char *const RFC8259_DOC = "{\n"
                                       "  \"Image\": {\n"
                                       "      \"Width\":  800,\n"
                                       "      \"Height\": 600,\n"
                                       "      \"Title\":  \"View from 15th Floor\",\n"
                                       "      \"Thumbnail\": {\n"
                                       "          \"Url\":    \"http://www.example.com/image/481989943\",\n"
                                       "          \"Height\": 125,\n"
                                       "          \"Width\":  100\n"
                                       "      },\n"
                                       "      \"Animated\" : false,\n"
                                       "      \"IDs\": [116, 943, 234, 38793]\n"
                                       "    }\n"
                                       "}";

// The same document, built through the writer.
void test_rfc8259_section_13_example_document(void)
{
    protocore_json_writer *w = wr();
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.key_args.w = w;
    JsonV.key_args.k = "Image";
    Json.key(json_work);
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.kv_int_args.w = w;
    JsonV.kv_int_args.k = "Width";
    JsonV.kv_int_args.v = 800;
    Json.kv_int(json_work);
    JsonV.kv_int_args.w = w;
    JsonV.kv_int_args.k = "Height";
    JsonV.kv_int_args.v = 600;
    Json.kv_int(json_work);
    JsonV.kv_str_args.w = w;
    JsonV.kv_str_args.k = "Title";
    JsonV.kv_str_args.v = "View from 15th Floor";
    Json.kv_str(json_work);
    JsonV.key_args.w = w;
    JsonV.key_args.k = "Thumbnail";
    Json.key(json_work);
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.kv_str_args.w = w;
    JsonV.kv_str_args.k = "Url";
    JsonV.kv_str_args.v = "http://www.example.com/image/481989943";
    Json.kv_str(json_work);
    JsonV.kv_int_args.w = w;
    JsonV.kv_int_args.k = "Height";
    JsonV.kv_int_args.v = 125;
    Json.kv_int(json_work);
    JsonV.kv_int_args.w = w;
    JsonV.kv_int_args.k = "Width";
    JsonV.kv_int_args.v = 100;
    Json.kv_int(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    JsonV.kv_bool_args.w = w;
    JsonV.kv_bool_args.k = "Animated";
    JsonV.kv_bool_args.v = EMBED_FALSE;
    Json.kv_bool(json_work);
    JsonV.key_args.w = w;
    JsonV.key_args.k = "IDs";
    Json.key(json_work);
    JsonV.begin_array_args.w = w;
    Json.begin_array(json_work);
    JsonV.put_int_args.w = w;
    JsonV.put_int_args.v = 116;
    Json.put_int(json_work);
    JsonV.put_int_args.w = w;
    JsonV.put_int_args.v = 943;
    Json.put_int(json_work);
    JsonV.put_int_args.w = w;
    JsonV.put_int_args.v = 234;
    Json.put_int(json_work);
    JsonV.put_int_args.w = w;
    JsonV.put_int_args.v = 38793;
    Json.put_int(json_work);
    JsonV.end_array_args.w = w;
    Json.end_array(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);

    TEST_ASSERT_TRUE(protocore_json_ok(w));
    TEST_ASSERT_EQUAL_STRING("{\"Image\":{\"Width\":800,\"Height\":600,\"Title\":\"View from 15th Floor\","
                             "\"Thumbnail\":{\"Url\":\"http://www.example.com/image/481989943\","
                             "\"Height\":125,\"Width\":100},\"Animated\":false,"
                             "\"IDs\":[116,943,234,38793]}}",
                             protocore_json_c_str(w));
    TEST_ASSERT_EQUAL_UINT(
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (protocore_json_c_str(w)), .cap = MMGR_CARCER_MAX),
        protocore_json_length(w));
}

// RFC 8259 sec 7: a string escapes the quotation mark, the reverse solidus and U+0000 to U+001F. The grammar has
// escapes of two characters for %x22 %x5C %x62 %x66 %x6E %x72 %x74, and \uXXXX for the rest. A solidus needs no escape.
void test_rfc8259_mandatory_escapes(void)
{
    static const char V[] = {'q', '"', '\\', 0x01, 0x1f, '\b', '\f', '\n', '\r', '\t', '/', '\0'};
    protocore_json_writer *w = wr();
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.kv_str_args.w = w;
    JsonV.kv_str_args.k = "k";
    JsonV.kv_str_args.v = V;
    Json.kv_str(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    TEST_ASSERT_TRUE(protocore_json_ok(w));
    TEST_ASSERT_EQUAL_STRING("{\"k\":\"q\\\"\\\\\\u0001\\u001f\\b\\f\\n\\r\\t/\"}", protocore_json_c_str(w));
}

// A member name is a string too. Thus it has the same escapes.
void test_member_name_is_escaped(void)
{
    protocore_json_writer *w = wr();
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.kv_int_args.w = w;
    JsonV.kv_int_args.k = "a\"b";
    JsonV.kv_int_args.v = 1;
    Json.kv_int(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    TEST_ASSERT_EQUAL_STRING("{\"a\\\"b\":1}", protocore_json_c_str(w));
}

// RFC 8259 sec 3: the three literal names are false / null / true, in lower case.
void test_rfc8259_literal_names(void)
{
    protocore_json_writer *w = wr();
    JsonV.begin_array_args.w = w;
    Json.begin_array(json_work);
    JsonV.put_bool_args.w = w;
    JsonV.put_bool_args.v = EMBED_FALSE;
    Json.put_bool(json_work);
    JsonV.put_null_args.w = w;
    Json.put_null(json_work);
    JsonV.put_bool_args.w = w;
    JsonV.put_bool_args.v = EMBED_TRUE;
    Json.put_bool(json_work);
    JsonV.end_array_args.w = w;
    Json.end_array(json_work);
    TEST_ASSERT_EQUAL_STRING("[false,null,true]", protocore_json_c_str(w));
}

// Read one string member into @p out; returns what the reader reported.
static embed_bool get_str(const char *doc, const char *key, char *out, embed_word cap)
{
    JsonV.get_str_args.json = doc;
    JsonV.get_str_args.key = key;
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = cap;
    Json.get_str(json_work);
    return JsonV.ok;
}

// RFC 8259 sec 7: "a string containing only the G clef character (U+1D11E) may be represented as
// "\uD834\uDD1E"".
//
// Its UTF-8 form, from RFC 3629's four-byte pattern 11110uuu 10uuzzzz 10yyyyyy 10xxxxxx applied to
// U+1D11E = 0b1_1101_0001_0001_1110:
//
// ```
//   cp >> 18        = 0x00 -> 0xF0 | 0x00 = 0xF0
//   (cp >> 12) & 3F = 0x1D -> 0x80 | 0x1D = 0x9D
//   (cp >>  6) & 3F = 0x04 -> 0x80 | 0x04 = 0x84
//    cp        & 3F = 0x1E -> 0x80 | 0x1E = 0x9E
// ```
void test_rfc8259_g_clef_surrogate(void)
{
    static const unsigned char WANT[4] = {0xF0, 0x9D, 0x84, 0x9E};
    char out[16];
    TEST_ASSERT_TRUE(get_str("{\"clef\":\"\\uD834\\uDD1E\"}", "clef", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(4u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_MEMORY(WANT, out, 4);
}

// The three shorter UTF-8 widths, each derived from RFC 3629's pattern the same way.
// RFC 8259 sec 7 has the first one as an example.
//   U+005C  -> 0x5C
//   U+00E9  -> C0|(E9>>6)=C3, 80|(E9&3F)=A9
//   U+20AC  -> E0|(20AC>>12)=E2, 80|((20AC>>6)&3F)=82, 80|(20AC&3F)=AC
void test_rfc3629_escape_widths(void)
{
    char out[16];
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\u005C\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("\\", out);

    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\u00e9\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(2u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_MEMORY("\xC3\xA9", out, 2);

    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\u20AC\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(3u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_MEMORY("\xE2\x82\xAC", out, 3);
}

// RFC 8259 sec 8.2 names "\uDEAD" as one UTF-16 surrogate with no partner. The grammar admits it, and it encodes no
// character. The reader gives U+FFFD for it. Its UTF-8 form is
//   E0|(FFFD>>12)=EF, 80|((FFFD>>6)&3F)=BF, 80|(FFFD&3F)=BD.
void test_rfc8259_unpaired_surrogate(void)
{
    char out[16];
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\uDEAD\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(3u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_MEMORY("\xEF\xBF\xBD", out, 3);

    // A high surrogate in front of another character has no partner too
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\uD834\\u0041\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(4u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_MEMORY("\xEF\xBF\xBD"
                             "A",
                             out, 4);
}

// The two-character escapes of RFC 8259 sec 7's grammar, each decoding to the code point the
// grammar's own comment names.
void test_rfc8259_two_character_escapes(void)
{
    static const char WANT[] = {'"', '\\', '/', '\b', '\f', '\n', '\r', '\t', '\0'};
    char out[16];
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING(WANT, out);
}

// The reader walks the members of the outer object only. The document of sec 13 has one: Image. Thus the reader does
// not find Width, which is inside it two times. Image is an object, and get_str does not give an object.
void test_reader_matches_only_top_level_members(void)
{
    char out[64];
    long n = 12345;
    embed_bool b = EMBED_TRUE;

    JsonV.get_int_args.json = RFC8259_DOC;
    JsonV.get_int_args.key = "Width";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    TEST_ASSERT_EQUAL_INT(12345, n); // untouched
    JsonV.get_str_args.json = RFC8259_DOC;
    JsonV.get_str_args.key = "Url";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_bool_args.json = RFC8259_DOC;
    JsonV.get_bool_args.key = "Animated";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    TEST_ASSERT_TRUE(b);
    JsonV.get_str_args.json = RFC8259_DOC;
    JsonV.get_str_args.key = "Image";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
}

// RFC 8259 sec 2: the whitespace between tokens is insignificant. Thus the reader finds a member with it and without
// it.
void test_reader_skips_insignificant_whitespace(void)
{
    char out[32];
    long n = 0;
    embed_bool b = EMBED_FALSE;
    static const char *const SPACED = "  {  \"s\" :  \"v\" ,  \"n\" : -7 ,  \"b\" : true  }  ";
    JsonV.get_str_args.json = SPACED;
    JsonV.get_str_args.key = "s";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_EQUAL_STRING("v", out);
    JsonV.get_int_args.json = SPACED;
    JsonV.get_int_args.key = "n";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_EQUAL_INT(-7, n);
    JsonV.get_bool_args.json = SPACED;
    JsonV.get_bool_args.key = "b";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_TRUE(b);
}

// What the writer emits, the reader reads back unchanged: the identity that makes the pair usable.
void test_write_read_round_trip(void)
{
    protocore_json_writer *w = wr();
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.kv_str_args.w = w;
    JsonV.kv_str_args.k = "s";
    JsonV.kv_str_args.v = "a\"b\\c\nd";
    Json.kv_str(json_work);
    JsonV.kv_int_args.w = w;
    JsonV.kv_int_args.k = "n";
    JsonV.kv_int_args.v = -2147483647L;
    Json.kv_int(json_work);
    JsonV.kv_uint_args.w = w;
    JsonV.kv_uint_args.k = "u";
    JsonV.kv_uint_args.v = 65535UL;
    Json.kv_uint(json_work);
    JsonV.kv_bool_args.w = w;
    JsonV.kv_bool_args.k = "b";
    JsonV.kv_bool_args.v = EMBED_FALSE;
    Json.kv_bool(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    TEST_ASSERT_TRUE(protocore_json_ok(w));

    char out[32];
    long n = 0;
    embed_bool b = EMBED_TRUE;
    const char *doc = protocore_json_c_str(w);
    JsonV.get_str_args.json = doc;
    JsonV.get_str_args.key = "s";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_EQUAL_STRING("a\"b\\c\nd", out);
    JsonV.get_int_args.json = doc;
    JsonV.get_int_args.key = "n";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_EQUAL_INT(-2147483647L, n);
    JsonV.get_int_args.json = doc;
    JsonV.get_int_args.key = "u";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_EQUAL_INT(65535L, n);
    JsonV.get_bool_args.json = doc;
    JsonV.get_bool_args.key = "b";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_TRUE(JsonV.ok);
    TEST_ASSERT_FALSE(b);
}

// The reader converts no type. A number in quotes is a string, and "true" in quotes is a string.
void test_reader_refuses_a_mismatched_type(void)
{
    long n = 0;
    embed_bool b = EMBED_FALSE;
    JsonV.get_int_args.json = "{\"n\":\"42\"}";
    JsonV.get_int_args.key = "n";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_int_args.json = "{\"n\":abc}";
    JsonV.get_int_args.key = "n";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_bool_args.json = "{\"b\":\"true\"}";
    JsonV.get_bool_args.key = "b";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_bool_args.json = "{\"b\":1}";
    JsonV.get_bool_args.key = "b";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_bool_args.json = "{\"b\":truthy}";
    JsonV.get_bool_args.key = "b";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
}

// An absent member, a document that is no object, and a EMBED_NULL argument each give ok false.
void test_reader_guards(void)
{
    char out[8];
    long n = 0;
    embed_bool b = EMBED_FALSE;
    JsonV.get_str_args.json = "{\"a\":\"x\"}";
    JsonV.get_str_args.key = "b";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_str_args.json = "[1,2]";
    JsonV.get_str_args.key = "a";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_str_args.json = EMBED_NULL;
    JsonV.get_str_args.key = "a";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_str_args.json = "{\"a\":\"x\"}";
    JsonV.get_str_args.key = EMBED_NULL;
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_str_args.json = "{\"a\":\"x\"}";
    JsonV.get_str_args.key = "a";
    JsonV.get_str_args.out = EMBED_NULL;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_str_args.json = "{\"a\":\"x\"}";
    JsonV.get_str_args.key = "a";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = 0;
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_int_args.json = "{\"a\":1}";
    JsonV.get_int_args.key = "a";
    JsonV.get_int_args.out = EMBED_NULL;
    Json.get_int(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_bool_args.json = "{\"a\":true}";
    JsonV.get_bool_args.key = "a";
    JsonV.get_bool_args.out = EMBED_NULL;
    Json.get_bool(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_str_args.json = "{\"a\" \"x\"}";
    JsonV.get_str_args.key = "a";
    JsonV.get_str_args.out = out;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(out);
    Json.get_str(json_work);
    TEST_ASSERT_FALSE(JsonV.ok); // no ':'
    JsonV.get_int_args.json = "{}";
    JsonV.get_int_args.key = "a";
    JsonV.get_int_args.out = &n;
    Json.get_int(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
    JsonV.get_bool_args.json = "";
    JsonV.get_bool_args.key = "a";
    JsonV.get_bool_args.out = &b;
    Json.get_bool(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
}

// A part of a string is another string. A value that does not fit gives no text and no success.
void test_a_string_that_does_not_fit_is_refused(void)
{
    char out[4];
    TEST_ASSERT_TRUE(get_str("{\"k\":\"abc\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("abc", out);
    TEST_ASSERT_FALSE(get_str("{\"k\":\"abcd\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("", out);
    TEST_ASSERT_TRUE(get_str("{\"k\":\"a\\u00e9\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("a\xC3\xA9", out);
    TEST_ASSERT_FALSE(get_str("{\"k\":\"ab\\u00e9\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("", out);
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\"}", "k", out, 1u));
}

// RFC 8259 sec 7 has eight escapes of one character and the \u form with four digits. U+0000 ends a C text, thus
// the reader refuses it. A string has a closing quote.
void test_rfc8259_s7_a_malformed_string_is_refused(void)
{
    static const char *const ROWS[] = {
        "{\"k\":\"a\\x\"}",        "{\"k\":\"a\\u12\"}", "{\"k\":\"a\\uzzzz\"}", "{\"k\":\"a\\u0000b\"}",
        "{\"k\":\"a\\u12",         "{\"k\":\"a\\u",      "{\"k\":\"a\\",         "{\"k\":\"a",
        "{\"j\\x\":1,\"k\":\"\"}", "{\"j\":\"a\\",       "{\"j\":\"a",           "{\"j",
    };
    char out[16];
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        TEST_ASSERT_FALSE_MESSAGE(get_str(ROWS[row], "k", out, EMBED_SIZEOF(out)), ROWS[row]);
    }
    // Each surrogate with no partner gives U+FFFD, and the text behind it stays
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\uD834x\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("\xEF\xBF\xBDx", out);
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\uD834\\n\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("\xEF\xBF\xBD\n", out);
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\uD834\\uE000\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("\xEF\xBF\xBD\xEE\x80\x80", out);
    TEST_ASSERT_FALSE(get_str("{\"k\":\"\\uD834\\uXX\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_TRUE(get_str("{\"k\":\"\\uFFFF\"}", "k", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("\xEF\xBF\xBF", out);
}

// RFC 8259 sec 8.3: a name with an escape is equal to the name that it decodes to. A name that only starts as the key
// is another name.
void test_rfc8259_s8_3_a_name_compares_with_its_escapes_decoded(void)
{
    char out[8];
    TEST_ASSERT_TRUE(get_str("{\"\\u006bey\":\"v\"}", "key", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_TRUE(get_str("{\"k\\\"y\":\"v\"}", "k\"y", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(get_str("{\"keys\":\"v\"}", "key", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(get_str("{\"ke\":\"v\"}", "key", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(get_str("{\"kay\":\"v\"}", "key", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_TRUE(get_str("{\"\":\"v\"}", "", out, EMBED_SIZEOF(out)));
}

// The reader steps past each value in front of the member. A value with no end, and a text that is no JSON, end the
// walk.
void test_the_reader_steps_past_each_value(void)
{
    static const char *const FOUND[] = {
        "{\"a\":1,\"k\":\"v\"}",
        "{\"a\":\"\\\"k\\\":\\\\\",\"k\":\"v\"}",
        "{\"a\":[1,{\"k\":\"}]\"},[]],\"k\":\"v\"}",
        "{\"a\":{\"k\":\"w\"} ,\"k\":\"v\"}",
        "\t{\r\n\"a\":null\t,\n\"k\"\r:\t\"v\"",
    };
    static const char *const LOST[] = {
        "{\"a\":[1,\"k\":\"v\"}",
        "{\"a\":[\"x,\"k\":\"v\"}",
        "{\"a\":},\"k\":\"v\"}",
        "{\"a\":],\"k\":\"v\"}",
        "{\"a\":",
        "{\"a\":1 \"k\":\"v\"}",
        "{\"a\":1,k:\"v\"}",
        "{\"a\":1,",
        "{",
        "\"k\":\"v\"",
    };
    char out[8];
    for (embed_word row = 0u; row < EMBED_SIZEOF(FOUND) / EMBED_SIZEOF(FOUND[0]); row++)
    {
        TEST_ASSERT_TRUE_MESSAGE(get_str(FOUND[row], "k", out, EMBED_SIZEOF(out)), FOUND[row]);
        TEST_ASSERT_EQUAL_STRING("v", out);
    }
    for (embed_word row = 0u; row < EMBED_SIZEOF(LOST) / EMBED_SIZEOF(LOST[0]); row++)
    {
        TEST_ASSERT_FALSE_MESSAGE(get_str(LOST[row], "k", out, EMBED_SIZEOF(out)), LOST[row]);
    }
}

static embed_bool get_int(const char *doc, long *out)
{
    JsonV.get_int_args.json = doc;
    JsonV.get_int_args.key = "n";
    JsonV.get_int_args.out = out;
    Json.get_int(json_work);
    return JsonV.ok;
}

static embed_bool get_bool(const char *doc, embed_bool *out)
{
    JsonV.get_bool_args.json = doc;
    JsonV.get_bool_args.key = "b";
    JsonV.get_bool_args.out = out;
    Json.get_bool(json_work);
    return JsonV.ok;
}

// RFC 8259 sec 6: a number has no plus, and no zero in front of its digits. A number with a fraction, with an exponent,
// or past a long is not an integer of the caller. A document that ends behind the digits can have more digits.
void test_rfc8259_s6_get_int_takes_a_whole_integer_only(void)
{
    static const char *const REFUSED[] = {
        "{\"n\":1.5}",   "{\"n\":1e3}",
        "{\"n\":12abc}", "{\"n\":+1}",
        "{\"n\":-}",     "{\"n\":01}",
        "{\"n\":}",      "{\"n\":12",
        "{\"n\":-12",    "{\"n\":99999999999999999999}",
        "{\"n\":0x10}",  "{\"n\":-99999999999999999999}",
    };
    long n = 7;
    for (embed_word row = 0u; row < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); row++)
    {
        TEST_ASSERT_FALSE_MESSAGE(get_int(REFUSED[row], &n), REFUSED[row]);
        TEST_ASSERT_EQUAL_INT64(7, n);
    }
    TEST_ASSERT_TRUE(get_int("{\"n\":0}", &n));
    TEST_ASSERT_EQUAL_INT64(0, n);
    TEST_ASSERT_TRUE(get_int("{\"n\":-0,\"m\":1}", &n));
    TEST_ASSERT_EQUAL_INT64(0, n);
    TEST_ASSERT_TRUE(get_int("{\"n\":2147483647\n}", &n));
    TEST_ASSERT_EQUAL_INT64(2147483647, n);
}

void test_get_bool_takes_a_whole_name_only(void)
{
    embed_bool b = EMBED_TRUE;
    TEST_ASSERT_TRUE(get_bool("{\"b\":false,\"c\":1}", &b));
    TEST_ASSERT_FALSE(b);
    TEST_ASSERT_TRUE(get_bool("{\"b\":true}", &b));
    TEST_ASSERT_TRUE(b);
    TEST_ASSERT_FALSE(get_bool("{\"b\":trues}", &b));
    TEST_ASSERT_FALSE(get_bool("{\"b\":fals}", &b));
    TEST_ASSERT_FALSE(get_bool("{\"b\":fail5}", &b));
    TEST_ASSERT_FALSE(get_bool("{\"b\":true", &b));
}

// A value takes its whole width. After a piece that does not fit, the document ends at the piece before it. A raw value
// of no text is a structural error.
void test_a_writer_keeps_whole_pieces(void)
{
    char buffer[32];
    protocore_json_writer w;
    static const unsigned long LARGEST = ~0ul;
    for (embed_word cap = 2u; cap < EMBED_SIZEOF(buffer); cap++)
    {
        JsonV.init_args.w = &w;
        JsonV.init_args.buf = buffer;
        JsonV.init_args.cap = cap;
        Json.init(json_work);
        JsonV.begin_array_args.w = &w;
        Json.begin_array(json_work);
        JsonV.put_uint_args.w = &w;
        JsonV.put_uint_args.v = LARGEST;
        Json.put_uint(json_work);
        const embed_bool fits = protocore_json_ok(&w);
        TEST_ASSERT_EQUAL_UINT(
            protocore_json_length(&w),
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = protocore_json_c_str(&w), .cap = EMBED_SIZEOF(buffer)));
        TEST_ASSERT_EQUAL(cap > 1u + (EMBED_SIZEOF(long) == 8u ? 20u : 10u), fits);
        if (!fits)
        {
            // Nothing goes out after the first piece that did not fit
            JsonV.put_int_args.w = &w;
            JsonV.put_int_args.v = 1;
            Json.put_int(json_work);
            JsonV.put_uint_args.w = &w;
            Json.put_uint(json_work);
            TEST_ASSERT_EQUAL_STRING("[", protocore_json_c_str(&w));
        }
    }
    TEST_ASSERT_EQUAL_STRING(EMBED_SIZEOF(long) == 8u ? "[18446744073709551615" : "[4294967295", buffer);
    static const char *const NONE[2] = {EMBED_NULL, ""};
    for (embed_word row = 0u; row < 2u; row++)
    {
        protocore_json_writer *raw = wr();
        JsonV.put_raw_args.w = raw;
        JsonV.put_raw_args.literal = NONE[row];
        Json.put_raw(json_work);
        TEST_ASSERT_FALSE(protocore_json_ok(raw));
    }
    // A EMBED_NULL text is an empty string
    protocore_json_writer *empty = wr();
    JsonV.put_str_args.w = empty;
    JsonV.put_str_args.v = EMBED_NULL;
    Json.put_str(json_work);
    TEST_ASSERT_EQUAL_STRING("\"\"", protocore_json_c_str(empty));
}

// An output buffer that runs out latches ok false and leaves a terminated prefix behind. Thus a
// partial document is never mistaken for a whole one.
void test_writer_overflow_latches_and_terminates(void)
{
    char small[8];
    protocore_json_writer w;
    JsonV.init_args.w = &w;
    JsonV.init_args.buf = small;
    JsonV.init_args.cap = EMBED_SIZEOF(small);
    Json.init(json_work);
    JsonV.begin_object_args.w = &w;
    Json.begin_object(json_work);
    JsonV.kv_str_args.w = &w;
    JsonV.kv_str_args.k = "key";
    JsonV.kv_str_args.v = "a long value that does not fit";
    Json.kv_str(json_work);
    JsonV.end_object_args.w = &w;
    Json.end_object(json_work);
    TEST_ASSERT_FALSE(protocore_json_ok(&w));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(small) - 1,
                           EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (small), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(protocore_json_length(&w) < EMBED_SIZEOF(small));
}

// More open containers than JSON_MAX_DEPTH are a structural error.
void test_writer_depth_limit(void)
{
    protocore_json_writer *w = wr();
    for (int i = 0; i < JSON_MAX_DEPTH; i++)
    {
        JsonV.begin_array_args.w = w;
        Json.begin_array(json_work);
    }
    TEST_ASSERT_TRUE(protocore_json_ok(w));
    JsonV.begin_array_args.w = w;
    Json.begin_array(json_work);
    TEST_ASSERT_FALSE(protocore_json_ok(w));
}

// Closing a container that was never opened is the same structural error.
void test_writer_unbalanced_close(void)
{
    protocore_json_writer *w = wr();
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    TEST_ASSERT_TRUE(protocore_json_ok(w));
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    TEST_ASSERT_FALSE(protocore_json_ok(w));
}

// No storage means the writer never claims to be ok. Thus a caller that checks the flag writes nothing.
void test_writer_without_storage(void)
{
    protocore_json_writer w;
    JsonV.init_args.w = &w;
    JsonV.init_args.buf = EMBED_NULL;
    JsonV.init_args.cap = 64;
    Json.init(json_work);
    TEST_ASSERT_FALSE(protocore_json_ok(&w));
    JsonV.begin_object_args.w = &w;
    Json.begin_object(json_work);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_json_length(&w));

    char one[1];
    JsonV.init_args.w = &w;
    JsonV.init_args.buf = one;
    JsonV.init_args.cap = 0;
    Json.init(json_work);
    TEST_ASSERT_FALSE(protocore_json_ok(&w));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_json_length(&w));
}

// put_raw copies a literal as it is. Thus a caller can write a number that the writer has no form for.
void test_writer_raw_literal(void)
{
    protocore_json_writer *w = wr();
    JsonV.begin_object_args.w = w;
    Json.begin_object(json_work);
    JsonV.kv_raw_args.w = w;
    JsonV.kv_raw_args.k = "f";
    JsonV.kv_raw_args.literal = "1.25e-3";
    Json.kv_raw(json_work);
    JsonV.key_args.w = w;
    JsonV.key_args.k = "arr";
    Json.key(json_work);
    JsonV.put_raw_args.w = w;
    JsonV.put_raw_args.literal = "[1,2]";
    Json.put_raw(json_work);
    JsonV.kv_null_args.w = w;
    JsonV.kv_null_args.k = "z";
    Json.kv_null(json_work);
    JsonV.end_object_args.w = w;
    Json.end_object(json_work);
    TEST_ASSERT_TRUE(protocore_json_ok(w));
    TEST_ASSERT_EQUAL_STRING("{\"f\":1.25e-3,\"arr\":[1,2],\"z\":null}", protocore_json_c_str(w));
}

static embed_bool get_ceiling(const char *doc, embed_i64 *out)
{
    JsonV.get_ceiling_args = (JsonGetCeilingArgs){.json = doc, .key = "n", .out = out};
    Json.get_ceiling(json_work);
    return JsonV.ok;
}

// RFC 8259 sec 6: a number has a fraction and an exponent, and "1E400" is a number of the grammar. The answer is the
// smallest integer that is not below it.
void test_rfc8259_s6_get_ceiling_reads_the_digits(void)
{
    static const struct
    {
        const char *doc;
        embed_i64 ceiling;
    } ROW[] = {
        {"{\"n\":0}", 0},
        {"{\"n\":-0.0}", 0},
        {"{\"n\":1300819380}", 1300819380},
        {"{\"n\":1000.5}", 1001},
        {"{\"n\":1000.000}", 1000},
        {"{\"n\":-1000.5}", -1000},
        {"{\"n\":0.0001}", 1},
        {"{\"n\":-0.9}", 0},
        {"{\"n\":1e3}", 1000},
        {"{\"n\":1.2345E+3}", 1235},
        {"{\"n\":1.234E3}", 1234},
        {"{\"n\":12345e-3}", 13},
        {"{\"n\":12000e-3}", 12},
        {"{\"n\":5e-40}", 1},
        {"{\"n\":0e99999999999999999999}", 0},
        {"{\"n\":7e-99999999999999999999}", 1},
        {"{\"n\":9007199254740993}", 9007199254740993},
        {"{\"n\":9000000000000000000}", 9000000000000000000},
        {"{\"n\":0.00000000000000000000000000012e29}", 12},
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROW) / EMBED_SIZEOF(ROW[0]); row++)
    {
        embed_i64 got = -7;
        TEST_ASSERT_TRUE_MESSAGE(get_ceiling(ROW[row].doc, &got), ROW[row].doc);
        TEST_ASSERT_TRUE_MESSAGE(got == ROW[row].ceiling, ROW[row].doc);
    }
    static const char *const REFUSED[] = {
        "{\"n\":\"1\"}", "{\"n\":01}",    "{\"n\":1.}",    "{\"n\":.5}",
        "{\"n\":1e}",    "{\"n\":+1}",    "{\"n\":-}",     "{\"n\":1x}",
        "{\"m\":1}",     "{\"n\":null}",  "{\"n\":1e19}",  "{\"n\":99999999999999999999}",
        "{\"n\":1E400}", "{\"n\":10e18}", "{\"n\":95e17}",
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); row++)
    {
        embed_i64 got = -7;
        TEST_ASSERT_FALSE_MESSAGE(get_ceiling(REFUSED[row], &got), REFUSED[row]);
        TEST_ASSERT_TRUE(got == -7);
    }
    TEST_ASSERT_FALSE(get_ceiling("{\"n\":1}", EMBED_NULL));
}

// The same number in thousandths. A digit behind them rounds up, and the range is that of the result.
void test_get_ceiling_counts_in_thousandths(void)
{
    static const struct
    {
        const char *doc;
        embed_i64 milli;
    } ROW[] = {
        {"{\"n\":23.5}", 23500}, {"{\"n\":-3.25}", -3250},    {"{\"n\":0.0001}", 1},
        {"{\"n\":1e2}", 100000}, {"{\"n\":12345e-3}", 12345}, {"{\"n\":9000000000000000}", 9000000000000000000},
    };
    embed_i64 got = 0;
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROW) / EMBED_SIZEOF(ROW[0]); row++)
    {
        JsonV.get_ceiling_args = (JsonGetCeilingArgs){.json = ROW[row].doc, .key = "n", .out = &got, .decimals = 3u};
        Json.get_ceiling(json_work);
        TEST_ASSERT_TRUE_MESSAGE(JsonV.ok, ROW[row].doc);
        TEST_ASSERT_EQUAL_INT64(ROW[row].milli, got);
    }
    JsonV.get_ceiling_args = (JsonGetCeilingArgs){.json = "{\"n\":1e16}", .key = "n", .out = &got, .decimals = 3u};
    Json.get_ceiling(json_work);
    TEST_ASSERT_FALSE(JsonV.ok);
}

static embed_bool get_double(const char *doc, double *out)
{
    JsonV.get_double_args = (JsonGetDoubleArgs){.json = doc, .key = "n", .out = out};
    Json.get_double(json_work);
    return JsonV.ok;
}

// RFC 8259 sec 6: number = [ minus ] int [ frac ] [ exp ]. The value is whole or not there at all.
// A zero with a minus keeps its sign.
void test_rfc8259_s6_get_double_takes_each_form_of_a_number(void)
{
    static const char *const DOC[] = {"{\"n\":0}",   "{\"n\":-1.5}",  "{\"n\":1300819380.25,\"m\":1}",
                                      "{\"n\":2e3}", "{\"n\":25E-1}", "{\"n\":1.5e+2 }",
                                      "{\"n\":-0}"};
    static const double WANT[] = {0.0, -1.5, 1300819380.25, 2000.0, 2.5, 150.0, -0.0};
    for (embed_word row = 0u; row < EMBED_SIZEOF(DOC) / EMBED_SIZEOF(DOC[0]); row++)
    {
        double got = 7.0;
        TEST_ASSERT_TRUE_MESSAGE(get_double(DOC[row], &got), DOC[row]);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(&WANT[row], &got, EMBED_SIZEOF(got), DOC[row]);
    }
    static const char *const REFUSED[] = {
        "{\"n\":}",   "{\"n\":-}",  "{\"n\":01}", "{\"n\":.5}",    "{\"n\":1.}",   "{\"n\":1e}", "{\"n\":1e+}",
        "{\"n\":1x}", "{\"n\":+1}", "{\"n\":1.5", "{\"n\":\"1\"}", "{\"n\":true}", "{\"m\":1}",  "{\"n\":1.2.3}",
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); row++)
    {
        double got = 7.0;
        TEST_ASSERT_FALSE_MESSAGE(get_double(REFUSED[row], &got), REFUSED[row]);
        TEST_ASSERT_TRUE_MESSAGE(got == 7.0, REFUSED[row]);
    }
    TEST_ASSERT_FALSE(get_double("{\"n\":1}", EMBED_NULL));
}

static embed_bool lacks(const char *doc, const char *key)
{
    JsonV.lacks_args = (JsonLacksArgs){.json = doc, .key = key};
    Json.lacks(json_work);
    return JsonV.ok;
}

// Only a whole object can say that it does not have a member. A nested member and a string value with the text of the
// name are not the member.
void test_lacks_needs_a_whole_object(void)
{
    static const char *const WITHOUT[] = {"{}", " { } ", "{\"a\":1}", "{\"a\":\"n\",\"b\":{\"n\":1}}"};
    static const char *const OTHER[] = {
        "",        "[]",       "{",        "{\"n\":1}",  "{\"a\":1,\"n\":null}", "{\"n\"}",
        "{\"a\"}", "{\"a\":}", "{\"a\":1", "{\"a\":1,}", "{\"a\":1 \"b\":2}",
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(WITHOUT) / EMBED_SIZEOF(WITHOUT[0]); row++)
    {
        TEST_ASSERT_TRUE_MESSAGE(lacks(WITHOUT[row], "n"), WITHOUT[row]);
    }
    for (embed_word row = 0u; row < EMBED_SIZEOF(OTHER) / EMBED_SIZEOF(OTHER[0]); row++)
    {
        TEST_ASSERT_FALSE_MESSAGE(lacks(OTHER[row], "n"), OTHER[row]);
    }
    TEST_ASSERT_FALSE(lacks(EMBED_NULL, "n"));
    TEST_ASSERT_FALSE(lacks("{}", EMBED_NULL));
}
