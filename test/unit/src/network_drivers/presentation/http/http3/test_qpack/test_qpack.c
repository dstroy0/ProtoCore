// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the QPACK field-section codec
// (network_drivers/presentation/http/http3/qpack.h).
//
// RFC 9204 Appendix B.1 prints a complete field section, "0000 510b 2f69 6e64 6578 2e68 746d 6c", with the field
// :path=/index.html. The case test_rfc9204_b1_worked_example decodes these octets. It covers the prefix of sec 4.5.1,
// the literal with a static name reference of sec 4.5.4, and the static table of sec 3.1.
//
// An encoder can select Huffman or plain text (sec 5). Thus the suite decodes the output of the encoder, and it tests
// the first octet of each representation.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"

#include <unity.h>

static embed_u8 qpack_work[16]; // the borrow an entry takes; Qpack never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

#define SINK_MAX 8
#define FIELD_MAX 96

typedef struct
{
    char name[FIELD_MAX];
    char value[FIELD_MAX];
} Field;

typedef struct
{
    Field f[SINK_MAX];
    embed_word n;
} Sink;

static embed_u8 g_out[256];
static char g_scratch[256];
static Sink g_sink;

// Copy each field into its own row with a NUL behind it. Thus a case can compare it as a string.
static embed_bool collect(void *ctx, const char *name, embed_word name_len, const char *value, embed_word value_len)
{
    Sink *s = (Sink *)ctx;
    if (s->n >= SINK_MAX || name_len >= FIELD_MAX || value_len >= FIELD_MAX)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s->f[s->n].name), .src = (name), .bytes = (name_len));
    s->f[s->n].name[name_len] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s->f[s->n].value), .src = (value), .bytes = (value_len));
    s->f[s->n].value[value_len] = '\0';
    s->n++;
    return EMBED_TRUE;
}

static embed_bool refuse(void *ctx, const char *name, embed_word name_len, const char *value, embed_word value_len)
{
    (void)ctx;
    (void)name;
    (void)name_len;
    (void)value;
    (void)value_len;
    return EMBED_FALSE;
}

static embed_bool decode(const embed_u8 *block, embed_word len)
{
    g_sink.n = 0;
    embed_bool qpack_ok = Qpack.decode(qpack_work, block, len, g_scratch, EMBED_SIZEOF(g_scratch), collect, &g_sink);
    return qpack_ok;
}

// Encode a prefix plus one field into g_out and return the total length.
static embed_word encode_one(const char *name, const char *value)
{
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, g_out, EMBED_SIZEOF(g_out));
    embed_word p = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, g_out + p, EMBED_SIZEOF(g_out) - p, name,
                                  EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX), value,
                                  EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (value), .cap = MMGR_CARCER_MAX));
    embed_word h = qpack_n;
    return (p && h) ? p + h : 0;
}

// RFC 9204 Appendix B.1:
//
// ```
//   0000                | Required Insert Count = 0, Base = 0
//   510b 2f69 6e64 6578 | Literal Field Line with Name Reference
//   2e68 746d 6c        |  Static Table, Index=1
//                       |  (:path=/index.html)
// ```
void test_rfc9204_b1_worked_example(void)
{
    static const embed_u8 B1[15] = {0x00, 0x00, 0x51, 0x0b, '/', 'i', 'n', 'd', 'e', 'x', '.', 'h', 't', 'm', 'l'};
    TEST_ASSERT_TRUE(decode(B1, EMBED_SIZEOF(B1)));
    TEST_ASSERT_EQUAL_UINT(1u, g_sink.n);
    TEST_ASSERT_EQUAL_STRING(":path", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("/index.html", g_sink.f[0].value);
}

// RFC 9204 sec 4.5.1: with Required Insert Count 0 and Base 0 the whole prefix is two zero octets.
// A non-zero Required Insert Count names an entry of a dynamic table this codec never populates.
void test_rfc9204_field_section_prefix(void)
{
    static const embed_u8 EMPTY_SECTION[2] = {0x00, 0x00};
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(2u, qpack_n);
    TEST_ASSERT_EQUAL_MEMORY(EMPTY_SECTION, g_out, 2);
    qpack_n = Qpack.encode_prefix(qpack_work, g_out, 1);
    TEST_ASSERT_EQUAL_UINT(0u, qpack_n);

    TEST_ASSERT_TRUE(decode(EMPTY_SECTION, EMBED_SIZEOF(EMPTY_SECTION)));
    TEST_ASSERT_EQUAL_UINT(0u, g_sink.n);

    static const embed_u8 NONZERO_RIC[3] = {0x01, 0x00, 0xD1};
    TEST_ASSERT_FALSE(decode(NONZERO_RIC, EMBED_SIZEOF(NONZERO_RIC)));
}

// RFC 9204 sec 4.5.2: an Indexed Field Line is "1" then T then a 6-bit index, T = 1 selecting the
// static table. The indices come from the Appendix A table. Thus 0xC0 | index is the whole line.
void test_rfc9204_indexed_field_line(void)
{
    struct
    {
        const char *name;
        const char *value;
        embed_u8 first;
    } static const CASES[] = {
        {":authority", "", 0xC0},   // index 0
        {":path", "/", 0xC1},       // index 1
        {":method", "GET", 0xD1},   // index 17
        {":scheme", "https", 0xD7}, // index 23
        {":status", "200", 0xD9},   // index 25
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_word n = encode_one(CASES[i].name, CASES[i].value);
        TEST_ASSERT_EQUAL_UINT(3u, n); // 2 prefix octets + one indexed line
        TEST_ASSERT_EQUAL_HEX8(CASES[i].first, g_out[2]);
        TEST_ASSERT_TRUE(decode(g_out, n));
        TEST_ASSERT_EQUAL_UINT(1u, g_sink.n);
        TEST_ASSERT_EQUAL_STRING(CASES[i].name, g_sink.f[0].name);
        TEST_ASSERT_EQUAL_STRING(CASES[i].value, g_sink.f[0].value);
    }

    // Appendix A index 63 is :status 100, and 63 is the largest value a 6-bit prefix can hold. Thus
    // RFC 7541 sec 5.1 puts 0b111111 in the prefix and the remainder 0 in one continuation octet
    TEST_ASSERT_EQUAL_UINT(4u, encode_one(":status", "100"));
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[3]);
    TEST_ASSERT_TRUE(decode(g_out, 4));
    TEST_ASSERT_EQUAL_STRING(":status", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("100", g_sink.f[0].value);
}

// The Appendix A entries an Indexed Field Line names, read back through the decoder. Index 98 needs
// a continuation octet: 98 - 63 = 35.
void test_rfc9204_appendix_a_static_table(void)
{
    static const embed_u8 BLOCK[9] = {0x00, 0x00, 0xC0, 0xC1, 0xD1, 0xD7, 0xD9, 0xFF, 0x23};
    TEST_ASSERT_TRUE(decode(BLOCK, EMBED_SIZEOF(BLOCK)));
    TEST_ASSERT_EQUAL_UINT(6u, g_sink.n);
    TEST_ASSERT_EQUAL_STRING(":authority", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("", g_sink.f[0].value);
    TEST_ASSERT_EQUAL_STRING(":path", g_sink.f[1].name);
    TEST_ASSERT_EQUAL_STRING("/", g_sink.f[1].value);
    TEST_ASSERT_EQUAL_STRING(":method", g_sink.f[2].name);
    TEST_ASSERT_EQUAL_STRING("GET", g_sink.f[2].value);
    TEST_ASSERT_EQUAL_STRING(":scheme", g_sink.f[3].name);
    TEST_ASSERT_EQUAL_STRING("https", g_sink.f[3].value);
    TEST_ASSERT_EQUAL_STRING(":status", g_sink.f[4].name);
    TEST_ASSERT_EQUAL_STRING("200", g_sink.f[4].value);
    TEST_ASSERT_EQUAL_STRING("x-frame-options", g_sink.f[5].name);
    TEST_ASSERT_EQUAL_STRING("sameorigin", g_sink.f[5].value);
}

// RFC 9204 sec 4.5.4: a Literal Field Line with Name Reference is "01" then N then T then a 4-bit
// index. Appendix A index 1 is :path. Thus the representation byte for a new :path value is
// 0b0101 0001 = 0x51 - the same octet B.1 prints.
void test_rfc9204_literal_with_name_reference(void)
{
    embed_word n = encode_one(":path", "/index.html");
    TEST_ASSERT_TRUE(n > 4u);
    TEST_ASSERT_EQUAL_HEX8(0x51, g_out[2]);
    TEST_ASSERT_TRUE(decode(g_out, n));
    TEST_ASSERT_EQUAL_UINT(1u, g_sink.n);
    TEST_ASSERT_EQUAL_STRING(":path", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("/index.html", g_sink.f[0].value);

    // Appendix A index 12 is location. Thus 0x50 | 12 = 0x5C
    n = encode_one("location", "https://example.com/x");
    TEST_ASSERT_EQUAL_HEX8(0x5C, g_out[2]);
    TEST_ASSERT_TRUE(decode(g_out, n));
    TEST_ASSERT_EQUAL_STRING("location", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("https://example.com/x", g_sink.f[0].value);

    // an index past the 4-bit prefix takes a continuation octet: server is index 92, 92 - 15 = 77
    n = encode_one("server", "ProtoCore");
    TEST_ASSERT_EQUAL_HEX8(0x5F, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x4D, g_out[3]);
    TEST_ASSERT_TRUE(decode(g_out, n));
    TEST_ASSERT_EQUAL_STRING("server", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("ProtoCore", g_sink.f[0].value);
}

// RFC 9204 sec 4.5.6: a Literal Field Line with Literal Name is "001" then N then H then a 3-bit
// name length. A field name the static table does not hold takes this form.
void test_rfc9204_literal_with_literal_name(void)
{
    embed_word n = encode_one("x-protocore-trace", "abc123");
    TEST_ASSERT_EQUAL_HEX8(0x20, (embed_u8)(g_out[2] & 0xE0));
    TEST_ASSERT_TRUE(decode(g_out, n));
    TEST_ASSERT_EQUAL_UINT(1u, g_sink.n);
    TEST_ASSERT_EQUAL_STRING("x-protocore-trace", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("abc123", g_sink.f[0].value);

    // an empty value is a zero-length string literal, not an absent field
    n = encode_one("x-empty", "");
    TEST_ASSERT_TRUE(decode(g_out, n));
    TEST_ASSERT_EQUAL_STRING("x-empty", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("", g_sink.f[0].value);
}

// A whole field section: the prefix once, then one representation per field, decoded back in the
// order it was written. The three representations of sec 4.5.2 / 4.5.4 / 4.5.6 appear together.
void test_field_section_round_trip(void)
{
    struct
    {
        const char *name;
        const char *value;
    } static const FIELDS[4] = {
        {":status", "200"},
        {"content-type", "text/html;charset=utf-8"},
        {"server", "ProtoCore"},
        {"x-protocore-trace", "7f3a"},
    };
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, g_out, EMBED_SIZEOF(g_out));
    embed_word o = qpack_n;
    TEST_ASSERT_EQUAL_UINT(2u, o);
    for (embed_word i = 0; i < 4; i++)
    {
        embed_word qpack_n = Qpack.encode_header(
            qpack_work, g_out + o, EMBED_SIZEOF(g_out) - o, FIELDS[i].name,
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (FIELDS[i].name), .cap = MMGR_CARCER_MAX), FIELDS[i].value,
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (FIELDS[i].value), .cap = MMGR_CARCER_MAX));
        embed_word h = qpack_n;
        TEST_ASSERT_TRUE(h > 0);
        o += h;
    }
    TEST_ASSERT_TRUE(decode(g_out, o));
    TEST_ASSERT_EQUAL_UINT(4u, g_sink.n);
    for (embed_word i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL_STRING(FIELDS[i].name, g_sink.f[i].name);
        TEST_ASSERT_EQUAL_STRING(FIELDS[i].value, g_sink.f[i].value);
    }
}

// This codec advertises SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0 (RFC 9204 sec 5). Thus no
// representation may reference the dynamic table. Each form that does is refused: T = 0 on an
// Indexed Field Line (sec 4.5.2) or on a Literal with Name Reference (sec 4.5.4), and the two
// post-base forms of sec 4.5.3 and sec 4.5.5, whose leading bits are 0001 and 0000.
void test_dynamic_table_references_are_refused(void)
{
    static const embed_u8 INDEXED_DYNAMIC[3] = {0x00, 0x00, 0x81};
    static const embed_u8 NAMEREF_DYNAMIC[5] = {0x00, 0x00, 0x41, 0x01, 'v'};
    static const embed_u8 INDEXED_POST_BASE[3] = {0x00, 0x00, 0x11};
    static const embed_u8 NAMEREF_POST_BASE[3] = {0x00, 0x00, 0x01};
    TEST_ASSERT_FALSE(decode(INDEXED_DYNAMIC, EMBED_SIZEOF(INDEXED_DYNAMIC)));
    TEST_ASSERT_FALSE(decode(NAMEREF_DYNAMIC, EMBED_SIZEOF(NAMEREF_DYNAMIC)));
    TEST_ASSERT_FALSE(decode(INDEXED_POST_BASE, EMBED_SIZEOF(INDEXED_POST_BASE)));
    TEST_ASSERT_FALSE(decode(NAMEREF_POST_BASE, EMBED_SIZEOF(NAMEREF_POST_BASE)));
}

// The static table has 99 entries (Appendix A, indices 0..98). Thus index 99 names nothing.
void test_static_index_out_of_range_is_refused(void)
{
    // 6-bit prefix: 63 in the prefix plus 36 in the continuation octet
    static const embed_u8 INDEXED_99[4] = {0x00, 0x00, 0xFF, 0x24};
    // 4-bit prefix: 15 in the prefix plus 84 in the continuation octet
    static const embed_u8 NAMEREF_99[6] = {0x00, 0x00, 0x5F, 0x54, 0x01, 'v'};
    TEST_ASSERT_FALSE(decode(INDEXED_99, EMBED_SIZEOF(INDEXED_99)));
    TEST_ASSERT_FALSE(decode(NAMEREF_99, EMBED_SIZEOF(NAMEREF_99)));
}

// A block that ends inside a representation is refused and not emitting a half-read field.
void test_truncated_block_is_refused(void)
{
    static const embed_u8 B1[15] = {0x00, 0x00, 0x51, 0x0b, '/', 'i', 'n', 'd', 'e', 'x', '.', 'h', 't', 'm', 'l'};
    TEST_ASSERT_FALSE(decode(B1, 0));  // no prefix at all
    TEST_ASSERT_FALSE(decode(B1, 1));  // half a prefix
    TEST_ASSERT_FALSE(decode(B1, 4));  // a value length with no value
    TEST_ASSERT_FALSE(decode(B1, 14)); // a value one octet short of its length
}

// A scratch buffer that cannot hold one field's name and value is a refusal, not an overrun.
void test_scratch_bound_is_respected(void)
{
    static const embed_u8 B1[15] = {0x00, 0x00, 0x51, 0x0b, '/', 'i', 'n', 'd', 'e', 'x', '.', 'h', 't', 'm', 'l'};
    char tiny[4];
    g_sink.n = 0;
    embed_bool qpack_ok = Qpack.decode(qpack_work, B1, EMBED_SIZEOF(B1), tiny, EMBED_SIZEOF(tiny), collect, &g_sink);
    TEST_ASSERT_FALSE(qpack_ok);
}

// An emit callback that returns false stops the decode and is reported as a failure. Thus a caller
// that runs out of room for headers is not told the section decoded cleanly.
void test_emit_refusal_aborts_the_decode(void)
{
    static const embed_u8 B1[15] = {0x00, 0x00, 0x51, 0x0b, '/', 'i', 'n', 'd', 'e', 'x', '.', 'h', 't', 'm', 'l'};
    embed_bool qpack_ok =
        Qpack.decode(qpack_work, B1, EMBED_SIZEOF(B1), g_scratch, EMBED_SIZEOF(g_scratch), refuse, EMBED_NULL);
    TEST_ASSERT_FALSE(qpack_ok);
}

// A destination that cannot hold the whole representation yields 0. Thus a caller never ships a field
// line that stops in the middle of a string.
void test_encoder_refuses_a_short_destination(void)
{
    embed_word qpack_n = Qpack.encode_header(qpack_work, g_out, 0, ":method", 7, "GET", 3);
    TEST_ASSERT_EQUAL_UINT(0u, qpack_n);
    qpack_n = Qpack.encode_header(qpack_work, g_out, 1, ":path", 5, "/index.html", 11);
    TEST_ASSERT_EQUAL_UINT(0u, qpack_n);
    qpack_n = Qpack.encode_header(qpack_work, g_out, 2, "x-protocore-trace", 17, "abc123", 6);
    TEST_ASSERT_EQUAL_UINT(0u, qpack_n);
}

// Each length of the output below the whole one gives no octet, for each representation: the index, the name
// reference, a literal name in Huffman, and a plain literal name.
void test_encoder_refuses_each_short_destination(void)
{
    struct
    {
        const char *name;
        embed_word name_len;
        const char *value;
        embed_word value_len;
    } static const FIELDS[] = {
        {":status", 7u, "100", 3u},
        {"server", 6u, "ProtoCore", 9u},
        {"x-protocore-trace", 17u, "abc123", 6u},
        {"{}{}{}{}{}", 10u, "{}", 2u},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(FIELDS) / EMBED_SIZEOF(FIELDS[0]); i++)
    {
        const embed_word whole = Qpack.encode_header(qpack_work, g_out, EMBED_SIZEOF(g_out), FIELDS[i].name,
                                                     FIELDS[i].name_len, FIELDS[i].value, FIELDS[i].value_len);
        TEST_ASSERT_TRUE(whole > 0u);
        for (embed_word cap = 0u; cap < whole; cap++)
        {
            TEST_ASSERT_EQUAL_UINT(0u, Qpack.encode_header(qpack_work, g_out, cap, FIELDS[i].name, FIELDS[i].name_len,
                                                           FIELDS[i].value, FIELDS[i].value_len));
        }
    }
}

// A name of 2^32 - 1 octets is longer than each block. The decoder refuses it, and it reads no octet of the name. The
// H bit tells that the name is in Huffman, and the scratch then gives no bound on the input.
void test_a_name_longer_than_the_block_is_refused(void)
{
    static const embed_u8 HUGE_HUFFMAN[] = {0x00, 0x00, 0x2F, 0xF8, 0xFF, 0xFF, 0xFF, 0x0F, 'a'};
    static const embed_u8 HUGE_PLAIN[] = {0x00, 0x00, 0x27, 0xF8, 0xFF, 0xFF, 0xFF, 0x0F, 'a'};
    static const embed_u8 ONE_SHORT[] = {0x00, 0x00, 0x23, 'a', 'b'};
    TEST_ASSERT_FALSE(decode(HUGE_HUFFMAN, EMBED_SIZEOF(HUGE_HUFFMAN)));
    TEST_ASSERT_FALSE(decode(HUGE_PLAIN, EMBED_SIZEOF(HUGE_PLAIN)));
    TEST_ASSERT_FALSE(decode(ONE_SHORT, EMBED_SIZEOF(ONE_SHORT)));
}

// An integer that ends early is no index and no length, in each representation.
void test_a_cut_integer_is_refused(void)
{
    static const embed_u8 FIRST[] = {0xFF, 0x5F, 0x27};
    for (embed_word i = 0u; i < EMBED_SIZEOF(FIRST); i++)
    {
        const embed_u8 block[3] = {0x00, 0x00, FIRST[i]};
        TEST_ASSERT_FALSE(decode(block, EMBED_SIZEOF(block)));
    }
}

// A static field comes whole, also with a scratch that is shorter than its texts. Index 85 is the
// content-security-policy of Appendix A. A literal needs the scratch, and it does not fit.
void test_a_scratch_shorter_than_the_name(void)
{
    static const embed_u8 INDEXED[] = {0x00, 0x00, 0xFF, 0x16};
    static const embed_u8 NAME_REFERENCE[] = {0x00, 0x00, 0x5F, 0x46, 0x01, 'v'};
    static const embed_u8 PLAIN_NAME[] = {0x00, 0x00, 0x25, 'a', 'b', 'c', 'd', 'e', 0x01, 'v'};
    char tiny[4];
    g_sink.n = 0u;
    TEST_ASSERT_TRUE(
        Qpack.decode(qpack_work, INDEXED, EMBED_SIZEOF(INDEXED), tiny, EMBED_SIZEOF(tiny), collect, &g_sink));
    TEST_ASSERT_EQUAL_STRING("content-security-policy", g_sink.f[0].name);
    TEST_ASSERT_EQUAL_STRING("script-src 'none';object-src 'none';base-uri 'none'", g_sink.f[0].value);
    TEST_ASSERT_FALSE(Qpack.decode(qpack_work, NAME_REFERENCE, EMBED_SIZEOF(NAME_REFERENCE), tiny, EMBED_SIZEOF(tiny),
                                   collect, &g_sink));
    TEST_ASSERT_FALSE(
        Qpack.decode(qpack_work, PLAIN_NAME, EMBED_SIZEOF(PLAIN_NAME), tiny, EMBED_SIZEOF(tiny), collect, &g_sink));
}

// A literal name with no value behind it is not a field. The refusal of the callback also ends the decode for an
// indexed field and for a literal name.
void test_a_literal_name_needs_its_value(void)
{
    static const embed_u8 NO_VALUE[] = {0x00, 0x00, 0x21, 'a'};
    static const embed_u8 LITERAL[] = {0x00, 0x00, 0x21, 'a', 0x01, 'v'};
    static const embed_u8 INDEXED[] = {0x00, 0x00, 0xD9};
    TEST_ASSERT_FALSE(decode(NO_VALUE, EMBED_SIZEOF(NO_VALUE)));
    TEST_ASSERT_TRUE(decode(LITERAL, EMBED_SIZEOF(LITERAL)));
    TEST_ASSERT_FALSE(Qpack.decode(qpack_work, LITERAL, EMBED_SIZEOF(LITERAL), g_scratch, EMBED_SIZEOF(g_scratch),
                                   refuse, EMBED_NULL));
    TEST_ASSERT_FALSE(Qpack.decode(qpack_work, INDEXED, EMBED_SIZEOF(INDEXED), g_scratch, EMBED_SIZEOF(g_scratch),
                                   refuse, EMBED_NULL));
}
