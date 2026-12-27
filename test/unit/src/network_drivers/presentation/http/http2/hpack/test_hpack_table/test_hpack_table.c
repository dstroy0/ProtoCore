// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HPACK field codec and its dynamic table
// (network_drivers/presentation/http/http2/hpack/hpack.c).
//
// The vectors are the hex dumps of RFC 7541 Appendix C.2 to C.6, copied from the RFC text. One decoder reads each group
// of three in order. After each block, the case reads the dynamic table back through indexes 62 and on, and compares
// it with the table that the RFC prints. The index past the last entry is a decoding error.
//
// Other cases test the sec 6.3 size update, the sec 4.4 entry that is bigger than the table, and a ring that wraps.
// They also test each malformed block that the decoder stops, and the encoder of the server.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/hpack/hpack.h"

#include <unity.h>

// RFC 7541 C.2.1: 26 octets
static const embed_u8 C2_1[] = {0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79, 0x0d,
                                0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x68, 0x65, 0x61, 0x64, 0x65, 0x72};
// RFC 7541 C.2.2: 14 octets
static const embed_u8 C2_2[] = {0x04, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2f, 0x70, 0x61, 0x74, 0x68};
// RFC 7541 C.2.3: 17 octets
static const embed_u8 C2_3[] = {0x10, 0x08, 0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72,
                                0x64, 0x06, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74};
// RFC 7541 C.2.4: 1 octets
static const embed_u8 C2_4[] = {0x82};
// RFC 7541 C.3.1: 20 octets
static const embed_u8 C3_1[] = {0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
                                0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d};
// RFC 7541 C.3.2: 14 octets
static const embed_u8 C3_2[] = {0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63, 0x61, 0x63, 0x68, 0x65};
// RFC 7541 C.3.3: 29 octets
static const embed_u8 C3_3[] = {0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 0x63, 0x75, 0x73, 0x74,
                                0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79, 0x0c, 0x63, 0x75, 0x73,
                                0x74, 0x6f, 0x6d, 0x2d, 0x76, 0x61, 0x6c, 0x75, 0x65};
// RFC 7541 C.4.1: 17 octets
static const embed_u8 C4_1[] = {0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5,
                                0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
// RFC 7541 C.4.2: 12 octets
static const embed_u8 C4_2[] = {0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf};
// RFC 7541 C.4.3: 24 octets
static const embed_u8 C4_3[] = {0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9,
                                0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf};
// RFC 7541 C.5.1: 70 octets
static const embed_u8 C5_1[] = {0x48, 0x03, 0x33, 0x30, 0x32, 0x58, 0x07, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65,
                                0x61, 0x1d, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x32, 0x31, 0x20, 0x4f, 0x63, 0x74, 0x20,
                                0x32, 0x30, 0x31, 0x33, 0x20, 0x32, 0x30, 0x3a, 0x31, 0x33, 0x3a, 0x32, 0x31, 0x20,
                                0x47, 0x4d, 0x54, 0x6e, 0x17, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x77,
                                0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d};
// RFC 7541 C.5.2: 8 octets
static const embed_u8 C5_2[] = {0x48, 0x03, 0x33, 0x30, 0x37, 0xc1, 0xc0, 0xbf};
// RFC 7541 C.5.3: 98 octets
static const embed_u8 C5_3[] = {0x88, 0xc1, 0x61, 0x1d, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x32, 0x31, 0x20, 0x4f, 0x63,
                                0x74, 0x20, 0x32, 0x30, 0x31, 0x33, 0x20, 0x32, 0x30, 0x3a, 0x31, 0x33, 0x3a, 0x32,
                                0x32, 0x20, 0x47, 0x4d, 0x54, 0xc0, 0x5a, 0x04, 0x67, 0x7a, 0x69, 0x70, 0x77, 0x38,
                                0x66, 0x6f, 0x6f, 0x3d, 0x41, 0x53, 0x44, 0x4a, 0x4b, 0x48, 0x51, 0x4b, 0x42, 0x5a,
                                0x58, 0x4f, 0x51, 0x57, 0x45, 0x4f, 0x50, 0x49, 0x55, 0x41, 0x58, 0x51, 0x57, 0x45,
                                0x4f, 0x49, 0x55, 0x3b, 0x20, 0x6d, 0x61, 0x78, 0x2d, 0x61, 0x67, 0x65, 0x3d, 0x33,
                                0x36, 0x30, 0x30, 0x3b, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x31};
// RFC 7541 C.6.1: 54 octets
static const embed_u8 C6_1[] = {0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xae, 0xc3, 0x77, 0x1a, 0x4b, 0x61, 0x96, 0xd0,
                                0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81,
                                0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff, 0x6e, 0x91, 0x9d, 0x29, 0xad, 0x17, 0x18,
                                0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3};
// RFC 7541 C.6.2: 8 octets
static const embed_u8 C6_2[] = {0x48, 0x83, 0x64, 0x0e, 0xff, 0xc1, 0xc0, 0xbf};
// RFC 7541 C.6.3: 79 octets
static const embed_u8 C6_3[] = {0x88, 0xc1, 0x61, 0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20,
                                0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x84, 0xa6, 0x2d, 0x1b, 0xff, 0xc0, 0x5a,
                                0x83, 0x9b, 0xd9, 0xab, 0x77, 0xad, 0x94, 0xe7, 0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7,
                                0xb3, 0x35, 0xdf, 0xdf, 0xcd, 0x5b, 0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08, 0x7f, 0x36,
                                0x72, 0xc1, 0xab, 0x27, 0x0f, 0xb5, 0x29, 0x1f, 0x95, 0x87, 0x31, 0x60, 0x65, 0xc0,
                                0x03, 0xed, 0x4e, 0xe5, 0xb1, 0x06, 0x3d, 0x50, 0x07};

_Alignas(8) static embed_u8 g_table[PROTOCORE_HPACK_BORROW];
static char g_scratch[256];
static embed_word g_scratch_cap;
static char g_list[1024];
static embed_word g_list_len;
static embed_bool g_refuse; // the emit refuses each field

static void list_put(const char *text, embed_word len)
{
    TEST_ASSERT_TRUE(g_list_len + len < EMBED_SIZEOF(g_list));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_list + g_list_len, .src = text, .bytes = len);
    g_list_len += len;
    g_list[g_list_len] = '\0';
}

// Each field that a decode gives, as one "name: value" line.
static embed_bool collect(void *ctx, const char *name, embed_word name_len, const char *value, embed_word value_len)
{
    (void)ctx;
    if (g_refuse)
    {
        return EMBED_FALSE;
    }
    list_put(name, name_len);
    list_put(": ", 2u);
    list_put(value, value_len);
    list_put("\n", 1u);
    return EMBED_TRUE;
}

static void table_init(embed_u32 max_bytes)
{
    HpackV.init_args.max_bytes = max_bytes;
    Hpack.dyn_init(g_table);
}

static embed_bool decode(const embed_u8 *block, embed_word len)
{
    g_list_len = 0u;
    g_list[0] = '\0';
    HpackV.decode_args.block = block;
    HpackV.decode_args.len = len;
    HpackV.decode_args.scratch = g_scratch;
    HpackV.decode_args.scratch_cap = g_scratch_cap;
    HpackV.decode_args.emit = collect;
    HpackV.decode_args.ctx = EMBED_NULL;
    Hpack.decode(g_table);
    return HpackV.ok;
}

// The dynamic table, newest first, is the fields that indexes 62 on give. The index past the last entry is a decoding
// error (RFC 7541 sec 2.3.3).
static void table_is(const char *expected, embed_u8 count)
{
    embed_u8 block[64];
    for (embed_u8 k = 0u; k < count; k++)
    {
        block[k] = (embed_u8)(0x80u | (62u + k));
    }
    TEST_ASSERT_TRUE(decode(block, count));
    TEST_ASSERT_EQUAL_STRING(expected, g_list);
    const embed_u8 past = (embed_u8)(0x80u | (62u + count));
    TEST_ASSERT_FALSE(decode(&past, 1u));
}

static embed_word encode(embed_u8 *out, embed_word cap, const char *name, const char *value)
{
    HpackV.encode_args.out = out;
    HpackV.encode_args.cap = cap;
    HpackV.encode_args.name = name;
    HpackV.encode_args.name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = MMGR_CARCER_MAX);
    HpackV.encode_args.value = value;
    HpackV.encode_args.value_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = MMGR_CARCER_MAX);
    Hpack.encode_header(g_table);
    return HpackV.n;
}

void setUp(void)
{
    g_scratch_cap = EMBED_SIZEOF(g_scratch);
    g_refuse = EMBED_FALSE;
    table_init(0u);
}

void tearDown(void)
{
}

// ---------------------------------------------------------------------------
// RFC 7541 C.2: one representation each
// ---------------------------------------------------------------------------

// C.2.1: a literal with incremental indexing enters the dynamic table.
void test_c2_1_a_literal_with_indexing_enters_the_table(void)
{
    TEST_ASSERT_TRUE(decode(C2_1, EMBED_SIZEOF(C2_1)));
    TEST_ASSERT_EQUAL_STRING("custom-key: custom-header\n", g_list);
    table_is("custom-key: custom-header\n", 1u);
}

// C.2.2 and C.2.3: a literal without indexing, and one that is never indexed, leave the table empty.
void test_c2_2_and_c2_3_literals_leave_the_table_empty(void)
{
    TEST_ASSERT_TRUE(decode(C2_2, EMBED_SIZEOF(C2_2)));
    TEST_ASSERT_EQUAL_STRING(":path: /sample/path\n", g_list);
    table_is("", 0u);
    TEST_ASSERT_TRUE(decode(C2_3, EMBED_SIZEOF(C2_3)));
    TEST_ASSERT_EQUAL_STRING("password: secret\n", g_list);
    table_is("", 0u);
}

// C.2.4: an indexed field from the static table.
void test_c2_4_an_indexed_field_reads_the_static_table(void)
{
    TEST_ASSERT_TRUE(decode(C2_4, EMBED_SIZEOF(C2_4)));
    TEST_ASSERT_EQUAL_STRING(":method: GET\n", g_list);
    table_is("", 0u);
}

// ---------------------------------------------------------------------------
// RFC 7541 C.3 to C.6: three blocks on one decoder
// ---------------------------------------------------------------------------

static const char REQ1[] = ":method: GET\n:scheme: http\n:path: /\n:authority: www.example.com\n";
static const char REQ2[] =
    ":method: GET\n:scheme: http\n:path: /\n:authority: www.example.com\ncache-control: no-cache\n";
static const char REQ3[] =
    ":method: GET\n:scheme: https\n:path: /index.html\n:authority: www.example.com\ncustom-key: custom-value\n";
static const char REQ_T1[] = ":authority: www.example.com\n";
static const char REQ_T2[] = "cache-control: no-cache\n:authority: www.example.com\n";
static const char REQ_T3[] = "custom-key: custom-value\ncache-control: no-cache\n:authority: www.example.com\n";

static void three_requests(const embed_u8 *first, embed_word first_len, const embed_u8 *second, embed_word second_len,
                           const embed_u8 *third, embed_word third_len)
{
    TEST_ASSERT_TRUE(decode(first, first_len));
    TEST_ASSERT_EQUAL_STRING(REQ1, g_list);
    table_is(REQ_T1, 1u);
    TEST_ASSERT_TRUE(decode(second, second_len));
    TEST_ASSERT_EQUAL_STRING(REQ2, g_list);
    table_is(REQ_T2, 2u);
    TEST_ASSERT_TRUE(decode(third, third_len));
    TEST_ASSERT_EQUAL_STRING(REQ3, g_list);
    table_is(REQ_T3, 3u);
}

// C.3: three requests with no Huffman code.
void test_c3_requests_without_huffman(void)
{
    three_requests(C3_1, EMBED_SIZEOF(C3_1), C3_2, EMBED_SIZEOF(C3_2), C3_3, EMBED_SIZEOF(C3_3));
}

// C.4: the same three requests with the Huffman code.
void test_c4_requests_with_huffman(void)
{
    three_requests(C4_1, EMBED_SIZEOF(C4_1), C4_2, EMBED_SIZEOF(C4_2), C4_3, EMBED_SIZEOF(C4_3));
}

static const char RESP1[] = ":status: 302\ncache-control: private\ndate: Mon, 21 Oct 2013 20:13:21 GMT\n"
                            "location: https://www.example.com\n";
static const char RESP2[] = ":status: 307\ncache-control: private\ndate: Mon, 21 Oct 2013 20:13:21 GMT\n"
                            "location: https://www.example.com\n";
static const char RESP3[] = ":status: 200\ncache-control: private\ndate: Mon, 21 Oct 2013 20:13:22 GMT\n"
                            "location: https://www.example.com\n"
                            "content-encoding: gzip\n"
                            "set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1\n";
static const char RESP_T1[] = "location: https://www.example.com\ndate: Mon, 21 Oct 2013 20:13:21 GMT\n"
                              "cache-control: private\n:status: 302\n";
static const char RESP_T2[] = ":status: 307\nlocation: https://www.example.com\ndate: Mon, 21 Oct 2013 20:13:21 GMT\n"
                              "cache-control: private\n";
static const char RESP_T3[] = "set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1\n"
                              "content-encoding: gzip\ndate: Mon, 21 Oct 2013 20:13:22 GMT\n";

// C.5 and C.6 set the maximum size of the table to 256 octets. Each block evicts the oldest entries that do not fit.
static void three_responses(const embed_u8 *first, embed_word first_len, const embed_u8 *second, embed_word second_len,
                            const embed_u8 *third, embed_word third_len)
{
    table_init(256u);
    TEST_ASSERT_TRUE(decode(first, first_len));
    TEST_ASSERT_EQUAL_STRING(RESP1, g_list);
    table_is(RESP_T1, 4u);
    TEST_ASSERT_TRUE(decode(second, second_len));
    TEST_ASSERT_EQUAL_STRING(RESP2, g_list);
    table_is(RESP_T2, 4u);
    TEST_ASSERT_TRUE(decode(third, third_len));
    TEST_ASSERT_EQUAL_STRING(RESP3, g_list);
    table_is(RESP_T3, 3u);
}

// C.5: three responses with no Huffman code.
void test_c5_responses_without_huffman_evict(void)
{
    three_responses(C5_1, EMBED_SIZEOF(C5_1), C5_2, EMBED_SIZEOF(C5_2), C5_3, EMBED_SIZEOF(C5_3));
}

// C.6: the same three responses with the Huffman code.
void test_c6_responses_with_huffman_evict(void)
{
    three_responses(C6_1, EMBED_SIZEOF(C6_1), C6_2, EMBED_SIZEOF(C6_2), C6_3, EMBED_SIZEOF(C6_3));
}

// ---------------------------------------------------------------------------
// The size of the table
// ---------------------------------------------------------------------------

// RFC 7541 sec 6.3 and sec 4.3: a size update evicts the oldest entries until the table fits. An update past the
// limit, 4096 octets by RFC 9113 sec 6.5.2, is a decoding error.
void test_a_size_update_evicts_and_refuses_past_the_limit(void)
{
    static const embed_u8 TO_110[] = {0x3F, 0x4F};
    static const embed_u8 TO_0[] = {0x20};
    static const embed_u8 TO_4096[] = {0x3F, 0xE1, 0x1F};
    static const embed_u8 TO_4097[] = {0x3F, 0xE2, 0x1F};
    static const embed_u8 CUT[] = {0x3F};

    three_requests(C3_1, EMBED_SIZEOF(C3_1), C3_2, EMBED_SIZEOF(C3_2), C3_3, EMBED_SIZEOF(C3_3));
    TEST_ASSERT_TRUE(decode(TO_110, EMBED_SIZEOF(TO_110)));
    TEST_ASSERT_EQUAL_STRING("", g_list);
    table_is("custom-key: custom-value\ncache-control: no-cache\n", 2u);
    TEST_ASSERT_TRUE(decode(TO_0, EMBED_SIZEOF(TO_0)));
    table_is("", 0u);
    TEST_ASSERT_TRUE(decode(TO_4096, EMBED_SIZEOF(TO_4096)));
    TEST_ASSERT_FALSE(decode(TO_4097, EMBED_SIZEOF(TO_4097)));
    TEST_ASSERT_FALSE(decode(CUT, EMBED_SIZEOF(CUT)));
}

// RFC 7541 sec 4.4: an entry bigger than the maximum size empties the table, and the decoder still gives the field.
void test_an_entry_bigger_than_the_table_empties_it(void)
{
    static const embed_u8 TO_64[] = {0x3F, 0x21};
    static embed_u8 big[4u + 40u];
    big[0] = 0x40; // a literal with indexing and a new name
    big[1] = 0x01;
    big[2] = (embed_u8)'a';
    big[3] = 40u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big + 4, .val = (embed_u8)'v', .bytes = 40u);

    TEST_ASSERT_TRUE(decode(TO_64, EMBED_SIZEOF(TO_64)));
    TEST_ASSERT_TRUE(decode(C2_1, EMBED_SIZEOF(C2_1)));
    table_is("custom-key: custom-header\n", 1u);
    TEST_ASSERT_TRUE(decode(big, EMBED_SIZEOF(big))); // 1 + 40 + 32 octets is past 64
    TEST_ASSERT_EQUAL_STRING("a: vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv\n", g_list);
    table_is("", 0u);
}

// Forty entries of 106 octets each pass the end of the 4096 octet ring. Each entry takes 138 octets of the size
// budget (sec 4.1). Thus the newest 29 stay, and each reads back whole, the entry across the end of the ring too. A
// maximum above the storage of the table takes the storage.
static void fill_ring(embed_u32 max_bytes)
{
    static embed_u8 block[3u + 6u + 1u + 100u];
    static char expected[8u + 100u + 2u];
    table_init(max_bytes);
    block[0] = 0x40;
    block[1] = 6u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = block + 2, .src = "x-wrap", .bytes = 6u);
    block[8] = 100u;
    for (embed_u8 i = 0u; i < 40u; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = block + 9, .val = (embed_u8)('A' + i % 26u), .bytes = 100u);
        block[9] = (embed_u8)('0' + i / 10u);
        block[10] = (embed_u8)('0' + i % 10u);
        TEST_ASSERT_TRUE(decode(block, 109u));
    }
    for (embed_u8 k = 0u; k < 29u; k++)
    {
        const embed_u8 i = (embed_u8)(39u - k);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = expected, .src = "x-wrap: ", .bytes = 8u);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = expected + 8, .val = (embed_u8)('A' + i % 26u), .bytes = 100u);
        expected[8] = (char)('0' + i / 10u);
        expected[9] = (char)('0' + i % 10u);
        expected[108] = '\n';
        expected[109] = '\0';
        const embed_u8 index = (embed_u8)(0x80u | (62u + k));
        TEST_ASSERT_TRUE(decode(&index, 1u));
        TEST_ASSERT_EQUAL_STRING(expected, g_list);
    }
    const embed_u8 past = (embed_u8)(0x80u | (62u + 29u));
    TEST_ASSERT_FALSE(decode(&past, 1u));
}

void test_the_ring_wraps_and_keeps_each_entry_whole(void)
{
    fill_ring(0u);
    fill_ring(10000u);
}

// ---------------------------------------------------------------------------
// RFC 7541 sec 5.1, 5.2 and 6: what the decoder refuses
// ---------------------------------------------------------------------------

// Each malformed block is a decoding error.
void test_a_malformed_block_is_a_decoding_error(void)
{
    static const embed_u8 INDEX_0[] = {0x80};
    static const embed_u8 INDEX_PAST[] = {0xBE};
    static const embed_u8 INDEX_CUT[] = {0xFF};
    static const embed_u8 NAME_INDEX_CUT[] = {0x7F};
    static const embed_u8 NAME_PAST_BLOCK[] = {0x40, 0x05, 'a'};
    static const embed_u8 NAME_INDEX_PAST[] = {0x7E, 0x00};
    static const embed_u8 VALUE_PAST_BLOCK[] = {0x41, 0x05, 'a'};
    static const embed_u8 PLAIN_CUT[] = {0x0F};

    TEST_ASSERT_FALSE(decode(INDEX_0, EMBED_SIZEOF(INDEX_0))); // sec 6.1: no entry has index 0
    TEST_ASSERT_FALSE(decode(INDEX_PAST, EMBED_SIZEOF(INDEX_PAST)));
    TEST_ASSERT_FALSE(decode(INDEX_CUT, EMBED_SIZEOF(INDEX_CUT)));
    TEST_ASSERT_FALSE(decode(NAME_INDEX_CUT, EMBED_SIZEOF(NAME_INDEX_CUT)));
    TEST_ASSERT_FALSE(decode(NAME_PAST_BLOCK, EMBED_SIZEOF(NAME_PAST_BLOCK)));
    TEST_ASSERT_FALSE(decode(NAME_INDEX_PAST, EMBED_SIZEOF(NAME_INDEX_PAST)));
    TEST_ASSERT_FALSE(decode(VALUE_PAST_BLOCK, EMBED_SIZEOF(VALUE_PAST_BLOCK)));
    TEST_ASSERT_FALSE(decode(PLAIN_CUT, EMBED_SIZEOF(PLAIN_CUT)));
    table_is("", 0u);
}

// An emit that refuses a field stops the decode.
void test_an_emit_that_refuses_stops_the_decode(void)
{
    g_refuse = EMBED_TRUE;
    TEST_ASSERT_FALSE(decode(C2_4, EMBED_SIZEOF(C2_4)));
    TEST_ASSERT_FALSE(decode(C2_1, EMBED_SIZEOF(C2_1)));
    g_refuse = EMBED_FALSE;
}

// A field that does not fit the scratch of the caller is a refusal, from the static table and the dynamic table. A
// literal that names a dynamic entry takes the name of that entry.
void test_a_field_past_the_scratch_is_refused(void)
{
    static const embed_u8 STATIC_NAME[] = {0x41, 0x00};
    static const embed_u8 DYNAMIC_NAME[] = {0x7E, 0x00};
    static const embed_u8 DYNAMIC_NAME_ABC[] = {0x7E, 0x03, 'a', 'b', 'c'};
    static const embed_u8 NEWEST[] = {0xBE};

    g_scratch_cap = 3u;
    TEST_ASSERT_FALSE(decode(STATIC_NAME, EMBED_SIZEOF(STATIC_NAME))); // ":authority" is 10 octets
    TEST_ASSERT_FALSE(decode(C2_4, EMBED_SIZEOF(C2_4)));               // ":method" and "GET" are 10 octets

    g_scratch_cap = EMBED_SIZEOF(g_scratch);
    TEST_ASSERT_TRUE(decode(C2_1, EMBED_SIZEOF(C2_1)));
    g_scratch_cap = 5u;
    TEST_ASSERT_FALSE(decode(NEWEST, EMBED_SIZEOF(NEWEST)));
    TEST_ASSERT_FALSE(decode(DYNAMIC_NAME, EMBED_SIZEOF(DYNAMIC_NAME)));

    g_scratch_cap = EMBED_SIZEOF(g_scratch);
    TEST_ASSERT_TRUE(decode(DYNAMIC_NAME_ABC, EMBED_SIZEOF(DYNAMIC_NAME_ABC)));
    TEST_ASSERT_EQUAL_STRING("custom-key: abc\n", g_list);
    table_is("custom-key: abc\ncustom-key: custom-header\n", 2u);
}

// ---------------------------------------------------------------------------
// The encoder of the server
// ---------------------------------------------------------------------------

// A field that the static table holds whole is one indexed octet (sec 6.1). Any other field is a literal without
// indexing (sec 6.2.2), with the static name index where one matches, and the decoder reads it back.
void test_the_encoder_indexes_or_writes_a_literal(void)
{
    embed_u8 out[64];
    TEST_ASSERT_EQUAL_size_t(1u, encode(out, EMBED_SIZEOF(out), ":method", "GET"));
    TEST_ASSERT_EQUAL_HEX8(0x82, out[0]);
    TEST_ASSERT_EQUAL_size_t(1u, encode(out, EMBED_SIZEOF(out), ":status", "200"));
    TEST_ASSERT_EQUAL_HEX8(0x88, out[0]);

    embed_word n = encode(out, EMBED_SIZEOF(out), "content-type", "text/plain");
    TEST_ASSERT_TRUE(n > 2u);
    TEST_ASSERT_EQUAL_HEX8(0x0F, out[0]); // index 31 is 15 and 16 in a 4 bit prefix
    TEST_ASSERT_EQUAL_HEX8(0x10, out[1]);
    TEST_ASSERT_TRUE(decode(out, n));
    TEST_ASSERT_EQUAL_STRING("content-type: text/plain\n", g_list);

    n = encode(out, EMBED_SIZEOF(out), "x-custom", "on");
    TEST_ASSERT_TRUE(n > 1u);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[0]); // a new name
    TEST_ASSERT_TRUE(decode(out, n));
    TEST_ASSERT_EQUAL_STRING("x-custom: on\n", g_list);
    table_is("", 0u);
}

// An encode that does not fit writes nothing and gives 0.
void test_the_encoder_refuses_a_short_buffer(void)
{
    embed_u8 out[64];
    TEST_ASSERT_EQUAL_size_t(0u, encode(out, 0u, "content-type", "text/plain"));
    TEST_ASSERT_EQUAL_size_t(0u, encode(out, 1u, "x-custom", "on"));
    TEST_ASSERT_EQUAL_size_t(0u, encode(out, 2u, "content-type", "text/plain"));
}
