// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for base-16 conversion (shared/hex/hex.h).
//
// The digit tables are the load-bearing part: PROTOCORE_HEX.lower and .upper are indexed directly by
// four call sites across the library (membuild, json, exc_decoder, ble_gatt, ip). Thus a wrong octet
// in either would corrupt every hex field the library emits. test_digit_tables_are_ascii asserts
// them against the ASCII code points themselves and not against the module's own lookup.
//
// The decoders report failure through a negative return and not a sentinel digit. Thus the
// refusal cases matter as much as the conversions: a malformed byte that came back as 0 would be
// indistinguishable from a valid zero.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "shared/hex/hex.h"

#include <unity.h>

static embed_u8 hex_work[16]; // the borrow an entry takes; Hex never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// ASCII: '0'..'9' are 0x30..0x39, 'a'..'f' are 0x61..0x66, 'A'..'F' are 0x41..0x46. Asserted from
// the code points. Thus the table cannot agree with a typo in itself.
void test_digit_tables_are_ascii(void)
{
    for (int v = 0; v <= 9; v++)
    {
        TEST_ASSERT_EQUAL_CHAR((char)(0x30 + v), PROTOCORE_HEX.lower[v]);
        TEST_ASSERT_EQUAL_CHAR((char)(0x30 + v), PROTOCORE_HEX.upper[v]);
    }
    for (int v = 10; v <= 15; v++)
    {
        TEST_ASSERT_EQUAL_CHAR((char)(0x61 + (v - 10)), PROTOCORE_HEX.lower[v]);
        TEST_ASSERT_EQUAL_CHAR((char)(0x41 + (v - 10)), PROTOCORE_HEX.upper[v]);
    }
}

// One nibble out, both cases.
void test_digit_of_nibble(void)
{
    HexV.args.upper = EMBED_FALSE;
    HexV.args.nibble = 0x0Au;
    Hex.digit(hex_work);
    TEST_ASSERT_EQUAL_CHAR('a', HexV.ch);

    HexV.args.upper = EMBED_TRUE;
    HexV.args.nibble = 0x0Fu;
    Hex.digit(hex_work);
    TEST_ASSERT_EQUAL_CHAR('F', HexV.ch);
}

// Only the low four bits select the digit. Thus a caller cannot index past the table.
void test_digit_masks_to_four_bits(void)
{
    HexV.args.upper = EMBED_FALSE;
    HexV.args.nibble = 0xF3u; // high nibble must be ignored
    Hex.digit(hex_work);
    TEST_ASSERT_EQUAL_CHAR('3', HexV.ch);
}

// One character in, either case; anything else is -1 and not a digit value.
void test_val_of_character(void)
{
    static const char OK[] = "0123456789abcdefABCDEF";
    static const embed_i8 WANT[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 10, 11, 12, 13, 14, 15};
    for (embed_word i = 0; i < EMBED_SIZEOF(OK) - 1; i++)
    {
        HexV.args.ch = OK[i];
        Hex.val(hex_work);
        TEST_ASSERT_EQUAL_INT8(WANT[i], HexV.i8);
    }
}

// A non-digit is refused, not folded to zero. 'g' and '/' and ':' sit just outside the ranges.
void test_val_refuses_non_digits(void)
{
    static const char BAD[] = {'g', 'G', '/', ':', '@', 'z', ' ', '\0'};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD); i++)
    {
        HexV.args.ch = BAD[i];
        Hex.val(hex_work);
        TEST_ASSERT_EQUAL_INT8(-1, HexV.i8);
    }
}

// A byte run out and back is the identity - the property every caller relies on.
void test_encode_decode_round_trip(void)
{
    static const embed_u8 IN[8] = {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF, 0xA5, 0x5A};
    char text[2 * EMBED_SIZEOF(IN) + 1];
    embed_u8 back[EMBED_SIZEOF(IN)];

    HexV.args.upper = EMBED_FALSE;
    HexV.io.in = IN;
    HexV.io.n = (embed_u32)EMBED_SIZEOF(IN);
    HexV.io.out = text;
    Hex.encode(hex_work);
    TEST_ASSERT_EQUAL_STRING("00017f80feffa55a", text);

    HexV.io.text = text;
    HexV.io.n = (embed_u32)(2 * EMBED_SIZEOF(IN));
    HexV.io.bytes = back;
    HexV.io.cap = (embed_u32)EMBED_SIZEOF(back);
    Hex.decode(hex_work);
    TEST_ASSERT_EQUAL_INT32((embed_i32)EMBED_SIZEOF(IN), HexV.i32);
    TEST_ASSERT_EQUAL_MEMORY(IN, back, EMBED_SIZEOF(IN));
}

// Run @p call on the @p n characters at @p text with a room of @p cap characters. The result is the length or -1.
static char uri_out[64];
static embed_i32 uri_run(void (*call)(const embed_u8 *), const char *text, embed_u32 n, embed_u32 cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = uri_out, .val = 0x5A, .bytes = EMBED_SIZEOF(uri_out));
    HexV.io.text = text;
    HexV.io.n = n;
    HexV.io.out = uri_out;
    HexV.io.cap = cap;
    call(hex_work);
    return HexV.i32;
}

// RFC 3986 sec 2.1: a '%' and two hex digits are one octet, and the digits can have either case.
void test_a_uri_path_reads_and_writes_its_escapes(void)
{
    static const char *const ROW[][2] = {
        {"", ""},     {"/plain-Name_0.9~x", "/plain-Name_0.9~x"}, {"/my file.txt", "/my%20file.txt"},
        {"%", "%25"}, {"/100%/a&b'c", "/100%25/a%26b%27c"},       {"/\xC3\xBC", "/%C3%BC"}};
    for (unsigned k = 0u; k < EMBED_SIZEOF(ROW) / EMBED_SIZEOF(ROW[0]); k++)
    {
        // Explicit casts narrow the lengths of the texts above
        const embed_u32 plain =
            (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ROW[k][0], .cap = MMGR_CARCER_MAX);
        const embed_u32 coded =
            (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ROW[k][1], .cap = MMGR_CARCER_MAX);
        TEST_ASSERT_EQUAL_INT32((embed_i32)coded, uri_run(Hex.uri_encode, ROW[k][0], plain, EMBED_SIZEOF(uri_out)));
        TEST_ASSERT_EQUAL_STRING(ROW[k][1], uri_out);
        TEST_ASSERT_EQUAL_INT32((embed_i32)plain, uri_run(Hex.uri_decode, ROW[k][1], coded, EMBED_SIZEOF(uri_out)));
        TEST_ASSERT_EQUAL_STRING(ROW[k][0], uri_out);
        // Each result needs room for its NUL.
        for (embed_u32 cap = 0u; cap <= coded; cap++)
        {
            TEST_ASSERT_EQUAL_INT32(-1, uri_run(Hex.uri_encode, ROW[k][0], plain, cap));
            const embed_i32 want = cap > plain ? (embed_i32)plain : -1;
            TEST_ASSERT_EQUAL_INT32(want, uri_run(Hex.uri_decode, ROW[k][1], coded, cap));
        }
    }
    TEST_ASSERT_EQUAL_INT32(5, uri_run(Hex.uri_decode, "a%2f%2Fb+", 9u, EMBED_SIZEOF(uri_out)));
    TEST_ASSERT_EQUAL_STRING("a//b+", uri_out);
}

// A '%' with no two digits after it is not an escape. The escape of a NUL ends the text early. Both are a refusal.
void test_a_bad_uri_escape_is_refused(void)
{
    static const char *const BAD[] = {"%", "a%", "a%4", "%g0", "%0g", "a%00b", "%%41", "x% 1"};
    for (unsigned k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        // Explicit cast narrows the length of a text above
        TEST_ASSERT_EQUAL_INT32_MESSAGE(
            -1,
            uri_run(Hex.uri_decode, BAD[k],
                    (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = BAD[k], .cap = MMGR_CARCER_MAX),
                    EMBED_SIZEOF(uri_out)),
            BAD[k]);
    }
    // The digits after the end of the text are not a part of it.
    TEST_ASSERT_EQUAL_INT32(-1, uri_run(Hex.uri_decode, "%41", 2u, EMBED_SIZEOF(uri_out)));
}

// An odd-length run cannot be whole bytes. Thus it is refused before anything is written.
void test_decode_refuses_odd_length(void)
{
    embed_u8 back[4] = {0xEE, 0xEE, 0xEE, 0xEE};
    HexV.io.text = "abc";
    HexV.io.n = 3;
    HexV.io.bytes = back;
    HexV.io.cap = (embed_u32)EMBED_SIZEOF(back);
    Hex.decode(hex_work);
    TEST_ASSERT_EQUAL_INT32(-1, HexV.i32);
    TEST_ASSERT_EQUAL_UINT8(0xEEu, back[0]); // untouched
}

// A result larger than the destination is refused without writing anything.
void test_decode_refuses_overflow(void)
{
    embed_u8 back[2] = {0xEE, 0xEE};
    HexV.io.text = "00112233";
    HexV.io.n = 8;
    HexV.io.bytes = back;
    HexV.io.cap = (embed_u32)EMBED_SIZEOF(back);
    Hex.decode(hex_work);
    TEST_ASSERT_EQUAL_INT32(-1, HexV.i32);
    TEST_ASSERT_EQUAL_UINT8(0xEEu, back[0]);
}

// u32 writes the form an HTTP/1.1 chunk size line takes (RFC 9112 sec 7.1): lowercase, most
// significant digit first, no 0x prefix, no leading zeros - and zero is a single "0", not empty.
void test_u32_is_the_chunk_size_form(void)
{
    char out[8];

    HexV.args.v = 0u;
    HexV.io.out = out;
    Hex.u32(hex_work);
    TEST_ASSERT_EQUAL_UINT8(1u, HexV.u8);
    TEST_ASSERT_EQUAL_MEMORY("0", out, 1);

    HexV.args.v = 0x1Au;
    HexV.io.out = out;
    Hex.u32(hex_work);
    TEST_ASSERT_EQUAL_UINT8(2u, HexV.u8);
    TEST_ASSERT_EQUAL_MEMORY("1a", out, 2);

    HexV.args.v = 0xFFFFFFFFu;
    HexV.io.out = out;
    Hex.u32(hex_work);
    TEST_ASSERT_EQUAL_UINT8(8u, HexV.u8);
    TEST_ASSERT_EQUAL_MEMORY("ffffffff", out, 8);
}
