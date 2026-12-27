// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for UTF-8 well-formedness (shared/utf8/utf8.h).
//
// RFC 3629 sec 3 gives the octet sequences of UTF-8. Sec 10 names what a decoder must refuse: an overlong form, a
// surrogate, and a value above U+10FFFF. A decoder that takes C0 AF as "/" lets a path go past its check. Thus each
// case has the octets that the RFC prints.
//
// RFC 6455 sec 8.1: a WebSocket end fails the connection for a text message that is not UTF-8.

#include "shared/utf8/utf8.h"

#include <unity.h>

static embed_u8 utf8_work[16]; // the borrow an entry takes; Utf8 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_bool ok_of(const void *p, embed_word n)
{
    Utf8V.args.s = (const embed_u8 *)p;
    Utf8V.args.n = n;
    Utf8.valid(utf8_work);
    return Utf8V.ok;
}

// RFC 3629 sec 3, the four well-formed lengths, at their lowest legal code point each:
//
// ```
//   U+0000    00
//   U+0080    C2 80
//   U+0800    E0 A0 80
//   U+10000   F0 90 80 80
// ```
void test_shortest_form_boundaries_are_accepted(void)
{
    TEST_ASSERT_TRUE(ok_of("\x00", 1));
    TEST_ASSERT_TRUE(ok_of("\xC2\x80", 2));
    TEST_ASSERT_TRUE(ok_of("\xE0\xA0\x80", 3));
    TEST_ASSERT_TRUE(ok_of("\xF0\x90\x80\x80", 4));
}

// ...and at their highest: U+007F, U+07FF, U+FFFF, U+10FFFF.
void test_upper_boundaries_are_accepted(void)
{
    TEST_ASSERT_TRUE(ok_of("\x7F", 1));
    TEST_ASSERT_TRUE(ok_of("\xDF\xBF", 2));
    TEST_ASSERT_TRUE(ok_of("\xEF\xBF\xBF", 3));
    TEST_ASSERT_TRUE(ok_of("\xF4\x8F\xBF\xBF", 4));
}

// sec 10: a decoder refuses a form with more octets than the shortest one. U+002F and U+007F need one octet, U+07FF
// needs two, and U+FFFF needs three.
void test_overlong_forms_are_refused(void)
{
    TEST_ASSERT_FALSE(ok_of("\xC0\xAF", 2));
    TEST_ASSERT_FALSE(ok_of("\xC1\xBF", 2));
    TEST_ASSERT_FALSE(ok_of("\xE0\x80\xAF", 3));
    TEST_ASSERT_FALSE(ok_of("\xE0\x9F\xBF", 3));
    TEST_ASSERT_FALSE(ok_of("\xF0\x80\x80\xAF", 4));
    TEST_ASSERT_FALSE(ok_of("\xF0\x8F\xBF\xBF", 4));
}

// sec 3: UTF-8 has no form for U+D800 to U+DFFF. ED A0 80 would be U+D800, and ED BF BF would be U+DFFF. The code point
// on each side of the range has a form.
void test_surrogates_are_refused(void)
{
    TEST_ASSERT_FALSE(ok_of("\xED\xA0\x80", 3)); // U+D800, first surrogate
    TEST_ASSERT_FALSE(ok_of("\xED\xBF\xBF", 3)); // U+DFFF, last surrogate
    TEST_ASSERT_TRUE(ok_of("\xED\x9F\xBF", 3));  // U+D7FF, just below
    TEST_ASSERT_TRUE(ok_of("\xEE\x80\x80", 3));  // U+E000, just above
}

// RFC 3629 sec 3: "characters from the U+0000..U+10FFFF range" have an encoding. F4 90 80 80 would be U+110000.
void test_above_max_code_point_is_refused(void)
{
    TEST_ASSERT_FALSE(ok_of("\xF4\x90\x80\x80", 4));
    TEST_ASSERT_FALSE(ok_of("\xF5\x80\x80\x80", 4)); // F5..FF can never start a sequence
    TEST_ASSERT_FALSE(ok_of("\xFF", 1));
}

// A continuation octet cannot start a sequence, and a lead octet needs its full tail.
void test_stray_and_truncated_sequences_are_refused(void)
{
    TEST_ASSERT_FALSE(ok_of("\x80", 1)); // continuation with no lead
    TEST_ASSERT_FALSE(ok_of("\xBF", 1));
    TEST_ASSERT_FALSE(ok_of("\xC2", 1));         // a lead with no tail
    TEST_ASSERT_FALSE(ok_of("\xE0\xA0", 2));     // three-octet lead, one short
    TEST_ASSERT_FALSE(ok_of("\xF0\x90\x80", 3)); // four-octet lead, one short
    TEST_ASSERT_FALSE(ok_of("\xC2\x41", 2));     // tail is not a continuation
}

// One text with sequences of one to four octets.
void test_mixed_text_is_accepted(void)
{
    static const char S[] = "ok \xC2\xA3 \xE2\x82\xAC \xF0\x9F\x92\xA9 end";
    TEST_ASSERT_TRUE(ok_of(S, EMBED_SIZEOF(S) - 1));
}

// The length of the caller bounds the read. Thus the call reads no octet behind it.
void test_length_bounds_the_walk(void)
{
    static const char S[] = "a\xC2\xA3";
    TEST_ASSERT_TRUE(ok_of(S, 1));  // just the 'a'
    TEST_ASSERT_FALSE(ok_of(S, 2)); // 'a' plus a lead with no tail
    TEST_ASSERT_TRUE(ok_of(S, 3));  // the whole thing
}

// A run with no octets is UTF-8.
void test_empty_run_is_valid(void)
{
    TEST_ASSERT_TRUE(ok_of("", 0));
}

// The UTF-16LE form of @p text in @p out, with @p cap octets. The result is in Utf8V.
static void utf16_of(const char *text, embed_u8 *out, embed_word cap, embed_bool upper)
{
    Utf8V.utf16_args.text = text;
    Utf8V.utf16_args.out = out;
    Utf8V.utf16_args.cap = cap;
    Utf8V.utf16_args.upper = upper;
    Utf8.to_utf16le(utf8_work);
}

// RFC 2781 sec 2.1: a point below U+10000 is one unit. Another point is a pair: 0xD800 plus the high ten bits of the
// point less 0x10000, then 0xDC00 plus the low ten bits. Sec 3.2 puts the low octet of a unit first in UTF-16LE. Sec 5
// prints the example U+12345, which is D808 DF45.
void test_utf16le_has_one_unit_or_a_pair(void)
{
    static const struct
    {
        const char *text;
        embed_word length;
        embed_u8 units[8];
    } ROWS[] = {{"", 0u, {0u}},
                {"Az", 4u, {0x41u, 0x00u, 0x7Au, 0x00u}},
                {"\xC3\xBC", 2u, {0xFCu, 0x00u}},
                {"\xE2\x82\xAC", 2u, {0xACu, 0x20u}},
                {"\xEF\xBF\xBF", 2u, {0xFFu, 0xFFu}},
                {"\xF0\x90\x80\x80", 4u, {0x00u, 0xD8u, 0x00u, 0xDCu}},
                {"\xF0\x92\x8D\x85", 4u, {0x08u, 0xD8u, 0x45u, 0xDFu}},
                {"\xF4\x8F\xBF\xBF", 4u, {0xFFu, 0xDBu, 0xFFu, 0xDFu}}};
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        embed_u8 out[8] = {0u};
        utf16_of(ROWS[row].text, out, EMBED_SIZEOF(out), EMBED_FALSE);
        TEST_ASSERT_TRUE(Utf8V.ok);
        TEST_ASSERT_EQUAL_size_t(ROWS[row].length, Utf8V.n);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(ROWS[row].units, out, EMBED_SIZEOF(out));
        // With no place for the result, the call gives the same length
        utf16_of(ROWS[row].text, EMBED_NULL, 0u, EMBED_FALSE);
        TEST_ASSERT_TRUE(Utf8V.ok);
        TEST_ASSERT_EQUAL_size_t(ROWS[row].length, Utf8V.n);
    }
    utf16_of(EMBED_NULL, EMBED_NULL, 0u, EMBED_FALSE);
    TEST_ASSERT_TRUE(Utf8V.ok);
    TEST_ASSERT_EQUAL_size_t(0u, Utf8V.n);
}

// The call cuts no result: a result that does not fit has length 0. A text that is not UTF-8 has no result.
void test_utf16le_gives_the_whole_text_or_none(void)
{
    static const char *const BAD[] = {"\xFC", "a\x80", "\xC0\xAF", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xE2\x82"};
    embed_u8 out[6];
    for (embed_word row = 0u; row < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); row++)
    {
        utf16_of(BAD[row], out, EMBED_SIZEOF(out), EMBED_FALSE);
        TEST_ASSERT_FALSE(Utf8V.ok);
        TEST_ASSERT_EQUAL_size_t(0u, Utf8V.n);
    }
    utf16_of("a\xF0\x90\x80\x80", out, 6u, EMBED_FALSE);
    TEST_ASSERT_TRUE(Utf8V.ok);
    utf16_of("a\xF0\x90\x80\x80", out, 5u, EMBED_FALSE);
    TEST_ASSERT_FALSE(Utf8V.ok);
    TEST_ASSERT_EQUAL_size_t(0u, Utf8V.n);
    utf16_of("ab", out, 3u, EMBED_FALSE);
    TEST_ASSERT_FALSE(Utf8V.ok);
}

// UnicodeData.txt gives the capital letter of each letter. U+00FC has U+00DC, and U+00FF has U+0178. U+0142 has U+0141.
// U+03C9 has U+03A9, and U+0451 has U+0401. The simple mapping has none for U+00DF, U+00F7 and U+0149.
void test_utf16le_gives_capital_letters(void)
{
    static const embed_u8 WANT[] = {0x41, 0x00, 0x5A, 0x00, 0x7B, 0x00, 0xDC, 0x00, 0x78, 0x01, 0x41, 0x01, 0xA9,
                                    0x03, 0x01, 0x04, 0xDF, 0x00, 0xF7, 0x00, 0x49, 0x01, 0x41, 0x01, 0xDC, 0x00};
    static const char TEXT[] = "az{"
                               "\xC3\xBC\xC3\xBF\xC5\x82\xCF\x89\xD1\x91"
                               "\xC3\x9F\xC3\xB7\xC5\x89"
                               "\xC5\x81\xC3\x9C";
    embed_u8 out[EMBED_SIZEOF(WANT)];
    utf16_of(TEXT, out, EMBED_SIZEOF(out), EMBED_TRUE);
    TEST_ASSERT_TRUE(Utf8V.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), Utf8V.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}
