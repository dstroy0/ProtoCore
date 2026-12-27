// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the CNC DNC drip-feed codec (services/machine_tool/dnc/dnc.h).
//
// The main case is `test_eia_letters_and_digits_are_derived`. EIA RS-244 builds a letter or a digit from a zone
// (channels 6 and 7), the BCD digit (channels 1 to 4) and odd parity in channel 5. The case computes all 35 codes again
// from that construction, and not from the module's table. Thus it catches a single mistyped hole pattern.
//
// The case test_eia_codes_carry_odd_parity holds the whole table, punctuation included, to the parity rule of the tape
// code. The case test_iso_parity_is_even holds the ISO/RS-358 side to its own rule. The framing cases follow RS-274 /
// ISO 6983: the '%' rewind stop bounds a program, and its blocks end at End-of-Block.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/dnc/dnc/dnc.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// Set bits in v: the count that the parity rules use.
static unsigned popcount8(embed_u8 v)
{
    unsigned n = 0;
    while (v)
    {
        n++;
        v = (embed_u8)(v & (v - 1u));
    }
    return n;
}

// Every ASCII character this tape code represents. Thus a property holds over the whole table.
static const char DNC_CHARS[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ .-+/\t%";

// EIA RS-244 has odd parity in channel 5 (0x10). Every code on the tape carries an odd number of punched holes. Thus a
// reader detects a dropped one.
void test_eia_codes_carry_odd_parity(void)
{
    for (const char *p = DNC_CHARS; *p; p++)
    {
        const embed_u8 e = protocore_dnc_iso_to_eia(*p);
        TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(0xFF, e, p);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, popcount8(e) & 1u, p);
    }
}

// The construction of the code table:
//
// ```
//   digits 1..9  channels 1..4 hold the BCD digit; 0 is channel 6 alone (0x20)
//   A..I         zone channels 6 and 7 (0x60) plus the BCD digits 1..9
//   J..R         zone channel 7 (0x40) plus the BCD digits 1..9
//   S..Z         zone channel 6 (0x20) plus the BCD digits 2..9
// ```
//
// Then channel 5 (0x10) gets a hole when the count so far is even. Thus every code is odd.
static embed_u8 eia_expected(embed_u8 zone, embed_u8 bcd)
{
    const embed_u8 base = (embed_u8)(zone | bcd);
    return (popcount8(base) & 1u) ? base : (embed_u8)(base | 0x10u);
}

void test_eia_letters_and_digits_are_derived(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x20, protocore_dnc_iso_to_eia('0')); // digit 0 is channel 6 alone
    for (embed_u8 d = 1; d <= 9; d++)
    {
        TEST_ASSERT_EQUAL_HEX8(eia_expected(0x00, d), protocore_dnc_iso_to_eia((char)('0' + d)));
    }
    for (embed_u8 d = 1; d <= 9; d++) // A..I
    {
        TEST_ASSERT_EQUAL_HEX8(eia_expected(0x60, d), protocore_dnc_iso_to_eia((char)('A' + d - 1)));
    }
    for (embed_u8 d = 1; d <= 9; d++) // J..R
    {
        TEST_ASSERT_EQUAL_HEX8(eia_expected(0x40, d), protocore_dnc_iso_to_eia((char)('J' + d - 1)));
    }
    for (embed_u8 d = 2; d <= 9; d++) // S..Z
    {
        TEST_ASSERT_EQUAL_HEX8(eia_expected(0x20, d), protocore_dnc_iso_to_eia((char)('S' + d - 2)));
    }
}

// Translation is one-to-one: every character round-trips, and no two characters share a code. Thus a
// decoded tape cannot name a different character to the one punched.
void test_eia_translation_is_a_bijection(void)
{
    for (const char *p = DNC_CHARS; *p; p++)
    {
        const embed_u8 e = protocore_dnc_iso_to_eia(*p);
        TEST_ASSERT_EQUAL_CHAR_MESSAGE(*p, protocore_dnc_eia_to_iso(e), p);
        for (const char *q = p + 1; *q; q++)
        {
            TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(e, protocore_dnc_iso_to_eia(*q), q);
        }
    }
}

// EIA has no lowercase and no ':' '(' ')'. A character with no hole pattern fails closed, and does not punch something
// else. An unknown code decodes to 0, the blank/runout answer.
void test_eia_refuses_characters_it_has_no_code_for(void)
{
    static const char NONE[] = "abcz:()#*";
    for (const char *p = NONE; *p; p++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xFF, protocore_dnc_iso_to_eia(*p), p);
    }
    TEST_ASSERT_EQUAL_CHAR(0, protocore_dnc_eia_to_iso(0x00)); // blank tape
    TEST_ASSERT_EQUAL_CHAR(0, protocore_dnc_eia_to_iso(0x7F)); // DEL / rubout runout
}

// The '%' rewind stop of RS-274 is EIA End-of-Record, and End-of-Block is channel 8 alone.
void test_eia_special_codes(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x0B, DNC_EIA_EOR);
    TEST_ASSERT_EQUAL_HEX8(0x80, DNC_EIA_EOB);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)DNC_EIA_EOR, protocore_dnc_iso_to_eia('%'));
    TEST_ASSERT_EQUAL_CHAR('%', protocore_dnc_eia_to_iso((embed_u8)DNC_EIA_EOR));
}

// The ISO tape convention (RS-358) is even parity in bit 7. The parity bit is 1 exactly when the seven data bits hold
// an odd number of ones. The data bits themselves do not change.
void test_iso_parity_is_even(void)
{
    for (unsigned c = 0; c < 128u; c++)
    {
        const embed_u8 out = protocore_dnc_iso_add_parity((embed_u8)c);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)c, (embed_u8)(out & 0x7Fu));
        TEST_ASSERT_EQUAL_UINT(0u, popcount8(out) & 1u);
    }
    // The call ignores bit 7 of the input. Thus parity added twice is the same as parity added once.
    for (unsigned c = 0; c < 256u; c++)
    {
        const embed_u8 once = protocore_dnc_iso_add_parity((embed_u8)c);
        TEST_ASSERT_EQUAL_HEX8(once, protocore_dnc_iso_add_parity(once));
    }
}

// XON (DC1) and XOFF (DC3) are the software flow-control pair. XOFF pauses the pump, XON resumes
// it, and any other byte is inbound data the caller keeps.
void test_xon_xoff_flow_state(void)
{
    DncFlow f;
    protocore_dnc_flow_init(&f);
    TEST_ASSERT_TRUE(protocore_dnc_flow_can_send(&f));

    TEST_ASSERT_TRUE(protocore_dnc_flow_feed(&f, (embed_u8)DNC_XOFF));
    TEST_ASSERT_FALSE(protocore_dnc_flow_can_send(&f));

    TEST_ASSERT_FALSE(protocore_dnc_flow_feed(&f, 'G')); // ordinary data, still paused
    TEST_ASSERT_FALSE(protocore_dnc_flow_can_send(&f));

    TEST_ASSERT_TRUE(protocore_dnc_flow_feed(&f, (embed_u8)DNC_XON));
    TEST_ASSERT_TRUE(protocore_dnc_flow_can_send(&f));

    // Repeats are idempotent: two XOFFs still take one XON.
    TEST_ASSERT_TRUE(protocore_dnc_flow_feed(&f, (embed_u8)DNC_XOFF));
    TEST_ASSERT_TRUE(protocore_dnc_flow_feed(&f, (embed_u8)DNC_XOFF));
    TEST_ASSERT_TRUE(protocore_dnc_flow_feed(&f, (embed_u8)DNC_XON));
    TEST_ASSERT_TRUE(protocore_dnc_flow_can_send(&f));

    TEST_ASSERT_EQUAL_HEX8(0x11, DNC_XON);  // DC1
    TEST_ASSERT_EQUAL_HEX8(0x13, DNC_XOFF); // DC3
}

// An ISO block is the line's 7-bit characters followed by End-of-Block, which is LF; the CR the
// crlf option adds precedes it.
void test_iso_block_framing(void)
{
    static const char LINE[] = "G01X10.5";
    embed_u8 out[32];

    DncCfg cfg = {DNC_CODE_ISO, EMBED_FALSE, EMBED_FALSE, 0};
    embed_word n = protocore_dnc_encode_block(&cfg, LINE, EMBED_SIZEOF(LINE) - 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(LINE) - 1 + 1, n);
    TEST_ASSERT_EQUAL_MEMORY(LINE, out, EMBED_SIZEOF(LINE) - 1);
    TEST_ASSERT_EQUAL_HEX8(0x0A, out[n - 1]);

    cfg.crlf = EMBED_TRUE;
    n = protocore_dnc_encode_block(&cfg, LINE, EMBED_SIZEOF(LINE) - 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(LINE) - 1 + 2, n);
    TEST_ASSERT_EQUAL_HEX8(0x0D, out[n - 2]);
    TEST_ASSERT_EQUAL_HEX8(0x0A, out[n - 1]);
}

// With the parity option every emitted octet, the End-of-Block included, carries even parity.
void test_iso_block_carries_parity(void)
{
    static const char LINE[] = "N10G01";
    embed_u8 out[32];
    DncCfg cfg = {DNC_CODE_ISO, EMBED_TRUE, EMBED_TRUE, 0};
    const embed_word n = protocore_dnc_encode_block(&cfg, LINE, EMBED_SIZEOF(LINE) - 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(LINE) - 1 + 2, n);
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, popcount8(out[i]) & 1u);
        TEST_ASSERT_EQUAL_HEX8(protocore_dnc_iso_add_parity(out[i]), out[i]);
    }
    // CR is 0x0D, three bits, and thus its parity bit is 1. LF is 0x0A, two bits, and thus its parity bit is 0.
    TEST_ASSERT_EQUAL_HEX8(0x8D, out[n - 2]);
    TEST_ASSERT_EQUAL_HEX8(0x0A, out[n - 1]);
}

// An EIA block is the translated characters followed by End-of-Block 0x80.
void test_eia_block_framing(void)
{
    static const char LINE[] = "G01";
    embed_u8 out[32];
    DncCfg cfg = {DNC_CODE_EIA, EMBED_FALSE, EMBED_FALSE, 0};
    const embed_word n = protocore_dnc_encode_block(&cfg, LINE, EMBED_SIZEOF(LINE) - 1, out, EMBED_SIZEOF(out));

    TEST_ASSERT_EQUAL_UINT(4u, n);
    TEST_ASSERT_EQUAL_HEX8(protocore_dnc_iso_to_eia('G'), out[0]);
    TEST_ASSERT_EQUAL_HEX8(protocore_dnc_iso_to_eia('0'), out[1]);
    TEST_ASSERT_EQUAL_HEX8(protocore_dnc_iso_to_eia('1'), out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x80, out[3]);
}

// A block with a character that has no EIA code emits nothing. A reader would take a partial block on tape for a
// different, valid one.
void test_eia_block_fails_closed(void)
{
    embed_u8 out[32];
    DncCfg cfg = {DNC_CODE_EIA, EMBED_FALSE, EMBED_FALSE, 0};
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&cfg, "G01(comment)", 12, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&cfg, "g01", 3, out, EMBED_SIZEOF(out)));
}

// A buffer that cannot hold the line and its End-of-Block writes nothing.
void test_block_refuses_a_short_buffer(void)
{
    embed_u8 out[4];
    DncCfg iso = {DNC_CODE_ISO, EMBED_FALSE, EMBED_FALSE, 0};
    TEST_ASSERT_EQUAL_UINT(4u, protocore_dnc_encode_block(&iso, "G01", 3, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&iso, "G01", 3, out, 3)); // no room for the LF
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&iso, "G01", 3, out, 0));

    DncCfg eia = {DNC_CODE_EIA, EMBED_FALSE, EMBED_FALSE, 0};
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&eia, "G01", 3, out, 3));
}

// The rewind stop that opens and closes a program: '%' in ISO, End-of-Record in EIA, each followed
// by an End-of-Block. Start and end are the same octets.
void test_program_marker(void)
{
    embed_u8 out[8];

    DncCfg iso = {DNC_CODE_ISO, EMBED_FALSE, EMBED_FALSE, 0};
    TEST_ASSERT_EQUAL_UINT(2u, protocore_dnc_encode_marker(&iso, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8('%', out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x0A, out[1]);

    iso.even_parity = EMBED_TRUE; // '%' is 0x25, three bits. Thus its parity bit is 1
    TEST_ASSERT_EQUAL_UINT(2u, protocore_dnc_encode_marker(&iso, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(0xA5, out[0]);

    DncCfg eia = {DNC_CODE_EIA, EMBED_FALSE, EMBED_FALSE, 0};
    TEST_ASSERT_EQUAL_UINT(2u, protocore_dnc_encode_marker(&eia, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(0x0B, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x80, out[1]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_marker(&eia, out, 1));

    // A buffer of no octets holds no marker in either code.
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_marker(&eia, out, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_marker(&iso, out, 0));
}

// With CR LF, an ISO block needs room for the CR and for the LF. A buffer short of either writes nothing.
void test_crlf_block_refuses_a_short_buffer(void)
{
    embed_u8 out[8];
    DncCfg iso = {.code = DNC_CODE_ISO, .crlf = EMBED_TRUE};
    TEST_ASSERT_EQUAL_UINT(5u, protocore_dnc_encode_block(&iso, "G01", 3, out, 5));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&iso, "G01", 3, out, 4)); // no room for the LF
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_block(&iso, "G01", 3, out, 3)); // no room for the CR
}

// The leader is runout: leader_len NUL octets, which the reader skips until the first '%'.
void test_leader_runout(void)
{
    embed_u8 out[16];
    DncCfg cfg = {DNC_CODE_ISO, EMBED_FALSE, EMBED_FALSE, 8};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(8u, protocore_dnc_encode_leader(&cfg, out, EMBED_SIZEOF(out)));
    for (embed_word i = 0; i < 8; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, out[i]);
    }
    TEST_ASSERT_EQUAL_HEX8(0xAA, out[8]); // nothing past the leader changed

    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_leader(&cfg, out, 7));

    cfg.leader_len = 0;
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnc_encode_leader(&cfg, out, EMBED_SIZEOF(out)));
}

// The decoder reports the two '%' markers as program start and program end, and hands back each
// block between them once its End-of-Block arrives.
void test_decoder_reports_markers_and_lines(void)
{
    static const char STREAM[] = "%\nN10G01\nN20X5\n%\n";
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);

    int starts = 0, ends = 0, lines = 0;
    char first[PROTOCORE_DNC_LINE_MAX + 1] = {0};
    char second[PROTOCORE_DNC_LINE_MAX + 1] = {0};
    for (embed_word i = 0; i < EMBED_SIZEOF(STREAM) - 1; i++)
    {
        const DncEvent ev = protocore_dnc_decode_feed(&d, (embed_u8)STREAM[i]);
        if (ev == DNC_EV_PROG_START)
        {
            starts++;
        }
        else if (ev == DNC_EV_PROG_END)
        {
            ends++;
        }
        else if (ev == DNC_EV_LINE)
        {
            lines++;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (lines == 1 ? first : second), .src = (d.line),
                       .bytes = ((embed_word)d.len + 1u));
        }
    }
    TEST_ASSERT_EQUAL_INT(1, starts);
    TEST_ASSERT_EQUAL_INT(1, ends);
    TEST_ASSERT_EQUAL_INT(2, lines);
    TEST_ASSERT_EQUAL_STRING("N10G01", first);
    TEST_ASSERT_EQUAL_STRING("N20X5", second);
}

// The decoder skips leader NULs, the CR of a CR LF pair, and DEL runout. Thus they never join a block.
void test_decoder_skips_runout(void)
{
    static const embed_u8 STREAM[] = {0x00, 0x00, 0x7F, 'G', '0', '1', 0x0D, 0x0A};
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);

    DncEvent last = DNC_EV_NONE;
    for (embed_word i = 0; i < EMBED_SIZEOF(STREAM); i++)
    {
        last = protocore_dnc_decode_feed(&d, STREAM[i]);
    }
    TEST_ASSERT_EQUAL_INT(DNC_EV_LINE, last);
    TEST_ASSERT_EQUAL_STRING("G01", d.line);
    TEST_ASSERT_EQUAL_UINT16(3u, d.len);
}

// An End-of-Block with nothing before it is a blank block, and not an empty line. A leader or a stray CR LF must not
// deliver one.
void test_decoder_ignores_a_blank_block(void)
{
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);
    TEST_ASSERT_EQUAL_INT(DNC_EV_NONE, protocore_dnc_decode_feed(&d, '\n'));
    TEST_ASSERT_EQUAL_INT(DNC_EV_NONE, protocore_dnc_decode_feed(&d, '\n'));
}

// The decoder drops a block longer than its line buffer whole, and reports it once, at its End-of-Block. The next block
// decodes normally.
void test_decoder_drops_an_overlong_block(void)
{
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);

    for (int i = 0; i < PROTOCORE_DNC_LINE_MAX + 10; i++)
    {
        TEST_ASSERT_EQUAL_INT(DNC_EV_NONE, protocore_dnc_decode_feed(&d, 'X'));
    }
    TEST_ASSERT_EQUAL_INT(DNC_EV_OVERFLOW, protocore_dnc_decode_feed(&d, '\n'));

    TEST_ASSERT_EQUAL_INT(DNC_EV_NONE, protocore_dnc_decode_feed(&d, 'G'));
    TEST_ASSERT_EQUAL_INT(DNC_EV_LINE, protocore_dnc_decode_feed(&d, '\n'));
    TEST_ASSERT_EQUAL_STRING("G", d.line);
}

// A block exactly the buffer's length still fits.
void test_decoder_accepts_a_full_length_block(void)
{
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);
    for (int i = 0; i < PROTOCORE_DNC_LINE_MAX; i++)
    {
        TEST_ASSERT_EQUAL_INT(DNC_EV_NONE, protocore_dnc_decode_feed(&d, 'X'));
    }
    TEST_ASSERT_EQUAL_INT(DNC_EV_LINE, protocore_dnc_decode_feed(&d, '\n'));
    TEST_ASSERT_EQUAL_UINT16((embed_u16)PROTOCORE_DNC_LINE_MAX, d.len);
}

// The decoder strips the ISO parity bit. Thus a parity-punched tape decodes to the same characters an
// unpunched one does.
void test_decoder_strips_iso_parity(void)
{
    static const char LINE[] = "N10G01X5.5";
    embed_u8 tape[32];
    DncCfg cfg = {DNC_CODE_ISO, EMBED_TRUE, EMBED_TRUE, 0};
    const embed_word n = protocore_dnc_encode_block(&cfg, LINE, EMBED_SIZEOF(LINE) - 1, tape, EMBED_SIZEOF(tape));
    TEST_ASSERT_TRUE(n > 0);

    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);
    DncEvent last = DNC_EV_NONE;
    for (embed_word i = 0; i < n; i++)
    {
        last = protocore_dnc_decode_feed(&d, tape[i]);
    }
    TEST_ASSERT_EQUAL_INT(DNC_EV_LINE, last);
    TEST_ASSERT_EQUAL_STRING(LINE, d.line);
}

// A whole program, encoded and decoded back, in either tape code. The markers bound it, and the blocks come back as the
// lines that went in.
void test_program_round_trip(void)
{
    static const char *const PROGRAM[] = {"O1234", "N10G21G90", "N20G01X10.5Y-3.25F200", "N30M30"};
    static const DncCode CODES[] = {DNC_CODE_ISO, DNC_CODE_EIA};

    for (embed_word c = 0; c < 2; c++)
    {
        embed_u8 tape[512];
        embed_word n = 0;
        DncCfg cfg = {CODES[c], (embed_bool)(CODES[c] == DNC_CODE_ISO), EMBED_FALSE, 4};

        n += protocore_dnc_encode_leader(&cfg, tape + n, EMBED_SIZEOF(tape) - n);
        n += protocore_dnc_encode_marker(&cfg, tape + n, EMBED_SIZEOF(tape) - n);
        for (embed_word i = 0; i < 4; i++)
        {
            const embed_word w = protocore_dnc_encode_block(
                &cfg, PROGRAM[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (PROGRAM[i]), .cap = MMGR_CARCER_MAX),
                tape + n, EMBED_SIZEOF(tape) - n);
            TEST_ASSERT_TRUE_MESSAGE(w > 0, PROGRAM[i]);
            n += w;
        }
        n += protocore_dnc_encode_marker(&cfg, tape + n, EMBED_SIZEOF(tape) - n);

        DncDecoder d;
        protocore_dnc_decode_init(&d, CODES[c]);
        embed_word got = 0;
        int starts = 0, ends = 0;
        for (embed_word i = 0; i < n; i++)
        {
            const DncEvent ev = protocore_dnc_decode_feed(&d, tape[i]);
            if (ev == DNC_EV_LINE)
            {
                TEST_ASSERT_TRUE(got < 4);
                TEST_ASSERT_EQUAL_STRING(PROGRAM[got], d.line);
                got++;
            }
            else if (ev == DNC_EV_PROG_START)
            {
                starts++;
            }
            else if (ev == DNC_EV_PROG_END)
            {
                ends++;
            }
        }
        TEST_ASSERT_EQUAL_UINT(4u, got);
        TEST_ASSERT_EQUAL_INT(1, starts);
        TEST_ASSERT_EQUAL_INT(1, ends);
    }
}

// A marker discards whatever partial block preceded it: the rewind stop stands alone.
void test_marker_discards_a_partial_block(void)
{
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_ISO);
    (void)protocore_dnc_decode_feed(&d, 'G');
    (void)protocore_dnc_decode_feed(&d, '0');
    TEST_ASSERT_EQUAL_INT(DNC_EV_PROG_START, protocore_dnc_decode_feed(&d, '%'));
    TEST_ASSERT_EQUAL_UINT16(0u, d.len);

    TEST_ASSERT_EQUAL_INT(DNC_EV_NONE, protocore_dnc_decode_feed(&d, 'X'));
    TEST_ASSERT_EQUAL_INT(DNC_EV_LINE, protocore_dnc_decode_feed(&d, '\n'));
    TEST_ASSERT_EQUAL_STRING("X", d.line);
}

// In the forward program stream 0x13 is the EIA code for '3', not DC3: flow control rides the
// reverse channel. Thus the decoder must not swallow it.
void test_eia_decoder_does_not_filter_flow_bytes(void)
{
    DncDecoder d;
    protocore_dnc_decode_init(&d, DNC_CODE_EIA);
    TEST_ASSERT_EQUAL_HEX8(0x13, protocore_dnc_iso_to_eia('3'));

    (void)protocore_dnc_decode_feed(&d, 0x13); // '3'
    TEST_ASSERT_EQUAL_INT(DNC_EV_LINE, protocore_dnc_decode_feed(&d, (embed_u8)DNC_EIA_EOB));
    TEST_ASSERT_EQUAL_STRING("3", d.line);
}
