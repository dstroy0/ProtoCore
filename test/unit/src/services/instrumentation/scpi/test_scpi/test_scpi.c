// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SCPI / IEEE 488.2 codec (services/instrumentation/scpi/scpi.h).
//
// The main case is test_scpi99_exact_short_or_long_form_only. SCPI-99 Volume 1 sec 6.2.1 states the rule: a SCPI
// instrument accepts only the exact short and the exact long forms. A header that is neither of them causes an error.
// Every other truncation is a different command. An instrument that accepts one agrees, with no report, to do a thing
// that the controller did not ask for. The case walks the short form of a pattern, its long form, and every truncation
// between them.
//
// The status model comes from SCPI-99 Volume 2 sec 21.8. Sec 21.8.1 gives the overflow rule of the queue and its empty
// response verbatim. Sec 21.8.9 through 21.8.12 give the number ranges, and the ESR bit that each class sets. The
// special numeric values are Volume 1 sec 7.2.1.4 and 7.2.1.5.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "services/instrumentation/scpi/scpi.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// SCPI-99 Vol 1 sec 6.2.1. "SYSTem" has short form "SYST" and long form "SYSTEM". The parser accepts no form between
// them, and no form past the long form.
void test_scpi99_exact_short_or_long_form_only(void)
{
    static const char *const ACCEPT[] = {"SYST:ERR?", "SYSTEM:ERROR?", "SYST:ERROR?", "SYSTEM:ERR?",
                                         "syst:err?", "SySt:ErR?"}; // sec 6.2.1: matching is case-insensitive
    for (embed_word i = 0; i < EMBED_SIZEOF(ACCEPT) / EMBED_SIZEOF(ACCEPT[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(
            protocore_scpi_match(ACCEPT[i],
                                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ACCEPT[i]), .cap = MMGR_CARCER_MAX),
                                 "SYSTem:ERRor?"),
            ACCEPT[i]);
    }

    static const char *const REJECT[] = {
        "SY:ERR?",      // Shorter than the short form.
        "SYS:ERR?",     // One character short of the short form.
        "SYSTE:ERR?",   // Between the short and the long form.
        "SYSTEMS:ERR?", // Past the long form.

        "SYST:ER?",     // The second node, truncated below its short form.
        "SYST:ERRO?",   // The second node, between its forms.
        "SYST:ERRORS?", // Past the long form of the second node.
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(REJECT) / EMBED_SIZEOF(REJECT[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(
            protocore_scpi_match(REJECT[i],
                                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (REJECT[i]), .cap = MMGR_CARCER_MAX),
                                 "SYSTem:ERRor?"),
            REJECT[i]);
    }
}

// A query is a distinct command from the setting of the same name. Thus the '?' must agree on both
// sides, and the node depth must agree too.
void test_query_marker_and_depth_must_agree(void)
{
    TEST_ASSERT_FALSE(protocore_scpi_match("SYST:ERR", 8, "SYSTem:ERRor?"));
    TEST_ASSERT_FALSE(protocore_scpi_match("SYST:ERR?", 9, "SYSTem:ERRor"));
    TEST_ASSERT_TRUE(protocore_scpi_match("SOUR:VOLT", 9, "SOURce:VOLTage"));

    TEST_ASSERT_FALSE(protocore_scpi_match("SOUR", 4, "SOURce:VOLTage"));           // too shallow
    TEST_ASSERT_FALSE(protocore_scpi_match("SOUR:VOLT:LEV", 13, "SOURce:VOLTage")); // too deep
    TEST_ASSERT_TRUE(protocore_scpi_match("SOUR:VOLT:LEV:IMM:AMPL", 22, "SOURce:VOLTage:LEVel:IMMediate:AMPLitude"));
}

// SCPI-99 Vol 1 sec 6.2.5: an omitted numeric suffix means the same node as suffix 1. Thus OUTP and
// OUTPut1 are one command and OUTPut2 is another.
void test_numeric_suffix_defaults_to_one(void)
{
    TEST_ASSERT_TRUE(protocore_scpi_match("OUTP", 4, "OUTPut1"));
    TEST_ASSERT_TRUE(protocore_scpi_match("OUTP1", 5, "OUTPut"));
    TEST_ASSERT_TRUE(protocore_scpi_match("OUTPUT1", 7, "OUTPut1"));
    TEST_ASSERT_FALSE(protocore_scpi_match("OUTP2", 5, "OUTPut1"));
    TEST_ASSERT_FALSE(protocore_scpi_match("OUTP2", 5, "OUTPut"));
    TEST_ASSERT_TRUE(protocore_scpi_match("OUTP2", 5, "OUTPut2"));
    TEST_ASSERT_TRUE(protocore_scpi_match("SENS3:VOLT", 10, "SENSe3:VOLTage"));
    TEST_ASSERT_FALSE(protocore_scpi_match("SENS3:VOLT", 10, "SENSe4:VOLTage"));
}

// SCPI-99 Vol 1 sec 6.2.3: a leading colon anchors the header at the root of the tree, and the
// header ends at the first space. Thus the parameters that follow do not take part in the match.
void test_leading_colon_and_parameters_are_ignored(void)
{
    TEST_ASSERT_TRUE(protocore_scpi_match(":SYST:ERR?", 10, "SYSTem:ERRor?"));
    TEST_ASSERT_TRUE(protocore_scpi_match("SOUR:VOLT 1.5", 13, "SOURce:VOLTage"));
    TEST_ASSERT_TRUE(protocore_scpi_match(":SOUR:VOLT 1.5,2.5", 18, "SOURce:VOLTage"));
}

// IEEE 488.2 sec 10: the parser matches the mandatory common commands whole. A common-command pattern never matches a
// hierarchy header.
void test_common_commands(void)
{
    TEST_ASSERT_EQUAL_STRING("*CLS", protocore_scpi_common(SCPI_CLS));
    TEST_ASSERT_EQUAL_STRING("*ESE", protocore_scpi_common(SCPI_ESE));
    TEST_ASSERT_EQUAL_STRING("*ESE?", protocore_scpi_common(SCPI_ESE_Q));
    TEST_ASSERT_EQUAL_STRING("*ESR?", protocore_scpi_common(SCPI_ESR_Q));
    TEST_ASSERT_EQUAL_STRING("*IDN?", protocore_scpi_common(SCPI_IDN_Q));
    TEST_ASSERT_EQUAL_STRING("*OPC", protocore_scpi_common(SCPI_OPC));
    TEST_ASSERT_EQUAL_STRING("*OPC?", protocore_scpi_common(SCPI_OPC_Q));
    TEST_ASSERT_EQUAL_STRING("*RST", protocore_scpi_common(SCPI_RST));
    TEST_ASSERT_EQUAL_STRING("*SRE", protocore_scpi_common(SCPI_SRE));
    TEST_ASSERT_EQUAL_STRING("*SRE?", protocore_scpi_common(SCPI_SRE_Q));
    TEST_ASSERT_EQUAL_STRING("*STB?", protocore_scpi_common(SCPI_STB_Q));
    TEST_ASSERT_EQUAL_STRING("*TST?", protocore_scpi_common(SCPI_TST_Q));
    TEST_ASSERT_EQUAL_STRING("*WAI", protocore_scpi_common(SCPI_WAI));

    TEST_ASSERT_TRUE(protocore_scpi_match("*IDN?", 5, "*IDN?"));
    TEST_ASSERT_TRUE(protocore_scpi_match("*idn?", 5, "*IDN?"));
    TEST_ASSERT_FALSE(protocore_scpi_match("*IDN", 4, "*IDN?"));
    TEST_ASSERT_FALSE(protocore_scpi_match("*ESR?", 5, "*ESE?"));
}

// A command line is the header, then a space and the comma-joined parameters, then the message
// terminator (IEEE 488.2 sec 7.7: <PROGRAM MESSAGE TERMINATOR>).
void test_command_line_form(void)
{
    char buf[64];
    TEST_ASSERT_EQUAL_UINT(5u, protocore_scpi_build(buf, EMBED_SIZEOF(buf), "*RST", EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_STRING("*RST\n", buf);

    static const char *const ONE[] = {"1.5"};
    TEST_ASSERT_EQUAL_UINT(18u, protocore_scpi_build(buf, EMBED_SIZEOF(buf), "SOUR:VOLT:LEV", ONE, 1));
    TEST_ASSERT_EQUAL_STRING("SOUR:VOLT:LEV 1.5\n", buf);

    static const char *const THREE[] = {"1.5", "MAX", "DEF"};
    TEST_ASSERT_TRUE(protocore_scpi_build(buf, EMBED_SIZEOF(buf), "APPL", THREE, 3) > 0);
    TEST_ASSERT_EQUAL_STRING("APPL 1.5,MAX,DEF\n", buf);
}

// The builder refuses and not truncating: a half-written command line is a different command.
void test_build_refuses_bad_arguments(void)
{
    static const char *const ONE[] = {"1.5"};
    static const char *const NULLARG[] = {EMBED_NULL};
    char buf[64];

    TEST_ASSERT_EQUAL_UINT(5u, protocore_scpi_build(buf, 6, "*RST", EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, 5, "*RST", EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(EMBED_NULL, 64, "*RST", EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, 64, EMBED_NULL, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, 64, "", EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, 64, "*RST", EMBED_NULL, 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, 64, "SOUR", NULLARG, 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, 9, "SOUR:VOLT", ONE, 1));
}

// SCPI-99 Vol 1 sec 7.2.1: a response number can arrive in NR1, NR2 or NR3 form, and all three name the same value.
// Each expectation below is the decimal value of the digits themselves.
void test_numeric_response_forms(void)
{
    static const struct
    {
        const char *s;
        double want;
    } CASES[] = {
        {"0", 0.0},         {"1", 1.0},      {"-1", -1.0},      {"+1", 1.0},        {"1234567", 1234567.0},
        {"1.5", 1.5},       {"-1.5", -1.5},  {"0.001", 0.001},  {".5", 0.5},        {"1.", 1.0},
        {"1E3", 1000.0},    {"1e3", 1000.0}, {"1.5E3", 1500.0}, {"1.5E+3", 1500.0}, {"1.5E-3", 0.0015},
        {"-2.5E2", -250.0},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        double v = 12345.0;
        TEST_ASSERT_TRUE_MESSAGE(
            protocore_scpi_parse_number(
                CASES[i].s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (CASES[i].s), .cap = MMGR_CARCER_MAX), &v),
            CASES[i].s);
        TEST_ASSERT_DOUBLE_WITHIN_MESSAGE(1e-9, CASES[i].want, v, CASES[i].s);
    }
}

// SCPI-99 Vol 1 sec 7.2.1.4: positive infinity is 9.9 E 37, and negative infinity is -9.9 E 37. Sec 7.2.1.5: not a
// number is 9.91 E 37. Those three published constants must parse to their published magnitudes, and stay different
// from each other.
void test_scpi99_special_numeric_values(void)
{
    double inf = 0.0;
    double ninf = 0.0;
    double nan = 0.0;
    TEST_ASSERT_TRUE(protocore_scpi_parse_number("9.9E37", 6, &inf));
    TEST_ASSERT_TRUE(protocore_scpi_parse_number("-9.9E37", 7, &ninf));
    TEST_ASSERT_TRUE(protocore_scpi_parse_number("9.91E37", 7, &nan));

    TEST_ASSERT_DOUBLE_WITHIN(1e30, 9.9e37, inf);
    TEST_ASSERT_DOUBLE_WITHIN(1e30, -9.9e37, ninf);
    TEST_ASSERT_DOUBLE_WITHIN(1e30, 9.91e37, nan);
    TEST_ASSERT_TRUE(nan > inf); // 9.91E37 is the larger value, and that tells NAN from INFinity.
}

// The parser refuses a field that is not fully a number. A partial parse accepts a units suffix or a stray character as
// a reading, with no report.
void test_malformed_numbers_are_refused(void)
{
    static const char *const BAD[] = {"", "-", "+", ".", "E3", "1E", "1E+", "abc", "1.2.3", "1 2", "1V", "0x10", "--1"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        double v = 0.0;
        TEST_ASSERT_FALSE_MESSAGE(
            protocore_scpi_parse_number(
                BAD[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX), &v),
            BAD[i]);
    }
    double v = 0.0;
    TEST_ASSERT_FALSE(protocore_scpi_parse_number(EMBED_NULL, 3, &v));
    TEST_ASSERT_FALSE(protocore_scpi_parse_number("1", 1, EMBED_NULL));
}

// The formatter and the parser agree: a value formatted as a SCPI parameter parses back to itself.
void test_real_format_round_trips(void)
{
    static const double VALUES[] = {0.0, 1.0, -1.0, 1.5, -0.001, 12345.678, 1e-6, 1e12, -3.25e-9};
    for (embed_word i = 0; i < EMBED_SIZEOF(VALUES) / EMBED_SIZEOF(VALUES[0]); i++)
    {
        char buf[32];
        double back = 0.0;
        embed_word n = protocore_scpi_fmt_real(buf, EMBED_SIZEOF(buf), VALUES[i]);
        TEST_ASSERT_TRUE(n > 0);
        TEST_ASSERT_TRUE_MESSAGE(protocore_scpi_parse_number(buf, n, &back), buf);
        double tol = (VALUES[i] < 0 ? -VALUES[i] : VALUES[i]) * 1e-6;
        TEST_ASSERT_DOUBLE_WITHIN_MESSAGE(tol + 1e-12, VALUES[i], back, buf);
    }
    char tiny[4];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_fmt_real(EMBED_NULL, 32, 1.0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_fmt_real(tiny, 0, 1.0));
}

// SCPI-99 Vol 1 sec 7.3: a boolean response is 1 or 0, and ON / OFF are their character-data
// equivalents, matched case-insensitively like every other mnemonic.
void test_boolean_responses(void)
{
    embed_bool b = EMBED_FALSE;
    TEST_ASSERT_TRUE(protocore_scpi_parse_bool("1", 1, &b));
    TEST_ASSERT_TRUE(b);
    TEST_ASSERT_TRUE(protocore_scpi_parse_bool("0", 1, &b));
    TEST_ASSERT_FALSE(b);
    TEST_ASSERT_TRUE(protocore_scpi_parse_bool("ON", 2, &b));
    TEST_ASSERT_TRUE(b);
    TEST_ASSERT_TRUE(protocore_scpi_parse_bool("off", 3, &b));
    TEST_ASSERT_FALSE(b);
    TEST_ASSERT_TRUE(protocore_scpi_parse_bool("On", 2, &b));
    TEST_ASSERT_TRUE(b);

    static const char *const BAD[] = {"", "2", "01", "TRUE", "FALSE", "ONN", "O"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(
            protocore_scpi_parse_bool(
                BAD[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX), &b),
            BAD[i]);
    }
    TEST_ASSERT_FALSE(protocore_scpi_parse_bool(EMBED_NULL, 1, &b));
    TEST_ASSERT_FALSE(protocore_scpi_parse_bool("1", 1, EMBED_NULL));
}

// IEEE 488.2 sec 7.7.5 / SCPI-99 Vol 1 sec 7.7.1: a string response has quotes around it, and a quote inside it occurs
// two times. Both the single and the double quote forms are legal.
void test_string_responses(void)
{
    char out[64];
    TEST_ASSERT_EQUAL_UINT(5u, protocore_scpi_parse_string("\"HELLO\"", 7, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("HELLO", out);
    TEST_ASSERT_EQUAL_UINT(5u, protocore_scpi_parse_string("'HELLO'", 7, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("HELLO", out);

    // a doubled quote inside collapses to one
    TEST_ASSERT_EQUAL_UINT(3u, protocore_scpi_parse_string("\"A\"\"B\"", 6, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("A\"B", out);

    // the other quote character is ordinary text inside
    TEST_ASSERT_EQUAL_UINT(3u, protocore_scpi_parse_string("\"A'B\"", 5, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("A'B", out);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"\"", 2, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("", out);

    static const char *const BAD[] = {
        "HELLO",    // unquoted
        "\"HELLO",  // unterminated
        "HELLO\"",  // no opening quote
        "\"HELLO'", // mismatched quote characters
        "\"",       // one octet
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u,
                                       protocore_scpi_parse_string(BAD[i],
                                                                   EMBED_CALL(cellul.len, CatenaFinitaCfg,
                                                                              .src = (BAD[i]), .cap = MMGR_CARCER_MAX),
                                                                   out, EMBED_SIZEOF(out)),
                                       BAD[i]);
    }
    // a destination too small refuses and not truncating the reading
    char small[3];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"HELLO\"", 7, small, EMBED_SIZEOF(small)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string(EMBED_NULL, 7, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"A\"", 3, EMBED_NULL, 4));
}

// IEEE 488.2 sec 8.7.9: an arbitrary block is '#', then one non-zero digit that gives the count of length digits. Then
// those digits, then exactly that many data octets. Thus "#800000010" starts ten octets: 8 length digits that write
// 00000010.
void test_ieee4882_definite_length_block(void)
{
    static const embed_u8 BLOCK[] = "#210ABCDEFGHIJ";
    const embed_u8 *data = EMBED_NULL;
    embed_word dlen = 0;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(protocore_scpi_parse_block(BLOCK, EMBED_SIZEOF(BLOCK) - 1, &data, &dlen, &consumed));
    TEST_ASSERT_EQUAL_UINT(10u, dlen);
    TEST_ASSERT_EQUAL_UINT(14u, consumed); // '#' + '2' + "10" + 10 data octets
    TEST_ASSERT_EQUAL_MEMORY("ABCDEFGHIJ", data, 10);

    static const embed_u8 WIDE[] = "#800000010ABCDEFGHIJ";
    TEST_ASSERT_TRUE(protocore_scpi_parse_block(WIDE, EMBED_SIZEOF(WIDE) - 1, &data, &dlen, &consumed));
    TEST_ASSERT_EQUAL_UINT(10u, dlen);
    TEST_ASSERT_EQUAL_UINT(20u, consumed);
    TEST_ASSERT_EQUAL_MEMORY("ABCDEFGHIJ", data, 10);

    // a block with binary octets, because the form exists for binary data
    static const embed_u8 BIN[] = {'#', '1', '4', 0x00, 0xFF, '\n', 0x1B};
    TEST_ASSERT_TRUE(protocore_scpi_parse_block(BIN, EMBED_SIZEOF(BIN), &data, &dlen, &consumed));
    TEST_ASSERT_EQUAL_UINT(4u, dlen);
    TEST_ASSERT_EQUAL_HEX8(0x00, data[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, data[1]);

    // Octets past the counted data are the next response, and not part of this block.
    static const embed_u8 TRAIL[] = "#12AB\n";
    TEST_ASSERT_TRUE(protocore_scpi_parse_block(TRAIL, EMBED_SIZEOF(TRAIL) - 1, &data, &dlen, &consumed));
    TEST_ASSERT_EQUAL_UINT(2u, dlen);
    TEST_ASSERT_EQUAL_UINT(5u, consumed);
}

// IEEE 488.2 sec 8.7.9: the indefinite form is "#0", then the data, then NL with END as the terminator.
void test_ieee4882_indefinite_length_block(void)
{
    static const embed_u8 BLOCK[] = "#0ABCDE\n";
    const embed_u8 *data = EMBED_NULL;
    embed_word dlen = 0;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(protocore_scpi_parse_block(BLOCK, EMBED_SIZEOF(BLOCK) - 1, &data, &dlen, &consumed));
    TEST_ASSERT_EQUAL_UINT(5u, dlen);
    TEST_ASSERT_EQUAL_UINT(8u, consumed);
    TEST_ASSERT_EQUAL_MEMORY("ABCDE", data, 5);

    // without the terminator the block is not yet complete
    TEST_ASSERT_FALSE(protocore_scpi_parse_block(BLOCK, EMBED_SIZEOF(BLOCK) - 2, &data, &dlen, &consumed));
}

// The parser refuses a block whose counted data is not fully in the buffer, or whose header is malformed. A short read
// must not go up as a shorter waveform.
void test_block_refuses_malformed_and_truncated(void)
{
    const embed_u8 *data = EMBED_NULL;
    embed_word dlen = 0;
    embed_word consumed = 0;

    static const embed_u8 GOOD[] = "#210ABCDEFGHIJ";
    for (embed_word shorter = 0; shorter < EMBED_SIZEOF(GOOD) - 1; shorter++)
    {
        TEST_ASSERT_FALSE(protocore_scpi_parse_block(GOOD, shorter, &data, &dlen, &consumed));
    }

    static const embed_u8 *const BAD[] = {
        (const embed_u8 *)"210ABCDEFGHIJ",  // no '#'
        (const embed_u8 *)"#X10AB",         // the width digit is not a digit
        (const embed_u8 *)"#2XYABCDEFGHIJ", // the length digits are not digits
    };
    static const embed_word BAD_LEN[] = {13, 6, 14};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE(protocore_scpi_parse_block(BAD[i], BAD_LEN[i], &data, &dlen, &consumed));
    }
    TEST_ASSERT_FALSE(protocore_scpi_parse_block(EMBED_NULL, 4, &data, &dlen, &consumed));
    TEST_ASSERT_FALSE(protocore_scpi_parse_block(GOOD, 14, EMBED_NULL, &dlen, &consumed));
    TEST_ASSERT_FALSE(protocore_scpi_parse_block(GOOD, 14, &data, EMBED_NULL, &consumed));
    TEST_ASSERT_FALSE(protocore_scpi_parse_block(GOOD, 14, &data, &dlen, EMBED_NULL));
}

// IEEE 488.2 sec 11.5.1: the Standard Event Status Register bit positions.
// IEEE 488.2 sec 11.2: the Status Byte bit positions, with the SCPI EAV bit at 2.
void test_ieee4882_register_bit_positions(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, SCPI_ESR_OPC); // bit 0 Operation Complete
    TEST_ASSERT_EQUAL_HEX8(0x02, SCPI_ESR_RQC); // bit 1 Request Control
    TEST_ASSERT_EQUAL_HEX8(0x04, SCPI_ESR_QYE); // bit 2 Query Error
    TEST_ASSERT_EQUAL_HEX8(0x08, SCPI_ESR_DDE); // bit 3 Device-Dependent Error
    TEST_ASSERT_EQUAL_HEX8(0x10, SCPI_ESR_EXE); // bit 4 Execution Error
    TEST_ASSERT_EQUAL_HEX8(0x20, SCPI_ESR_CME); // bit 5 Command Error
    TEST_ASSERT_EQUAL_HEX8(0x40, SCPI_ESR_URQ); // bit 6 User Request
    TEST_ASSERT_EQUAL_HEX8(0x80, SCPI_ESR_PON); // bit 7 Power On

    TEST_ASSERT_EQUAL_HEX8(0x04, SCPI_STB_EAV); // bit 2 error/event queue not empty
    TEST_ASSERT_EQUAL_HEX8(0x08, SCPI_STB_QSB); // bit 3 QUEStionable summary
    TEST_ASSERT_EQUAL_HEX8(0x10, SCPI_STB_MAV); // bit 4 Message Available
    TEST_ASSERT_EQUAL_HEX8(0x20, SCPI_STB_ESB); // bit 5 Standard Event summary
    TEST_ASSERT_EQUAL_HEX8(0x40, SCPI_STB_MSS); // bit 6 Master Summary Status
    TEST_ASSERT_EQUAL_HEX8(0x80, SCPI_STB_OSB); // bit 7 OPERation summary

    TEST_ASSERT_EQUAL_INT(5025, PROTOCORE_SCPI_PORT);
}

// SCPI-99 Vol 2 sec 21.8.9 through 21.8.12: [-199,-100] sets the command error bit (bit 5), and [-299,-200] the
// execution error bit (bit 4). The ranges [-399,-300] and [1,32767] set the device-specific error bit (bit 3), and
// [-499,-400] the query error bit (bit 2).
void test_scpi99_error_class_sets_its_esr_bit(void)
{
    static const struct
    {
        embed_i16 number;
        embed_u8 bit;
    } CASES[] = {
        {-100, SCPI_ESR_CME}, {-113, SCPI_ESR_CME}, {-199, SCPI_ESR_CME}, {-200, SCPI_ESR_EXE},  {-222, SCPI_ESR_EXE},
        {-299, SCPI_ESR_EXE}, {-300, SCPI_ESR_DDE}, {-350, SCPI_ESR_DDE}, {-399, SCPI_ESR_DDE},  {-400, SCPI_ESR_QYE},
        {-420, SCPI_ESR_QYE}, {-499, SCPI_ESR_QYE}, {1, SCPI_ESR_DDE},    {32767, SCPI_ESR_DDE},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        ScpiStatus s;
        protocore_scpi_status_init(&s);
        protocore_scpi_push_error(&s, CASES[i].number, EMBED_NULL);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].bit, s.esr);
    }

    // Sec 21.8: the standard also reserves the value zero to tell that no error or event occurred.
    ScpiStatus s;
    protocore_scpi_status_init(&s);
    protocore_scpi_push_error(&s, 0, "ignored");
    TEST_ASSERT_EQUAL_HEX8(0, s.esr);
    TEST_ASSERT_EQUAL_UINT8(0, s.count);
}

// SCPI-99 Vol 2 sec 21.8.1: the queue is first in, first out. When a reader read all errors/events from the queue, more
// error/event queries return 0, "No error".
void test_scpi99_error_queue_is_fifo_and_empties_to_no_error(void)
{
    ScpiStatus s;
    ScpiError e;
    protocore_scpi_status_init(&s);

    TEST_ASSERT_FALSE(protocore_scpi_pop_error(&s, &e));
    TEST_ASSERT_EQUAL_INT16(0, e.number);
    TEST_ASSERT_EQUAL_STRING("No error", e.msg);

    protocore_scpi_push_error(&s, -113, EMBED_NULL);
    protocore_scpi_push_error(&s, -222, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(2, s.count);

    TEST_ASSERT_TRUE(protocore_scpi_pop_error(&s, &e));
    TEST_ASSERT_EQUAL_INT16(-113, e.number);
    TEST_ASSERT_TRUE(protocore_scpi_pop_error(&s, &e));
    TEST_ASSERT_EQUAL_INT16(-222, e.number);
    TEST_ASSERT_FALSE(protocore_scpi_pop_error(&s, &e));
    TEST_ASSERT_EQUAL_INT16(0, e.number);
    TEST_ASSERT_EQUAL_STRING("No error", e.msg);
}

// SCPI-99 Vol 2 sec 21.8.1: if the queue overflows, error -350,"Queue overflow" replaces the last error/event in the
// queue. The least recent errors/events stay in the queue, and the queue discards the most recent error/event.
void test_scpi99_queue_overflow_rule(void)
{
    ScpiStatus s;
    ScpiError e;
    protocore_scpi_status_init(&s);

    for (int i = 0; i < PROTOCORE_SCPI_ERR_QUEUE; i++)
    {
        protocore_scpi_push_error(&s, (embed_i16)(-100 - i), EMBED_NULL);
    }
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SCPI_ERR_QUEUE, s.count);

    protocore_scpi_push_error(&s, -222, EMBED_NULL); // one past the end
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SCPI_ERR_QUEUE, s.count);

    // the least recent entries survive in order
    for (int i = 0; i < PROTOCORE_SCPI_ERR_QUEUE - 1; i++)
    {
        TEST_ASSERT_TRUE(protocore_scpi_pop_error(&s, &e));
        TEST_ASSERT_EQUAL_INT16((embed_i16)(-100 - i), e.number);
    }
    // and the last one has become the overflow marker, the discarded -222 nowhere in the queue
    TEST_ASSERT_TRUE(protocore_scpi_pop_error(&s, &e));
    TEST_ASSERT_EQUAL_INT16(-350, e.number);
    TEST_ASSERT_EQUAL_STRING("Queue overflow", e.msg);
    TEST_ASSERT_FALSE(protocore_scpi_pop_error(&s, &e));
}

// SCPI-99 Vol 2 sec 21.8: for standard defined error/event codes, the instrument sends the <Error/event_description>
// exactly as the document shows it, case and all.
void test_scpi99_standard_error_messages(void)
{
    TEST_ASSERT_EQUAL_STRING("No error", protocore_scpi_std_error(0));
    TEST_ASSERT_EQUAL_STRING("Command error", protocore_scpi_std_error(-100));
    TEST_ASSERT_EQUAL_STRING("Syntax error", protocore_scpi_std_error(-102));
    TEST_ASSERT_EQUAL_STRING("Undefined header", protocore_scpi_std_error(-113));
    TEST_ASSERT_EQUAL_STRING("Execution error", protocore_scpi_std_error(-200));
    TEST_ASSERT_EQUAL_STRING("Data out of range", protocore_scpi_std_error(-222));
    TEST_ASSERT_EQUAL_STRING("Device-specific error", protocore_scpi_std_error(-300));
    TEST_ASSERT_EQUAL_STRING("Queue overflow", protocore_scpi_std_error(-350));
    TEST_ASSERT_EQUAL_STRING("Query error", protocore_scpi_std_error(-400));
    TEST_ASSERT_EQUAL_STRING("Query UNTERMINATED", protocore_scpi_std_error(-420));

    // a device-specific (positive) number has no standard text
    TEST_ASSERT_EQUAL_STRING("", protocore_scpi_std_error(42));
    // and an unassigned number falls through to the same empty string, never to another's text
    TEST_ASSERT_EQUAL_STRING("", protocore_scpi_std_error(-101 - 1000));
}

// IEEE 488.2 sec 11.2: EAV reports a non-empty queue, and ESB is the ESR masked by the ESE. MSS is the OR of the other
// STB bits masked by the SRE. Bit 6 cannot summarize itself.
void test_status_byte_summary_bits(void)
{
    ScpiStatus s;
    ScpiError e;
    protocore_scpi_status_init(&s);
    TEST_ASSERT_EQUAL_HEX8(0, protocore_scpi_stb(&s));

    // A queued error raises EAV, and a pop of it lowers it again.
    protocore_scpi_push_error(&s, -113, EMBED_NULL);
    TEST_ASSERT_EQUAL_HEX8(SCPI_STB_EAV, protocore_scpi_stb(&s));
    protocore_scpi_pop_error(&s, &e);
    TEST_ASSERT_EQUAL_HEX8(0, protocore_scpi_stb(&s));

    // an ESR event with the matching ESE bit clear does not summarize
    protocore_scpi_status_init(&s);
    protocore_scpi_event(&s, SCPI_ESR_OPC);
    TEST_ASSERT_EQUAL_HEX8(0, protocore_scpi_stb(&s));
    s.ese = SCPI_ESR_OPC;
    TEST_ASSERT_EQUAL_HEX8(SCPI_STB_ESB, protocore_scpi_stb(&s));

    // with the SRE bit for ESB set, MSS follows
    s.sre = SCPI_STB_ESB;
    TEST_ASSERT_EQUAL_HEX8(SCPI_STB_ESB | SCPI_STB_MSS, protocore_scpi_stb(&s));

    // SRE bit 6 alone cannot raise MSS: the bit does not summarize itself
    protocore_scpi_status_init(&s);
    s.sre = SCPI_STB_MSS;
    s.summary = SCPI_STB_MAV;
    TEST_ASSERT_EQUAL_HEX8(SCPI_STB_MAV, protocore_scpi_stb(&s));

    // the app-set summary bits pass through, and nothing outside QSB/MAV/OSB does
    protocore_scpi_status_init(&s);
    s.summary = 0xFF;
    TEST_ASSERT_EQUAL_HEX8(SCPI_STB_QSB | SCPI_STB_MAV | SCPI_STB_OSB, protocore_scpi_stb(&s));

    TEST_ASSERT_EQUAL_HEX8(0, protocore_scpi_stb(EMBED_NULL));
}

// IEEE 488.2 sec 11.4.3.4 / SCPI-99 Vol 2 sec 21.8.1: *CLS clears the ESR and empties the queue,
// and leaves the enable masks alone.
void test_cls_clears_events_not_enables(void)
{
    ScpiStatus s;
    ScpiError e;
    protocore_scpi_status_init(&s);
    s.ese = 0xFF;
    s.sre = 0xFF;
    protocore_scpi_event(&s, SCPI_ESR_PON);
    protocore_scpi_push_error(&s, -113, EMBED_NULL);

    protocore_scpi_cls(&s);
    TEST_ASSERT_EQUAL_HEX8(0, s.esr);
    TEST_ASSERT_EQUAL_UINT8(0, s.count);
    TEST_ASSERT_EQUAL_HEX8(0xFF, s.ese);
    TEST_ASSERT_EQUAL_HEX8(0xFF, s.sre);
    TEST_ASSERT_FALSE(protocore_scpi_pop_error(&s, &e));

    // status_init is the power-on state: everything clear
    protocore_scpi_status_init(&s);
    TEST_ASSERT_EQUAL_HEX8(0, s.esr);
    TEST_ASSERT_EQUAL_HEX8(0, s.ese);
    TEST_ASSERT_EQUAL_HEX8(0, s.sre);
    TEST_ASSERT_EQUAL_UINT8(0, s.count);
}

// A message from the caller overrides the standard text. The call refuses null arguments, and does not write through
// them.
void test_status_calls_tolerate_null(void)
{
    ScpiStatus s;
    ScpiError e;
    protocore_scpi_status_init(&s);
    protocore_scpi_push_error(&s, -113, "my own text");
    TEST_ASSERT_TRUE(protocore_scpi_pop_error(&s, &e));
    TEST_ASSERT_EQUAL_STRING("my own text", e.msg);

    protocore_scpi_status_init(EMBED_NULL);
    protocore_scpi_event(EMBED_NULL, SCPI_ESR_OPC);
    protocore_scpi_push_error(EMBED_NULL, -100, EMBED_NULL);
    protocore_scpi_cls(EMBED_NULL);
    TEST_ASSERT_FALSE(protocore_scpi_pop_error(EMBED_NULL, &e));
    TEST_ASSERT_EQUAL_INT16(0, e.number);
    TEST_ASSERT_FALSE(protocore_scpi_pop_error(&s, EMBED_NULL));

    TEST_ASSERT_FALSE(protocore_scpi_match(EMBED_NULL, 4, "*IDN?"));
    TEST_ASSERT_FALSE(protocore_scpi_match("*IDN?", 5, EMBED_NULL));
}

static embed_bool number_of(const char *text, double *out)
{
    return protocore_scpi_parse_number(
        text, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX), out);
}

// A number with more digits than 64 bits have rounds, and an exponent of any length ends. The value is the nearest
// double, and the compiler gives the same one for the same digits.
void test_a_number_past_the_mantissa_and_the_exponent(void)
{
    static const struct
    {
        const char *s;
        double want;
    } CASES[] = {
        {"123456789012345678901234567890", 123456789012345678901234567890.0},
        {"100000000000000000000000000000", 100000000000000000000000000000.0},
        {"0.123456789012345678901234567890", 0.123456789012345678901234567890},
        {"0.1", 0.1},
        {"1e-3", 1e-3},
        {"0E99999999999", 0.0},
        {"1E-99999999999", 0.0},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        double v = 12345.0;
        TEST_ASSERT_TRUE_MESSAGE(number_of(CASES[i].s, &v), CASES[i].s);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(&CASES[i].want, &v, EMBED_SIZEOF(v), CASES[i].s);
    }
    double v = 0.0;
    TEST_ASSERT_TRUE(number_of("1E99999999999", &v));
    TEST_ASSERT_TRUE(v > 1e308);
    TEST_ASSERT_FALSE(number_of("1E-", &v));
    TEST_ASSERT_FALSE(number_of("1:", &v));
    TEST_ASSERT_FALSE(protocore_scpi_parse_number("1", 0, &v));
}

// The builder refuses a list with an absent argument, and each buffer that is one octet short.
void test_build_refuses_each_short_buffer(void)
{
    static const char *const ARGS[2] = {"1.5", "MAX"};
    static const char *const HOLE[2] = {"1.5", EMBED_NULL};
    static const char WANT[] = "VOLT 1.5,MAX\n";
    char buf[EMBED_SIZEOF(WANT)];
    for (embed_word cap = 0u; cap <= EMBED_SIZEOF(buf); cap++)
    {
        TEST_ASSERT_EQUAL_UINT(cap == EMBED_SIZEOF(buf) ? EMBED_SIZEOF(WANT) - 1u : 0u,
                               protocore_scpi_build(buf, cap, "VOLT", ARGS, 2u));
    }
    TEST_ASSERT_EQUAL_STRING(WANT, buf);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, EMBED_SIZEOF(buf), "VOLT", HOLE, 2u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(buf, EMBED_SIZEOF(buf), "VOLT", EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_build(EMBED_NULL, EMBED_SIZEOF(buf), "VOLT", EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_scpi_build(buf, 5u, "VOLT", EMBED_NULL, 0u)); // no room for the newline and the NUL
}

// A quote inside a string is two quotes. One alone ends the string too early.
void test_a_single_quote_inside_a_string_is_refused(void)
{
    char out[8];
    TEST_ASSERT_EQUAL_UINT(3u, protocore_scpi_parse_string("\"a\"\"b\"", 6u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("a\"b", out);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"a\"b\"", 5u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"a\"\"", 4u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"a'", 3u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("xax", 3u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"abc\"", 5u, out, 3u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"abc\"", 5u, out, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string("\"abc\"", 5u, EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_scpi_parse_string(EMBED_NULL, 5u, out, EMBED_SIZEOF(out)));
}

// Text of the length of each boolean form that is none of them.
void test_a_text_that_is_no_boolean_is_refused(void)
{
    static const char *const BAD[] = {"2", "x", "NO", "OF", "ONE", "ON "};
    embed_bool v = EMBED_FALSE;
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(
            protocore_scpi_parse_bool(
                BAD[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = BAD[i], .cap = MMGR_CARCER_MAX), &v),
            BAD[i]);
    }
    TEST_ASSERT_FALSE(protocore_scpi_parse_bool("1", 0u, &v));
}

// SCPI-99 Vol 2 sec 21.8: the classes -500 to -899 report the events of the ESR, and no class is below them.
void test_scpi99_event_classes_set_their_esr_bits(void)
{
    static const struct
    {
        embed_i16 number;
        embed_u8 bit;
    } CASES[] = {
        {-500, SCPI_ESR_PON}, {-599, SCPI_ESR_PON}, {-600, SCPI_ESR_URQ}, {-699, SCPI_ESR_URQ}, {-700, SCPI_ESR_RQC},
        {-799, SCPI_ESR_RQC}, {-800, SCPI_ESR_OPC}, {-899, SCPI_ESR_OPC}, {-900, 0u},           {-32768, 0u},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        ScpiStatus s;
        protocore_scpi_status_init(&s);
        protocore_scpi_push_error(&s, CASES[i].number, EMBED_NULL);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].bit, s.esr);
        TEST_ASSERT_EQUAL_UINT8(1u, s.count);
    }
}

static embed_bool matches(const char *input, const char *pattern)
{
    return protocore_scpi_match(input, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = input, .cap = MMGR_CARCER_MAX),
                                pattern);
}

// An empty node, a suffix with a letter, and a suffix that has no place in an int each match nothing.
void test_a_node_that_is_no_mnemonic_matches_nothing(void)
{
    TEST_ASSERT_TRUE(matches("OUTP2:STAT", "OUTPut2:STATe"));
    TEST_ASSERT_TRUE(matches("OUTP65535", "OUTPut65535"));
    static const char *const BAD[] = {"",
                                      ":",
                                      "2:STAT",
                                      "OUTP2:",
                                      "OUTP2::STAT",
                                      "OUTP2x:STAT",
                                      "OUT_P2:STAT",
                                      "OUTP4294967298:STAT",
                                      "OUTP65538:STAT",
                                      "?"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(matches(BAD[i], "OUTPut2:STATe"), BAD[i]);
    }
    TEST_ASSERT_FALSE(matches("OUTP", ""));
    TEST_ASSERT_FALSE(matches("OUTP", "OUTPut99999999999"));
    TEST_ASSERT_FALSE(matches("*RS", "*RST"));
    TEST_ASSERT_FALSE(protocore_scpi_match(EMBED_NULL, 0u, "OUTPut"));
    TEST_ASSERT_FALSE(protocore_scpi_match("OUTP", 4u, EMBED_NULL));
}

// A command that the enumeration does not have gives an empty text.
void test_a_common_command_that_is_not_there(void)
{
    TEST_ASSERT_EQUAL_STRING("", protocore_scpi_common((ScpiCommon)0x7F));
}

// An exponent ends at the first octet that is no digit, and the rest makes the number wrong.
void test_an_exponent_with_another_octet_is_refused(void)
{
    static const char *const BAD[] = {"1e5.", "1e5x", "1e+", "1e", "1e-."};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = BAD[i], .cap = 16u);
        double value = 7.0;
        TEST_ASSERT_FALSE_MESSAGE(protocore_scpi_parse_number(BAD[i], len, &value), BAD[i]);
    }
}

// The octet behind '#' is a digit. An indefinite block has its line feed at least.
void test_a_block_with_a_wrong_second_octet_is_refused(void)
{
    static const char *const BAD[] = {"#0", "#/1a", "#:1a", "#A1a"};
    const embed_u8 *data = EMBED_NULL;
    embed_word dlen = 0u;
    embed_word consumed = 0u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = BAD[i], .cap = 16u);
        TEST_ASSERT_FALSE_MESSAGE(protocore_scpi_parse_block((const embed_u8 *)BAD[i], len, &data, &dlen, &consumed),
                                  BAD[i]);
    }
}
