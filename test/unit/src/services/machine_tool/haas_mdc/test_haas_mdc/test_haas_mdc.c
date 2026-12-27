// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Haas Machine Data Collection Q-command codec
// (services/machine_tool/haas_mdc/haas_mdc.h).
//
// Three published Haas Automation documents:
//
// ```
//  [NGC]  "Machine Data Collection - NGC", section "MDC - Ethernet Q Commands", haascnc.com. It
//         publishes the Query Format sentence, the Response Format sentence, and the "Data
//         Collection Queries and Commands Table" with an Example Response for every command.
//  [S143] Setting 143 "Machine Data Collect", Haas Mill / Lathe Operator's Manual. It publishes the
//         RS-232 output format "<STX><CSV response><ETB><CR/LF><0x3E>", "STX = 0x02 (ctrl-B);
//         ETB = 0x17 (ctrl-W)", the busy reply "STATUS, BUSY." and the unrecognized reply "UNKNOWN."
//  [DPR]  "Communication With External Device - DPRNT", haascnc.com: "A carriage return is sent out
//         after every DPRNT block" and "When an asterisk is output, it is converted to a space."
// ```
//
// The main case is test_published_example_responses_split_on_the_commas. Every string in it is an
// Example Response cell, copied from the command table of [NGC]. Thus the document, and not the
// own output of this codec, catches a splitter that lost a field or kept the separator space.
//
// Three rules come from [NGC]:
//
// - The Query Format is ?Q###, where ### is the query number, with a new line at the end. A new line is LF (0x0A). The
//   same section names a CR when it wants one: it writes the response terminator as "/r/n".
// - The ?Q600 line is a query of the same family, and it has the same end.
// - By the Response Format, responses from the control start with > and end with /r/n, with no STX and no ETB. That is
//   the raw TCP transport, and the parser takes that form also.
//
// Properties, and not published values. The first is the removal of DPRNT DC2 (0x12) / DC4 (0x14).
// The document [DPR] says only that the Haas machine does not need POPEN and PCLOS, and names no
// control code. The others are the eight-field cap, the buffer refusals, and the three-field
// "MACRO, <var>, <value>" decode. The [NGC] Example Response for ?Q600 is the two-field
// "MACRO, 0.0". Thus no document supplies a row with a variable number.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "services/machine_tool/haas_mdc/haas_mdc.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static void assert_field(const HaasMdcResp *r, embed_word idx, const char *want)
{
    const char *p = EMBED_NULL;
    embed_word l = 0;
    TEST_ASSERT_TRUE_MESSAGE(protocore_haas_mdc_field(r, idx, &p, &l), want);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX), l,
                                     want);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want, p, l, want);
}

static void assert_slice(const char *p, embed_word l, const char *want)
{
    TEST_ASSERT_EQUAL_size_t_MESSAGE(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX), l,
                                     want);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want, p, l, want);
}

// Frame a payload the way [S143] prints it and split it. Thus a case reads as one response.
static char g_frame[128];
static HaasMdcResp g_resp;

static const HaasMdcResp *framed(const char *payload)
{
    embed_word n = 0;
    g_frame[n++] = (char)PROTOCORE_HAAS_MDC_STX;
    for (const char *p = payload; *p; p++)
    {
        g_frame[n++] = *p;
    }
    g_frame[n++] = (char)PROTOCORE_HAAS_MDC_ETB;
    g_frame[n++] = '\r';
    g_frame[n++] = '\n';
    g_frame[n++] = (char)PROTOCORE_HAAS_MDC_PROMPT;
    TEST_ASSERT_TRUE_MESSAGE(protocore_haas_mdc_parse(g_frame, n, &g_resp), payload);
    return &g_resp;
}

// [NGC] "Data Collection Queries and Commands Table", the Command column:
//
// ```
//   ?Q100 ?Q101 ?Q102 ?Q104 ?Q200 ?Q201 ?Q300 ?Q301 ?Q303 ?Q304 ?Q402 ?Q403 ?Q500 ?Q600
// ```
void test_query_numbers_match_the_published_table(void)
{
    TEST_ASSERT_EQUAL_UINT16(100u, (embed_u16)HAAS_Q_SERIAL);
    TEST_ASSERT_EQUAL_UINT16(101u, (embed_u16)HAAS_Q_SOFTWARE);
    TEST_ASSERT_EQUAL_UINT16(102u, (embed_u16)HAAS_Q_MODEL);
    TEST_ASSERT_EQUAL_UINT16(104u, (embed_u16)HAAS_Q_MODE);
    TEST_ASSERT_EQUAL_UINT16(200u, (embed_u16)HAAS_Q_TOOL_CHANGES);
    TEST_ASSERT_EQUAL_UINT16(201u, (embed_u16)HAAS_Q_TOOL_IN_USE);
    TEST_ASSERT_EQUAL_UINT16(300u, (embed_u16)HAAS_Q_POWERON_TIME);
    TEST_ASSERT_EQUAL_UINT16(301u, (embed_u16)HAAS_Q_CUTTING_TIME);
    TEST_ASSERT_EQUAL_UINT16(303u, (embed_u16)HAAS_Q_LAST_CYCLE);
    TEST_ASSERT_EQUAL_UINT16(304u, (embed_u16)HAAS_Q_PREV_CYCLE);
    TEST_ASSERT_EQUAL_UINT16(402u, (embed_u16)HAAS_Q_M30_COUNTER_1);
    TEST_ASSERT_EQUAL_UINT16(403u, (embed_u16)HAAS_Q_M30_COUNTER_2);
    TEST_ASSERT_EQUAL_UINT16(500u, (embed_u16)HAAS_Q_PROGRAM_STATUS);
}

// [NGC] Query Format: the correct query format is ?Q###, where ### is the query number. The table writes the lines in
// full: ?Q100, ?Q500, ?Q104. Five octets, then a terminator.
void test_query_line_spells_the_published_command(void)
{
    char buf[32];
    embed_word n = protocore_haas_mdc_build_q(buf, EMBED_SIZEOF(buf), HAAS_Q_SERIAL);
    TEST_ASSERT_TRUE(n >= 6u);
    TEST_ASSERT_EQUAL_MEMORY("?Q100", buf, 5u);

    n = protocore_haas_mdc_build_q(buf, EMBED_SIZEOF(buf), HAAS_Q_PROGRAM_STATUS);
    TEST_ASSERT_TRUE(n >= 6u);
    TEST_ASSERT_EQUAL_MEMORY("?Q500", buf, 5u);

    n = protocore_haas_mdc_build_q(buf, EMBED_SIZEOF(buf), HAAS_Q_MODE);
    TEST_ASSERT_TRUE(n >= 6u);
    TEST_ASSERT_EQUAL_MEMORY("?Q104", buf, 5u);
}

// [NGC] "Q600 Command (Read Variable)": "You can request the contents of any macro or system variable
// with the ?Q600 command. For example, ?Q600 xxxx." The variable number follows one space.
void test_macro_read_line_is_q600_space_variable(void)
{
    char buf[32];
    embed_word n = protocore_haas_mdc_build_var(buf, EMBED_SIZEOF(buf), 100);
    TEST_ASSERT_TRUE(n >= 10u);
    TEST_ASSERT_EQUAL_MEMORY("?Q600 100", buf, 9u);

    n = protocore_haas_mdc_build_var(buf, EMBED_SIZEOF(buf), 1);
    TEST_ASSERT_TRUE(n >= 8u);
    TEST_ASSERT_EQUAL_MEMORY("?Q600 1", buf, 7u);
}

// [NGC], on the input of the query: the letters must be upper case. A lower-case octet at each position in the line
// gives a command that the control does not answer.
void test_query_letters_are_uppercase(void)
{
    char buf[32];
    embed_word n = protocore_haas_mdc_build_q(buf, EMBED_SIZEOF(buf), HAAS_Q_SERIAL);
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_FALSE(buf[i] >= 'a' && buf[i] <= 'z');
    }
    n = protocore_haas_mdc_build_var(buf, EMBED_SIZEOF(buf), 100);
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_FALSE(buf[i] >= 'a' && buf[i] <= 'z');
    }
}

// [NGC] Query Format: a new line terminates the query. A new line is LF, 0x0A. The same section writes the response
// terminator as "/r/n". Thus the document names a CR when it wants one, and the query sentence does not. Thus the last
// octet of the line is 0x0A, and not 0x0D.
void test_numbered_query_is_terminated_with_a_new_line(void)
{
    char buf[32];
    embed_word n = protocore_haas_mdc_build_q(buf, EMBED_SIZEOF(buf), HAAS_Q_SERIAL);
    TEST_ASSERT_TRUE(n >= 6u);
    TEST_ASSERT_EQUAL_HEX8(0x0Au, (embed_u8)buf[n - 1u]);
}

// The same sentence governs the ?Q600 line: it is a query in the ?Q### family.
void test_macro_query_is_terminated_with_a_new_line(void)
{
    char buf[32];
    embed_word n = protocore_haas_mdc_build_var(buf, EMBED_SIZEOF(buf), 100);
    TEST_ASSERT_TRUE(n >= 10u);
    TEST_ASSERT_EQUAL_HEX8(0x0Au, (embed_u8)buf[n - 1u]);
}

// [S143] output format: "<STX><CSV response><ETB><CR/LF><0x3E>", with "STX = 0x02 (ctrl-B); ETB = 0x17 (ctrl-W)", and
// 0x3E as the last octet.
void test_setting143_frame_bytes(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x02u, (embed_u8)PROTOCORE_HAAS_MDC_STX);
    TEST_ASSERT_EQUAL_HEX8(0x17u, (embed_u8)PROTOCORE_HAAS_MDC_ETB);
    TEST_ASSERT_EQUAL_HEX8(0x3Eu, (embed_u8)PROTOCORE_HAAS_MDC_PROMPT);
}

// The Example Response column of the [NGC] "Data Collection Queries and Commands Table", verbatim. The [NGC] Response
// Format: a successful query returns the name of the query, then the requested information, with commas between them.
// Thus for every row, field 0 is the name, and field 1 is the value. protocore_haas_mdc_value is field 1. The codec
// strips the separator space. The header haas_mdc.h documents that each field has no spaces at its ends.
void test_published_example_responses_split_on_the_commas(void)
{
    struct
    {
        const char *payload;
        const char *name;
        const char *value;
    } static const ROW[] = {
        {"SERIAL NUMBER, 1234567", "SERIAL NUMBER", "1234567"},
        {"SOFTWARE VERSION, 100.17.000.2037", "SOFTWARE VERSION", "100.17.000.2037"},
        {"MODEL, CSMD-G2", "MODEL", "CSMD-G2"},
        {"MODE, ZERO", "MODE", "ZERO"},
        {"TOOL CHANGES, 35", "TOOL CHANGES", "35"},
        {"USING TOOL, 4", "USING TOOL", "4"},
        {"P.O. TIME, 06282:17:13", "P.O. TIME", "06282:17:13"},
        {"C.S. TIME, 00098:18:29", "C.S. TIME", "00098:18:29"},
        {"LAST CYCLE, 00000:00:13", "LAST CYCLE", "00000:00:13"},
        {"PREV CYCLE, 00000:00:01", "PREV CYCLE", "00000:00:01"},
        {"M30 #1, 380", "M30 #1", "380"},
        {"M30 #2, 380", "M30 #2", "380"},
        {"MACRO, 0.0", "MACRO", "0.0"},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(ROW) / EMBED_SIZEOF(ROW[0]); i++)
    {
        const HaasMdcResp *r = framed(ROW[i].payload);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(2u, r->n_fields, ROW[i].payload);
        assert_field(r, 0, ROW[i].name);
        assert_field(r, 1, ROW[i].value);

        const char *p = EMBED_NULL;
        embed_word l = 0;
        TEST_ASSERT_TRUE_MESSAGE(protocore_haas_mdc_value(r, &p, &l), ROW[i].payload);
        assert_slice(p, l, ROW[i].value);
    }
}

// [NGC] table, ?Q500: definition "Three-in-one (PROGRAM, Oxxxxx, STATUS, PARTS, xxxxx", example response "PROGRAM, MDI,
// IDLE, PARTS, 380". Five fields: the program in field 1, the run status in field 2, and the counter in field 4, with
// both forms of the program field.
void test_q500_published_example(void)
{
    HaasMdcStatus st;
    const HaasMdcResp *r = framed("PROGRAM, MDI, IDLE, PARTS, 380");
    TEST_ASSERT_EQUAL_UINT8(5u, r->n_fields);
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(r, &st));
    TEST_ASSERT_FALSE(st.busy);
    assert_slice(st.program, st.program_len, "MDI");
    assert_slice(st.status, st.status_len, "IDLE");
    TEST_ASSERT_TRUE(st.parts_valid);
    TEST_ASSERT_EQUAL_UINT32(380u, st.parts);

    r = framed("PROGRAM, O00123, IDLE, PARTS, 380");
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(r, &st));
    assert_slice(st.program, st.program_len, "O00123");
    TEST_ASSERT_EQUAL_UINT32(380u, st.parts);
}

// [S143]: when the control is busy, it sends 'STATUS, BUSY.' That reply carries no program and no counter. Thus the
// codec must not report either as read.
void test_busy_is_status_busy(void)
{
    HaasMdcStatus st;
    const HaasMdcResp *r = framed("STATUS, BUSY");
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(r, &st));
    TEST_ASSERT_TRUE(st.busy);
    assert_slice(st.status, st.status_len, "BUSY");
    TEST_ASSERT_NULL(st.program);
    TEST_ASSERT_FALSE(st.parts_valid);
}

// [S143]: when the control does not know a request, it sends 'UNKNOWN.' The whole first field is that word. Thus a name
// that only starts with it is a different reply.
void test_unknown_is_the_unrecognized_request_reply(void)
{
    const HaasMdcResp *r = framed("UNKNOWN");
    TEST_ASSERT_TRUE(protocore_haas_mdc_is_error(r));
    TEST_ASSERT_EQUAL_UINT8(1u, r->n_fields);
    TEST_ASSERT_FALSE(protocore_haas_mdc_value(r, EMBED_NULL, EMBED_NULL));

    TEST_ASSERT_FALSE(protocore_haas_mdc_is_error(framed("SERIAL NUMBER, 1234567")));
    TEST_ASSERT_FALSE(protocore_haas_mdc_is_error(framed("UNKNOWNS, 1")));
}

// [NGC] Response Format: responses from the control start with > and end with /r/n. That is the Ethernet transport that
// haas_mdc.h claims: "a raw TCP socket (Setting 143, default port 5051)". The frame carries no STX and no ETB. The
// payload is the example response of the ?Q100 row.
void test_ngc_ethernet_response_is_parsed(void)
{
    static const char FRAME[] = ">SERIAL NUMBER, 1234567\r\n";
    HaasMdcResp r;
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse(FRAME, EMBED_SIZEOF(FRAME) - 1u, &r));
    assert_field(&r, 0, "SERIAL NUMBER");
    assert_field(&r, 1, "1234567");
}

// [S143] puts the payload between STX and ETB and the prompt after it. Thus a prompt and a CR/LF left
// over from the previous reply are outside the window and belong to no field.
void test_bytes_outside_the_frame_are_ignored(void)
{
    static const char FRAME[] = ">\r\n"
                                "\x02"
                                "MODE, ZERO"
                                "\x17\r\n>";
    HaasMdcResp r;
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse(FRAME, EMBED_SIZEOF(FRAME) - 1u, &r));
    TEST_ASSERT_EQUAL_UINT8(2u, r.n_fields);
    assert_field(&r, 0, "MODE");
    assert_field(&r, 1, "ZERO");
}

// The header haas_mdc.h documents that each field has no spaces at its ends. Every [NGC] example response puts one
// space after the comma. The value of P.O. TIME has space padding on the wire. Thus the padding is not part of the
// value.
void test_fields_are_trimmed_of_surrounding_spaces(void)
{
    static const char FRAME[] = "\x02"
                                "  P.O. TIME  ,     06282:17:13   "
                                "\x17";
    HaasMdcResp r;
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse(FRAME, EMBED_SIZEOF(FRAME) - 1u, &r));
    assert_field(&r, 0, "P.O. TIME");
    assert_field(&r, 1, "06282:17:13");
}

// Both delimiters bound the payload. Thus a stream without one of them carries no complete reply yet. The codec must
// not report it as one.
void test_incomplete_frame_is_refused(void)
{
    HaasMdcResp r;
    static const char NO_ETB[] = "\x02"
                                 "SERIAL NUMBER, 1234567";
    static const char NO_STX[] = "SERIAL NUMBER, 1234567\x17\r\n>";
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse(NO_ETB, EMBED_SIZEOF(NO_ETB) - 1u, &r));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse(NO_STX, EMBED_SIZEOF(NO_STX) - 1u, &r));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse(EMBED_NULL, 4u, &r));
}

// Property: the codec reports a parts field that is not a decimal number as absent, and not as zero parts. It does not
// decode a reply that is not one of the two Q500 forms as one of them.
void test_q500_refuses_a_non_numeric_parts_field(void)
{
    HaasMdcStatus st;
    const HaasMdcResp *r = framed("PROGRAM, O00123, IDLE, PARTS, ----");
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(r, &st));
    TEST_ASSERT_FALSE(st.parts_valid);
    TEST_ASSERT_EQUAL_UINT32(0u, st.parts);

    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_status(framed("SERIAL NUMBER, 1234567"), &st));
}

// Property: the ?Q600 example response of [NGC] is the two-field "MACRO, 0.0". Thus the variable number in the
// three-field form has no published example. Two rules hold in both cases. The codec gives the value back as text. It
// refuses a variable field that is not a decimal number.
void test_macro_row_with_a_variable_number_decodes(void)
{
    embed_u32 var = 0;
    const char *value = EMBED_NULL;
    embed_word value_len = 0;
    const HaasMdcResp *r = framed("MACRO, 100, 1.000000");
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_macro(r, &var, &value, &value_len));
    TEST_ASSERT_EQUAL_UINT32(100u, var);
    assert_slice(value, value_len, "1.000000");

    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_macro(framed("MACRO, ABC, 1.0"), &var, &value, &value_len));
}

// [DPR]: a carriage return goes out after every DPRNT block. The running program pushes the block, with no reply frame
// around it. A buffer with an STX is a Q reply. Property: [DPR] does not name the DC2 (0x12) / DC4 (0x14) brackets that
// the codec strips here. It says only that the Haas machine does not need POPEN and PCLOS.
void test_dprnt_line_is_unframed_text(void)
{
    static const char LINE[] = "\x12"
                               "TOOL 5 LIFE 87"
                               "\r\n\x14";
    const char *text = EMBED_NULL;
    embed_word len = 0;
    TEST_ASSERT_TRUE(protocore_haas_mdc_dprnt_line(LINE, EMBED_SIZEOF(LINE) - 1u, &text, &len));
    assert_slice(text, len, "TOOL 5 LIFE 87");

    static const char FRAMED_REPLY[] = "\x02"
                                       "SERIAL NUMBER, 1234567"
                                       "\x17";
    TEST_ASSERT_FALSE(protocore_haas_mdc_dprnt_line(FRAMED_REPLY, EMBED_SIZEOF(FRAMED_REPLY) - 1u, &text, &len));

    static const char EMPTY[] = ">\r\n";
    TEST_ASSERT_FALSE(protocore_haas_mdc_dprnt_line(EMPTY, EMBED_SIZEOF(EMPTY) - 1u, &text, &len));
    TEST_ASSERT_FALSE(protocore_haas_mdc_dprnt_line(LINE, 0u, &text, &len));
}

// [DPR]: an asterisk in the output becomes a space. Thus the spaces of a DPRNT block are program output. A change or a
// drop of an interior run of them loses characters that the part program printed intentionally.
void test_dprnt_keeps_interior_spaces(void)
{
    static const char LINE[] = "X 12.5  Y 3.0\r\n";
    const char *text = EMBED_NULL;
    embed_word len = 0;
    TEST_ASSERT_TRUE(protocore_haas_mdc_dprnt_line(LINE, EMBED_SIZEOF(LINE) - 1u, &text, &len));
    assert_slice(text, len, "X 12.5  Y 3.0");
}

// Property: the field table has exactly PROTOCORE_HAAS_MDC_MAX_FIELDS entries. Thus a longer reply fills it and stops,
// and does not write past it. The codec keeps the first entries.
void test_field_table_is_bounded(void)
{
    static const char FRAME[] = "\x02"
                                "1,2,3,4,5,6,7,8,9,10"
                                "\x17";
    HaasMdcResp r;
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse(FRAME, EMBED_SIZEOF(FRAME) - 1u, &r));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)PROTOCORE_HAAS_MDC_MAX_FIELDS, r.n_fields);
    assert_field(&r, 0, "1");
    assert_field(&r, PROTOCORE_HAAS_MDC_MAX_FIELDS - 1u, "8");
    TEST_ASSERT_FALSE(protocore_haas_mdc_field(&r, PROTOCORE_HAAS_MDC_MAX_FIELDS, EMBED_NULL, EMBED_NULL));
}

// Property: a builder that cannot write the whole line writes none of it. Half a query is a
// different query number.
void test_builders_refuse_a_short_buffer(void)
{
    char buf[8];
    TEST_ASSERT_EQUAL_size_t(0u, protocore_haas_mdc_build_q(buf, 6, HAAS_Q_SERIAL));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_haas_mdc_build_var(buf, EMBED_SIZEOF(buf), 100));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_haas_mdc_build_q(EMBED_NULL, EMBED_SIZEOF(buf), HAAS_Q_SERIAL));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_haas_mdc_build_q(buf, 0, HAAS_Q_SERIAL));
}

// A frame that is not complete is no reply, also behind the tail of the reply before it. A frame with no payload
// answers no query.
void test_a_frame_with_no_complete_payload_is_refused(void)
{
    static const char *const FRAME[] = {
        "\x02", ">\r\n\x02MODE, ZERO", ">", ">MODE, ZERO", ">\r\n", "\x02\x17", "\x02   \x17", "MODE, ZERO\r\n", "",
    };
    HaasMdcResp r;
    for (embed_word i = 0u; i < EMBED_SIZEOF(FRAME) / EMBED_SIZEOF(FRAME[0]); i++)
    {
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = FRAME[i], .cap = MMGR_CARCER_MAX);
        TEST_ASSERT_FALSE_MESSAGE(protocore_haas_mdc_parse(FRAME[i], len, &r), FRAME[i]);
        TEST_ASSERT_EQUAL_UINT8(0u, r.n_fields);
    }
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse(">A\r\n", 4u, EMBED_NULL));

    // A line feed alone ends an Ethernet reply also, and an empty field stays a field.
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse(">MODE,,\n", 8u, &r));
    TEST_ASSERT_EQUAL_UINT8(3u, r.n_fields);
    assert_field(&r, 0, "MODE");
    TEST_ASSERT_EQUAL_size_t(0u, r.field_len[1]);
    TEST_ASSERT_EQUAL_size_t(0u, r.field_len[2]);
}

// Each number has at most 32 bits. The parser refuses a larger one, and it does not become a small one.
void test_a_number_past_32_bits_is_refused(void)
{
    HaasMdcStatus st;
    embed_u32 var = 0;
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(framed("PROGRAM, MDI, IDLE, PARTS, 4294967295"), &st));
    TEST_ASSERT_TRUE(st.parts_valid);
    TEST_ASSERT_EQUAL_UINT32(4294967295u, st.parts);
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(framed("PROGRAM, MDI, IDLE, PARTS, 4294967296"), &st));
    TEST_ASSERT_FALSE(st.parts_valid);
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_macro(framed("MACRO, 42949672950, 1"), &var, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_macro(framed("MACRO, , 1"), &var, EMBED_NULL, EMBED_NULL));
}

// A reply with fewer fields than its form has gives what is there. An absent operand gives false.
void test_short_replies_and_absent_operands(void)
{
    HaasMdcStatus st;
    HaasMdcResp none = {0};
    char buf[8];
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(framed("STATUS"), &st));
    TEST_ASSERT_TRUE(st.busy);
    TEST_ASSERT_NULL(st.status);
    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_status(framed("PROGRAM, MDI, IDLE"), &st));
    TEST_ASSERT_FALSE(st.parts_valid);
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_status(framed("PROGRAM, MDI"), &st));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_status(framed("PROGRAMS, MDI, IDLE"), &st));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_status(&none, &st));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_status(&none, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_status(EMBED_NULL, &st));

    TEST_ASSERT_TRUE(protocore_haas_mdc_parse_macro(framed("MACRO, 100, 1.0"), EMBED_NULL, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_macro(framed("MACRO, 0.0"), EMBED_NULL, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_macro(framed("MODEL, 100, 1.0"), EMBED_NULL, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_parse_macro(EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL));

    TEST_ASSERT_TRUE(protocore_haas_mdc_field(framed("MODE, ZERO"), 0u, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_field(EMBED_NULL, 0u, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_is_error(EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_haas_mdc_dprnt_line("A\r", 2u, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_haas_mdc_dprnt_line(EMBED_NULL, 2u, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_haas_mdc_build_var(EMBED_NULL, EMBED_SIZEOF(buf), 1u));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_haas_mdc_build_var(buf, 0u, 1u));
}
