// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the OpenADR 3.0 event / report JSON codec (services/energy/openadr/openadr.h).
//
// The object member names and nesting come from the module's own documented OpenADR 3.0 shape, not
// from a standard this repo can cite verbatim. What IS standard is the serialization: RFC 8259 sec 7
// says every string is delimited by quotation marks and that the "quotation mark, reverse solidus,
// and the control characters (U+0000 through U+001F)" MUST be escaped, with the two-character forms
// for the named few and \u00XX for the rest.
//
// test_rfc8259_string_escaping is therefore the load-bearing case: a demand-response signal whose
// resource name carries a tab or a quote either escapes correctly or produces a document the VTN
// rejects outright, and the failure only shows up on the one device whose name contains it.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "services/energy/openadr/openadr.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_out[1024];

// One SIMPLE interval: the whole document, member for member.
void test_event_document_shape(void)
{
    OpenAdrInterval iv;
    iv.start = 1700000000u;
    iv.duration = 3600u;
    iv.type = "SIMPLE";
    iv.value = 1.0;

    embed_word n = protocore_openadr_event("P1", "E1", &iv, 1u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"objectType\":\"EVENT\",\"programID\":\"P1\",\"eventName\":\"E1\",\"intervals\":["
                             "{\"id\":0,\"interval\":{\"start\":1700000000,\"duration\":3600},"
                             "\"payloads\":[{\"type\":\"SIMPLE\",\"values\":[1.000]}]}]}",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);
}

// Interval ids run 0, 1, 2 in emission order and the array separators sit between them. Thus a VTN
// reading the array back gets the same schedule in the same order.
void test_event_carries_every_interval_in_order(void)
{
    OpenAdrInterval iv[3];
    for (embed_word i = 0; i < 3; i++)
    {
        iv[i].start = (embed_u32)(1000u + i);
        iv[i].duration = 60u;
        iv[i].type = "PRICE";
        iv[i].value = 0.25;
    }

    embed_word n = protocore_openadr_event("P", "E", iv, 3u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("{\"id\":0,\"interval\":{\"start\":1000,\"duration\":60}"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("{\"id\":1,\"interval\":{\"start\":1001,\"duration\":60}"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("{\"id\":2,\"interval\":{\"start\":1002,\"duration\":60}"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"values\":[0.250]"), .other_cap = MMGR_CARCER_MAX)));
    // Two interval objects are separated, never concatenated.
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("}]},{\"id\":1"), .other_cap = MMGR_CARCER_MAX)));

    // No intervals is an empty array, not a missing member.
    n = protocore_openadr_event("P", "E", EMBED_NULL, 0u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"objectType\":\"EVENT\",\"programID\":\"P\",\"eventName\":\"E\",\"intervals\":[]}",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);
}

// The report document, member for member.
void test_report_document_shape(void)
{
    embed_word n = protocore_openadr_report("P1", "EV-7", "meter-1", -1.5, 1700000000u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"objectType\":\"REPORT\",\"programID\":\"P1\",\"eventID\":\"EV-7\","
                             "\"resources\":[{\"resourceName\":\"meter-1\","
                             "\"intervals\":[{\"interval\":{\"start\":1700000000},"
                             "\"payloads\":[{\"type\":\"READING\",\"values\":[-1.500]}]}]}]}",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);
}

// RFC 8259 sec 7: the quotation mark, the reverse solidus and every control character U+0000..U+001F
// MUST be escaped. The named two-character forms are \" \\ \b \f \n \r \t; anything else in that
// range takes \u00XX.
void test_rfc8259_string_escaping(void)
{
    embed_word n = protocore_openadr_report("a\"b", "c\\d", "e\tf\rg\nh", 0.0, 0u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"programID\":\"a\\\"b\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"eventID\":\"c\\\\d\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("\"resourceName\":\"e\\tf\\rg\\nh\""), .other_cap = MMGR_CARCER_MAX)));
    // No raw control octet survives into the document.
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE((unsigned char)g_out[i] >= 0x20u, "raw control character in JSON output");
    }

    // A control character with no named form takes the six-character \u00XX escape.
    n = protocore_openadr_report("\x01\x1f", "e", "r", 0.0, 0u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("\"programID\":\"\\u0001\\u001f\""), .other_cap = MMGR_CARCER_MAX)));

    // A null string member serializes as the empty string and not being dropped.
    n = protocore_openadr_report(EMBED_NULL, EMBED_NULL, EMBED_NULL, 0.0, 0u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"programID\":\"\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"eventID\":\"\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"resourceName\":\"\""), .other_cap = MMGR_CARCER_MAX)));
}

// Values are emitted with three decimal places and half-up rounding at the milli-unit. Each case
// below is exact in binary. Thus the expected text follows from the definition and not from what
// the formatter happens to produce: 0.0625 * 1000 = 62.5, +0.5 = 63 -> "0.063".
void test_payload_value_formatting(void)
{
    struct
    {
        double value;
        const char *want;
    } static const CASES[] = {
        {0.0, "\"values\":[0.000]"},         {1.0, "\"values\":[1.000]"},
        {0.5, "\"values\":[0.500]"},         {0.25, "\"values\":[0.250]"},
        {0.0625, "\"values\":[0.063]"},      {-0.5, "\"values\":[-0.500]"},
        {-2.75, "\"values\":[-2.750]"},      {1024.5, "\"values\":[1024.500]"},
        {0.001953125, "\"values\":[0.002]"}, // 1/512 = 1.953125 milli, rounds to 2
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_word n = protocore_openadr_report("P", "E", "R", CASES[i].value, 0u, g_out, EMBED_SIZEOF(g_out));
        TEST_ASSERT_TRUE(n > 0u);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                               .other = (CASES[i].want), .other_cap = MMGR_CARCER_MAX)),
            CASES[i].want);
    }
}

// Epoch seconds are decimal integers with no separators or quotes, up to the 32-bit ceiling.
void test_timestamps_are_plain_decimal_integers(void)
{
    TEST_ASSERT_TRUE(protocore_openadr_report("P", "E", "R", 0.0, 0u, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("{\"start\":0}"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_TRUE(protocore_openadr_report("P", "E", "R", 0.0, 4294967295u, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("{\"start\":4294967295}"), .other_cap = MMGR_CARCER_MAX)));

    OpenAdrInterval iv;
    iv.start = 4294967295u;
    iv.duration = 4294967295u;
    iv.type = "LOAD_CONTROL";
    iv.value = 0.0;
    TEST_ASSERT_TRUE(protocore_openadr_event("P", "E", &iv, 1u, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("\"start\":4294967295,\"duration\":4294967295"), .other_cap = MMGR_CARCER_MAX)));
}

// A buffer that cannot hold the whole document reports 0 and not a truncated object: half a JSON
// document is not a document the VTN can parse, and a caller that trusted the length would post it.
void test_overflow_reports_zero(void)
{
    OpenAdrInterval iv;
    iv.start = 1u;
    iv.duration = 1u;
    iv.type = "SIMPLE";
    iv.value = 1.0;

    embed_word full = protocore_openadr_event("P1", "E1", &iv, 1u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(full > 0u);

    char small[64];
    TEST_ASSERT_TRUE(full + 1u > EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_event("P1", "E1", &iv, 1u, small, EMBED_SIZEOF(small)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_event("P1", "E1", &iv, 1u, g_out, full)); // no room for the NUL
    TEST_ASSERT_EQUAL_UINT(full, protocore_openadr_event("P1", "E1", &iv, 1u, g_out, full + 1u));

    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_event("P1", "E1", &iv, 1u, g_out, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_event("P1", "E1", &iv, 1u, EMBED_NULL, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_event("P1", "E1", EMBED_NULL, 1u, g_out, EMBED_SIZEOF(g_out)));

    embed_word rep = protocore_openadr_report("P1", "E1", "R", 1.0, 1u, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(rep > 0u);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_report("P1", "E1", "R", 1.0, 1u, g_out, rep));
    TEST_ASSERT_EQUAL_UINT(rep, protocore_openadr_report("P1", "E1", "R", 1.0, 1u, g_out, rep + 1u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_openadr_report("P1", "E1", "R", 1.0, 1u, EMBED_NULL, EMBED_SIZEOF(g_out)));
}
