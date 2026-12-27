// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IEEE 2030.5 (Smart Energy Profile 2.0) resource codec (services/energy/sep2/sep2.h).
//
// IEEE 2030.5 is not freely distributable. Thus the element and attribute names come from the module's
// own documented resource shapes. The cases test two standard things as standard.
//
// The first is the XML namespace name "urn:ieee:std:2030.5:ns". IEEE 2030.5 publishes it as the
// namespace of each of its documents. The second is XML 1.0 sec 2.4. An ampersand and a left angle
// bracket must not appear in their literal form. A double quote inside an attribute value between
// double quotes must have its escape.
//
// The case test_xml_special_characters_are_escaped is the main case. An href or an mRID with an ampersand
// makes a document that is not correct XML. A real deployment makes such documents. A 2030.5 client
// answers one with a parse failure, and not with a curtailment.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "services/energy/sep2/sep2.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_out[1024];

#define DECL "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
#define NS " xmlns=\"urn:ieee:std:2030.5:ns\""

// The root resource: the recommended poll rate as an attribute, and one link element per function-set
// list the device offers.
void test_device_capability_document(void)
{
    embed_word n = protocore_sep2_device_capability(900u, "/edev", "/derp", g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING(DECL "<DeviceCapability" NS " pollRate=\"900\">"
                                  "<EndDeviceListLink href=\"/edev\"/>"
                                  "<DERProgramListLink href=\"/derp\"/>"
                                  "</DeviceCapability>",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("urn:ieee:std:2030.5:ns"), .other_cap = MMGR_CARCER_MAX)));
}

// The device registration: its href attribute plus the short-form and long-form identifiers. The sFDI
// is decimal and wider than 32 bits. Thus the codec writes it through the 64-bit path.
void test_end_device_document(void)
{
    embed_word n = protocore_sep2_end_device(68719476735u, "3E4F5A6B7C8D9E0F", "/edev/1", g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING(DECL "<EndDevice" NS " href=\"/edev/1\">"
                                  "<sFDI>68719476735</sFDI>"
                                  "<lFDI>3E4F5A6B7C8D9E0F</lFDI>"
                                  "</EndDevice>",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);

    // 2^36 - 1 above and 0 here are the two ends of the range of the identifier.
    TEST_ASSERT_TRUE(protocore_sep2_end_device(0u, "00", "/edev/0", g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<sFDI>0</sFDI>"), .other_cap = MMGR_CARCER_MAX)));
}

// The control event: the message RID, the interval it applies over, and the real-power setpoint. A
// negative setpoint tells the DER to absorb and not export. Thus its sign must survive.
void test_der_control_document(void)
{
    embed_word n = protocore_sep2_der_control("ABC123", 1700000000u, 3600u, -1500, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING(DECL "<DERControl" NS ">"
                                  "<mRID>ABC123</mRID>"
                                  "<interval><start>1700000000</start><duration>3600</duration></interval>"
                                  "<DERControlBase><opModFixedW>-1500</opModFixedW></DERControlBase>"
                                  "</DERControl>",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);

    TEST_ASSERT_TRUE(protocore_sep2_der_control("M", 0u, 0u, 0, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<opModFixedW>0</opModFixedW>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_TRUE(protocore_sep2_der_control("M", 0u, 0u, 2147483647, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("<opModFixedW>2147483647</opModFixedW>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_TRUE(protocore_sep2_der_control("M", 0u, 0u, -2147483647 - 1, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("<opModFixedW>-2147483648</opModFixedW>"), .other_cap = MMGR_CARCER_MAX)));
    // The interval spans the full 32-bit epoch range of the fields.
    TEST_ASSERT_TRUE(protocore_sep2_der_control("M", 4294967295u, 4294967295u, 0, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("<start>4294967295</start><duration>4294967295</duration>"), .other_cap = MMGR_CARCER_MAX)));
}

// XML 1.0 sec 2.4: '&' and '<' must never appear literally. The codec also escapes '>' for
// compatibility. A '"' inside an attribute value between double quotes must have its escape. Each
// string from the caller goes through that escape, in element content and in attribute values.
void test_xml_special_characters_are_escaped(void)
{
    embed_word n = protocore_sep2_device_capability(1u, "/a&b", "/c<d>e\"f", g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("<EndDeviceListLink href=\"/a&amp;b\"/>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("<DERProgramListLink href=\"/c&lt;d&gt;e&quot;f\"/>"), .other_cap = MMGR_CARCER_MAX)));

    n = protocore_sep2_der_control("A&B<C>", 0u, 0u, 0, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<mRID>A&amp;B&lt;C&gt;</mRID>"), .other_cap = MMGR_CARCER_MAX)));

    n = protocore_sep2_end_device(1u, "x&y", "/edev/\"1\"", g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("href=\"/edev/&quot;1&quot;\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<lFDI>x&amp;y</lFDI>"), .other_cap = MMGR_CARCER_MAX)));

    // No literal '&' or '<' survives from the caller's text into the document body.
    for (embed_word i = 0; i < n; i++)
    {
        if (g_out[i] == '&')
        {
            TEST_ASSERT_TRUE_MESSAGE(
                (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (g_out + i), .other = ("&amp;"), .cap = (5),
                            .ci = EMBED_FALSE) < (embed_word)(5)) == 0 ||
                    (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (g_out + i), .other = ("&lt;"), .cap = (4),
                                .ci = EMBED_FALSE) < (embed_word)(4)) == 0 ||
                    (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (g_out + i), .other = ("&gt;"), .cap = (4),
                                .ci = EMBED_FALSE) < (embed_word)(4)) == 0 ||
                    (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (g_out + i), .other = ("&quot;"), .cap = (6),
                                .ci = EMBED_FALSE) < (embed_word)(6)) == 0,
                "bare ampersand in XML output");
        }
    }
}

// A null string member adds nothing, and the codec does not read through it. Thus the document stays
// correct XML, with an empty attribute or element.
void test_null_strings_render_as_empty(void)
{
    TEST_ASSERT_TRUE(protocore_sep2_device_capability(60u, EMBED_NULL, EMBED_NULL, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<EndDeviceListLink href=\"\"/>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL((
        (char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                          .other = ("<DERProgramListLink href=\"\"/>"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_TRUE(protocore_sep2_end_device(1u, EMBED_NULL, EMBED_NULL, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("href=\"\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<lFDI></lFDI>"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_TRUE(protocore_sep2_der_control(EMBED_NULL, 0u, 0u, 0, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<mRID></mRID>"), .other_cap = MMGR_CARCER_MAX)));
}

// A buffer that cannot hold the whole document reports 0, and not a part of the document. A part of
// an XML document does not parse, and its length would be false.
void test_overflow_reports_zero(void)
{
    embed_word full = protocore_sep2_device_capability(900u, "/edev", "/derp", g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(full > 0u);
    TEST_ASSERT_EQUAL_UINT(full, protocore_sep2_device_capability(900u, "/edev", "/derp", g_out, full + 1u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_device_capability(900u, "/edev", "/derp", g_out, full));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_device_capability(900u, "/edev", "/derp", g_out, 0u));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_sep2_device_capability(900u, "/edev", "/derp", EMBED_NULL, EMBED_SIZEOF(g_out)));

    embed_word ed = protocore_sep2_end_device(1u, "AB", "/edev/1", g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(ed > 0u);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_end_device(1u, "AB", "/edev/1", g_out, ed));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_end_device(1u, "AB", "/edev/1", EMBED_NULL, EMBED_SIZEOF(g_out)));

    embed_word dc = protocore_sep2_der_control("M", 1u, 2u, 3, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(dc > 0u);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_der_control("M", 1u, 2u, 3, g_out, dc));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_der_control("M", 1u, 2u, 3, EMBED_NULL, EMBED_SIZEOF(g_out)));

    // A zero capacity is a refusal. A capacity that the XML declaration fills stops each number before it starts.
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_end_device(1u, "AB", "/edev/1", g_out, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_der_control("M", 1u, 2u, 3, g_out, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_sep2_end_device(1u, "AB", "/edev/1", g_out, 8u));
}
