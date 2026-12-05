// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Host tests for the dashboard widget table and its JSON serializers (server/web/dashboard/dashboard.h).
//
// A browser reads both documents. Thus RFC 8259 governs them, and the expectations come from it. They are the sec 4
// object grammar, the sec 5 array grammar, and the sec 6 number production (base ten, no leading zeros). The last is
// the sec 7 rule. Inside a string, an encoder MUST escape a quotation mark, a reverse solidus and the control
// characters U+0000..U+001F.
//
// The main case is test_a_label_is_escaped_per_rfc8259_section_7. A label and a unit are the application's strings, not
// this module's. Thus a quote in one lands straight in the layout document. Without an escape, the page's JSON.parse
// throws. Then the whole dashboard is blank, and not only one widget is wrong.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "server/web/dashboard/dashboard.h"

#include <unity.h>

static const protocore_widget WIDGETS[] = {
    {PROTOCORE_WIDGET_GAUGE, "Temperature", "temp", -40.0f, 125.0f, "C"},
    {PROTOCORE_WIDGET_VALUE, "Uptime", "up", 0.0f, 0.0f, ""},
};
static const size_t NW = sizeof(WIDGETS) / sizeof(WIDGETS[0]);

static char g_key[32];
static float g_value;
static int g_calls;

static void on_control(const char *key, float value)
{
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_key), .src = (key), .cap = (sizeof(g_key)));
    g_key[sizeof(g_key) - 1] = '\0';
    g_value = value;
    g_calls++;
}

void setUp(void)
{
    g_key[0] = '\0';
    g_value = 0.0f;
    g_calls = 0;
    DashboardV.on_control_args.cb = NULL;
    Dashboard.on_control(protocore_dashboard_span());
    DashboardV.configure_args.widgets = WIDGETS;
    DashboardV.configure_args.count = (uint8_t)NW;
    Dashboard.configure(protocore_dashboard_span());
}
void tearDown(void)
{
}

static const char *layout(void)
{
    static char buf[2048];
    DashboardV.layout_json_args.out = buf;
    DashboardV.layout_json_args.cap = (uint32_t)sizeof(buf);
    Dashboard.layout_json(protocore_dashboard_span());
    return buf;
}

static const char *values(void)
{
    static char buf[2048];
    DashboardV.values_json_args.out = buf;
    DashboardV.values_json_args.cap = (uint32_t)sizeof(buf);
    Dashboard.values_json(protocore_dashboard_span());
    return buf;
}

// RFC 8259 sec 5: the layout is one array of widget objects, commas between them and none after the last. Sec 6: the
// scale bounds are decimal numbers. Thus the layout writes -40 and 125 as they are.
void test_layout_is_an_rfc8259_array_of_objects(void)
{
    TEST_ASSERT_EQUAL_STRING("["
                             "{\"type\":\"gauge\",\"label\":\"Temperature\",\"key\":\"temp\","
                             "\"min\":-40,\"max\":125,\"unit\":\"C\"},"
                             "{\"type\":\"value\",\"label\":\"Uptime\",\"key\":\"up\","
                             "\"min\":0,\"max\":0,\"unit\":\"\"}"
                             "]",
                             layout());

    char buf[512];
    DashboardV.layout_json_args.out = buf;
    DashboardV.layout_json_args.cap = (uint32_t)sizeof(buf);
    Dashboard.layout_json(protocore_dashboard_span());
    int32_t n = DashboardV.value;
    TEST_ASSERT_EQUAL_INT32((int32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), n);
}

// RFC 8259 sec 4: the values document is one flat object of key/number members. Every configured widget appears, with
// or without a value from the application. Thus the page never has to guess whether an absent key means zero or means
// no reading.
void test_values_is_an_rfc8259_object_of_every_key(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"temp\":0,\"up\":0}", values());

    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value = 23.5f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":23.5,\"up\":0}", values());

    DashboardV.set_args.key = "up";
    DashboardV.set_args.value = 0.25f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":23.5,\"up\":0.25}", values());

    // Negative readings keep their sign, which sec 6's number production carries as a leading minus.
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value = -12.5f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":-12.5,\"up\":0.25}", values());
}

// A key addresses a reading. Thus the call refuses a key that the table does not declare, and the reading does not land
// on an adjacent widget.
void test_a_reading_for_an_undeclared_key_is_refused(void)
{
    DashboardV.set_args.key = "nosuch";
    DashboardV.set_args.value = 1.0f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.set_args.key = NULL;
    DashboardV.set_args.value = 1.0f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.set_args.key = "";
    DashboardV.set_args.value = 1.0f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":0,\"up\":0}", values());
}

// Rebinding the table resets every reading. Thus a value fed against the previous layout cannot show
// up under the new one.
void test_rebinding_the_table_clears_the_readings(void)
{
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value = 99.0f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    DashboardV.configure_args.widgets = WIDGETS;
    DashboardV.configure_args.count = (uint8_t)NW;
    Dashboard.configure(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_STRING("{\"temp\":0,\"up\":0}", values());
}

// Every widget style has its own name in the layout. A style outside the enum shows as the plain readout, and not as
// nothing.
void test_every_widget_style_has_a_name(void)
{
    static const protocore_widget ALL[] = {
        {PROTOCORE_WIDGET_VALUE, "a", "a", 0.0f, 1.0f, ""},    {PROTOCORE_WIDGET_GAUGE, "b", "b", 0.0f, 1.0f, ""},
        {PROTOCORE_WIDGET_BAR, "c", "c", 0.0f, 1.0f, ""},      {PROTOCORE_WIDGET_SPARKLINE, "d", "d", 0.0f, 1.0f, ""},
        {PROTOCORE_WIDGET_CHART, "e", "e", 0.0f, 1.0f, ""},    {PROTOCORE_WIDGET_BUTTON, "f", "f", 0.0f, 1.0f, ""},
        {PROTOCORE_WIDGET_TOGGLE, "g", "g", 0.0f, 1.0f, ""},   {PROTOCORE_WIDGET_SLIDER, "h", "h", 0.0f, 1.0f, ""},
        {(protocore_widget_type)99, "i", "i", 0.0f, 1.0f, ""},
    };
    static const char *const NAMES[] = {"\"type\":\"value\",\"label\":\"a\"",  "\"type\":\"gauge\",\"label\":\"b\"",
                                        "\"type\":\"bar\",\"label\":\"c\"",    "\"type\":\"sparkline\",\"label\":\"d\"",
                                        "\"type\":\"chart\",\"label\":\"e\"",  "\"type\":\"button\",\"label\":\"f\"",
                                        "\"type\":\"toggle\",\"label\":\"g\"", "\"type\":\"slider\",\"label\":\"h\"",
                                        "\"type\":\"value\",\"label\":\"i\""};

    DashboardV.configure_args.widgets = ALL;
    DashboardV.configure_args.count = (uint8_t)(sizeof(ALL) / sizeof(ALL[0]));
    Dashboard.configure(protocore_dashboard_span());
    const char *doc = layout();
    for (size_t i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++)
    {
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                        .other = (NAMES[i]), .other_cap = MMGR_CARCER_MAX)),
            NAMES[i]);
    }
}

// RFC 8259 sec 7: an encoder MUST escape a quotation mark and a reverse solidus inside a string. Both come straight
// from the application's widget table.
void test_a_label_is_escaped_per_rfc8259_section_7(void)
{
    static const protocore_widget QUOTED[] = {
        {PROTOCORE_WIDGET_VALUE, "say \"hi\"", "back\\slash", 0.0f, 1.0f, "\""},
    };
    DashboardV.configure_args.widgets = QUOTED;
    DashboardV.configure_args.count = 1;
    Dashboard.configure(protocore_dashboard_span());

    const char *doc = layout();
    TEST_ASSERT_NOT_NULL(
        ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                    .other = ("\"label\":\"say \\\"hi\\\"\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                    .other = ("\"key\":\"back\\\\slash\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                                     .other = ("\"unit\":\"\\\"\""), .other_cap = MMGR_CARCER_MAX)));

    // The same key reaches the values document, and has an escape there too.
    TEST_ASSERT_NOT_NULL(
        ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (values()), .cap = MMGR_CARCER_MAX,
                                    .other = ("\"back\\\\slash\":0"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 8259 sec 7 names the control characters U+0000 through U+001F, with the quote and the reverse solidus. An encoder
// MUST escape all of them. Thus none of them may appear raw in the document. The encoder chooses the two-character form
// or \u00XX.
void test_a_control_character_in_a_label_is_escaped(void)
{
    static const protocore_widget CTRL[] = {
        {PROTOCORE_WIDGET_VALUE, "line\nfeed\ttab", "k", 0.0f, 1.0f, ""},
    };
    DashboardV.configure_args.widgets = CTRL;
    DashboardV.configure_args.count = 1;
    Dashboard.configure(protocore_dashboard_span());

    const char *doc = layout();
    for (const char *p = doc; *p; p++)
    {
        TEST_ASSERT_TRUE_MESSAGE((unsigned char)*p >= 0x20u, "a control character reached the document raw");
    }
}

// A control message names one key and one number. The parser reports both, and it matches the
// message's own quoted "k" / "v" and not any occurrence of those letters inside a key.
void test_a_control_message_yields_its_key_and_value(void)
{
    char key[32];
    float v = 0.0f;

    DashboardV.parse_control_args.msg = "{\"k\":\"temp\",\"v\":42.5}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("temp", key);
    TEST_ASSERT_EQUAL_FLOAT(42.5f, v);

    // A key that begins with the letters that the parser searches for does not match them.
    DashboardV.parse_control_args.msg = "{\"k\":\"volts\",\"v\":-3.25}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("volts", key);
    TEST_ASSERT_EQUAL_FLOAT(-3.25f, v);

    // The parser skips whitespace around the separators.
    DashboardV.parse_control_args.msg = "{\"k\" : \"led\", \"v\" : 1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("led", key);
    TEST_ASSERT_EQUAL_FLOAT(1.0f, v);

    // The two members may arrive in either order.
    DashboardV.parse_control_args.msg = "{\"v\":7,\"k\":\"led\"}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("led", key);
    TEST_ASSERT_EQUAL_FLOAT(7.0f, v);
}

// The parser refuses a message without either member, without a number, or with an unterminated key. A control that
// reached a device with a guessed value would move real hardware.
void test_a_malformed_control_message_is_refused(void)
{
    char key[32];
    float v = 0.0f;

    DashboardV.parse_control_args.msg = "{\"k\":\"led\"}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":abc}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":led,\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);

    // The parser refuses a key longer than the destination, and does not silently shorten it into another key.
    char small[4];
    DashboardV.parse_control_args.msg = "{\"k\":\"toolong\",\"v\":1}";
    DashboardV.parse_control_args.key_out = small;
    DashboardV.parse_control_args.key_cap = sizeof(small);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("", small);

    DashboardV.parse_control_args.msg = NULL;
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":1}";
    DashboardV.parse_control_args.key_out = NULL;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = 0;
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = sizeof(key);
    DashboardV.parse_control_args.value_out = NULL;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
}

// The dispatch delivers a well-formed message to the registered callback, and reports false when
// there is nobody registered to deliver it to.
void test_dispatch_reaches_the_registered_callback(void)
{
    DashboardV.dispatch_control_args.msg = "{\"k\":\"temp\",\"v\":5}";
    Dashboard.dispatch_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_INT(0, g_calls);

    DashboardV.on_control_args.cb = on_control;
    Dashboard.on_control(protocore_dashboard_span());
    DashboardV.dispatch_control_args.msg = "{\"k\":\"temp\",\"v\":5}";
    Dashboard.dispatch_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_STRING("temp", g_key);
    TEST_ASSERT_EQUAL_FLOAT(5.0f, g_value);

    // A malformed message never reaches the callback.
    DashboardV.dispatch_control_args.msg = "{\"k\":\"temp\"}";
    Dashboard.dispatch_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_INT(1, g_calls);
}

// The call clamps a table larger than the compile-time widget limit to that limit. It does not serialize past the value
// array that gives its indexes.
void test_a_table_past_the_widget_limit_is_clamped(void)
{
    static protocore_widget many[PROTOCORE_DASHBOARD_MAX_WIDGETS + 4];
    static char keys[PROTOCORE_DASHBOARD_MAX_WIDGETS + 4][4];
    for (size_t i = 0; i < sizeof(many) / sizeof(many[0]); i++)
    {
        keys[i][0] = 'k';
        keys[i][1] = (char)('a' + (i % 26));
        keys[i][2] = '\0';
        many[i].type = PROTOCORE_WIDGET_VALUE;
        many[i].label = keys[i];
        many[i].key = keys[i];
        many[i].min = 0.0f;
        many[i].max = 1.0f;
        many[i].unit = "";
    }
    DashboardV.configure_args.widgets = many;
    DashboardV.configure_args.count = (uint8_t)(sizeof(many) / sizeof(many[0]));
    Dashboard.configure(protocore_dashboard_span());

    // One member per widget means one colon per widget. Thus counting them counts the widgets.
    const char *doc = values();
    int colons = 0;
    for (const char *p = doc; *p; p++)
    {
        colons += (*p == ':');
    }
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DASHBOARD_MAX_WIDGETS, colons);
}

// With no table bound there is no layout and no values to report, and a serializer with no
// destination or no room writes nothing.
void test_serializing_with_nothing_to_serialize_is_refused(void)
{
    char out[128];
    DashboardV.layout_json_args.out = NULL;
    DashboardV.layout_json_args.cap = sizeof(out);
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    DashboardV.values_json_args.out = NULL;
    DashboardV.values_json_args.cap = sizeof(out);
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);

    char sentinel[8] = {'z', '\0'};
    DashboardV.layout_json_args.out = sentinel;
    DashboardV.layout_json_args.cap = 0;
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    DashboardV.values_json_args.out = sentinel;
    DashboardV.values_json_args.cap = 0;
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_CHAR('z', sentinel[0]);

    DashboardV.configure_args.widgets = NULL;
    DashboardV.configure_args.count = 2;
    Dashboard.configure(protocore_dashboard_span());
    DashboardV.layout_json_args.out = out;
    DashboardV.layout_json_args.cap = sizeof(out);
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", out);
    DashboardV.values_json_args.out = out;
    DashboardV.values_json_args.cap = sizeof(out);
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", out);
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value = 1.0f;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
}

// A buffer too small for the whole document reports 0 and stays empty. Half an array is not JSON. A caller can measure
// the buffer and not read the count. That caller ships the fragment to the page, and the page fails to parse it. It
// does not render a short dashboard.
void test_a_short_buffer_fails_closed(void)
{
    char full[512];
    DashboardV.layout_json_args.out = full;
    DashboardV.layout_json_args.cap = (uint32_t)sizeof(full);
    Dashboard.layout_json(protocore_dashboard_span());
    int32_t n = DashboardV.value;
    TEST_ASSERT_TRUE(n > 0);

    // One byte short of the whole document: the count fits but the terminator does not.
    char tight[512];
    DashboardV.layout_json_args.out = tight;
    DashboardV.layout_json_args.cap = (uint32_t)n;
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tight);
    DashboardV.layout_json_args.out = tight;
    DashboardV.layout_json_args.cap = (uint32_t)n + 1;
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(n, DashboardV.value);

    // Room for the opening bracket but not the first widget. Thus the failure lands mid-document.
    char tiny[4];
    DashboardV.layout_json_args.out = tiny;
    DashboardV.layout_json_args.cap = sizeof(tiny);
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tiny);
    DashboardV.values_json_args.out = tiny;
    DashboardV.values_json_args.cap = sizeof(tiny);
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tiny);
}
