// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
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
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/sse/sse.h"
#include "network_drivers/presentation/http/websocket/websocket.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "server/core/worker/worker.h"
#include "server/web/dashboard/dashboard.h"

#include "rx_feed.h"
#include <unity.h>

static const protocore_widget WIDGETS[] = {
    {PROTOCORE_WIDGET_GAUGE, "Temperature", "temp", -40000, 125000, "C"},
    {PROTOCORE_WIDGET_VALUE, "Uptime", "up", 0, 0, ""},
};
static const embed_word NW = EMBED_SIZEOF(WIDGETS) / EMBED_SIZEOF(WIDGETS[0]);

static char g_key[32];
static embed_i64 g_value;
static int g_calls;

static void on_control(const char *key, embed_i64 value)
{
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_key), .src = (key), .cap = (EMBED_SIZEOF(g_key)));
    g_key[EMBED_SIZEOF(g_key) - 1] = '\0';
    g_value = value;
    g_calls++;
}

void setUp(void)
{
    g_key[0] = '\0';
    g_value = 0;
    g_calls = 0;
    DashboardV.on_control_args.cb = EMBED_NULL;
    Dashboard.on_control(protocore_dashboard_span());
    DashboardV.configure_args.widgets = WIDGETS;
    DashboardV.configure_args.count = (embed_u8)NW;
    Dashboard.configure(protocore_dashboard_span());
}
void tearDown(void)
{
}

static const char *layout(void)
{
    static char buf[2048];
    DashboardV.layout_json_args.out = buf;
    DashboardV.layout_json_args.cap = (embed_u32)EMBED_SIZEOF(buf);
    Dashboard.layout_json(protocore_dashboard_span());
    return buf;
}

static const char *values(void)
{
    static char buf[2048];
    DashboardV.values_json_args.out = buf;
    DashboardV.values_json_args.cap = (embed_u32)EMBED_SIZEOF(buf);
    Dashboard.values_json(protocore_dashboard_span());
    return buf;
}

// RFC 8259 sec 5: the layout is one array of widget objects, commas between them and none after the last. Sec 6: the
// scale bounds are decimal numbers. Thus the layout writes -40 and 125 with 3 decimals.
void test_layout_is_an_rfc8259_array_of_objects(void)
{
    TEST_ASSERT_EQUAL_STRING("["
                             "{\"type\":\"gauge\",\"label\":\"Temperature\",\"key\":\"temp\","
                             "\"min\":-40.000,\"max\":125.000,\"unit\":\"C\"},"
                             "{\"type\":\"value\",\"label\":\"Uptime\",\"key\":\"up\","
                             "\"min\":0.000,\"max\":0.000,\"unit\":\"\"}"
                             "]",
                             layout());

    char buf[512];
    DashboardV.layout_json_args.out = buf;
    DashboardV.layout_json_args.cap = (embed_u32)EMBED_SIZEOF(buf);
    Dashboard.layout_json(protocore_dashboard_span());
    embed_i32 n = DashboardV.value;
    TEST_ASSERT_EQUAL_INT32((embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX),
                            n);
}

// RFC 8259 sec 6: a minus sign is in front of the digits. Both bounds of a scale can be below zero, and a bound between
// -1 and 0 keeps its sign.
void test_each_bound_of_a_scale_can_be_below_zero(void)
{
    static const protocore_widget COLD[] = {{PROTOCORE_WIDGET_BAR, "Freezer", "f", -30500, -250, "C"}};
    DashboardV.configure_args.widgets = COLD;
    DashboardV.configure_args.count = 1u;
    Dashboard.configure(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_STRING("[{\"type\":\"bar\",\"label\":\"Freezer\",\"key\":\"f\","
                             "\"min\":-30.500,\"max\":-0.250,\"unit\":\"C\"}]",
                             layout());
}

// RFC 8259 sec 4: the values document is one flat object of key/number members. Every configured widget appears, with
// or without a value from the application. Thus the page never has to guess whether an absent key means zero or means
// no reading.
void test_values_is_an_rfc8259_object_of_every_key(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"temp\":0.000,\"up\":0.000}", values());

    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value_milli = 23500;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":23.500,\"up\":0.000}", values());

    DashboardV.set_args.key = "up";
    DashboardV.set_args.value_milli = 250;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":23.500,\"up\":0.250}", values());

    // Negative readings keep their sign, which sec 6's number production carries as a leading minus.
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value_milli = -12500;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":-12.500,\"up\":0.250}", values());
}

// A key addresses a reading. Thus the call refuses a key that the table does not declare, and the reading does not land
// on an adjacent widget.
void test_a_reading_for_an_undeclared_key_is_refused(void)
{
    DashboardV.set_args.key = "nosuch";
    DashboardV.set_args.value_milli = 1000;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.set_args.key = EMBED_NULL;
    DashboardV.set_args.value_milli = 1000;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.set_args.key = "";
    DashboardV.set_args.value_milli = 1000;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"temp\":0.000,\"up\":0.000}", values());
}

// Rebinding the table resets every reading. Thus a value fed against the previous layout cannot show
// up under the new one.
void test_rebinding_the_table_clears_the_readings(void)
{
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value_milli = 99000;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    DashboardV.configure_args.widgets = WIDGETS;
    DashboardV.configure_args.count = (embed_u8)NW;
    Dashboard.configure(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_STRING("{\"temp\":0.000,\"up\":0.000}", values());
}

// Every widget style has its own name in the layout. A style outside the enum shows as the plain readout, and not as
// nothing.
void test_every_widget_style_has_a_name(void)
{
    static const protocore_widget ALL[] = {
        {PROTOCORE_WIDGET_VALUE, "a", "a", 0, 1000, ""},    {PROTOCORE_WIDGET_GAUGE, "b", "b", 0, 1000, ""},
        {PROTOCORE_WIDGET_BAR, "c", "c", 0, 1000, ""},      {PROTOCORE_WIDGET_SPARKLINE, "d", "d", 0, 1000, ""},
        {PROTOCORE_WIDGET_CHART, "e", "e", 0, 1000, ""},    {PROTOCORE_WIDGET_BUTTON, "f", "f", 0, 1000, ""},
        {PROTOCORE_WIDGET_TOGGLE, "g", "g", 0, 1000, ""},   {PROTOCORE_WIDGET_SLIDER, "h", "h", 0, 1000, ""},
        {(protocore_widget_type)99, "i", "i", 0, 1000, ""},
    };
    static const char *const NAMES[] = {"\"type\":\"value\",\"label\":\"a\"",  "\"type\":\"gauge\",\"label\":\"b\"",
                                        "\"type\":\"bar\",\"label\":\"c\"",    "\"type\":\"sparkline\",\"label\":\"d\"",
                                        "\"type\":\"chart\",\"label\":\"e\"",  "\"type\":\"button\",\"label\":\"f\"",
                                        "\"type\":\"toggle\",\"label\":\"g\"", "\"type\":\"slider\",\"label\":\"h\"",
                                        "\"type\":\"value\",\"label\":\"i\""};

    DashboardV.configure_args.widgets = ALL;
    DashboardV.configure_args.count = (embed_u8)(EMBED_SIZEOF(ALL) / EMBED_SIZEOF(ALL[0]));
    Dashboard.configure(protocore_dashboard_span());
    const char *doc = layout();
    for (embed_word i = 0; i < EMBED_SIZEOF(NAMES) / EMBED_SIZEOF(NAMES[0]); i++)
    {
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                               .other = (NAMES[i]), .other_cap = MMGR_CARCER_MAX)),
            NAMES[i]);
    }
}

// RFC 8259 sec 7: an encoder MUST escape a quotation mark and a reverse solidus inside a string. Both come straight
// from the application's widget table.
void test_a_label_is_escaped_per_rfc8259_section_7(void)
{
    static const protocore_widget QUOTED[] = {
        {PROTOCORE_WIDGET_VALUE, "say \"hi\"", "back\\slash", 0, 1000, "\""},
    };
    DashboardV.configure_args.widgets = QUOTED;
    DashboardV.configure_args.count = 1;
    Dashboard.configure(protocore_dashboard_span());

    const char *doc = layout();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"label\":\"say \\\"hi\\\"\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"key\":\"back\\\\slash\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"unit\":\"\\\"\""), .other_cap = MMGR_CARCER_MAX)));

    // The same key reaches the values document, and has an escape there too.
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (values()), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"back\\\\slash\":0"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 8259 sec 7 names the control characters U+0000 through U+001F, with the quote and the reverse solidus. An encoder
// MUST escape all of them. Thus none of them may appear raw in the document. The encoder chooses the two-character form
// or \u00XX.
void test_a_control_character_in_a_label_is_escaped(void)
{
    static const protocore_widget CTRL[] = {
        {PROTOCORE_WIDGET_VALUE, "line\nfeed\ttab", "k", 0, 1000, ""},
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
    embed_i64 v = 0;

    DashboardV.parse_control_args.msg = "{\"k\":\"temp\",\"v\":42.5}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("temp", key);
    TEST_ASSERT_EQUAL_INT64(42500, v);

    // A key that begins with the letters that the parser searches for does not match them.
    DashboardV.parse_control_args.msg = "{\"k\":\"volts\",\"v\":-3.25}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("volts", key);
    TEST_ASSERT_EQUAL_INT64(-3250, v);

    // The parser skips whitespace around the separators.
    DashboardV.parse_control_args.msg = "{\"k\" : \"led\", \"v\" : 1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("led", key);
    TEST_ASSERT_EQUAL_INT64(1000, v);

    // The two members may arrive in either order.
    DashboardV.parse_control_args.msg = "{\"v\":7,\"k\":\"led\"}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("led", key);
    TEST_ASSERT_EQUAL_INT64(7000, v);
}

// The parser refuses a message without either member, without a number, or with an unterminated key. A control that
// reached a device with a guessed value would move real hardware.
void test_a_malformed_control_message_is_refused(void)
{
    char key[32];
    embed_i64 v = 0;

    DashboardV.parse_control_args.msg = "{\"k\":\"led\"}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":abc}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":led,\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);

    // The parser refuses a key longer than the destination, and does not silently shorten it into another key.
    char small[4];
    DashboardV.parse_control_args.msg = "{\"k\":\"toolong\",\"v\":1}";
    DashboardV.parse_control_args.key_out = small;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(small);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("", small);

    DashboardV.parse_control_args.msg = EMBED_NULL;
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    DashboardV.parse_control_args.msg = "{\"k\":\"led\",\"v\":1}";
    DashboardV.parse_control_args.key_out = EMBED_NULL;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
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
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = EMBED_NULL;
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
    TEST_ASSERT_EQUAL_INT64(5000, g_value);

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
    for (embed_word i = 0; i < EMBED_SIZEOF(many) / EMBED_SIZEOF(many[0]); i++)
    {
        keys[i][0] = 'k';
        keys[i][1] = (char)('a' + (i % 26));
        keys[i][2] = '\0';
        many[i].type = PROTOCORE_WIDGET_VALUE;
        many[i].label = keys[i];
        many[i].key = keys[i];
        many[i].min_milli = 0;
        many[i].max_milli = 1000;
        many[i].unit = "";
    }
    DashboardV.configure_args.widgets = many;
    DashboardV.configure_args.count = (embed_u8)(EMBED_SIZEOF(many) / EMBED_SIZEOF(many[0]));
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
    DashboardV.layout_json_args.out = EMBED_NULL;
    DashboardV.layout_json_args.cap = EMBED_SIZEOF(out);
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    DashboardV.values_json_args.out = EMBED_NULL;
    DashboardV.values_json_args.cap = EMBED_SIZEOF(out);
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

    DashboardV.configure_args.widgets = EMBED_NULL;
    DashboardV.configure_args.count = 2;
    Dashboard.configure(protocore_dashboard_span());
    DashboardV.layout_json_args.out = out;
    DashboardV.layout_json_args.cap = EMBED_SIZEOF(out);
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", out);
    DashboardV.values_json_args.out = out;
    DashboardV.values_json_args.cap = EMBED_SIZEOF(out);
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", out);
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value_milli = 1000;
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
    DashboardV.layout_json_args.cap = (embed_u32)EMBED_SIZEOF(full);
    Dashboard.layout_json(protocore_dashboard_span());
    embed_i32 n = DashboardV.value;
    TEST_ASSERT_TRUE(n > 0);

    // One byte short of the whole document: the count fits but the terminator does not.
    char tight[512];
    DashboardV.layout_json_args.out = tight;
    DashboardV.layout_json_args.cap = (embed_u32)n;
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tight);
    DashboardV.layout_json_args.out = tight;
    DashboardV.layout_json_args.cap = (embed_u32)n + 1;
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(n, DashboardV.value);

    // Room for the opening bracket but not the first widget. Thus the failure lands mid-document.
    char tiny[4];
    DashboardV.layout_json_args.out = tiny;
    DashboardV.layout_json_args.cap = EMBED_SIZEOF(tiny);
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tiny);
    DashboardV.values_json_args.out = tiny;
    DashboardV.values_json_args.cap = EMBED_SIZEOF(tiny);
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tiny);

    // Room for no more than the terminator: the opening bracket or brace does not fit.
    DashboardV.layout_json_args.out = tiny;
    DashboardV.layout_json_args.cap = 1u;
    Dashboard.layout_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    DashboardV.values_json_args.out = tiny;
    DashboardV.values_json_args.cap = 1u;
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);

    // The values document one octet short: each pair fits, and the closing brace does not.
    DashboardV.values_json_args.out = full;
    DashboardV.values_json_args.cap = (embed_u32)EMBED_SIZEOF(full);
    Dashboard.values_json(protocore_dashboard_span());
    n = DashboardV.value;
    TEST_ASSERT_TRUE(n > 0);
    DashboardV.values_json_args.out = tight;
    DashboardV.values_json_args.cap = (embed_u32)n;
    Dashboard.values_json(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_STRING("", tight);
}

// RFC 8259 sec 4: a name separator follows each member name. A "k" with no ':' after it is not a member name.
void test_a_member_name_with_no_separator_is_refused(void)
{
    char key[16];
    embed_i64 v = 0;
    DashboardV.parse_control_args.msg = "{\"k\" \"fan\",\"v\":1}";
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key);
    DashboardV.parse_control_args.value_out = &v;
    Dashboard.parse_control(protocore_dashboard_span());
    TEST_ASSERT_FALSE(DashboardV.ok);
    TEST_ASSERT_EQUAL_STRING("", key);
}

// ---- the routes of the dashboard, through the server ----
//
// begin() registers four routes. Each case below sends a request into the receive ring of connection 0, and reads the
// octets that the server writes back.

// Make each connection of the pool a free HTTP connection, and clear the route table.
static void server_reset(void)
{
    protocore_server_reset();
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        conn_pool[i].pcb = protocore_net_host_pcb();
        HttpConnV.slot = i;
        HttpConn.conn_open(protocore_http_conn_span());
    }
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());
    tcp_capture_reset();
}

// Register the dashboard under @p path with the two widgets of WIDGETS.
static void begin_at(const char *path)
{
    DashboardV.begin_args.path = path;
    DashboardV.begin_args.widgets = WIDGETS;
    DashboardV.begin_args.count = (embed_u8)NW;
    Dashboard.begin(protocore_dashboard_span());
}

// Send the request @p text on connection @p slot, and give the octets that the server writes back. A connection that
// holds a stream or a response in flight takes no new request. Thus each request of a case has its own connection.
static const char *request_on(embed_u8 slot, const char *text)
{
    tcp_capture_reset();
    push_str(slot, text);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return tcp_captured();
}

// Send the request @p text on connection 0.
static const char *request(const char *text)
{
    return request_on(0u, text);
}

// True when the octets that the server wrote hold @p text.
static embed_bool sent(const char *text)
{
    return EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                      .other = text, .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE) != EMBED_NULL;
}

// The mask key of the example frames of RFC 6455 sec 5.7.
static const embed_u8 MASK[4] = {0x37u, 0xfau, 0x21u, 0x3du};

// Write a single-frame masked text message of @p text into @p frame with the mask key of RFC 6455 sec 5.7, and give
// the count of octets. The text has fewer than 126 octets (RFC 6455 sec 5.2).
static embed_word masked_text_frame(const char *text, embed_u8 *frame)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = 125u);
    frame[0] = 0x81u;
    frame[1] = (embed_u8)(0x80u | n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame + 2), .src = (MASK), .bytes = (EMBED_SIZEOF(MASK)));
    // The key as a number, and one octet of it by a shift. LLVM 22 makes a vector of an indexed table of 4 octets in a
    // link with LTO, and that vector has zeros past the fourth octet.
    const embed_u32 key = 0x37fa213du;
    for (embed_word i = 0; i < n; i++)
    {
        // Explicit casts keep the low octet of the shift, and of the product of the two
        frame[6 + i] = (embed_u8)((embed_u8)text[i] ^ (embed_u8)(key >> (24u - 8u * (i % 4u))));
    }
    return 6u + n;
}

// RFC 6455 sec 5.7 prints the frame of "Hello" with this mask key. The helper gives the same octets.
void test_the_frame_helper_gives_the_rfc6455_example(void)
{
    static const embed_u8 HELLO[] = {0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58};
    embed_u8 frame[16];
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(HELLO), masked_text_frame("Hello", frame));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HELLO, frame, EMBED_SIZEOF(HELLO));
}

// With no path, begin() serves the page at /dashboard and the layout at /dashboard/layout. The layout is the RFC 8259
// array of the widget table. The connections share one host pcb. Thus the server starts again before the second
// request.
void test_begin_serves_the_page_and_the_layout(void)
{
    server_reset();
    begin_at(EMBED_NULL);
    request("GET /dashboard/layout HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(sent("200 OK"));
    TEST_ASSERT_TRUE(sent("application/json"));
    TEST_ASSERT_TRUE(sent("[{\"type\":\"gauge\",\"label\":\"Temperature\",\"key\":\"temp\""));
    server_reset();
    begin_at(EMBED_NULL);
    request("GET /dashboard HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(sent("200 OK"));
    TEST_ASSERT_TRUE(sent("text/html"));
    tcp_capture_disable();
}

// The W3C Server-Sent Events stream at <path>/stream. A new subscriber gets the current readings as a seed. Each
// publish sends the readings again as one data field.
void test_the_stream_sends_a_seed_and_each_publish(void)
{
    server_reset();
    begin_at("/panel");
    request("GET /panel/stream HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n");
    TEST_ASSERT_TRUE(sent("text/event-stream"));
    TEST_ASSERT_TRUE(sent("data: {\"temp\":0.000,\"up\":0.000}"));

    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value_milli = 21500;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);
    tcp_capture_reset();
    Dashboard.publish(protocore_dashboard_span());
    TEST_ASSERT_TRUE(sent("data: {\"temp\":21.500,\"up\":0.000}"));
    tcp_capture_disable();
}

// RFC 6455 sec 4.2.2: the upgrade at <path>/ws answers 101 with the accept value of the sec 1.3 example key. Then a
// text frame of {"k":...,"v":...} reaches the control callback.
void test_a_control_frame_reaches_the_callback(void)
{
    server_reset();
    DashboardV.on_control_args.cb = on_control;
    Dashboard.on_control(protocore_dashboard_span());
    begin_at("/panel");
    request("GET /panel/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    TEST_ASSERT_TRUE(sent("101"));
    TEST_ASSERT_TRUE(sent("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    embed_u8 frame[64];
    const embed_word n = masked_text_frame("{\"k\":\"fan\",\"v\":0.5}", frame);
    push_bytes(0, frame, n);
    handle();
    TEST_ASSERT_EQUAL_INT(1, g_calls);
    TEST_ASSERT_EQUAL_STRING("fan", g_key);
    TEST_ASSERT_EQUAL_INT64(500, g_value);

    // RFC 6455 sec 5.5.1: a masked Close frame with no body ends the connection, and the close callback runs.
    static const embed_u8 CLOSE[] = {0x88, 0x80, 0x37, 0xfa, 0x21, 0x3d};
    push_bytes(0, CLOSE, EMBED_SIZEOF(CLOSE));
    handle();
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
    tcp_capture_disable();
}

// A base path whose route paths do not fit MAX_PATH_LEN registers no route, and the dashboard stays not started. Then
// a publish sends nothing.
// A dashboard with no widget table has no readings. Thus a new subscriber gets the stream and no seed.
void test_a_stream_without_a_table_sends_no_seed(void)
{
    server_reset();
    DashboardV.begin_args.path = "/panel";
    DashboardV.begin_args.widgets = EMBED_NULL;
    DashboardV.begin_args.count = 0u;
    Dashboard.begin(protocore_dashboard_span());
    request("GET /panel/stream HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n");
    TEST_ASSERT_TRUE(sent("text/event-stream"));
    TEST_ASSERT_FALSE(sent("data:"));
    tcp_capture_disable();
}

#if PROTOCORE_ENABLE_WEBSOCKET
void dash_ws_message(embed_u8 ws_id);

// The socket layer names a connection by its index. An index past the table reaches no callback.
void test_a_message_from_an_unknown_socket_reaches_no_callback(void)
{
    DashboardV.on_control_args.cb = on_control;
    Dashboard.on_control(protocore_dashboard_span());
    g_calls = 0;
    dash_ws_message((embed_u8)MAX_WS_CONNS);
    TEST_ASSERT_EQUAL_INT(0, g_calls);
}
#endif

void test_a_base_path_too_long_registers_nothing(void)
{
    server_reset();
    char path[MAX_PATH_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (path), .val = (embed_u8)('p'), .bytes = (EMBED_SIZEOF(path) - 1u));
    path[0] = '/';
    path[EMBED_SIZEOF(path) - 1u] = '\0';
    const embed_u8 before = HttpRoutes.count(protocore_http_route_span());
    begin_at(path);
    TEST_ASSERT_EQUAL_UINT8(before, HttpRoutes.count(protocore_http_route_span()));
    tcp_capture_reset();
    Dashboard.publish(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
    tcp_capture_disable();
}

// A layout larger than PROTOCORE_DASHBOARD_JSON_BUF answers 500 (RFC 9110 sec 15.6.1), and not a 200 with half an
// array.
void test_a_layout_past_its_buffer_answers_500(void)
{
    static const char LABEL[] = "a label of forty octets for each widget.";
    static const char KEY[] = "a key of thirty octets each...a key of thirty octets each...";
    static protocore_widget many[PROTOCORE_DASHBOARD_MAX_WIDGETS];
    for (embed_word i = 0; i < PROTOCORE_DASHBOARD_MAX_WIDGETS; i++)
    {
        many[i] = (protocore_widget){PROTOCORE_WIDGET_VALUE, LABEL, KEY, 0, 0, ""};
    }
    server_reset();
    DashboardV.begin_args.path = EMBED_NULL;
    DashboardV.begin_args.widgets = many;
    DashboardV.begin_args.count = PROTOCORE_DASHBOARD_MAX_WIDGETS;
    Dashboard.begin(protocore_dashboard_span());
    request("GET /dashboard/layout HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(sent("500"));

    // The values document of the same table is also larger than its buffer. A publish then sends nothing.
    tcp_capture_reset();
    Dashboard.publish(protocore_dashboard_span());
    TEST_ASSERT_EQUAL_INT32(0, DashboardV.value);
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
    tcp_capture_disable();
}

// The largest single cell that the plaintext cellblock can still give, found by a bisection. Each cell of the
// bisection goes back at once.
static embed_word plain_room(void)
{
    embed_word lo = 0;
    embed_word hi = protocore_plain_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_plain_guard()->temporary_buf_alloc(mid, protocore_plain_owner());
        protocore_plain_guard()->buf_release(p, protocore_plain_owner());
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// A plaintext cellblock with no room for a cell of the dashboard fails closed. The layout route answers 503 (RFC 9110
// sec 15.6.4). A publish, a control message and a begin() do nothing.
void test_a_full_pool_fails_closed(void)
{
    server_reset();
    DashboardV.on_control_args.cb = on_control;
    Dashboard.on_control(protocore_dashboard_span());
    begin_at(EMBED_NULL);
    request("GET /dashboard/stream HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n");

    void *const hog = protocore_plain_guard()->temporary_buf_alloc(plain_room(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    tcp_capture_reset();
    Dashboard.publish(protocore_dashboard_span());
    const embed_word published = tcp_captured_len();
    DashboardV.dispatch_control_args.msg = "{\"k\":\"fan\",\"v\":1}";
    Dashboard.dispatch_control(protocore_dashboard_span());
    const embed_bool dispatched = DashboardV.ok;
    const embed_u8 before = HttpRoutes.count(protocore_http_route_span());
    begin_at("/again");
    const embed_u8 after = HttpRoutes.count(protocore_http_route_span());
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_UINT(0u, published);
    TEST_ASSERT_FALSE(dispatched);
    TEST_ASSERT_EQUAL_INT(0, g_calls);
    TEST_ASSERT_EQUAL_UINT8(before, after);

    begin_at(EMBED_NULL);
    void *const most = protocore_plain_guard()->temporary_buf_alloc(plain_room() - (PROTOCORE_DASHBOARD_JSON_BUF - 64u),
                                                                    protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(most);
    request_on(1u, "GET /dashboard/layout HTTP/1.1\r\nHost: x\r\n\r\n");
    const embed_bool unavailable = sent("503");
    protocore_plain_guard()->buf_release(most, protocore_plain_owner());
    TEST_ASSERT_TRUE(unavailable);

    // A new subscriber with no room for the seed gets the stream and no seed.
    server_reset();
    begin_at(EMBED_NULL);
    void *const nearly = protocore_plain_guard()->temporary_buf_alloc(
        plain_room() - (PROTOCORE_DASHBOARD_JSON_BUF - 64u), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(nearly);
    request("GET /dashboard/stream HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n");
    const embed_bool streamed = sent("text/event-stream");
    const embed_bool seeded = sent("data:");
    protocore_plain_guard()->buf_release(nearly, protocore_plain_owner());
    TEST_ASSERT_TRUE(streamed);
    TEST_ASSERT_FALSE(seeded);
    tcp_capture_disable();
}

static embed_bool control(const char *msg, char *key, embed_word key_cap, embed_i64 *value)
{
    DashboardV.parse_control_args.msg = msg;
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = key_cap;
    DashboardV.parse_control_args.value_out = value;
    Dashboard.parse_control(protocore_dashboard_span());
    return DashboardV.ok;
}

// A widget can have the key v or k. RFC 8259 sec 7: an escape in a key gives its character. A member of a nested object
// is no member of the message.
void test_a_control_message_is_a_json_object(void)
{
    static const struct
    {
        const char *msg;
        const char *key;
        embed_i64 value;
    } GOOD[] = {
        {"{\"k\":\"v\",\"v\":5}", "v", 5000},
        {"{\"k\":\"k\",\"v\":1e2}", "k", 100000},
        {"{\"k\":\"a\\\"b\",\"v\":2}", "a\"b", 2000},
        {"{\"x\":{\"k\":\"no\",\"v\":9},\"k\":\"yes\",\"v\":3}", "yes", 3000},
        {"{\n\"k\":\"nl\",\r\n\"v\":4\n}", "nl", 4000},
    };
    char key[16];
    embed_i64 value = 0;
    for (embed_word i = 0; i < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(control(GOOD[i].msg, key, EMBED_SIZEOF(key), &value), GOOD[i].msg);
        TEST_ASSERT_EQUAL_STRING(GOOD[i].key, key);
        TEST_ASSERT_EQUAL_INT64(GOOD[i].value, value);
    }
    // A text behind the number, a number past the range, and a value that is no number give no value.
    static const char *const BAD[] = {
        "{\"k\":\"led\",\"v\":5abc}",  "{\"k\":\"led\",\"v\":1e39}", "{\"k\":\"led\",\"v\":-1e39}",
        "{\"k\":\"led\",\"v\":\"5\"}", "{\"k\":\"led\",\"v\":nan}",  "{\"x\":{\"k\":\"led\",\"v\":1}}",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        value = 7000;
        TEST_ASSERT_FALSE_MESSAGE(control(BAD[i], key, EMBED_SIZEOF(key), &value), BAD[i]);
        TEST_ASSERT_EQUAL_STRING("", key);
        TEST_ASSERT_EQUAL_INT64(7000, value);
    }
}

// A widget with no key gets no reading, and it does not stop the search. An empty base path is the default path.
void test_a_widget_with_no_key_and_an_empty_path(void)
{
    static const protocore_widget NO_KEY[] = {
        {PROTOCORE_WIDGET_VALUE, "none", EMBED_NULL, 0, 0, ""},
        {PROTOCORE_WIDGET_VALUE, "some", "some", 0, 0, ""},
    };
    DashboardV.configure_args.widgets = NO_KEY;
    DashboardV.configure_args.count = 2u;
    Dashboard.configure(protocore_dashboard_span());
    DashboardV.set_args.key = "some";
    DashboardV.set_args.value_milli = 1000;
    Dashboard.set(protocore_dashboard_span());
    TEST_ASSERT_TRUE(DashboardV.ok);

    server_reset();
    begin_at("");
    request("GET /dashboard/layout HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(sent("200 OK"));
    tcp_capture_disable();
}
