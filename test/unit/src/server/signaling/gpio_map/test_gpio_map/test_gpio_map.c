// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the GPIO pin-mapper core (`server/signaling/gpio_map.h`).
//
// The only document that governs the report is RFC 8259. Sections 2 through 7 set the grammar (structural characters,
// object, array, number, string). Sec 7 sets what a string can carry with no escape. No document publishes the member
// names, member order, element order, or the four direction names of this module. Thus no case here asserts them.
//
// The main case runs the document through a checker written from the sec 2-7 ABNF. The content cases assert that the
// pins that go in come back out. That is one element per pin, in table order, each with its own number, its level and
// its label. A checker that accepts all texts proves nothing. Thus test_the_grammar_checker_rejects_malformed_texts
// drives it with texts that the rules of the RFC reject.
//
// The control POST is a form data set, and RFC 1866 sec 8.2.1 item 2 does publish it. An `=` separates the name from
// the value, and an `&` separates the pairs. That copy is not in docs/learn/rfc/text. Its source is www.rfc-editor.org.
//
// Two cases FAIL against the current source:
//
// - test_a_report_that_does_not_fit_is_reported_as_such. The header gpio_map.h line 102 documents
//   GpioMapNs::n as "bytes a report wrote, or < 0 when it did not fit". But gpio_map.c:99, :113 and
//   :116 report 0. The caller sees the same value for an empty table.
// - test_a_pin_the_field_cannot_hold_is_not_delivered_as_another_pin. The code at gpio_map.c:139
//   adds up the decimal with no bound, and gpio_map.c:166 narrows it to embed_u8. Thus "pin=258"
//   arrives as pin 2, which TABLE declares an output. A POST that names a pin that does not exist
//   then drives one that does.
//
// The direction and level cases are properties, and not names. A reader must tell the four declared directions apart. A
// level is a flag on both the parse and the write paths.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/signaling/gpio_map/gpio_map.h"

#include <unity.h>

static embed_u8 gpio_map_work[16]; // the borrow an entry takes; GpioMap never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// ---------------------------------------------------------------------------
// RFC 8259 sec 2-7 grammar checker
// ---------------------------------------------------------------------------

static const char *jv_value(const char *p);

// sec 2: ws = *( %x20 / %x09 / %x0A / %x0D )
static const char *jv_ws(const char *p)
{
    while (*p == 0x20 || *p == 0x09 || *p == 0x0A || *p == 0x0D)
    {
        p++;
    }
    return p;
}

static int jv_hex(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F')
    {
        return 10 + (c - 'A');
    }
    return -1;
}

// sec 7: `string = quotation-mark *char quotation-mark`. A char is an octet with no escape, one of the eight
// two-character escapes, or \u and four hex digits. A quotation mark, a reverse solidus and every octet below 0x20 MUST
// have an escape. Thus a raw one ends the walk. The NUL at the end is one of those octets. Thus the checker also
// refuses a string with no end.
static const char *jv_string(const char *p)
{
    if (*p != '"')
    {
        return EMBED_NULL;
    }
    p++;
    for (;;)
    {
        const unsigned char c = (unsigned char)*p;
        if (c == '"')
        {
            return p + 1;
        }
        if (c < 0x20u)
        {
            return EMBED_NULL;
        }
        if (c == '\\')
        {
            p++;
            if (*p == 'u')
            {
                for (int i = 1; i <= 4; i++)
                {
                    if (jv_hex(p[i]) < 0)
                    {
                        return EMBED_NULL;
                    }
                }
                p += 5;
                continue;
            }
            if (*p != '"' && *p != '\\' && *p != '/' && *p != 'b' && *p != 'f' && *p != 'n' && *p != 'r' && *p != 't')
            {
                return EMBED_NULL;
            }
            p++;
            continue;
        }
        p++;
    }
}

// sec 6: number = [ minus ] int [ frac ] [ exp ], int = zero / ( digit1-9 *DIGIT ). A leading zero
// and a bare decimal point are outside the grammar.
static const char *jv_number(const char *p)
{
    if (*p == '-')
    {
        p++;
    }
    if (*p == '0')
    {
        p++;
    }
    else if (*p >= '1' && *p <= '9')
    {
        while (*p >= '0' && *p <= '9')
        {
            p++;
        }
    }
    else
    {
        return EMBED_NULL;
    }
    if (*p == '.')
    {
        p++;
        if (*p < '0' || *p > '9')
        {
            return EMBED_NULL;
        }
        while (*p >= '0' && *p <= '9')
        {
            p++;
        }
    }
    if (*p == 'e' || *p == 'E')
    {
        p++;
        if (*p == '+' || *p == '-')
        {
            p++;
        }
        if (*p < '0' || *p > '9')
        {
            return EMBED_NULL;
        }
        while (*p >= '0' && *p <= '9')
        {
            p++;
        }
    }
    return p;
}

// sec 3: the three literal names, lowercase.
static const char *jv_lit(const char *p, const char *want)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX);
    return (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (p), .other = (want), .cap = (n), .ci = EMBED_FALSE) <
            (embed_word)(n)) == 0
               ? p + n
               : EMBED_NULL;
}

// sec 5: array = begin-array [ value *( value-separator value ) ] end-array
static const char *jv_array(const char *p)
{
    p = jv_ws(p + 1);
    if (*p == ']')
    {
        return p + 1;
    }
    for (;;)
    {
        p = jv_value(p);
        if (!p)
        {
            return EMBED_NULL;
        }
        p = jv_ws(p);
        if (*p == ',')
        {
            p++;
            continue;
        }
        if (*p == ']')
        {
            return p + 1;
        }
        return EMBED_NULL;
    }
}

// sec 4: object = begin-object [ member *( value-separator member ) ] end-object,
//        member = string name-separator value
static const char *jv_object(const char *p)
{
    p = jv_ws(p + 1);
    if (*p == '}')
    {
        return p + 1;
    }
    for (;;)
    {
        p = jv_string(p);
        if (!p)
        {
            return EMBED_NULL;
        }
        p = jv_ws(p);
        if (*p != ':')
        {
            return EMBED_NULL;
        }
        p = jv_value(p + 1);
        if (!p)
        {
            return EMBED_NULL;
        }
        p = jv_ws(p);
        if (*p == ',')
        {
            p = jv_ws(p + 1);
            continue;
        }
        if (*p == '}')
        {
            return p + 1;
        }
        return EMBED_NULL;
    }
}

// sec 3: value = false / null / true / object / array / number / string
static const char *jv_value(const char *p)
{
    p = jv_ws(p);
    switch (*p)
    {
    case '{':
        return jv_object(p);
    case '[':
        return jv_array(p);
    case '"':
        return jv_string(p);
    case 't':
        return jv_lit(p, "true");
    case 'f':
        return jv_lit(p, "false");
    case 'n':
        return jv_lit(p, "null");
    default:
        return jv_number(p);
    }
}

// sec 2: JSON-text = ws value ws, and nothing after it.
static int jv_text(const char *s)
{
    const char *p = jv_value(s);
    if (!p)
    {
        return 0;
    }
    return *jv_ws(p) == '\0';
}

// The elements of the first array in @p doc, as [beg,fin) spans. Returns -1 when there is none.
static int jv_elements(const char *doc, const char **beg, const char **fin, int max)
{
    const char *p = doc;
    while (*p && *p != '[')
    {
        if (*p == '"')
        {
            p = jv_string(p);
            if (!p)
            {
                return -1;
            }
            continue;
        }
        p++;
    }
    if (*p != '[')
    {
        return -1;
    }
    p = jv_ws(p + 1);
    if (*p == ']')
    {
        return 0;
    }
    int n = 0;
    for (;;)
    {
        const char *start = jv_ws(p);
        const char *end = jv_value(p);
        if (!end)
        {
            return -1;
        }
        if (n < max)
        {
            beg[n] = start;
            fin[n] = end;
        }
        n++;
        p = jv_ws(end);
        if (*p == ',')
        {
            p = jv_ws(p + 1);
            continue;
        }
        if (*p == ']')
        {
            return n;
        }
        return -1;
    }
}

// Whether some number token in [beg,fin) has the value @p want.
static int jv_has_number(const char *beg, const char *fin, unsigned long want)
{
    const char *p = beg;
    while (p < fin)
    {
        if (*p == '"')
        {
            const char *e = jv_string(p);
            if (!e)
            {
                return 0;
            }
            p = e;
            continue;
        }
        if (*p >= '0' && *p <= '9')
        {
            const char *e = jv_number(p);
            if (!e)
            {
                return 0;
            }
            unsigned long v = 0;
            for (const char *q = p; q < e; q++)
            {
                v = v * 10u + (unsigned long)(*q - '0');
            }
            if (v == want)
            {
                return 1;
            }
            p = e;
            continue;
        }
        p++;
    }
    return 0;
}

// The octets a sec 7 string token stands for, with every escape form decoded.
static void jv_unescape(const char *p, const char *e, char *out, embed_word cap)
{
    embed_word n = 0;
    const char *q = p + 1;
    while (q + 1 < e && n + 1 < cap)
    {
        if (*q != '\\')
        {
            out[n++] = *q++;
            continue;
        }
        q++;
        switch (*q)
        {
        case 'b':
            out[n++] = '\b';
            q++;
            break;
        case 'f':
            out[n++] = '\f';
            q++;
            break;
        case 'n':
            out[n++] = '\n';
            q++;
            break;
        case 'r':
            out[n++] = '\r';
            q++;
            break;
        case 't':
            out[n++] = '\t';
            q++;
            break;
        case 'u': {
            unsigned v = 0;
            for (int i = 1; i <= 4; i++)
            {
                v = (v << 4) | (unsigned)jv_hex(q[i]);
            }
            q += 5;
            out[n++] = (char)(v & 0xFFu);
            break;
        }
        default:
            out[n++] = *q++;
            break;
        }
    }
    out[n] = '\0';
}

// Whether some string token in [beg,fin) stands for @p want.
static int jv_has_string(const char *beg, const char *fin, const char *want)
{
    const char *p = beg;
    while (p < fin)
    {
        if (*p == '"')
        {
            const char *e = jv_string(p);
            if (!e)
            {
                return 0;
            }
            char buf[64];
            jv_unescape(p, e, buf, EMBED_SIZEOF(buf));
            if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (buf), .other = (want), .cap = MMGR_CARCER_MAX,
                             .ci = EMBED_FALSE)) == 0)
            {
                return 1;
            }
            p = e;
            continue;
        }
        p++;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// The module under test
// ---------------------------------------------------------------------------

static char g_out[512];

static const char *render(const protocore_gpio_pin *pins, embed_u8 count, embed_u32 cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)('#'), .bytes = (EMBED_SIZEOF(g_out)));
    GpioMapV.args.pins = pins;
    GpioMapV.args.count = count;
    GpioMapV.out_args.out = g_out;
    GpioMapV.out_args.cap = cap;
    GpioMap.json(gpio_map_work);
    return g_out;
}

static const char *dir_name(protocore_gpio_dir dir)
{
    GpioMapV.args.dir = dir;
    GpioMap.dir_name(gpio_map_work);
    return GpioMapV.text;
}

static embed_bool is_output(const protocore_gpio_pin *pins, embed_u8 count, embed_u8 pin)
{
    GpioMapV.args.pins = pins;
    GpioMapV.args.count = count;
    GpioMapV.args.pin = pin;
    GpioMap.is_output(gpio_map_work);
    return GpioMapV.ok;
}

static embed_bool parse_set(const char *body, embed_word len, embed_u8 *pin, embed_u8 *level)
{
    GpioMapV.parse_args.body = body;
    GpioMapV.parse_args.len = len;
    GpioMapV.parse_args.pin_out = pin;
    GpioMapV.parse_args.level_out = level;
    GpioMap.parse_set(gpio_map_work);
    return GpioMapV.ok;
}

static const protocore_gpio_pin TABLE[3] = {
    {2, "led", PROTOCORE_GPIO_DIR_OUT, 1},
    {4, "button", PROTOCORE_GPIO_DIR_IN_PULLUP, 0},
    {5, "sense", PROTOCORE_GPIO_DIR_IN, 1},
};

// A checker that accepts all texts certifies nothing. Thus drive it with the texts that the sec 2-7 rules name.
//
// - Sec 4 requires a quoted name and a colon.
//
// - Sec 5 separates elements with a single comma.
//
// - Sec 6 forbids a zero at the start, and a bare point.
//
// - Sec 3 makes the literal names lower case.
//
// - Sec 7 forbids a raw control octet, and an escape that is not one of the eight.
void test_the_grammar_checker_rejects_malformed_texts(void)
{
    static const char *const GOOD[] = {
        "{}",
        "[]",
        " \t\r\n{ \"a\" : [ 1, -2, 3.5e+2, true, false, null, \"\" ] } \n",
        "{\"a\":{\"b\":[{}]}}",
        "\"\\u0041\\\\\\\"\\/\\b\\f\\n\\r\\t\"",
        "0",
        "-0.5E10",
    };
    static const char *const BAD[] = {
        "{\"a\":1,}", // RFC 8259 sec 4: a member must follow a comma.
        "[1,]",       // RFC 8259 sec 5: a value must follow a comma.
        "{a:1}",      // RFC 8259 sec 4: a name is a string.
        "{\"a\" 1}",  // RFC 8259 sec 4: no name-separator.
        "{\"a\":}",   // RFC 8259 sec 4: no member value.

        "01", // RFC 8259 sec 6: `int = zero / digit1-9 *DIGIT`.
        "+1", // RFC 8259 sec 6: only minus can come first.
        ".5", // RFC 8259 sec 6: frac needs an int.
        "1.", // RFC 8259 sec 6: `frac = decimal-point 1*DIGIT`.
        "1e", // RFC 8259 sec 6: `exp = e [sign] 1*DIGIT`.

        "tRue",        // RFC 8259 sec 3: the literal names MUST be lower case.
        "\"a",         // RFC 8259 sec 7: the string has no end.
        "\"a\tb\"",    // RFC 8259 sec 7: U+0009 MUST have an escape.
        "\"a\\qb\"",   // RFC 8259 sec 7: not one of the eight escapes.
        "\"\\u00g0\"", // RFC 8259 sec 7: four hex digits.
        "{} {}",       // RFC 8259 sec 2: JSON-text is one value.
        "",            //
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(jv_text(GOOD[i]), GOOD[i]);
    }
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(jv_text(BAD[i]), BAD[i]);
    }
}

// The report that a browser panel fetches must parse. Every table size that the serializer can get walks the sec 2-7
// grammar, also the empty one.
void test_the_report_is_a_json_text(void)
{
    for (embed_u8 n = 0; n <= 3u; n++)
    {
        TEST_ASSERT_TRUE_MESSAGE(jv_text(render(TABLE, n, (embed_u32)EMBED_SIZEOF(g_out))), "not a JSON text");
    }
}

// One element per pin, in the order of the table, each with its own pin number, its level and its label. A dropped pin,
// a duplicated one, or a table in a different order fails here.
void test_every_pin_is_one_element_in_table_order(void)
{
    const char *s = render(TABLE, 3, (embed_u32)EMBED_SIZEOF(g_out));
    const char *beg[8];
    const char *fin[8];
    TEST_ASSERT_EQUAL_INT(3, jv_elements(s, beg, fin, 8));
    for (int i = 0; i < 3; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(jv_has_number(beg[i], fin[i], TABLE[i].pin), TABLE[i].label);
        TEST_ASSERT_TRUE_MESSAGE(jv_has_number(beg[i], fin[i], TABLE[i].level ? 1u : 0u), TABLE[i].label);
        TEST_ASSERT_TRUE_MESSAGE(jv_has_string(beg[i], fin[i], TABLE[i].label), TABLE[i].label);
    }
}

// No pins is an empty array, and not an absent one. The panel gets a document in both cases.
void test_an_empty_table_is_an_empty_array(void)
{
    const char *s = render(TABLE, 0, (embed_u32)EMBED_SIZEOF(g_out));
    const char *beg[1];
    const char *fin[1];
    TEST_ASSERT_TRUE(jv_text(s));
    TEST_ASSERT_EQUAL_INT(0, jv_elements(s, beg, fin, 1));
    TEST_ASSERT_EQUAL_INT((embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX),
                          GpioMapV.n);
}

// A prefix of the table is the same document with fewer elements. Thus the separator goes between elements, and never
// before the first or after the last.
void test_a_shorter_table_is_the_same_document_with_fewer_elements(void)
{
    for (embed_u8 n = 0; n <= 3u; n++)
    {
        const char *s = render(TABLE, n, (embed_u32)EMBED_SIZEOF(g_out));
        const char *beg[8];
        const char *fin[8];
        TEST_ASSERT_TRUE_MESSAGE(jv_text(s), "not a JSON text");
        TEST_ASSERT_EQUAL_INT((int)n, jv_elements(s, beg, fin, 8));
    }
}

// RFC 8259 sec 7: a quotation mark, a reverse solidus and U+0000 through U+001F MUST have an escape. The caller owns
// the label text. Thus a label that closes its own string lets the caller that names the pins write the rest of the
// document. The identity check proves that the escape keeps the character, and does not delete it.
void test_a_label_cannot_escape_its_string(void)
{
    static const char *const LABEL[] = {
        "a\"b\\c",
        "\x01\x1F",
        "line\nfeed\ttab",
        "}],\"pins\":[",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(LABEL) / EMBED_SIZEOF(LABEL[0]); i++)
    {
        protocore_gpio_pin pins[1] = {{9, LABEL[i], PROTOCORE_GPIO_DIR_IN, 0}};
        const char *s = render(pins, 1, (embed_u32)EMBED_SIZEOF(g_out));
        TEST_ASSERT_TRUE_MESSAGE(jv_text(s), "not a JSON text");

        const char *beg[2];
        const char *fin[2];
        TEST_ASSERT_EQUAL_INT(1, jv_elements(s, beg, fin, 2));
        TEST_ASSERT_TRUE_MESSAGE(jv_has_string(beg[0], fin[0], LABEL[i]), "label did not round-trip");

        for (const char *p = s; *p; p++)
        {
            TEST_ASSERT_TRUE_MESSAGE((unsigned char)*p >= 0x20u, "raw control octet in the document");
        }
    }
}

// gpio_map.h line 53 declares the level a 0/1 flag. Thus every truthy sample is the same document.
void test_the_reported_level_is_a_flag(void)
{
    protocore_gpio_pin pins[1] = {{7, "x", PROTOCORE_GPIO_DIR_OUT, 0}};
    const char *beg[2];
    const char *fin[2];

    const char *s = render(pins, 1, (embed_u32)EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_INT(1, jv_elements(s, beg, fin, 2));
    TEST_ASSERT_TRUE(jv_has_number(beg[0], fin[0], 0u));

    pins[0].level = 1;
    s = render(pins, 1, (embed_u32)EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_INT(1, jv_elements(s, beg, fin, 2));
    TEST_ASSERT_TRUE(jv_has_number(beg[0], fin[0], 1u));

    pins[0].level = 200;
    s = render(pins, 1, (embed_u32)EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_INT(1, jv_elements(s, beg, fin, 2));
    TEST_ASSERT_TRUE(jv_has_number(beg[0], fin[0], 1u));
    TEST_ASSERT_FALSE(jv_has_number(beg[0], fin[0], 200u));
}

// Four declared directions, and four names that a panel can tell apart. A pull-up input that renders as a plain input
// shows a pin that the panel does not drive as one that it drives. The names belong to the module, and the test does
// not assert them.
void test_the_four_directions_are_told_apart(void)
{
    static const protocore_gpio_dir DIR[4] = {PROTOCORE_GPIO_DIR_IN, PROTOCORE_GPIO_DIR_IN_PULLUP,
                                              PROTOCORE_GPIO_DIR_IN_PULLDOWN, PROTOCORE_GPIO_DIR_OUT};
    const char *name[4];
    for (int i = 0; i < 4; i++)
    {
        name[i] = dir_name(DIR[i]);
        TEST_ASSERT_NOT_NULL(name[i]);
        TEST_ASSERT_TRUE(name[i][0] != '\0');
    }
    for (int i = 0; i < 4; i++)
    {
        for (int j = i + 1; j < 4; j++)
        {
            TEST_ASSERT_TRUE_MESSAGE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name[i]), .other = (name[j]),
                                                  .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) != 0,
                                     "two directions share one name");
        }
    }
}

// A value outside the enumeration still names a direction. It must not name the only direction that the panel can
// drive.
void test_an_undeclared_direction_is_not_named_as_an_output(void)
{
    const char *out_name = dir_name(PROTOCORE_GPIO_DIR_OUT);
    const char *unknown = dir_name((protocore_gpio_dir)99);
    TEST_ASSERT_NOT_NULL(unknown);
    TEST_ASSERT_TRUE(unknown[0] != '\0');
    TEST_ASSERT_TRUE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (unknown), .other = (out_name),
                                  .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) != 0);
}

// A caller must budget for the document plus its terminator. The value `cap = strlen + 1` is the smallest buffer that
// gives it. The value n counts the octets without the terminator.
void test_the_smallest_buffer_that_holds_the_report(void)
{
    const embed_i32 need = (embed_i32)EMBED_CALL(
        cellul.len, CatenaFinitaCfg, .src = (render(TABLE, 3, (embed_u32)EMBED_SIZEOF(g_out))), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(need > 0);

    const char *s = render(TABLE, 3, (embed_u32)need + 1u);
    TEST_ASSERT_EQUAL_INT(need, GpioMapV.n);
    TEST_ASSERT_EQUAL_INT(need, (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(jv_text(s));
}

// gpio_map.h line 102: n is "bytes a report wrote, or < 0 when it did not fit". Zero is what an
// empty report is worth. Thus a caller cannot tell a truncated document from a written one unless
// the short buffer reports negative.
void test_a_report_that_does_not_fit_is_reported_as_such(void)
{
    const embed_i32 need = (embed_i32)EMBED_CALL(
        cellul.len, CatenaFinitaCfg, .src = (render(TABLE, 3, (embed_u32)EMBED_SIZEOF(g_out))), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(need > 0);

    for (embed_u32 cap = 1; cap <= (embed_u32)need; cap++)
    {
        (void)render(TABLE, 3, cap);
        TEST_ASSERT_TRUE_MESSAGE(GpioMapV.n < 0, "a report that did not fit must report < 0");
    }
}

// An absent destination, an absent room, or an absent table each give no document, and not a partial one.
void test_the_serializer_refuses_missing_arguments(void)
{
    GpioMapV.args.pins = TABLE;
    GpioMapV.args.count = 3;
    GpioMapV.out_args.out = EMBED_NULL;
    GpioMapV.out_args.cap = (embed_u32)EMBED_SIZEOF(g_out);
    GpioMap.json(gpio_map_work);
    TEST_ASSERT_TRUE(GpioMapV.n <= 0);

    g_out[0] = 'x';
    GpioMapV.out_args.out = g_out;
    GpioMapV.out_args.cap = 0;
    GpioMap.json(gpio_map_work);
    TEST_ASSERT_TRUE(GpioMapV.n <= 0);
    TEST_ASSERT_EQUAL_CHAR('x', g_out[0]);

    GpioMapV.args.pins = EMBED_NULL;
    GpioMapV.out_args.cap = (embed_u32)EMBED_SIZEOF(g_out);
    GpioMap.json(gpio_map_work);
    TEST_ASSERT_TRUE(GpioMapV.n <= 0);
    TEST_ASSERT_EQUAL_STRING("", g_out);
}

// The guard for the control POST. The POST can drive only a pin that the table declares an output. A pin outside the
// walked prefix is not in the table.
void test_only_a_declared_output_may_be_driven(void)
{
    TEST_ASSERT_TRUE(is_output(TABLE, 3, 2));
    TEST_ASSERT_FALSE(is_output(TABLE, 3, 4));
    TEST_ASSERT_FALSE(is_output(TABLE, 3, 5));
    TEST_ASSERT_FALSE(is_output(TABLE, 3, 99));
    TEST_ASSERT_FALSE(is_output(TABLE, 3, 0));

    TEST_ASSERT_FALSE(is_output(TABLE, 0, 2));
    TEST_ASSERT_TRUE(is_output(TABLE, 1, 2));

    TEST_ASSERT_FALSE(is_output(EMBED_NULL, 3, 2));
}

// RFC 1866 sec 8.2.1 item 2 gives the form encoding of a browser POST. An `=` separates the name from the value, and an
// `&` separates the pairs. A pair carries its sense in its name. Thus the arrival order cannot change the parse, and
// the reader skips a name that it does not know.
void test_a_set_request_parses_both_fields(void)
{
    embed_u8 pin = 0xFF;
    embed_u8 level = 0xFF;

    TEST_ASSERT_TRUE(parse_set("pin=2&level=1", 13, &pin, &level));
    TEST_ASSERT_EQUAL_UINT8(2u, pin);
    TEST_ASSERT_EQUAL_UINT8(1u, level);

    TEST_ASSERT_TRUE(parse_set("level=0&pin=13", 14, &pin, &level));
    TEST_ASSERT_EQUAL_UINT8(13u, pin);
    TEST_ASSERT_EQUAL_UINT8(0u, level);

    TEST_ASSERT_TRUE(parse_set("x=9&pin=7&y=1&level=1", 21, &pin, &level));
    TEST_ASSERT_EQUAL_UINT8(7u, pin);
    TEST_ASSERT_EQUAL_UINT8(1u, level);
}

// RFC 1866 sec 8.2.1 item 2 separates the pairs with `&', so a name runs from the start of the body
// or from a `&'. A name that merely ends with "pin" is a different field, and a reader that matches
// inside one takes another field's value.
void test_a_field_name_must_start_at_a_pair_boundary(void)
{
    embed_u8 pin = 0xAA;
    embed_u8 level = 0xAA;

    TEST_ASSERT_FALSE(parse_set("spin=2&level=1", 14, &pin, &level));
    TEST_ASSERT_FALSE(parse_set("mypin=2&level=1", 15, &pin, &level));
    TEST_ASSERT_FALSE(parse_set("pin=2&mylevel=1", 15, &pin, &level));
    TEST_ASSERT_EQUAL_UINT8(0xAAu, pin);
    TEST_ASSERT_EQUAL_UINT8(0xAAu, level);
}

// The header gpio_map.h line 66 holds the pin in a embed_u8, and gpio_map.c drives the value there. 258, 514 and 2^32+2
// all become 2 in the narrow field, and TABLE declares pin 2 an output. Thus a body that names a pin that cannot exist
// must not arrive as one that can.
void test_a_pin_the_field_cannot_hold_is_not_delivered_as_another_pin(void)
{
    static const char *const BODY[] = {
        "pin=258&level=1",
        "pin=514&level=1",
        "pin=4294967298&level=1",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BODY) / EMBED_SIZEOF(BODY[0]); i++)
    {
        embed_u8 pin = 0xAA;
        embed_u8 level = 0xAA;
        const embed_bool ok = parse_set(
            BODY[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BODY[i]), .cap = MMGR_CARCER_MAX), &pin, &level);
        TEST_ASSERT_TRUE_MESSAGE(!ok || pin != 2u, BODY[i]);
    }
}

// The header gpio_map.h line 67 calls level "the level a write drives", and gpio_map.c:248 indexes a two-entry table
// with it. Thus every form of a true value must arrive as the same value.
void test_the_parsed_level_is_a_flag(void)
{
    embed_u8 pin = 0;
    embed_u8 level = 0xFF;

    TEST_ASSERT_TRUE(parse_set("pin=1&level=1", 13, &pin, &level));
    const embed_u8 on = level;

    TEST_ASSERT_TRUE(parse_set("pin=1&level=200", 15, &pin, &level));
    TEST_ASSERT_EQUAL_UINT8(on, level);

    TEST_ASSERT_TRUE(parse_set("pin=1&level=0", 13, &pin, &level));
    TEST_ASSERT_TRUE(level != on);
    TEST_ASSERT_EQUAL_UINT8(0u, level);
}

// Half a request is not a request. An absent field, an empty value, or a value that is not a number leaves the pin and
// level of the caller as they are. Thus a refused POST cannot drive a pin.
void test_an_incomplete_set_request_is_refused(void)
{
    embed_u8 pin = 0xAA;
    embed_u8 level = 0xAA;

    static const char *const BAD[] = {
        "",
        "pin=2",
        "level=1",
        "pin=&level=1",
        "pin=2&level=",
        "pin=x&level=1",
        "pin=2&level=x",
        "pin2&level=1",
        "level=1&pin", // A name at the end of the body, with no room for its '='.
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(
            parse_set(BAD[i], EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX), &pin,
                      &level),
            BAD[i]);
    }
    TEST_ASSERT_EQUAL_UINT8(0xAAu, pin);
    TEST_ASSERT_EQUAL_UINT8(0xAAu, level);

    TEST_ASSERT_FALSE(parse_set(EMBED_NULL, 13, &pin, &level));
    TEST_ASSERT_FALSE(parse_set("pin=2&level=1", 13, EMBED_NULL, &level));
    TEST_ASSERT_FALSE(parse_set("pin=2&level=1", 13, &pin, EMBED_NULL));
}

// The body is a length and a pointer, and not a C string. The parse stops where the caller says that the body stops,
// for all octets after it.
void test_the_body_length_bounds_the_parse(void)
{
    embed_u8 pin = 0;
    embed_u8 level = 0;
    TEST_ASSERT_FALSE(parse_set("pin=2&level=1", 5, &pin, &level));
    TEST_ASSERT_FALSE(parse_set("pin=2&level=1", 12, &pin, &level));
    TEST_ASSERT_TRUE(parse_set("pin=2&level=1", 13, &pin, &level));
}

// When the table arms, it drives each pin to the mode that its own entry declares. The enum and the pin-mode numbers of
// the board profile are different encodings (gpio_map.h lines 31-37). Thus this reads the seam that the profile
// defines, and not the enum of the table.
void test_each_pin_is_armed_in_its_declared_direction(void)
{
    static const protocore_gpio_pin PINS[4] = {
        {20, "o", PROTOCORE_GPIO_DIR_OUT, 0},
        {21, "u", PROTOCORE_GPIO_DIR_IN_PULLUP, 0},
        {22, "d", PROTOCORE_GPIO_DIR_IN_PULLDOWN, 0},
        {23, "i", PROTOCORE_GPIO_DIR_IN, 0},
    };
    GpioMapV.args.pins = PINS;
    GpioMapV.args.count = 4;
    GpioMap.begin_pins(gpio_map_work);

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_GPIO_OUT, protocore_gpio_host_mode(20));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_GPIO_IN_PULLUP, protocore_gpio_host_mode(21));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_GPIO_IN_PULLDOWN, protocore_gpio_host_mode(22));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_GPIO_IN, protocore_gpio_host_mode(23));
}

// A sample reports the pin, and not the table. The value of the seam goes into the entry, and a write puts it there.
// The level that a write drives is a flag, the same as the parsed one.
void test_a_sample_reads_the_seam_back_into_the_table(void)
{
    protocore_gpio_pin pins[2] = {
        {24, "o", PROTOCORE_GPIO_DIR_OUT, 0},
        {25, "i", PROTOCORE_GPIO_DIR_IN, 0},
    };
    GpioMapV.args.pins = pins;
    GpioMapV.args.count = 2;
    GpioMap.begin_pins(gpio_map_work);

    GpioMapV.args.pin = 24;
    GpioMapV.args.level = 1;
    GpioMap.write(gpio_map_work);
    protocore_gpio_host_set(25, 1);
    GpioMapV.args.pins_rw = pins;
    GpioMapV.args.count = 2;
    GpioMap.sample(gpio_map_work);
    TEST_ASSERT_EQUAL_UINT8(1u, pins[0].level);
    TEST_ASSERT_EQUAL_UINT8(1u, pins[1].level);

    GpioMapV.args.pin = 24;
    GpioMapV.args.level = 0;
    GpioMap.write(gpio_map_work);
    protocore_gpio_host_set(25, 0);
    GpioMapV.args.pins_rw = pins;
    GpioMap.sample(gpio_map_work);
    TEST_ASSERT_EQUAL_UINT8(0u, pins[0].level);
    TEST_ASSERT_EQUAL_UINT8(0u, pins[1].level);

    GpioMapV.args.pin = 24;
    GpioMapV.args.level = 200;
    GpioMap.write(gpio_map_work);
    TEST_ASSERT_EQUAL_UINT8(1u, protocore_gpio_host_level(24));
}

// The code walks an absent table zero times, and does not dereference it.
void test_a_missing_table_is_walked_zero_times(void)
{
    GpioMapV.args.pins = EMBED_NULL;
    GpioMapV.args.count = 3;
    GpioMap.begin_pins(gpio_map_work);

    GpioMapV.args.pins_rw = EMBED_NULL;
    GpioMapV.args.count = 3;
    GpioMap.sample(gpio_map_work);
}

// A build without the route installer has no HTTP surface. Thus begin installs nothing and changes no operand.
// MinGW does not resolve a reference to a definition that is only weak. Thus the case runs only off Windows.
void test_begin_without_the_route_installer_changes_nothing(void)
{
#if !defined(_WIN32)
    GpioMapV.args.pin = 7u;
    GpioMap.begin(gpio_map_work);
    TEST_ASSERT_EQUAL_UINT8(7u, GpioMapV.args.pin);
#else
    TEST_IGNORE_MESSAGE("MinGW does not resolve a reference to a definition that is only weak");
#endif
}
