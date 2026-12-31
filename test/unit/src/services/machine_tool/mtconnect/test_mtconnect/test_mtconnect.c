// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the MTConnect agent response codec (services/machine_tool/mtconnect/mtconnect.h).
//
// Two documents govern every expectation here:
//
// - The MTConnect 1.4 schemas, from schemas.mtconnect.org/schemas/MTConnect<X>_1.4.xsd (Streams
//   165977, Devices 74721, Assets 79581, Error 28432 octets). They publish the four
//   targetNamespace URNs verbatim. They also publish which attribute of which element has
//   use="required", and the suite tests each of them.
// - XML 1.0 (Fifth Edition), from www.w3.org/TR/xml/. Sec 2.4: the ampersand (&) and the left
//   angle bracket (<) MUST NOT appear in their literal form. They MUST have an escape: a numeric
//   character reference, or &amp; and &lt;. Production [10]:
//   `AttValue ::= '"' ([^<&"] | Reference)* '"'`. Sec 3, WFC Element Type Match: the Name in the
//   end-tag of an element MUST match the element type in the start-tag.
//
// No expectation is a copy of the output of the module. A checker of the XML 1.0 productions reads each document. The
// case test_the_xml_checker_rejects_malformed_documents gives the checker texts that XML 1.0 refuses.
//
// ComponentStreamType is a sequence of Samples, Events and Condition, and each of them can occur one time. LifeType
// requires type, countDirection, limit and initial. CuttingToolLifeCycleType requires CutterStatus.
//
// The sample-cursor cases are the window arithmetic that mtconnect.h lines 162-199 states. The
// comment that carries each case shows the subtraction.

// The running context and the observation ring belong to the module, and come out of the borrow.
// Thus the cases that check the sequence count get to them through MTC_CTX. That is in the .c. This
// file includes the .c. Thus the env itself does not build it.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "server/clock/time_source/time_source.h"
#include "services/machine_tool/mtconnect/mtconnect.c"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// ---------------------------------------------------------------------------
// XML 1.0 well-formedness checker, for the subset an agent response uses
// ---------------------------------------------------------------------------

static int xml_name_start(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':';
}

static int xml_name_char(char c)
{
    return xml_name_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

static int xml_space(char c)
{
    return c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D;
}

// Reference ::= EntityRef | CharRef, both closed by a semicolon.
static const char *xml_ref(const char *p)
{
    p++;
    if (*p == '#')
    {
        p++;
        if (*p == 'x')
        {
            p++;
            while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F'))
            {
                p++;
            }
        }
        else
        {
            while (*p >= '0' && *p <= '9')
            {
                p++;
            }
        }
    }
    else
    {
        if (!xml_name_start(*p))
        {
            return EMBED_NULL;
        }
        while (xml_name_char(*p))
        {
            p++;
        }
    }
    return (*p == ';') ? p + 1 : EMBED_NULL;
}

// One root element. Every end-tag matches its start-tag (sec 3 WFC Element Type Match). Attribute values hold no raw <
// & or " (production [10]). Character data holds no raw < or & (sec 2.4). The checker skips an XML declaration at the
// start as the prolog.
static int xml_wf(const char *s)
{
    const char *p = s;
    const char *nbeg[32];
    embed_word nlen[32];
    int depth = 0;
    int rooted = 0;

    // The declaration of the prolog
    if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (p), .other = ("<?xml"), .cap = (5), .ci = EMBED_FALSE) <
         (embed_word)(5)) == 0)
    {
        p = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (p), .cap = MMGR_CARCER_MAX,
                                               .other = ("?>"), .other_cap = MMGR_CARCER_MAX));
        if (!p)
        {
            return 0;
        }
        p += 2;
    }
    while (*p)
    {
        // An end-tag closes the element that opened last
        if (*p == '<' && p[1] == '/')
        {
            if (depth == 0)
            {
                return 0;
            }
            const char *b = p + 2;
            const char *q = b;
            while (xml_name_char(*q))
            {
                q++;
            }
            depth--;
            if ((embed_word)(q - b) != nlen[depth] ||
                (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (b), .other = (nbeg[depth]), .cap = (nlen[depth]),
                            .ci = EMBED_FALSE) < (embed_word)(nlen[depth])) != 0)
            {
                return 0;
            }
            if (*q != '>')
            {
                return 0;
            }
            p = q + 1;
            continue;
        }
        // A start-tag: its name, then its attributes up to '>' or '/>'
        if (*p == '<')
        {
            if (depth == 0 && rooted)
            {
                return 0;
            }
            const char *b = p + 1;
            const char *q = b;
            if (!xml_name_start(*q))
            {
                return 0;
            }
            while (xml_name_char(*q))
            {
                q++;
            }
            const char *ne = q;
            for (;;)
            {
                while (xml_space(*q))
                {
                    q++;
                }
                if (*q == '>')
                {
                    if (depth >= 32)
                    {
                        return 0;
                    }
                    nbeg[depth] = b;
                    nlen[depth] = (embed_word)(ne - b);
                    depth++;
                    rooted = 1;
                    p = q + 1;
                    break;
                }
                if (*q == '/' && q[1] == '>')
                {
                    rooted = 1;
                    p = q + 2;
                    break;
                }
                if (!xml_name_start(*q))
                {
                    return 0;
                }
                while (xml_name_char(*q))
                {
                    q++;
                }
                if (*q != '=')
                {
                    return 0;
                }
                q++;
                if (*q != '"')
                {
                    return 0;
                }
                q++;
                while (*q && *q != '"')
                {
                    if (*q == '<')
                    {
                        return 0;
                    }
                    if (*q == '&')
                    {
                        const char *r = xml_ref(q);
                        if (!r)
                        {
                            return 0;
                        }
                        q = r;
                        continue;
                    }
                    q++;
                }
                if (*q != '"')
                {
                    return 0;
                }
                q++;
            }
            continue;
        }
        // A reference in the character data
        if (*p == '&')
        {
            const char *r = xml_ref(p);
            if (!r)
            {
                return 0;
            }
            p = r;
            continue;
        }
        // Outside the root there is only space
        if (depth == 0 && !xml_space(*p))
        {
            return 0;
        }
        p++;
    }
    return rooted && depth == 0;
}

// The first start-tag named @p name, at its '<'.
static const char *find_tag_from(const char *p, const char *name)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX);
    for (; *p; p++)
    {
        if (*p != '<' || (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (p + 1), .other = (name), .cap = (n),
                                     .ci = EMBED_FALSE) < (embed_word)(n)) != 0)
        {
            continue;
        }
        const char c = p[1 + n];
        if (xml_space(c) || c == '>' || c == '/')
        {
            return p;
        }
    }
    return EMBED_NULL;
}

static int count_tag(const char *doc, const char *name)
{
    int n = 0;
    for (const char *p = find_tag_from(doc, name); p; p = find_tag_from(p + 1, name))
    {
        n++;
    }
    return n;
}

// The octet behind the one at @p at, or behind the whole quoted value that starts there. A value with no end gives its
// NUL.
static const char *behind(const char *at)
{
    if (*at != '"')
    {
        return at + 1;
    }
    const char *end = at + 1;
    while (*end && *end != '"')
    {
        end++;
    }
    return *end ? end + 1 : end;
}

// Whether the start-tag at @p tag carries @p attr, stepping over quoted values.
static int attr_present(const char *tag, const char *attr)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (attr), .cap = MMGR_CARCER_MAX);
    for (const char *p = tag + 1; *p && *p != '>'; p = behind(p))
    {
        if (xml_space(*p) &&
            (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (p + 1), .other = (attr), .cap = (n), .ci = EMBED_FALSE) <
             (embed_word)(n)) == 0 &&
            p[1 + n] == '=')
        {
            return 1;
        }
    }
    return 0;
}

// The value of @p attr on the start-tag at @p tag, with its references decoded.
static void attr_value(const char *tag, const char *attr, char *out, embed_word cap)
{
    out[0] = '\0';
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (attr), .cap = MMGR_CARCER_MAX);
    for (const char *p = tag + 1; *p && *p != '>'; p = behind(p))
    {
        if (!xml_space(*p) ||
            (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (p + 1), .other = (attr), .cap = (n), .ci = EMBED_FALSE) <
             (embed_word)(n)) != 0 ||
            p[1 + n] != '=' || p[2 + n] != '"')
        {
            continue;
        }
        const char *v = p + 3 + n;
        embed_word k = 0;
        while (*v && *v != '"' && k + 1 < cap)
        {
            if (*v == '&')
            {
                if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&amp;"), .cap = (5),
                                .ci = EMBED_FALSE) < (embed_word)(5)) == 0)
                {
                    out[k++] = '&';
                    v += 5;
                    continue;
                }
                if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&lt;"), .cap = (4),
                                .ci = EMBED_FALSE) < (embed_word)(4)) == 0)
                {
                    out[k++] = '<';
                    v += 4;
                    continue;
                }
                if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&gt;"), .cap = (4),
                                .ci = EMBED_FALSE) < (embed_word)(4)) == 0)
                {
                    out[k++] = '>';
                    v += 4;
                    continue;
                }
                if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&quot;"), .cap = (6),
                                .ci = EMBED_FALSE) < (embed_word)(6)) == 0)
                {
                    out[k++] = '"';
                    v += 6;
                    continue;
                }
                if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&apos;"), .cap = (6),
                                .ci = EMBED_FALSE) < (embed_word)(6)) == 0)
                {
                    out[k++] = '\'';
                    v += 6;
                    continue;
                }
            }
            out[k++] = *v++;
        }
        out[k] = '\0';
        return;
    }
}

// The character data between the start-tag named @p name and its end-tag, with references decoded.
static void text_of(const char *doc, const char *name, char *out, embed_word cap)
{
    out[0] = '\0';
    const char *tag = find_tag_from(doc, name);
    if (!tag)
    {
        return;
    }
    const char *v = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (tag),
                                                       .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('>')));
    if (!v)
    {
        return;
    }
    v++;
    embed_word k = 0;
    while (*v && *v != '<' && k + 1 < cap)
    {
        if (*v == '&')
        {
            if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&amp;"), .cap = (5),
                            .ci = EMBED_FALSE) < (embed_word)(5)) == 0)
            {
                out[k++] = '&';
                v += 5;
                continue;
            }
            if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&lt;"), .cap = (4),
                            .ci = EMBED_FALSE) < (embed_word)(4)) == 0)
            {
                out[k++] = '<';
                v += 4;
                continue;
            }
            if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&gt;"), .cap = (4),
                            .ci = EMBED_FALSE) < (embed_word)(4)) == 0)
            {
                out[k++] = '>';
                v += 4;
                continue;
            }
            if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&quot;"), .cap = (6),
                            .ci = EMBED_FALSE) < (embed_word)(6)) == 0)
            {
                out[k++] = '"';
                v += 6;
                continue;
            }
            if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (v), .other = ("&apos;"), .cap = (6),
                            .ci = EMBED_FALSE) < (embed_word)(6)) == 0)
            {
                out[k++] = '\'';
                v += 6;
                continue;
            }
        }
        out[k++] = *v++;
    }
    out[k] = '\0';
}

// Collects "<element>:<attribute>" for every required attribute a document left out. Thus one
// assertion reports the whole gap instead of the first one met.
static char g_missing[512];

static void missing_reset(void)
{
    g_missing[0] = '\0';
}

static void missing_put(const char *s)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_missing), .cap = MMGR_CARCER_MAX);
    while (*s && n + 1 < EMBED_SIZEOF(g_missing))
    {
        g_missing[n++] = *s++;
    }
    g_missing[n] = '\0';
}

static void missing_add(const char *label, const char *attr)
{
    missing_put(label);
    missing_put(":");
    missing_put(attr);
    missing_put(" ");
}

static void require_attrs(const char *doc, const char *tag_name, const char *label, const char *const *attrs,
                          embed_word n)
{
    const char *tag = find_tag_from(doc, tag_name);
    if (!tag)
    {
        missing_add(label, "<element absent>");
        return;
    }
    for (embed_word i = 0; i < n; i++)
    {
        if (!attr_present(tag, attrs[i]))
        {
            missing_add(label, attrs[i]);
        }
    }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

// A checker that accepts all texts certifies nothing. Thus drive it with what XML 1.0 rejects. That is an end-tag that
// names another element (sec 3 WFC Element Type Match), an element with no end, and a second root element. It is also a
// raw & or < in character data or in an attribute value (sec 2.4, production [10]), and an attribute value with no
// quotes.
void test_the_xml_checker_rejects_malformed_documents(void)
{
    static const char *const GOOD[] = {
        "<a/>",
        "<a></a>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a b=\"1\"><c d=\"x&amp;y\">t&lt;u</c></a>",
        "<a>plain text</a>",
        "<a b=\"&#38;&#x26;\"/>",
        "<a>]]&gt;</a>",
    };
    static const char *const BAD[] = {
        "<a></b>",    // WFC Element Type Match.
        "<a>",        // No end-tag.
        "</a>",       // An end-tag with no start-tag.
        "<a/><b/>",   // One root element.
        "<a>x&y</a>", // Sec 2.4: a raw ampersand.
        "<a>x<y</a>", // Sec 2.4: a raw left angle bracket.

        "<a b=\"x&y\"/>", // Production [10]: AttValue takes no raw ampersand.
        "<a b=\"x<y\"/>", // Production [10]: AttValue takes no raw left angle bracket.
        "<a b=1/>",       // Production [10]: AttValue has quotes.
        "<a b/>",         // An attribute is Name Eq AttValue.
        "<a>x&amp</a>",   // A semicolon closes a Reference.
        "text",           // No element.
        "",               //
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(xml_wf(GOOD[i]), GOOD[i]);
    }
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(xml_wf(BAD[i]), BAD[i]);
    }
}

static char g_buf[8192];

// The capacity that the four builders give.
static embed_word g_cap = EMBED_SIZEOF(g_buf);

static embed_word build_streams(void)
{
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = g_cap;
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.next_seq = 100;
    MtConnectV.streams.device_name = "VF2";
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.seq = 1;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.5";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    return MtConnectV.n;
}

static embed_word build_devices(void)
{
    MtConnectV.assets.asset_buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.assets.asset_count = 0u;
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = g_cap;
    MtConnectV.doc.instance_id = 7;
    MtConnectV.device.device_id = "d1";
    MtConnectV.device.device_name = "VF2";
    MtConnectV.device.uuid = "uuid-1";
    MtConnect.devices_begin(protocore_mtconnect_span());
    MtConnectV.item.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.item.id = "Xabs";
    MtConnectV.item.type = "POSITION";
    MtConnectV.item.name = "Xpos";
    MtConnectV.item.units = "MILLIMETER";
    MtConnect.devices_add(protocore_mtconnect_span());
    MtConnect.devices_end(protocore_mtconnect_span());
    return MtConnectV.n;
}

static embed_word build_assets(void)
{
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = g_cap;
    MtConnectV.doc.instance_id = 7;
    MtConnectV.assets.asset_count = 1;
    MtConnectV.assets.asset_buffer_size = 64;
    MtConnect.assets_begin(protocore_mtconnect_span());
    MtConnectV.tool.asset_id = "T5";
    MtConnectV.tool.serial_number = "SN-9";
    MtConnectV.tool.tool_id = "5";
    MtConnectV.tool.device_uuid = "uuid-1";
    MtConnectV.tool.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.tool.cutter_status = "AVAILABLE";
    MtConnect.tool_begin(protocore_mtconnect_span());
    MtConnectV.life.type = "MINUTES";
    MtConnectV.life.count_direction = "DOWN";
    MtConnectV.life.initial = "100";
    MtConnectV.life.limit = "0";
    MtConnectV.life.value = "37";
    MtConnect.tool_life(protocore_mtconnect_span());
    MtConnectV.life.type = "PART_COUNT";
    MtConnectV.life.count_direction = "UP";
    MtConnectV.life.initial = "0";
    MtConnectV.life.limit = "500";
    MtConnectV.life.value = "12";
    MtConnect.tool_life(protocore_mtconnect_span());
    MtConnect.tool_end(protocore_mtconnect_span());
    MtConnect.assets_end(protocore_mtconnect_span());
    return MtConnectV.n;
}

static embed_word build_error(void)
{
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.doc.instance_id = 42;
    MtConnectV.err.error_code = "OUT_OF_RANGE";
    MtConnectV.err.message = "'from' must be <= 99";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = g_cap;
    MtConnect.error(protocore_mtconnect_span());
    return MtConnectV.n;
}

// Whatever else is wrong with them, all four documents have to parse.
void test_every_document_is_well_formed_xml(void)
{
    TEST_ASSERT_TRUE(build_streams() > 0);
    TEST_ASSERT_TRUE_MESSAGE(xml_wf(g_buf), "MTConnectStreams");
    TEST_ASSERT_TRUE(build_devices() > 0);
    TEST_ASSERT_TRUE_MESSAGE(xml_wf(g_buf), "MTConnectDevices");
    TEST_ASSERT_TRUE(build_assets() > 0);
    TEST_ASSERT_TRUE_MESSAGE(xml_wf(g_buf), "MTConnectAssets");
    TEST_ASSERT_TRUE(build_error() > 0);
    TEST_ASSERT_TRUE_MESSAGE(xml_wf(g_buf), "MTConnectError");

    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.0";
    MtConnect.ring_add(protocore_mtconnect_span());
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1000;
    MtConnectV.query.count = 10;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    TEST_ASSERT_TRUE_MESSAGE(xml_wf(g_buf), "sample response");
}

// The four URNs are the targetNamespace each 1.4 schema declares on its xs:schema element (Streams
// line 34, Devices 35, Assets 34, Error 34). A document in another namespace is a document the
// client's parser will not bind to the schema at all.
void test_root_namespaces_are_the_published_target_namespaces(void)
{
    char v[128];

    TEST_ASSERT_TRUE(build_streams() > 0);
    attr_value(find_tag_from(g_buf, "MTConnectStreams"), "xmlns", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("urn:mtconnect.org:MTConnectStreams:1.4", v);

    TEST_ASSERT_TRUE(build_devices() > 0);
    attr_value(find_tag_from(g_buf, "MTConnectDevices"), "xmlns", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("urn:mtconnect.org:MTConnectDevices:1.4", v);

    TEST_ASSERT_TRUE(build_assets() > 0);
    attr_value(find_tag_from(g_buf, "MTConnectAssets"), "xmlns", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("urn:mtconnect.org:MTConnectAssets:1.4", v);

    TEST_ASSERT_TRUE(build_error() > 0);
    attr_value(find_tag_from(g_buf, "MTConnectError"), "xmlns", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("urn:mtconnect.org:MTConnectError:1.4", v);
}

// Each root complexType is an xs:sequence: Header then Streams (MTConnectStreamsType, Streams xsd 728-742), Header then
// Devices, Header then Assets (AssetsType 697-710), Header then Errors (Error xsd 696-711). A sequence has an order.
// Thus the Header cannot follow its payload.
void test_each_root_is_a_header_followed_by_its_payload(void)
{
    static const char *const PAYLOAD[4] = {"Streams", "Devices", "Assets", "Errors"};
    for (int i = 0; i < 4; i++)
    {
        switch (i)
        {
        case 0:
            TEST_ASSERT_TRUE(build_streams() > 0);
            break;
        case 1:
            TEST_ASSERT_TRUE(build_devices() > 0);
            break;
        case 2:
            TEST_ASSERT_TRUE(build_assets() > 0);
            break;
        default:
            TEST_ASSERT_TRUE(build_error() > 0);
            break;
        }
        const char *h = find_tag_from(g_buf, "Header");
        const char *p = find_tag_from(g_buf, PAYLOAD[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(h, PAYLOAD[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(p, PAYLOAD[i]);
        TEST_ASSERT_TRUE_MESSAGE(h < p, PAYLOAD[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(1, count_tag(g_buf, "Header"), PAYLOAD[i]);
    }
}

// MTConnectStreams_1.4.xsd HeaderType lines 710-718, MTConnectDevices_1.4.xsd 757-764, MTConnectAssets_1.4.xsd 680-686
// and MTConnectError_1.4.xsd 680-685: every attribute below is use="required". A Header without one of them is not a
// valid response. An agent that answers with it gives a document that its own schema rejects.
void test_every_header_carries_the_attributes_its_schema_marks_required(void)
{
    static const char *const STREAMS[] = {"version",       "creationTime", "nextSequence", "lastSequence",
                                          "firstSequence", "instanceId",   "sender",       "bufferSize"};
    static const char *const DEVICES[] = {"version",    "creationTime",    "instanceId", "sender",
                                          "bufferSize", "assetBufferSize", "assetCount"};
    static const char *const ASSETS[] = {"version", "creationTime",    "instanceId",
                                         "sender",  "assetBufferSize", "assetCount"};
    static const char *const ERRORS[] = {"version", "creationTime", "instanceId", "sender", "bufferSize"};

    missing_reset();

    TEST_ASSERT_TRUE(build_streams() > 0);
    require_attrs(g_buf, "Header", "streams", STREAMS, EMBED_SIZEOF(STREAMS) / EMBED_SIZEOF(STREAMS[0]));

    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.0";
    MtConnect.ring_add(protocore_mtconnect_span());
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1000;
    MtConnectV.query.count = 10;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    require_attrs(g_buf, "Header", "sample", STREAMS, EMBED_SIZEOF(STREAMS) / EMBED_SIZEOF(STREAMS[0]));

    TEST_ASSERT_TRUE(build_devices() > 0);
    require_attrs(g_buf, "Header", "devices", DEVICES, EMBED_SIZEOF(DEVICES) / EMBED_SIZEOF(DEVICES[0]));

    TEST_ASSERT_TRUE(build_assets() > 0);
    require_attrs(g_buf, "Header", "assets", ASSETS, EMBED_SIZEOF(ASSETS) / EMBED_SIZEOF(ASSETS[0]));

    TEST_ASSERT_TRUE(build_error() > 0);
    require_attrs(g_buf, "Header", "error", ERRORS, EMBED_SIZEOF(ERRORS) / EMBED_SIZEOF(ERRORS[0]));

    TEST_ASSERT_EQUAL_STRING("", g_missing);
}

// DeviceStreamType (Streams xsd lines 800-801) marks name and uuid required. The uuid is what a
// client keys a device by across restarts, and the name is only a label.
void test_the_device_stream_carries_name_and_uuid(void)
{
    static const char *const REQ[] = {"name", "uuid"};
    missing_reset();

    TEST_ASSERT_TRUE(build_streams() > 0);
    require_attrs(g_buf, "DeviceStream", "streams", REQ, 2);

    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.0";
    MtConnect.ring_add(protocore_mtconnect_span());
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1000;
    MtConnectV.query.count = 10;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    require_attrs(g_buf, "DeviceStream", "sample", REQ, 2);

    TEST_ASSERT_EQUAL_STRING("", g_missing);
}

// ComponentStreamType (Streams xsd lines 832-835) marks componentId and component required. componentId is the id from
// the probe response that ties the observation back to a component. Without it, a client cannot tell which component of
// a device reported.
void test_the_component_stream_carries_component_and_component_id(void)
{
    static const char *const REQ[] = {"componentId", "component"};
    missing_reset();

    TEST_ASSERT_TRUE(build_streams() > 0);
    require_attrs(g_buf, "ComponentStream", "streams", REQ, 2);

    TEST_ASSERT_EQUAL_STRING("", g_missing);
}

// ComponentStreamType (Streams xsd lines 809-831) is an xs:sequence of Samples, Events and Condition, each with
// maxOccurs="1". Thus a component reports at most one of each container, in that order, for each count of observations.
void test_the_component_stream_groups_each_category_once_and_in_order(void)
{
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.next_seq = 100;
    MtConnectV.streams.device_name = "VF2";
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.seq = 1;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.5";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_EVENT;
    MtConnectV.obs.type = "Execution";
    MtConnectV.obs.data_id = "exec";
    MtConnectV.obs.seq = 2;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:01Z";
    MtConnectV.obs.value = "ACTIVE";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.seq = 3;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:02Z";
    MtConnectV.obs.value = "2.5";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_CONDITION;
    MtConnectV.obs.type = "SYSTEM";
    MtConnectV.obs.data_id = "sys";
    MtConnectV.obs.seq = 4;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:03Z";
    MtConnectV.obs.value = "Fault";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    TEST_ASSERT_TRUE(xml_wf(g_buf));

    TEST_ASSERT_EQUAL_INT_MESSAGE(1, count_tag(g_buf, "Samples"), "maxOccurs=1 on Samples");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, count_tag(g_buf, "Events"), "maxOccurs=1 on Events");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, count_tag(g_buf, "Condition"), "maxOccurs=1 on Condition");

    const char *samples = find_tag_from(g_buf, "Samples");
    const char *events = find_tag_from(g_buf, "Events");
    const char *condition = find_tag_from(g_buf, "Condition");
    TEST_ASSERT_TRUE_MESSAGE(samples < events, "the sequence puts Samples before Events");
    TEST_ASSERT_TRUE_MESSAGE(events < condition, "the sequence puts Events before Condition");
}

// ResultType (Streams xsd lines 876-880) marks sequence, timestamp and dataItemId required on every Sample and Event.
// The element itself is the DataItem type name that the probe published (Position at line 1340, Execution at 3229). The
// value is the character data of the element.
void test_a_sample_and_an_event_carry_the_required_result_attributes(void)
{
    static const char *const REQ[] = {"sequence", "timestamp", "dataItemId"};
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.next_seq = 100;
    MtConnectV.streams.device_name = "VF2";
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.seq = 11;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.5";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_EVENT;
    MtConnectV.obs.type = "Execution";
    MtConnectV.obs.data_id = "exec";
    MtConnectV.obs.seq = 12;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:01Z";
    MtConnectV.obs.value = "ACTIVE";
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);

    missing_reset();
    require_attrs(g_buf, "Position", "Position", REQ, 3);
    require_attrs(g_buf, "Execution", "Execution", REQ, 3);
    TEST_ASSERT_EQUAL_STRING("", g_missing);

    char v[64];
    attr_value(find_tag_from(g_buf, "Position"), "sequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("11", v);
    attr_value(find_tag_from(g_buf, "Position"), "dataItemId", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("Xabs", v);
    text_of(g_buf, "Position", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1.5", v);
    text_of(g_buf, "Execution", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("ACTIVE", v);
}

// The Condition substitution group publishes exactly four elements: Unavailable (Streams xsd line 4318), Normal (4336),
// Warning (4355) and Fault (4376). ConditionType (4287-4292) marks sequence, timestamp, dataItemId and type required on
// each. The DataItem type moves into the type attribute, because the element name is the condition state.
void test_a_condition_is_one_of_the_four_published_states(void)
{
    static const char *const STATE[] = {"Unavailable", "Normal", "Warning", "Fault"};
    static const char *const REQ[] = {"sequence", "timestamp", "dataItemId", "type"};

    for (embed_word i = 0; i < EMBED_SIZEOF(STATE) / EMBED_SIZEOF(STATE[0]); i++)
    {
        MtConnectV.doc.sender = "agent-1";
        MtConnectV.streams.component = "Device";
        MtConnectV.streams.component_id = "d1";
        MtConnectV.streams.device_uuid = "uuid-1";
        MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
        MtConnectV.window.first_seq = 1u;
        MtConnectV.window.last_seq = 0u;
        MtConnectV.doc.out = g_buf;
        MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
        MtConnectV.doc.instance_id = 7;
        MtConnectV.streams.next_seq = 100;
        MtConnectV.streams.device_name = "VF2";
        MtConnect.streams_begin(protocore_mtconnect_span());
        MtConnectV.obs.cat = PROTOCORE_MTC_CONDITION;
        MtConnectV.obs.type = "SYSTEM";
        MtConnectV.obs.data_id = "sys";
        MtConnectV.obs.seq = 5;
        MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
        MtConnectV.obs.value = STATE[i];
        MtConnect.streams_add(protocore_mtconnect_span());
        MtConnect.streams_end(protocore_mtconnect_span());
        TEST_ASSERT_TRUE(MtConnectV.n > 0);
        TEST_ASSERT_TRUE(xml_wf(g_buf));

        missing_reset();
        require_attrs(g_buf, STATE[i], STATE[i], REQ, 4);
        TEST_ASSERT_EQUAL_STRING("", g_missing);

        char v[64];
        attr_value(find_tag_from(g_buf, STATE[i]), "type", v, EMBED_SIZEOF(v));
        TEST_ASSERT_EQUAL_STRING("SYSTEM", v);
    }

    // No state named: the element still has to be one of the four the schema publishes.
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.next_seq = 100;
    MtConnectV.streams.device_name = "VF2";
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_CONDITION;
    MtConnectV.obs.type = "SYSTEM";
    MtConnectV.obs.data_id = "sys";
    MtConnectV.obs.seq = 5;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = EMBED_NULL;
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    int found = 0;
    for (embed_word i = 0; i < EMBED_SIZEOF(STATE) / EMBED_SIZEOF(STATE[0]); i++)
    {
        found += find_tag_from(g_buf, STATE[i]) ? 1 : 0;
    }
    TEST_ASSERT_EQUAL_INT(1, found);
}

// DataItemType (Devices xsd lines 1870-1877) marks id, type and category required, and name / units optional.
// CategoryType (1773-1775) publishes the only three category values. The codec omits an optional attribute, and does
// not write it empty, because an empty NameType is not the absence of a name.
void test_a_data_item_carries_its_required_attributes_and_a_published_category(void)
{
    static const char *const REQ[] = {"id", "type", "category"};
    MtConnectV.assets.asset_buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.assets.asset_count = 0u;
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.device.device_id = "d1";
    MtConnectV.device.device_name = "VF2";
    MtConnectV.device.uuid = "uuid-1";
    MtConnect.devices_begin(protocore_mtconnect_span());
    MtConnectV.item.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.item.id = "Xabs";
    MtConnectV.item.type = "POSITION";
    MtConnectV.item.name = "Xpos";
    MtConnectV.item.units = "MILLIMETER";
    MtConnect.devices_add(protocore_mtconnect_span());
    MtConnectV.item.cat = PROTOCORE_MTC_EVENT;
    MtConnectV.item.id = "exec";
    MtConnectV.item.type = "EXECUTION";
    MtConnectV.item.name = EMBED_NULL;
    MtConnectV.item.units = EMBED_NULL;
    MtConnect.devices_add(protocore_mtconnect_span());
    MtConnectV.item.cat = PROTOCORE_MTC_CONDITION;
    MtConnectV.item.id = "sys";
    MtConnectV.item.type = "SYSTEM";
    MtConnectV.item.name = "";
    MtConnectV.item.units = "";
    MtConnect.devices_add(protocore_mtconnect_span());
    MtConnect.devices_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    TEST_ASSERT_TRUE(xml_wf(g_buf));
    TEST_ASSERT_EQUAL_INT(3, count_tag(g_buf, "DataItem"));

    missing_reset();
    const char *p = g_buf;
    static const char *const CATEGORY[3] = {"SAMPLE", "EVENT", "CONDITION"};
    for (int i = 0; i < 3; i++)
    {
        const char *tag = find_tag_from(p, "DataItem");
        TEST_ASSERT_NOT_NULL(tag);
        for (int a = 0; a < 3; a++)
        {
            if (!attr_present(tag, REQ[a]))
            {
                missing_add("DataItem", REQ[a]);
            }
        }
        char v[64];
        attr_value(tag, "category", v, EMBED_SIZEOF(v));
        TEST_ASSERT_EQUAL_STRING(CATEGORY[i], v);
        p = tag + 1;
    }
    TEST_ASSERT_EQUAL_STRING("", g_missing);

    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("name=\"\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("units=\"\""), .other_cap = MMGR_CARCER_MAX)));
}

// DeviceType (Devices xsd lines 1043-1044) marks uuid and name required and ComponentType (line
// 947), which it extends, marks id required.
void test_the_probed_device_carries_id_name_and_uuid(void)
{
    static const char *const REQ[] = {"id", "name", "uuid"};
    TEST_ASSERT_TRUE(build_devices() > 0);

    missing_reset();
    require_attrs(g_buf, "Device", "Device", REQ, 3);
    TEST_ASSERT_EQUAL_STRING("", g_missing);

    char v[64];
    const char *tag = find_tag_from(g_buf, "Device");
    attr_value(tag, "id", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("d1", v);
    attr_value(tag, "uuid", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("uuid-1", v);
}

// XML 1.0 sec 2.4 keeps & and < out of character data. Production [10] keeps <, & and the quotation mark of the
// delimiter out of an attribute value. A machine name or an operator message is arbitrary text. Thus the important
// check is that it comes back out of the document unchanged.
void test_markup_characters_in_values_are_escaped(void)
{
    static const char *const NAME = "A&B<C>\"D\"";
    static const char *const VALUE = "a<b>c&d\"e";

    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 1;
    MtConnectV.streams.next_seq = 1;
    MtConnectV.streams.device_name = NAME;
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_EVENT;
    MtConnectV.obs.type = "Message";
    MtConnectV.obs.data_id = "msg";
    MtConnectV.obs.seq = 1;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = VALUE;
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    TEST_ASSERT_TRUE_MESSAGE(xml_wf(g_buf), "escaping produced a document that does not parse");

    char v[128];
    attr_value(find_tag_from(g_buf, "DeviceStream"), "name", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING(NAME, v);
    text_of(g_buf, "Message", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING(VALUE, v);

    TEST_ASSERT_TRUE(build_error() > 0);
    TEST_ASSERT_TRUE(xml_wf(g_buf));
    text_of(g_buf, "Error", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("'from' must be <= 99", v);
}

// MTConnectAssets_1.4.xsd CuttingToolLifeCycleType (line 1237) puts CutterStatus at minOccurs='1',
// ahead of ToolLife in the same xs:sequence (line 1251). A life cycle without it is not an asset a
// client can accept, whatever the tool life says.
void test_the_cutting_tool_life_cycle_carries_a_cutter_status(void)
{
    TEST_ASSERT_TRUE(build_assets() > 0);
    TEST_ASSERT_TRUE(xml_wf(g_buf));

    const char *status = find_tag_from(g_buf, "CutterStatus");
    TEST_ASSERT_NOT_NULL_MESSAGE(status, "CuttingToolLifeCycleType requires CutterStatus");
    TEST_ASSERT_TRUE_MESSAGE(status < find_tag_from(g_buf, "ToolLife"), "CutterStatus precedes ToolLife");
}

// MTConnectAssets_1.4.xsd LifeType (lines 1750-1754) marks type, countDirection, limit and initial required. A count
// with no limit and no initial does not say the start life of the tool, or where it ends. The element exists to tell
// those two facts.
void test_tool_life_carries_the_attributes_the_schema_marks_required(void)
{
    static const char *const REQ[] = {"type", "countDirection", "limit", "initial"};
    TEST_ASSERT_TRUE(build_assets() > 0);
    TEST_ASSERT_EQUAL_INT(2, count_tag(g_buf, "ToolLife"));

    missing_reset();
    const char *p = g_buf;
    for (int i = 0; i < 2; i++)
    {
        const char *tag = find_tag_from(p, "ToolLife");
        TEST_ASSERT_NOT_NULL(tag);
        for (int a = 0; a < 4; a++)
        {
            if (!attr_present(tag, REQ[a]))
            {
                missing_add(i ? "ToolLife[1]" : "ToolLife[0]", REQ[a]);
            }
        }
        p = tag + 1;
    }
    TEST_ASSERT_EQUAL_STRING("", g_missing);
}

// The CuttingTool carries the asset id of the caller. The ToolLife carries its value as character data, and a client
// reads the life that stays from it.
void test_the_cutting_tool_reports_its_asset_id_and_life_values(void)
{
    TEST_ASSERT_TRUE(build_assets() > 0);
    char v[64];

    const char *tool = find_tag_from(g_buf, "CuttingTool");
    TEST_ASSERT_NOT_NULL(tool);
    attr_value(tool, "assetId", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("T5", v);
    attr_value(tool, "timestamp", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("2026-01-01T00:00:00Z", v);

    const char *first = find_tag_from(g_buf, "ToolLife");
    text_of(first, "ToolLife", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("37", v);
    attr_value(first, "type", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("MINUTES", v);

    const char *second = find_tag_from(first + 1, "ToolLife");
    text_of(second, "ToolLife", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("12", v);
}

// mtconnect.h documents every closer as "@return length, or 0 on overflow", and ok as "cleared on any overflow". A
// truncated XML document is not a document. Thus a caller that only checks the length must not get one.
void test_overflow_reports_zero_length(void)
{
    char small[64];
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = small;
    MtConnectV.doc.cap = EMBED_SIZEOF(small);
    MtConnectV.doc.instance_id = 1;
    MtConnectV.streams.next_seq = 1;
    MtConnectV.streams.device_name = "VF2";
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.seq = 1;
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.5";
    MtConnect.streams_add(protocore_mtconnect_span());
    TEST_ASSERT_FALSE(MTC_CTX(protocore_mtconnect_span())->ok);
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_size_t(0u, MtConnectV.n);

    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    MtConnectV.window.first_seq = 1u;
    MtConnectV.window.last_seq = 0u;
    MtConnectV.doc.out = EMBED_NULL;
    MtConnectV.doc.cap = 1024;
    MtConnectV.doc.instance_id = 1;
    MtConnectV.streams.next_seq = 1;
    MtConnectV.streams.device_name = "VF2";
    MtConnect.streams_begin(protocore_mtconnect_span());
    TEST_ASSERT_FALSE(MTC_CTX(protocore_mtconnect_span())->ok);
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_size_t(0u, MtConnectV.n);

    MtConnectV.doc.sender = "agent-1";
    MtConnectV.doc.instance_id = 42;
    MtConnectV.err.error_code = "OUT_OF_RANGE";
    MtConnectV.err.message = "x";
    MtConnectV.doc.out = small;
    MtConnectV.doc.cap = 8;
    MtConnect.error(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_size_t(0u, MtConnectV.n);
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.doc.instance_id = 42;
    MtConnectV.err.error_code = "OUT_OF_RANGE";
    MtConnectV.err.message = "x";
    MtConnectV.doc.out = EMBED_NULL;
    MtConnectV.doc.cap = EMBED_SIZEOF(small);
    MtConnect.error(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_size_t(0u, MtConnectV.n);

    TEST_ASSERT_TRUE(build_streams() > 0);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_buf), .cap = MMGR_CARCER_MAX),
                             build_streams());
}

// mtconnect.h line 181: the first sequence number that the agent assigns, with 0 read as 1. Line 189: each add assigns
// the next one. Thus three adds from 1000 assign 1000, 1001, 1002, and leave next_seq one past the newest.
void test_sample_buffer_assigns_monotonic_sequences(void)
{
    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_UINT64(1000u, MTC_CTX(protocore_mtconnect_span())->next_seq);
    TEST_ASSERT_EQUAL_UINT64(1000u, MTC_CTX(protocore_mtconnect_span())->first_seq);
    TEST_ASSERT_EQUAL_UINT32(0u, MTC_CTX(protocore_mtconnect_span())->count);

    for (embed_u32 i = 0; i < 3; i++)
    {
        MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
        MtConnectV.obs.type = "Position";
        MtConnectV.obs.data_id = "Xabs";
        MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
        MtConnectV.obs.value = "1.5";
        MtConnect.ring_add(protocore_mtconnect_span());
        const embed_u64 seq = MtConnectV.seq;
        TEST_ASSERT_EQUAL_UINT64((embed_u64)(1000 + i), seq);
    }
    TEST_ASSERT_EQUAL_UINT32(3u, MTC_CTX(protocore_mtconnect_span())->count);
    TEST_ASSERT_EQUAL_UINT64(1003u, MTC_CTX(protocore_mtconnect_span())->next_seq);
    TEST_ASSERT_EQUAL_UINT64(1000u, MTC_CTX(protocore_mtconnect_span())->first_seq);

    MtConnectV.streams.next_seq = 0;
    MtConnect.ring_init(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_UINT64(1u, MTC_CTX(protocore_mtconnect_span())->next_seq);
    TEST_ASSERT_EQUAL_UINT64(1u, MTC_CTX(protocore_mtconnect_span())->first_seq);
}

// mtconnect.h lines 164-167: the retained window is always [first_seq, next_seq), holding at most
// PROTOCORE_MTC_SAMPLE_BUFFER observations. One add past full evicts the oldest. Thus with the ring
// filled from 1000 the window is [1001, 1000 + BUFFER + 1) and its width is the count.
void test_sample_buffer_eviction_advances_the_window(void)
{
    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    for (embed_u32 i = 0; i < PROTOCORE_MTC_SAMPLE_BUFFER + 1; i++)
    {
        MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
        MtConnectV.obs.type = "Position";
        MtConnectV.obs.data_id = "Xabs";
        MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
        MtConnectV.obs.value = "1.5";
        MtConnect.ring_add(protocore_mtconnect_span());
    }
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_MTC_SAMPLE_BUFFER, MTC_CTX(protocore_mtconnect_span())->count);
    TEST_ASSERT_EQUAL_UINT64(1001u, MTC_CTX(protocore_mtconnect_span())->first_seq);
    TEST_ASSERT_EQUAL_UINT64((embed_u64)(1000 + PROTOCORE_MTC_SAMPLE_BUFFER + 1),
                             MTC_CTX(protocore_mtconnect_span())->next_seq);
    TEST_ASSERT_EQUAL_UINT64((embed_u64)MTC_CTX(protocore_mtconnect_span())->count,
                             MTC_CTX(protocore_mtconnect_span())->next_seq -
                                 MTC_CTX(protocore_mtconnect_span())->first_seq);
}

// mtconnect.h lines 193-199: the query writes up to count observations from `from` onward. It reports a nextSequence
// one past the last one that it returned. Three observations from 1000 with count 10 return all three. Thus
// nextSequence = 1000 + 3 = 1003. A query from 1001 with count 1 returns one. Thus nextSequence = 1001 + 1 = 1002, and
// neither neighbor appears.
void test_sample_query_replays_the_requested_window(void)
{
    char v[64];
    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.0";
    MtConnect.ring_add(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:01Z";
    MtConnectV.obs.value = "2.0";
    MtConnect.ring_add(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:02Z";
    MtConnectV.obs.value = "3.0";
    MtConnect.ring_add(protocore_mtconnect_span());

    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1000;
    MtConnectV.query.count = 10;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    const char *h = find_tag_from(g_buf, "Header");
    attr_value(h, "firstSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1000", v);
    attr_value(h, "lastSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1002", v);
    attr_value(h, "nextSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1003", v);
    TEST_ASSERT_EQUAL_INT(3, count_tag(g_buf, "Position"));
    attr_value(find_tag_from(g_buf, "Position"), "sequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1000", v);
    text_of(g_buf, "Position", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1.0", v);

    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1001;
    MtConnectV.query.count = 1;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    attr_value(find_tag_from(g_buf, "Header"), "nextSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1002", v);
    TEST_ASSERT_EQUAL_INT(1, count_tag(g_buf, "Position"));
    attr_value(find_tag_from(g_buf, "Position"), "sequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1001", v);
    text_of(g_buf, "Position", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("2.0", v);
}

// mtconnect.h lines 195-197: the agent clamps a from below the kept firstSequence up to it. The header firstSequence
// then tells the client that data dropped. After one eviction, the oldest kept number is 1001. Thus from 0 with count 2
// replays 1001 and 1002, and continues at 1001 + 2 = 1003.
void test_sample_query_clamps_a_stale_from(void)
{
    char v[64];
    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    for (embed_u32 i = 0; i < PROTOCORE_MTC_SAMPLE_BUFFER + 1; i++)
    {
        MtConnectV.obs.cat = PROTOCORE_MTC_EVENT;
        MtConnectV.obs.type = "Execution";
        MtConnectV.obs.data_id = "exec";
        MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
        MtConnectV.obs.value = "ACTIVE";
        MtConnect.ring_add(protocore_mtconnect_span());
    }
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 0;
    MtConnectV.query.count = 2;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);

    const char *h = find_tag_from(g_buf, "Header");
    attr_value(h, "firstSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1001", v);
    attr_value(h, "nextSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1003", v);
    TEST_ASSERT_EQUAL_INT(2, count_tag(g_buf, "Execution"));
    attr_value(find_tag_from(g_buf, "Execution"), "sequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1001", v);
}

// mtconnect.h lines 197-199: a from at or past the newest returns nothing, and continues at the own nextSequence of the
// buffer. With one observation at 1000, the next of the buffer is 1001. An empty buffer started at 1000 reports
// lastSequence = next - 1 = 999, because the width [1000, 1000) is zero.
void test_sample_query_past_the_newest_returns_no_observations(void)
{
    char v[64];
    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_SAMPLE;
    MtConnectV.obs.type = "Position";
    MtConnectV.obs.data_id = "Xabs";
    MtConnectV.obs.timestamp = "2026-01-01T00:00:00Z";
    MtConnectV.obs.value = "1.0";
    MtConnect.ring_add(protocore_mtconnect_span());

    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1001;
    MtConnectV.query.count = 10;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    attr_value(find_tag_from(g_buf, "Header"), "nextSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1001", v);
    TEST_ASSERT_EQUAL_INT(0, count_tag(g_buf, "ComponentStream"));
    TEST_ASSERT_EQUAL_INT(1, count_tag(g_buf, "DeviceStream"));
    TEST_ASSERT_TRUE(xml_wf(g_buf));

    MtConnectV.streams.next_seq = 1000;
    MtConnect.ring_init(protocore_mtconnect_span());
    MtConnectV.doc.sender = "agent-1";
    MtConnectV.streams.component = "Device";
    MtConnectV.streams.component_id = "d1";
    MtConnectV.streams.device_uuid = "uuid-1";
    MtConnectV.doc.out = g_buf;
    MtConnectV.doc.cap = EMBED_SIZEOF(g_buf);
    MtConnectV.doc.instance_id = 7;
    MtConnectV.streams.device_name = "VF2";
    MtConnectV.query.from = 1000;
    MtConnectV.query.count = 10;
    MtConnect.ring_query(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0);
    const char *h = find_tag_from(g_buf, "Header");
    attr_value(h, "firstSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1000", v);
    attr_value(h, "lastSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("999", v);
    attr_value(h, "nextSequence", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("1000", v);
}

// Each capacity that is too small for a document and its NUL gives no document, for each of the four roots.
void test_each_short_buffer_gives_no_document(void)
{
    embed_word (*const BUILD[4])(void) = {build_streams, build_devices, build_assets, build_error};
    for (embed_word i = 0u; i < 4u; i++)
    {
        const embed_word whole = BUILD[i]();
        TEST_ASSERT_TRUE(whole > 0u);
        embed_word refused = 0u;
        for (g_cap = 0u; g_cap <= whole; g_cap++)
        {
            refused += (BUILD[i]() == 0u && !MtConnectV.ok) ? 1u : 0u;
        }
        TEST_ASSERT_EQUAL_size_t(whole + 1u, refused);
        g_cap = whole + 1u;
        TEST_ASSERT_EQUAL_size_t(whole, BUILD[i]());
        g_cap = EMBED_SIZEOF(g_buf);
    }
}

static embed_u32 g_epoch;

static embed_u32 epoch_source(void)
{
    return g_epoch;
}

// The time of a document is the time of the clock that the device has. A device with no time gives the time since boot.
void test_the_creation_time_is_the_time_of_the_clock(void)
{
    char v[64];
    protocore_time_source_reset();
    TEST_ASSERT_TRUE(protocore_time_source_add("test", 1, epoch_source));
    g_epoch = 1767225600u + 3661u; // one hour, one minute and one second into the year 2026
    TEST_ASSERT_TRUE(build_error() > 0u);
    attr_value(find_tag_from(g_buf, "Header"), "creationTime", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("2026-01-01T01:01:01Z", v);
    g_epoch = 0u;
    TEST_ASSERT_TRUE(build_error() > 0u);
    attr_value(find_tag_from(g_buf, "Header"), "creationTime", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_MEMORY("1970-01-01T", v, 11);
    protocore_time_source_reset();
}

// XML 1.0 sec 2.2: a document has no control character other than tab, line feed and carriage return. The module gives
// no document for a text that has one.
void test_a_control_character_gives_no_document(void)
{
    (void)build_error();
    MtConnectV.err.message = "tool\tbroken\n";
    MtConnect.error(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0u);
    MtConnectV.err.message = "tool\001";
    MtConnect.error(protocore_mtconnect_span());
    TEST_ASSERT_EQUAL_size_t(0u, MtConnectV.n);
    TEST_ASSERT_FALSE(MtConnectV.ok);
}

// An observation that does not fit in the document reports it at once, and not only at the end of the document.
void test_an_observation_that_does_not_fit_reports_it(void)
{
    char small[640];
    (void)build_streams();
    MtConnectV.doc.out = small;
    MtConnectV.doc.cap = EMBED_SIZEOF(small);
    MtConnect.streams_begin(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.ok);
    embed_word added = 0u;
    while (MtConnectV.ok && added < 10u)
    {
        MtConnect.streams_add(protocore_mtconnect_span());
        added++;
    }
    TEST_ASSERT_TRUE(added < 10u);
    MtConnectV.ok = EMBED_TRUE;
    MtConnect.streams_add(protocore_mtconnect_span());
    TEST_ASSERT_FALSE(MtConnectV.ok);
}

// A part of an id is another id. Thus the ring refuses a text that is too long or that has a control character, and it
// keeps its observations as they were.
void test_the_ring_refuses_a_text_that_does_not_fit(void)
{
    char field[PROTOCORE_MTC_TS_MAX + PROTOCORE_MTC_VAL_MAX + PROTOCORE_MTC_STR_MAX];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = field, .val = 'x', .bytes = EMBED_SIZEOF(field));
    field[EMBED_SIZEOF(field) - 1u] = '\0';
    MtConnectV.streams.next_seq = 1u;
    MtConnect.ring_init(protocore_mtconnect_span());
    const char **const FIELDS[4] = {&MtConnectV.obs.type, &MtConnectV.obs.data_id, &MtConnectV.obs.timestamp,
                                    &MtConnectV.obs.value};
    for (embed_word i = 0u; i < 4u; i++)
    {
        MtConnectV.obs.type = "Position";
        MtConnectV.obs.data_id = "Xabs";
        MtConnectV.obs.timestamp = EMBED_NULL;
        MtConnectV.obs.value = "1.5";
        MtConnect.ring_add(protocore_mtconnect_span());
        TEST_ASSERT_TRUE(MtConnectV.ok);
        *FIELDS[i] = field;
        MtConnect.ring_add(protocore_mtconnect_span());
        TEST_ASSERT_FALSE(MtConnectV.ok);
        *FIELDS[i] = "a\033b";
        MtConnect.ring_add(protocore_mtconnect_span());
        TEST_ASSERT_FALSE(MtConnectV.ok);
    }
    TEST_ASSERT_EQUAL_UINT32(4u, MTC_CTX(protocore_mtconnect_span())->count);
    TEST_ASSERT_EQUAL_UINT64(5u, MTC_CTX(protocore_mtconnect_span())->next_seq);

    // A text of the whole length of its field stays whole.
    field[PROTOCORE_MTC_VAL_MAX] = '\0';
    MtConnectV.obs.value = field;
    MtConnectV.obs.timestamp = EMBED_NULL;
    MtConnect.ring_add(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.ok);
    TEST_ASSERT_EQUAL_STRING(field, MTC_RING(protocore_mtconnect_span())[4].value);
}

// An absent text gives an empty attribute or the default of the module, and an absent optional attribute is not in the
// document.
void test_absent_texts(void)
{
    (void)build_streams();
    MtConnectV.doc.sender = EMBED_NULL;
    MtConnectV.window.buffer_size = 0u;
    MtConnectV.streams.component = EMBED_NULL;
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_CONDITION;
    MtConnectV.obs.value = EMBED_NULL;
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0u);
    TEST_ASSERT_EQUAL_INT(1, count_tag(g_buf, "Normal"));
    char v[32];
    attr_value(find_tag_from(g_buf, "ComponentStream"), "component", v, EMBED_SIZEOF(v));
    TEST_ASSERT_EQUAL_STRING("Device", v);

    (void)build_devices();
    MtConnect.devices_begin(protocore_mtconnect_span());
    MtConnectV.item.name = EMBED_NULL;
    MtConnectV.item.units = "";
    MtConnect.devices_add(protocore_mtconnect_span());
    MtConnectV.item.name = "";
    MtConnectV.item.units = EMBED_NULL;
    MtConnect.devices_add(protocore_mtconnect_span());
    MtConnect.devices_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0u);
    TEST_ASSERT_EQUAL_INT(0, attr_present(find_tag_from(g_buf, "DataItem"), "name"));
    TEST_ASSERT_EQUAL_INT(0, attr_present(find_tag_from(g_buf, "DataItem"), "units"));

    (void)build_assets();
    MtConnect.assets_begin(protocore_mtconnect_span());
    MtConnectV.tool.serial_number = EMBED_NULL;
    MtConnectV.tool.tool_id = "";
    MtConnect.tool_begin(protocore_mtconnect_span());
    MtConnect.tool_end(protocore_mtconnect_span());
    MtConnect.assets_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0u);
    TEST_ASSERT_EQUAL_INT(0, attr_present(find_tag_from(g_buf, "CuttingTool"), "serialNumber"));
    TEST_ASSERT_EQUAL_INT(0, attr_present(find_tag_from(g_buf, "CuttingTool"), "toolId"));
}

// An element name that is absent leaves no valid document, and a device stream with no observation has no component.
void test_a_stream_with_no_observation(void)
{
    (void)build_streams();
    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_TRUE(MtConnectV.n > 0u);
    TEST_ASSERT_TRUE(xml_wf(g_buf));
    TEST_ASSERT_EQUAL_INT(0, count_tag(g_buf, "ComponentStream"));

    MtConnect.streams_begin(protocore_mtconnect_span());
    MtConnectV.obs.cat = PROTOCORE_MTC_EVENT;
    MtConnectV.obs.type = EMBED_NULL;
    MtConnect.streams_add(protocore_mtconnect_span());
    MtConnect.streams_end(protocore_mtconnect_span());
    TEST_ASSERT_FALSE(xml_wf(g_buf));
}
