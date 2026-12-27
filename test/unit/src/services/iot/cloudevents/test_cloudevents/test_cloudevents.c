// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the CloudEvents envelope (services/iot/cloudevents/cloudevents.h).
//
// The main case is test_binary_mode_published_request. The HTTP Protocol Binding for CloudEvents
// v1.0.2 sec 3.1.3 states the rule:
// "all CloudEvents context attributes, including extensions, MUST be mapped to HTTP headers with the
// same name as the attribute name but prefixed with `ce-`".
// Sec 3.1.4 prints a whole POST that obeys it, with all its headers. The case puts that request
// through the parser and reads the attributes back. Only this shows that the mapping is the
// specification's and not this module's.
//
// The `Content-Type` half is equally important. Sec 3.1.1
// puts `datacontenttype` there and nowhere else. Thus a reader that looks for a `ce-datacontenttype`
// header finds nothing on a message that obeys the binding.
//
// The structured-mode cases use the attribute values the JSON Event Format v1.0.2 sec 3 examples
// print (`com.example.someevent`, `/mycontext`, `A234-1234-1234`, `application/json`) and the
// specversion the core specification fixes at `1.0`.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/iot/cloudevents/cloudevents.h"

#include <unity.h>

static embed_u8 cloudevents_work[16]; // the borrow an entry takes; CloudEvents never reads it

static HttpReq g_req;
static char g_out[512];

void setUp(void)
{
    HttpParser.reset(protocore_http_parser_span(), &g_req);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_out)));
    CloudEventsV.attr.id = EMBED_NULL;
    CloudEventsV.attr.source = EMBED_NULL;
    CloudEventsV.attr.type = EMBED_NULL;
    CloudEventsV.attr.subject = EMBED_NULL;
    CloudEventsV.attr.datacontenttype = EMBED_NULL;
    CloudEventsV.data.json = EMBED_NULL;
    CloudEventsV.data.str = EMBED_NULL;
    CloudEventsV.envelope.out = g_out;
    CloudEventsV.envelope.cap = EMBED_SIZEOF(g_out);
    CloudEventsV.msg.req = EMBED_NULL;
}
void tearDown(void)
{
}

// Drive the whole request through the byte-at-a-time parser, the way a socket would.
static void feed(const char *raw)
{
    for (const char *p = raw; *p; p++)
    {
        HttpParser.feed(protocore_http_parser_span(), &g_req, (embed_u8)*p);
    }
}

// HTTP Protocol Binding 1.0.2 sec 3.1.4, "Binary Mode Request Example", transcribed. The case puts a
// real Content-Length and a real body in place of the extension header lines and the Content-Length
// placeholder of the printed example. A parser needs them to reach a complete request. Each `ce-`
// line and the `Content-Type` are the example's own.
void test_binary_mode_published_request(void)
{
    static const char REQ[] = "POST /someresource HTTP/1.1\r\n"
                              "Host: webhook.example.com\r\n"
                              "ce-specversion: 1.0\r\n"
                              "ce-type: com.example.someevent\r\n"
                              "ce-id: 1234-1234-1234\r\n"
                              "ce-source: /mycontext/subcontext\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: 2\r\n"
                              "\r\n"
                              "{}";
    feed(REQ);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, g_req.parse_state);

    CloudEventsV.msg.req = &g_req;
    CloudEvents.read_binary(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok); // all three REQUIRED attributes arrived

    TEST_ASSERT_EQUAL_STRING("1234-1234-1234", CloudEventsV.attr.id);
    TEST_ASSERT_EQUAL_STRING("/mycontext/subcontext", CloudEventsV.attr.source);
    TEST_ASSERT_EQUAL_STRING("com.example.someevent", CloudEventsV.attr.type);
    // sec 3.1.1: datacontenttype rides in Content-Type, never in a ce- header
    TEST_ASSERT_EQUAL_STRING("application/json", CloudEventsV.attr.datacontenttype);
    // sec 3.1.2: the payload is the body. Thus no attribute carries it
    TEST_ASSERT_NULL(CloudEventsV.data.json);
    TEST_ASSERT_NULL(CloudEventsV.data.str);
    TEST_ASSERT_EQUAL_UINT(0u, CloudEventsV.n);
    // and the body is where the binding says it is
    TEST_ASSERT_EQUAL_STRING("{}", (const char *)g_req.body);
}

// sec 3.1.3.1: `subject` maps to `ce-subject` like every other context attribute, and its absence
// is not an error because the core specification lists it as OPTIONAL.
void test_binary_mode_optional_subject(void)
{
    static const char WITH[] = "POST /x HTTP/1.1\r\n"
                               "Host: h\r\n"
                               "ce-id: A234-1234-1234\r\n"
                               "ce-source: /mycontext\r\n"
                               "ce-type: com.example.someevent\r\n"
                               "ce-subject: mynewfile.jpg\r\n"
                               "\r\n";
    feed(WITH);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, g_req.parse_state);
    CloudEventsV.msg.req = &g_req;
    CloudEvents.read_binary(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("mynewfile.jpg", CloudEventsV.attr.subject);

    HttpParser.reset(protocore_http_parser_span(), &g_req);
    static const char WITHOUT[] = "POST /x HTTP/1.1\r\n"
                                  "Host: h\r\n"
                                  "ce-id: A234-1234-1234\r\n"
                                  "ce-source: /mycontext\r\n"
                                  "ce-type: com.example.someevent\r\n"
                                  "\r\n";
    feed(WITHOUT);
    CloudEventsV.msg.req = &g_req;
    CloudEvents.read_binary(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_NULL(CloudEventsV.attr.subject);
    TEST_ASSERT_NULL(CloudEventsV.attr.datacontenttype); // no Content-Type on this one either
}

// CloudEvents 1.0.2, "REQUIRED Attributes": each of `id`, `source` and `type` "MUST be a non-empty
// string". A message without one of them is not an event. Thus the read reports failure, although
// the message parsed.
void test_binary_mode_requires_id_source_and_type(void)
{
    static const char *const MISSING[] = {
        "POST /x HTTP/1.1\r\nHost: h\r\nce-source: /mycontext\r\nce-type: com.example.someevent\r\n\r\n",
        "POST /x HTTP/1.1\r\nHost: h\r\nce-id: A234\r\nce-type: com.example.someevent\r\n\r\n",
        "POST /x HTTP/1.1\r\nHost: h\r\nce-id: A234\r\nce-source: /mycontext\r\n\r\n",
        "POST /x HTTP/1.1\r\nHost: h\r\n\r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(MISSING) / EMBED_SIZEOF(MISSING[0]); i++)
    {
        HttpParser.reset(protocore_http_parser_span(), &g_req);
        feed(MISSING[i]);
        TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, g_req.parse_state);
        CloudEventsV.msg.req = &g_req;
        CloudEvents.read_binary(cloudevents_work);
        TEST_ASSERT_FALSE_MESSAGE(CloudEventsV.ok, MISSING[i]);
    }

    // no message at all clears each attribute, and the values of the last read do not stay
    CloudEventsV.attr.id = "stale";
    CloudEventsV.msg.req = EMBED_NULL;
    CloudEvents.read_binary(cloudevents_work);
    TEST_ASSERT_FALSE(CloudEventsV.ok);
    TEST_ASSERT_NULL(CloudEventsV.attr.id);
    TEST_ASSERT_NULL(CloudEventsV.attr.source);
    TEST_ASSERT_NULL(CloudEventsV.attr.type);
}

// HTTP Protocol Binding 1.0.2 sec 3.2 puts the whole event in one JSON object, and the core
// specification's "specversion" section makes a producer "MUST use a value of `1.0`". The
// attribute values are the JSON Event Format sec 3 example's.
void test_structured_mode_required_attributes(void)
{
    CloudEventsV.attr.id = "A234-1234-1234";
    CloudEventsV.attr.source = "/mycontext";
    CloudEventsV.attr.type = "com.example.someevent";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"A234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\"}",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX),
                           CloudEventsV.n);
    TEST_ASSERT_EQUAL_STRING("1.0", PROTOCORE_CLOUDEVENTS_SPECVERSION);
}

// JSON Event Format 1.0.2 sec 3: "Such a representation MUST use the media type
// `application/cloudevents+json`."
void test_structured_mode_media_type(void)
{
    TEST_ASSERT_EQUAL_STRING("application/cloudevents+json", PROTOCORE_CLOUDEVENTS_MEDIA_TYPE);
}

// The core specification's "Event Data" section makes `data` OPTIONAL and says the payload "will be
// encapsulated within `data`". A JSON value goes in as a value and not as a string.
void test_structured_mode_json_data(void)
{
    CloudEventsV.attr.id = "C234-1234-1234";
    CloudEventsV.attr.source = "/mycontext";
    CloudEventsV.attr.type = "com.example.someevent";
    CloudEventsV.data.json = "{\"appinfoA\":\"abc\",\"appinfoB\":123,\"appinfoC\":true}";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"C234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\","
                             "\"datacontenttype\":\"application/json\","
                             "\"data\":{\"appinfoA\":\"abc\",\"appinfoB\":123,\"appinfoC\":true}}",
                             g_out);

    // A stated datacontenttype takes the place of the implied one.
    CloudEventsV.attr.datacontenttype = "application/geo+json";
    CloudEventsV.data.json = "{}";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"C234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\","
                             "\"datacontenttype\":\"application/geo+json\","
                             "\"data\":{}}",
                             g_out);
}

// The build emits a plain string payload as a JSON string. The fourth example of the specification
// shows this as the sec 3.1.1 `data`, "I'm just a string".
void test_structured_mode_string_data(void)
{
    CloudEventsV.attr.id = "D234-1234-1234";
    CloudEventsV.attr.source = "/mycontext";
    CloudEventsV.attr.type = "com.example.someevent";
    CloudEventsV.data.str = "I'm just a string";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"D234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\","
                             "\"data\":\"I'm just a string\"}",
                             g_out);
}

// A stated datacontenttype overrides the implied one, and the second example's
// `"datacontenttype":"application/xml"` with an XML string payload is the shape that shows it.
void test_structured_mode_stated_datacontenttype(void)
{
    CloudEventsV.attr.id = "B234-1234-1234";
    CloudEventsV.attr.source = "/mycontext";
    CloudEventsV.attr.type = "com.example.someevent";
    CloudEventsV.attr.datacontenttype = "application/xml";
    CloudEventsV.data.str = "<much wow=\"xml\"/>";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"B234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\","
                             "\"datacontenttype\":\"application/xml\","
                             "\"data\":\"<much wow=\\\"xml\\\"/>\"}",
                             g_out);
}

// The core specification: `subject` "MUST be a non-empty string" when present. Thus an empty string is
// the same as absent. The build omits the member and does not emit it empty.
void test_structured_mode_optional_attributes(void)
{
    CloudEventsV.attr.id = "A234-1234-1234";
    CloudEventsV.attr.source = "/mycontext";
    CloudEventsV.attr.type = "com.example.someevent";
    CloudEventsV.attr.subject = "mynewfile.jpg";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"A234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\","
                             "\"subject\":\"mynewfile.jpg\"}",
                             g_out);

    CloudEventsV.attr.subject = "";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("subject"), .other_cap = MMGR_CARCER_MAX)));

    // a datacontenttype with no data at all still describes the (absent) payload
    CloudEventsV.attr.subject = EMBED_NULL;
    CloudEventsV.attr.datacontenttype = "text/plain";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("\"datacontenttype\":\"text/plain\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"data\":"), .other_cap = MMGR_CARCER_MAX)));
}

// A build with a REQUIRED attribute absent or empty reports 0 and writes no object. Half an envelope
// is not a valid CloudEvent, and a consumer rejects it.
void test_structured_mode_refuses_missing_required(void)
{
    static const char *const ID[] = {EMBED_NULL, "", "ok"};
    static const char *const SOURCE[] = {EMBED_NULL, "", "/ok"};
    static const char *const TYPE[] = {EMBED_NULL, "", "com.ok"};
    for (int a = 0; a < 3; a++)
    {
        for (int b = 0; b < 3; b++)
        {
            for (int c = 0; c < 3; c++)
            {
                CloudEventsV.attr.id = ID[a];
                CloudEventsV.attr.source = SOURCE[b];
                CloudEventsV.attr.type = TYPE[c];
                CloudEvents.build_structured(cloudevents_work);
                if (a == 2 && b == 2 && c == 2)
                {
                    TEST_ASSERT_TRUE(CloudEventsV.ok);
                }
                else
                {
                    TEST_ASSERT_FALSE(CloudEventsV.ok);
                    TEST_ASSERT_EQUAL_UINT(0u, CloudEventsV.n);
                }
            }
        }
    }
}

// An envelope that does not fit reports 0 and not a truncated object, and one byte more than
// the object needs is enough.
void test_structured_mode_refuses_a_short_buffer(void)
{
    CloudEventsV.attr.id = "A234-1234-1234";
    CloudEventsV.attr.source = "/mycontext";
    CloudEventsV.attr.type = "com.example.someevent";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    embed_word need = CloudEventsV.n;

    CloudEventsV.envelope.cap = need + 1;
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_UINT(need, CloudEventsV.n);

    CloudEventsV.envelope.cap = need;
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_FALSE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, CloudEventsV.n);

    CloudEventsV.envelope.cap = 0;
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_FALSE(CloudEventsV.ok);

    CloudEventsV.envelope.out = EMBED_NULL;
    CloudEventsV.envelope.cap = EMBED_SIZEOF(g_out);
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_FALSE(CloudEventsV.ok);
}

// RFC 8259 sec 7: the build escapes the quotation mark, the reverse solidus and the control characters
// U+0000 through U+001F. Thus an attribute with one of them cannot break out of its JSON string. An
// envelope that could would let a producer inject members into its own event.
void test_attribute_values_are_json_escaped(void)
{
    CloudEventsV.attr.id = "a\"b\\c";
    CloudEventsV.attr.source = "/my\tcontext";
    CloudEventsV.attr.type = "com.example\nsomeevent";
    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"a\\\"b\\\\c\","
                             "\"source\":\"/my\\tcontext\","
                             "\"type\":\"com.example\\nsomeevent\"}",
                             g_out);
}

// A structured build after a binary-mode read must use the attributes of the read. A gateway does
// this: it takes an event off the wire in one mode and emits it again in the other.
void test_binary_read_feeds_a_structured_build(void)
{
    static const char REQ[] = "POST /someresource HTTP/1.1\r\n"
                              "Host: webhook.example.com\r\n"
                              "ce-specversion: 1.0\r\n"
                              "ce-type: com.example.someevent\r\n"
                              "ce-id: 1234-1234-1234\r\n"
                              "ce-source: /mycontext\r\n"
                              "\r\n";
    feed(REQ);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, g_req.parse_state);

    CloudEventsV.msg.req = &g_req;
    CloudEvents.read_binary(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);

    CloudEvents.build_structured(cloudevents_work);
    TEST_ASSERT_TRUE(CloudEventsV.ok);
    TEST_ASSERT_EQUAL_STRING("{\"specversion\":\"1.0\","
                             "\"id\":\"1234-1234-1234\","
                             "\"source\":\"/mycontext\","
                             "\"type\":\"com.example.someevent\"}",
                             g_out);
}
