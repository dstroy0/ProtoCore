// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the WAMP message codec (services/iot/wamp/wamp.h).
//
// Each builder case builds a message that the WAMP Basic Profile prints. As an example, sec 3.4.2.3 prints the
// SUBSCRIBE "[32, 713845233, {}, "com.myapp.mytopic1"]". JSON permits a message with no space between its elements.
// Thus the expected texts have none. The reader cases read the messages that the specification prints.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h"        // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "server/core/worker/worker.h" // protocore_plain_guard: the pool of the digits
#include "services/iot/wamp/wamp.h"

#include <unity.h>

static embed_u8 wamp_work[16]; // the borrow an entry takes; Wamp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_buf[512];
static char g_uri[128];

// Clear every element member. Thus a build only carries what its own case set.
static void reset(void)
{
    WampV.out.buf = g_buf;
    WampV.out.cap = EMBED_SIZEOF(g_buf);
    WampV.id.request = 0;
    WampV.id.subscription = 0;
    WampV.id.registration = 0;
    WampV.uri.realm = EMBED_NULL;
    WampV.uri.reason = EMBED_NULL;
    WampV.uri.topic = EMBED_NULL;
    WampV.uri.procedure = EMBED_NULL;
    WampV.payload.details = EMBED_NULL;
    WampV.payload.options = EMBED_NULL;
    WampV.payload.arguments = EMBED_NULL;
    WampV.payload.arguments_kw = EMBED_NULL;
}

// WAMP sec 3.4.2.3: "[SUBSCRIBE, Request|id, Options|dict, Topic|uri]", printed as
// [32, 713845233, {}, "com.myapp.mytopic1"]. sec 3.5 gives SUBSCRIBE the message type code 32, and
// an unset Options|dict emits the empty dict the example carries.
void test_published_subscribe(void)
{
    reset();
    WampV.id.request = 713845233u;
    WampV.uri.topic = "com.myapp.mytopic1";
    Wamp.build_subscribe(wamp_work);

    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[32,713845233,{},\"com.myapp.mytopic1\"]", g_buf);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_buf), .cap = MMGR_CARCER_MAX), WampV.n);
}

// sec 3.4.1.1: "[HELLO, Realm|uri, Details|dict]", printed as
// [1, "somerealm", {"roles": {"publisher": {}, "subscriber": {}}}]. Details is a pre-formatted
// literal. Thus it lands verbatim; unset it emits {}.
void test_published_hello(void)
{
    reset();
    WampV.uri.realm = "somerealm";
    WampV.payload.details = "{\"roles\":{\"publisher\":{},\"subscriber\":{}}}";
    Wamp.build_hello(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[1,\"somerealm\",{\"roles\":{\"publisher\":{},\"subscriber\":{}}}]", g_buf);

    reset();
    WampV.uri.realm = "somerealm";
    Wamp.build_hello(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[1,\"somerealm\",{}]", g_buf);
}

// sec 3.4.1.4: "[GOODBYE, Details|dict, Reason|uri]", printed as
// [6, {}, "wamp.close.goodbye_and_out"] and
// [6, {"message": "The host is shutting down now."}, "wamp.close.system_shutdown"].
// The Details dict precedes the Reason here, unlike HELLO.
void test_published_goodbye(void)
{
    reset();
    WampV.uri.reason = "wamp.close.goodbye_and_out";
    Wamp.build_goodbye(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[6,{},\"wamp.close.goodbye_and_out\"]", g_buf);

    reset();
    WampV.uri.reason = "wamp.close.system_shutdown";
    WampV.payload.details = "{\"message\":\"The host is shutting down now.\"}";
    Wamp.build_goodbye(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[6,{\"message\":\"The host is shutting down now.\"},"
                             "\"wamp.close.system_shutdown\"]",
                             g_buf);
}

// sec 3.4.2.5: "[UNSUBSCRIBE, Request|id, SUBSCRIBED.Subscription|id]", printed as
// [34, 85346237, 5512315355]. The second id is the Subscription of the SUBSCRIBED message.
void test_published_unsubscribe(void)
{
    reset();
    WampV.id.request = 85346237u;
    WampV.id.subscription = 5512315355ull;
    Wamp.build_unsubscribe(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[34,85346237,5512315355]", g_buf);
}

// sec 3.4.2.1 prints all three PUBLISH forms:
//
// ```
//   [16, 239714735, {}, "com.myapp.mytopic1"]
//   [16, 239714735, {}, "com.myapp.mytopic1", ["Hello, world!"]]
//   [16, 239714735, {}, "com.myapp.mytopic1", [], {"color": "orange", "sizes": [23, 42, 7]}]
// ```
//
// The third shows the rule that fixes the payload positions: ArgumentsKw sits one element past
// Arguments. Thus a keyword-only payload still emits the empty Arguments list to hold the place.
void test_published_publish(void)
{
    reset();
    WampV.id.request = 239714735u;
    WampV.uri.topic = "com.myapp.mytopic1";
    Wamp.build_publish(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[16,239714735,{},\"com.myapp.mytopic1\"]", g_buf);

    reset();
    WampV.id.request = 239714735u;
    WampV.uri.topic = "com.myapp.mytopic1";
    WampV.payload.arguments = "[\"Hello, world!\"]";
    Wamp.build_publish(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[16,239714735,{},\"com.myapp.mytopic1\",[\"Hello, world!\"]]", g_buf);

    reset();
    WampV.id.request = 239714735u;
    WampV.uri.topic = "com.myapp.mytopic1";
    WampV.payload.arguments_kw = "{\"color\":\"orange\",\"sizes\":[23,42,7]}";
    Wamp.build_publish(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[16,239714735,{},\"com.myapp.mytopic1\",[],"
                             "{\"color\":\"orange\",\"sizes\":[23,42,7]}]",
                             g_buf);
}

// sec 3.4.3.1: "[CALL, Request|id, Options|dict, Procedure|uri]", printed as
// [48, 7814135, {}, "com.myapp.ping"] and [48, 7814135, {}, "com.myapp.add2", [23, 7]].
void test_published_call(void)
{
    reset();
    WampV.id.request = 7814135u;
    WampV.uri.procedure = "com.myapp.ping";
    Wamp.build_call(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[48,7814135,{},\"com.myapp.ping\"]", g_buf);

    reset();
    WampV.id.request = 7814135u;
    WampV.uri.procedure = "com.myapp.add2";
    WampV.payload.arguments = "[23,7]";
    Wamp.build_call(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[48,7814135,{},\"com.myapp.add2\",[23,7]]", g_buf);
}

// sec 3.4.3.3: "[REGISTER, Request|id, Options|dict, Procedure|uri]", printed as
// [64, 25349185, {}, "com.myapp.myprocedure1"]. sec 3.4.3.5 prints the matching
// [66, 788923562, 2103333224] for UNREGISTER.
void test_published_register_and_unregister(void)
{
    reset();
    WampV.id.request = 25349185u;
    WampV.uri.procedure = "com.myapp.myprocedure1";
    Wamp.build_register(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[64,25349185,{},\"com.myapp.myprocedure1\"]", g_buf);

    reset();
    WampV.id.request = 788923562u;
    WampV.id.registration = 2103333224u;
    Wamp.build_unregister(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[66,788923562,2103333224]", g_buf);
}

// sec 3.4.3.8: "[YIELD, INVOCATION.Request|id, Options|dict]", printed as [70, 6131533, {}],
// [70, 6131533, {}, [30]] and [70, 6131533, {}, [], {"userid": 123, "karma": 10}].
void test_published_yield(void)
{
    reset();
    WampV.id.request = 6131533u;
    Wamp.build_yield(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[70,6131533,{}]", g_buf);

    reset();
    WampV.id.request = 6131533u;
    WampV.payload.arguments = "[30]";
    Wamp.build_yield(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[70,6131533,{},[30]]", g_buf);

    reset();
    WampV.id.request = 6131533u;
    WampV.payload.arguments_kw = "{\"userid\":123,\"karma\":10}";
    Wamp.build_yield(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[70,6131533,{},[],{\"userid\":123,\"karma\":10}]", g_buf);
}

// An Options|dict the caller supplies replaces the default empty dict, in the position the message
// layout gives it.
void test_options_dict_is_carried(void)
{
    reset();
    WampV.id.request = 1u;
    WampV.uri.topic = "com.myapp.t";
    WampV.payload.options = "{\"acknowledge\":true}";
    Wamp.build_publish(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[16,1,{\"acknowledge\":true},\"com.myapp.t\"]", g_buf);
}

// sec 2.1.2 puts an id in 1..2^53. Both ends of that range render as plain decimal digits, and
// zero renders as a single 0 and not an empty element.
void test_id_range(void)
{
    reset();
    WampV.id.request = 1u;
    WampV.id.subscription = 9007199254740992ull; // 2^53
    Wamp.build_unsubscribe(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[34,1,9007199254740992]", g_buf);

    reset();
    Wamp.build_unsubscribe(wamp_work);
    TEST_ASSERT_EQUAL_STRING("[34,0,0]", g_buf);
}

// A URI of sec 2.1.1 has dots and no quotes. Thus the writer does not change it. A quote in a URI gets an escape, and
// does not end the JSON string.
void test_uri_is_written_as_a_json_string(void)
{
    reset();
    WampV.uri.realm = "a\"b";
    Wamp.build_hello(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("[1,\"a\\\"b\",{}]", g_buf);
}

// A message must have each element of its layout. Thus a build with no URI builds nothing.
void test_build_refuses_a_missing_uri(void)
{
    reset();
    Wamp.build_hello(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, WampV.n);

    reset();
    Wamp.build_subscribe(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    reset();
    Wamp.build_call(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    reset();
    Wamp.build_goodbye(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// A buffer too small for the whole list reports nothing written. Thus a truncated JSON array never
// reaches the peer.
void test_build_refuses_a_short_buffer(void)
{
    char small[8];
    WampV.out.buf = small;
    WampV.out.cap = EMBED_SIZEOF(small);
    WampV.id.request = 713845233u;
    WampV.uri.topic = "com.myapp.mytopic1";
    WampV.payload.options = EMBED_NULL;
    Wamp.build_subscribe(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, WampV.n);

    WampV.out.buf = EMBED_NULL;
    WampV.out.cap = 0;
    Wamp.build_subscribe(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// sec 3.3: the first element of a message is its type code. The reader takes it off the wire form
// the specification prints, whitespace and all.
void test_read_message_type(void)
{
    WampV.parse.msg = "[32, 713845233, {}, \"com.myapp.mytopic1\"]";
    Wamp.get_type(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_INT32(WAMP_SUBSCRIBE, WampV.i32);

    WampV.parse.msg = "[2, 9129137332, {\"roles\": {\"broker\": {}}}]"; // sec 3.4.1.2 WELCOME
    Wamp.get_type(wamp_work);
    TEST_ASSERT_EQUAL_INT32(WAMP_WELCOME, WampV.i32);

    WampV.parse.msg = "[8, 32, 713845233, {}, \"wamp.error.not_authorized\"]"; // sec 3.4.2.4 ERROR
    Wamp.get_type(wamp_work);
    TEST_ASSERT_EQUAL_INT32(WAMP_ERROR, WampV.i32);
}

// sec 3.4.2.4 prints SUBSCRIBED as [33, 713845233, 5512315355]: element 1 is the request the
// SUBSCRIBE carried, element 2 the subscription the broker assigned.
void test_read_ids_by_position(void)
{
    WampV.parse.msg = "[33, 713845233, 5512315355]";
    WampV.parse.index = 1;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT64(713845233ull, WampV.u64);

    WampV.parse.index = 2;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT64(5512315355ull, WampV.u64);
}

// Sec 2.1.2: an id is at most 2^53. Thus the read takes 2^53, and refuses 2^53 + 1. Twenty-one digits do not fit in a
// uint64, and the read refuses them too.
void test_read_id_stops_at_2_pow_53(void)
{
    WampV.parse.msg = "[36, 9007199254740992, 9007199254740993, 999999999999999999999]";
    WampV.parse.index = 1;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT64(9007199254740992ull, WampV.u64);

    WampV.parse.index = 2;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.index = 3;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// sec 3.4.2.4 prints EVENT as [36, 5512315355, 4429313566, {}], and its payload form as
// [36, 5512315355, 4429313566, {}, [], {"color": "orange", "sizes": [23, 42, 7]}]. The scanner
// steps over a nested dict and a nested list as single elements, brackets inside them included.
void test_read_across_nested_elements(void)
{
    WampV.parse.msg = "[36, 5512315355, 4429313566, {}, [], {\"color\": \"orange\", \"sizes\": [23, 42, 7]}]";

    Wamp.get_type(wamp_work);
    TEST_ASSERT_EQUAL_INT32(WAMP_EVENT, WampV.i32);

    WampV.parse.index = 2;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT64(4429313566ull, WampV.u64);

    WampV.parse.index = 5;
    Wamp.element(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg,
                                      .src = ("{\"color\": \"orange\", \"sizes\": [23, 42, 7]}"),
                                      .cap = MMGR_CARCER_MAX),
                           WampV.n);
    TEST_ASSERT_EQUAL_MEMORY("{\"color\": \"orange\", \"sizes\": [23, 42, 7]}", WampV.text, WampV.n);
}

// sec 2.1.1: a URI carries no whitespace and no '#'. Thus the copy strips the quotes and undoes no
// escape.
void test_read_uri(void)
{
    WampV.parse.msg = "[32, 713845233, {}, \"com.myapp.mytopic1\"]";
    WampV.parse.index = 3;
    WampV.parse.uri_out = g_uri;
    WampV.parse.uri_cap = EMBED_SIZEOF(g_uri);
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("com.myapp.mytopic1", g_uri);

    WampV.parse.msg = "[8, 32, 713845233, {}, \"wamp.error.not_authorized\"]";
    WampV.parse.index = 4;
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("wamp.error.not_authorized", g_uri);
}

// A slice points into the received message, with no copy.
void test_element_slices_the_message(void)
{
    static const char MSG[] = "[50, 7814135, {}]"; // sec 3.4.3.2 RESULT
    WampV.parse.msg = MSG;
    WampV.parse.index = 2;
    Wamp.element(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_UINT(2u, WampV.n);
    TEST_ASSERT_EQUAL_MEMORY("{}", WampV.text, 2);
    TEST_ASSERT_TRUE(WampV.text >= MSG && WampV.text < MSG + EMBED_SIZEOF(MSG));
}

// An index past the last element reports nothing, and not the last element or a stale slice.
void test_read_past_the_end(void)
{
    WampV.parse.msg = "[50, 7814135, {}]";
    WampV.parse.index = 3;
    Wamp.element(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
    TEST_ASSERT_NULL(WampV.text);
    TEST_ASSERT_EQUAL_UINT(0u, WampV.n);

    WampV.parse.index = 9;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// An id is a run of decimal digits, and a URI is a string in quotes. The reader converts no other element into one.
void test_reads_refuse_the_wrong_element_kind(void)
{
    WampV.parse.msg = "[32, 713845233, {}, \"com.myapp.mytopic1\"]";

    WampV.parse.index = 2; // the Options dict
    Wamp.get_id(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.index = 3; // the topic URI
    Wamp.get_id(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.index = 1; // the request id
    WampV.parse.uri_out = g_uri;
    WampV.parse.uri_cap = EMBED_SIZEOF(g_uri);
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// A destination one octet short of the URI and its NUL copies nothing, and not a truncated
// URI - which names a different topic.
void test_get_uri_refuses_a_short_destination(void)
{
    char small[EMBED_SIZEOF("com.myapp.mytopic1") - 1];
    WampV.parse.msg = "[32, 713845233, {}, \"com.myapp.mytopic1\"]";
    WampV.parse.index = 3;
    WampV.parse.uri_out = small;
    WampV.parse.uri_cap = EMBED_SIZEOF(small);
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.uri_out = EMBED_NULL;
    WampV.parse.uri_cap = 0;
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// Sec 3.3 makes a message a list. Thus the reader refuses a text that is not a list.
void test_read_refuses_a_non_list(void)
{
    WampV.parse.index = 0;
    WampV.parse.msg = "{\"a\":1}";
    Wamp.element(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.msg = "";
    Wamp.element(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.msg = EMBED_NULL;
    Wamp.element(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);

    WampV.parse.msg = "[32, 713845233"; // the list never closes
    WampV.parse.index = 3;
    Wamp.element(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
}

// The reader gets the type code, the ids and the URI of a message that the writer built.
void test_build_then_read_round_trip(void)
{
    reset();
    WampV.id.request = 25349185u;
    WampV.uri.procedure = "com.myapp.myprocedure1";
    Wamp.build_register(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);

    WampV.parse.msg = g_buf;
    Wamp.get_type(wamp_work);
    TEST_ASSERT_EQUAL_INT32(WAMP_REGISTER, WampV.i32);

    WampV.parse.index = 1;
    Wamp.get_id(wamp_work);
    TEST_ASSERT_EQUAL_UINT64(25349185ull, WampV.u64);

    WampV.parse.index = 3;
    WampV.parse.uri_out = g_uri;
    WampV.parse.uri_cap = EMBED_SIZEOF(g_uri);
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("com.myapp.myprocedure1", g_uri);
}

// Each builder writes nothing with no buffer, and each one with a URI writes nothing with no URI.
void test_each_builder_needs_its_buffer(void)
{
    void (*const with_uri[])(const embed_u8 *) = {Wamp.build_hello,   Wamp.build_goodbye, Wamp.build_subscribe,
                                                  Wamp.build_publish, Wamp.build_call,    Wamp.build_register};
    void (*const with_id[])(const embed_u8 *) = {Wamp.build_unsubscribe, Wamp.build_unregister, Wamp.build_yield};
    for (embed_word i = 0u; i < EMBED_SIZEOF(with_uri) / EMBED_SIZEOF(with_uri[0]); i++)
    {
        reset();
        with_uri[i](wamp_work);
        TEST_ASSERT_FALSE(WampV.ok);
        WampV.out.buf = EMBED_NULL;
        WampV.uri.realm = WampV.uri.reason = WampV.uri.topic = WampV.uri.procedure = "a.b";
        with_uri[i](wamp_work);
        TEST_ASSERT_FALSE(WampV.ok);
        TEST_ASSERT_EQUAL_UINT(0, WampV.n);
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(with_id) / EMBED_SIZEOF(with_id[0]); i++)
    {
        reset();
        WampV.out.buf = EMBED_NULL;
        with_id[i](wamp_work);
        TEST_ASSERT_FALSE(WampV.ok);
        TEST_ASSERT_EQUAL_UINT(0, WampV.n);
    }
}

// The caller can give an options dictionary to each message that has one.
void test_each_message_carries_its_options(void)
{
    void (*const builders[])(const embed_u8 *) = {Wamp.build_subscribe, Wamp.build_call, Wamp.build_register,
                                                  Wamp.build_yield};
    for (embed_word i = 0u; i < EMBED_SIZEOF(builders) / EMBED_SIZEOF(builders[0]); i++)
    {
        reset();
        WampV.id.request = 1u;
        WampV.uri.topic = WampV.uri.procedure = "a.b";
        WampV.payload.options = "{\"x\":1}";
        builders[i](wamp_work);
        TEST_ASSERT_TRUE(WampV.ok);
        TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = g_buf, .cap = EMBED_SIZEOF(g_buf),
                                        .other = ",{\"x\":1}", .other_cap = 32u, .ci = EMBED_FALSE));
    }
}

// The digits of an id take a borrow. With no borrow, the build gives no message.
void test_an_id_with_no_memory_builds_nothing(void)
{
    static void *cells[64];
    embed_word count = 0u;
    embed_word size = 65536u;
    while (size > 0u && count < EMBED_SIZEOF(cells) / EMBED_SIZEOF(cells[0]))
    {
        cells[count] = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
        if (cells[count] == EMBED_NULL)
        {
            size /= 2u;
        }
        else
        {
            count++;
        }
    }
    reset();
    WampV.uri.topic = "a.b";
    Wamp.build_subscribe(wamp_work);
    const embed_bool built = WampV.ok;
    while (count > 0u)
    {
        count--;
        protocore_plain_guard()->buf_release(cells[count], protocore_plain_owner());
    }
    TEST_ASSERT_FALSE(built);
    TEST_ASSERT_EQUAL_UINT(0, WampV.n);
}

// A message that ends inside a string, an escape, a list, an object or a token gives no element.
void test_a_message_that_ends_early_gives_no_element(void)
{
    static const char *const CUT[] = {"[\"abc", "[\"abc\\", "[\"abc\\\"", "[[1,2", "[[", "[{\"a", "[{\"a\":1",
                                      "[",      " ",        "[,",         "[1 2",  "[1", "[]"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(CUT) / EMBED_SIZEOF(CUT[0]); i++)
    {
        WampV.parse.msg = CUT[i];
        WampV.parse.index = 1u;
        Wamp.element(wamp_work);
        TEST_ASSERT_FALSE_MESSAGE(WampV.ok, CUT[i]);
        Wamp.get_type(wamp_work);
        // A type that is whole before the cut is still a type.
        TEST_ASSERT_EQUAL_MESSAGE(CUT[i][0] == '[' && CUT[i][1] == '1', WampV.ok, CUT[i]);
    }
}

// A URI needs its place, and an element that is there.
void test_get_uri_needs_a_place_and_an_element(void)
{
    WampV.parse.msg = "[1,\"a.b\"]";
    WampV.parse.index = 1u;
    WampV.parse.uri_out = EMBED_NULL;
    WampV.parse.uri_cap = EMBED_SIZEOF(g_uri);
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
    WampV.parse.uri_out = g_uri;
    WampV.parse.uri_cap = 0u;
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
    WampV.parse.uri_cap = EMBED_SIZEOF(g_uri);
    WampV.parse.index = 2u;
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_FALSE(WampV.ok);
    WampV.parse.index = 1u;
    Wamp.get_uri(wamp_work);
    TEST_ASSERT_TRUE(WampV.ok);
    TEST_ASSERT_EQUAL_STRING("a.b", g_uri);
}
