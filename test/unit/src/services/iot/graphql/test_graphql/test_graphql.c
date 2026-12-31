// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the GraphQL executor (services/iot/graphql/graphql.h).
//
// The standard is the GraphQL specification, October 2021 release (spec.graphql.org), and not an IETF RFC. Every query
// text below is a copy of a numbered Example in that release. The expected response is the response map that sec 7.1
// defines around the JSON of the same Example.
//
// The main case is test_spec_example_3_produces_example_4. The sec 1 Example No. 3 is the query `{ user(id: 4) { name }
// }`, and Example No. 4 is its result, `{"user": {"name": "Mark Zuckerberg"}}`. An exact copy of that pair, inside the
// sec 7.1.1 `data` entry, makes four parts trustworthy together. They are the parser, the argument scope, the resolver
// path and the sec 7.2.1 serializer.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/iot/graphql/graphql.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_out[512];

// The dotted path of the last resolver call. Thus a case can assert the sec 6.4.2 path.
static char g_last_path[128];

// Read the named Int argument out of the values in scope (spec sec 6.4.1).
static embed_bool arg_int(const struct protocore_gql_args *args, const char *name, long long *out)
{
    GraphQLV.argument.values = args;
    GraphQLV.argument.name = name;
    GraphQL.arg_int(protocore_graphql_span());
    *out = GraphQLV.i64;
    return GraphQLV.ok;
}

// ResolveFieldValue (spec sec 6.4.2) for the Examples this suite executes.
static embed_bool resolver(const char *path, const struct protocore_gql_args *args, protocore_gql_value *out)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX);
    if (n < EMBED_SIZEOF(g_last_path))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_last_path), .src = (path), .bytes = (n + 1));
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("user.name"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        long long id = 0;
        if (!arg_int(args, "id", &id) || id != 4)
        {
            return EMBED_FALSE;
        }
        out->type = PROTOCORE_GQL_STR;
        out->s = "Mark Zuckerberg";
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("user.id"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        long long id = 0;
        (void)arg_int(args, "id", &id);
        out->type = PROTOCORE_GQL_INT;
        out->i = id;
        return EMBED_TRUE;
    }
    // Example No. 10: `profilePic(size: 100)` under `user(id: 4)`. Thus both are in scope here.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("user.profilePic"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        long long size = 0, id = 0;
        (void)arg_int(args, "id", &id);
        if (!arg_int(args, "size", &size))
        {
            return EMBED_FALSE;
        }
        out->type = PROTOCORE_GQL_INT;
        out->i = id * 1000 + size;
        return EMBED_TRUE;
    }
    // Example No. 12 and No. 13: the same two arguments in either syntactic order.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("picture"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        long long w = 0, h = 0;
        if (!arg_int(args, "width", &w) || !arg_int(args, "height", &h))
        {
            return EMBED_FALSE;
        }
        out->type = PROTOCORE_GQL_INT;
        out->i = w * 10000 + h;
        return EMBED_TRUE;
    }
    // Example No. 7: a flat selection set of scalar leaves.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("id"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_INT;
        out->i = 4;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("firstName"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_STR;
        out->s = "Mark";
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("lastName"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_STR;
        out->s = "Zuckerberg";
        return EMBED_TRUE;
    }
    // Example No. 8: nested sets down to scalars.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("me.birthday.month"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_INT;
        out->i = 5;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("me.birthday.day"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_INT;
        out->i = 14;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("me.name"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_STR;
        out->s = "Mark";
        return EMBED_TRUE;
    }
    // The sec 3.5 scalar kinds, one leaf each.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("anInt"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_INT;
        out->i = -2147483648LL;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aFloat"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_FLOAT;
        out->f = 1.5;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aTrue"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_BOOL;
        out->b = EMBED_TRUE;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aFalse"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_BOOL;
        out->b = EMBED_FALSE;
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aString"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_STR;
        out->s = "he said \"hi\"\tand\\left\n";
        return EMBED_TRUE;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aNull"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_NULL;
        return EMBED_TRUE;
    }
    // A String with the C0 controls that have no named escape in RFC 8259 sec 7, and the carriage return.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aControl"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_STR;
        out->s = "a\rb\x01"
                 "c\x1f\\";
        return EMBED_TRUE;
    }
    // A String leaf with no text.
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = ("aNullString"), .cap = MMGR_CARCER_MAX,
                     .ci = EMBED_FALSE)) == 0)
    {
        out->type = PROTOCORE_GQL_STR;
        out->s = EMBED_NULL;
        return EMBED_TRUE;
    }
    // Every other path fails to resolve. Thus the field completes as null.
    return EMBED_FALSE;
}

// Give each leaf the value of the case.
static protocore_gql_value g_given;

static embed_bool given_resolver(const char *path, const struct protocore_gql_args *args, protocore_gql_value *out)
{
    (void)path;
    (void)args;
    *out = g_given;
    return EMBED_TRUE;
}

// Execute @p doc and return the serialized response map.
static const char *run(const char *doc)
{
    g_last_path[0] = '\0';
    g_out[0] = '\0';
    GraphQLV.request.document = doc;
    GraphQLV.request.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX);
    GraphQLV.request.resolver = resolver;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    return g_out;
}

// GraphQL spec sec 1, Examples 3 and 4. Example 4 is the result data in JSON. Sec 7.1.1 says that the `data` entry of
// the response map is that result. Sec 7.2.2 keeps map entries in the order that the selection set gives them.
void test_spec_example_3_produces_example_4(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"user\":{\"name\":\"Mark Zuckerberg\"}}}", run("{\n"
                                                                                         "  user(id: 4) {\n"
                                                                                         "    name\n"
                                                                                         "  }\n"
                                                                                         "}\n"));
    TEST_ASSERT_TRUE(GraphQLV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_OK, GraphQLV.result);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), GraphQLV.n);
    // sec 6.4.2 hands the resolver the field, reached here as the dotted path from the root.
    TEST_ASSERT_EQUAL_STRING("user.name", g_last_path);
}

// Sec 2.3 "Query shorthand": a document with one query operation, with no variables and no directives, may omit the
// `query` keyword and the operation name. All three forms are the same operation. Thus all three must produce the same
// response map.
void test_query_shorthand_matches_the_long_form(void)
{
    static const char *const SPELLING[] = {
        "{ user(id: 4) { name } }",
        "query { user(id: 4) { name } }",
        "query GetUser { user(id: 4) { name } }",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(SPELLING) / EMBED_SIZEOF(SPELLING[0]); i++)
    {
        TEST_ASSERT_EQUAL_STRING_MESSAGE("{\"data\":{\"user\":{\"name\":\"Mark Zuckerberg\"}}}", run(SPELLING[i]),
                                         SPELLING[i]);
    }
}

// sec 2.4 Example No. 7: `{ id firstName lastName }` is one selection set of three fields, and
// sec 7.2.2 requires the response map to list them in that order.
void test_selection_set_keeps_document_order(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"id\":4,\"firstName\":\"Mark\",\"lastName\":\"Zuckerberg\"}}",
                             run("{ id firstName lastName }"));
    // The same three fields written in another order come back in that other order.
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"lastName\":\"Zuckerberg\",\"id\":4,\"firstName\":\"Mark\"}}",
                             run("{ lastName id firstName }"));
}

// Sec 2.5 Example No. 8: the execution of its SelectionSet completes a field with that set. Thus the response has the
// shape of the request, all the way down to the scalar leaves.
void test_nested_selection_sets_shape_the_response(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"me\":{\"name\":\"Mark\",\"birthday\":{\"month\":5,\"day\":14}}}}",
                             run("{ me { name birthday { month day } } }"));
    TEST_ASSERT_EQUAL_STRING("me.birthday.day", g_last_path);
}

// Sec 2.6 Example No. 10: `user(id: 4) { profilePic(size: 100) }`. Sec 6.4.1 coerces a field's arguments before the
// resolve, and an argument on the path stays in scope beneath it.
void test_arguments_reach_the_leaf_that_needs_them(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"user\":{\"id\":4,\"name\":\"Mark Zuckerberg\",\"profilePic\":4100}}}",
                             run("{ user(id: 4) { id name profilePic(size: 100) } }"));
}

// Sec 2.6: arguments have no order. Example No. 12 and Example No. 13 are semantically identical.
void test_arguments_are_unordered(void)
{
    const char *a = "{ picture(width: 200, height: 100) }";
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"picture\":2000100}}", run(a));
    const char *b = "{ picture(height: 100, width: 200) }";
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"picture\":2000100}}", run(b));
}

// What the probing resolver read out of the argument scope.
static struct
{
    embed_bool int_ok;
    long long i;
    embed_bool str_ok;
    const char *s;
    embed_bool bool_ok;
    embed_bool b;
    embed_bool wrong_case_ok;
    embed_bool wrong_type_ok;
    embed_bool missing_ok;
} g_probe;

static embed_bool probe_resolver(const char *path, const struct protocore_gql_args *args, protocore_gql_value *out)
{
    (void)path;
    GraphQLV.argument.values = args;

    GraphQLV.argument.name = "count";
    GraphQL.arg_int(protocore_graphql_span());
    g_probe.int_ok = GraphQLV.ok;
    g_probe.i = GraphQLV.i64;

    GraphQLV.argument.name = "label";
    GraphQL.arg_str(protocore_graphql_span());
    g_probe.str_ok = GraphQLV.ok;
    g_probe.s = GraphQLV.text;

    GraphQLV.argument.name = "flag";
    GraphQL.arg_bool(protocore_graphql_span());
    g_probe.bool_ok = GraphQLV.ok;
    g_probe.b = GraphQLV.b;

    // sec 2.1.9: Names are case-sensitive. Thus "Count" is not "count".
    GraphQLV.argument.name = "Count";
    GraphQL.arg_int(protocore_graphql_span());
    g_probe.wrong_case_ok = GraphQLV.ok;

    // "label" is a String. Thus reading it as an Int reports absence.
    GraphQLV.argument.name = "label";
    GraphQL.arg_int(protocore_graphql_span());
    g_probe.wrong_type_ok = GraphQLV.ok;

    GraphQLV.argument.name = "absent";
    GraphQL.arg_str(protocore_graphql_span());
    g_probe.missing_ok = GraphQLV.ok;

    out->type = PROTOCORE_GQL_NULL;
    return EMBED_TRUE;
}

// sec 2.6 Arguments reach the resolver through the sec 6.4.1 coerced values, read by name and by the
// sec 3.5 scalar kind the accessor asks for.
void test_argument_accessors_are_named_and_typed(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_probe), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_probe)));
    GraphQLV.request.document = "{ probe(count: 7, label: \"kw\", flag: true) }";
    GraphQLV.request.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (GraphQLV.request.document), .cap = MMGR_CARCER_MAX);
    GraphQLV.request.resolver = probe_resolver;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    // The resolver gives a value that is null, thus there is no error
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"probe\":null}}", g_out);

    TEST_ASSERT_TRUE(g_probe.int_ok);
    TEST_ASSERT_EQUAL_INT64(7, g_probe.i);
    TEST_ASSERT_TRUE(g_probe.str_ok);
    TEST_ASSERT_EQUAL_STRING("kw", g_probe.s);
    TEST_ASSERT_TRUE(g_probe.bool_ok);
    TEST_ASSERT_TRUE(g_probe.b);
    TEST_ASSERT_FALSE(g_probe.wrong_case_ok);
    TEST_ASSERT_FALSE(g_probe.wrong_type_ok);
    TEST_ASSERT_FALSE(g_probe.missing_ok);
}

// With no resolver every leaf is null, and it has its entry in the errors list (sec 6.4.4).
void test_no_resolver_completes_every_leaf_as_null(void)
{
    GraphQLV.request.document = "{ user(id: 4) { name } id }";
    GraphQLV.request.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (GraphQLV.request.document), .cap = MMGR_CARCER_MAX);
    GraphQLV.request.resolver = EMBED_NULL;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    TEST_ASSERT_TRUE(GraphQLV.ok);
    TEST_ASSERT_EQUAL_STRING(
        "{\"data\":{\"user\":{\"name\":null},\"id\":null},\"errors\":[{\"message\":\"the field has no "
        "value\",\"path\":[\"user\",\"name\"]},{\"message\":\"the field has no value\",\"path\":[\"id\"]}]}",
        g_out);
}

// sec 7.2.1 JSON Serialization of the sec 3.5 scalars a leaf may carry.
void test_scalar_serialization_forms(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"aTrue\":true,\"aFalse\":false}}", run("{ aTrue aFalse }"));
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"aNull\":null}}", run("{ aNull }"));
    // The smallest Int (sec 3.5.1)
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"anInt\":-2147483648}}", run("{ anInt }"));
    // 1.5 is exact in binary64. Thus its shortest decimal form is "1.5" whatever the formatter.
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"aFloat\":1.5}}", run("{ aFloat }"));
}

// sec 7.2.1 serializes a String as a JSON string. Thus the quotation mark, the reverse solidus and the
// control characters must leave escaped or the response is not parseable JSON.
void test_string_values_are_json_escaped(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"aString\":\"he said \\\"hi\\\"\\tand\\\\left\\n\"}}", run("{ aString }"));
}

// Execute @p doc with the probe resolver, and give the "label" String that it read. EMBED_NULL when the request fails
// or the argument is absent.
static const char *label_of(const char *doc)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_probe), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_probe)));
    GraphQLV.request.document = doc;
    GraphQLV.request.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX);
    GraphQLV.request.resolver = probe_resolver;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    return GraphQLV.ok && g_probe.str_ok ? g_probe.s : EMBED_NULL;
}

// Sec 2.9.4 gives each EscapedCharacter its code point in the table of the Semantics. An EscapedUnicode gives the
// code point of its four HexDigits, and the String holds it as UTF-8. The two units of a UTF-16 pair are one code
// point.
void test_string_escapes_decode_by_the_sec_2_9_4_table(void)
{
    TEST_ASSERT_EQUAL_STRING("\"\\/\b\f\n\r\t", label_of("{ probe(label: \"\\\"\\\\\\/\\b\\f\\n\\r\\t\") }"));
    TEST_ASSERT_EQUAL_STRING("A", label_of("{ probe(label: \"\\u0041\") }"));
    TEST_ASSERT_EQUAL_STRING("\xC3\xA9", label_of("{ probe(label: \"\\u00e9\") }"));
    TEST_ASSERT_EQUAL_STRING("\xE2\x82\xAC", label_of("{ probe(label: \"\\u20AC\") }"));
    TEST_ASSERT_EQUAL_STRING("\xF0\x9F\x98\x80", label_of("{ probe(label: \"\\uD83D\\uDE00\") }"));
    TEST_ASSERT_EQUAL_STRING("a\tb\xC3\xA9", label_of("{ probe(label: \"a\tb\xC3\xA9\") }"));
    TEST_ASSERT_EQUAL_STRING("", label_of("{ probe(label: \"\") }"));
}

// Sec 2.9.4: an escape that the EscapedCharacter set does not hold does not parse, and neither does an EscapedUnicode
// with fewer than four HexDigits. A LineTerminator is not a StringCharacter, and a control other than the tab is not a
// SourceCharacter (sec 2.1). UTF-8 has no form for a lone surrogate (RFC 3629 sec 3), and a NUL would end the String.
void test_string_values_that_do_not_parse_are_request_errors(void)
{
    static const char *const BAD[] = {
        "{ probe(label: \"\\q\") }",     "{ probe(label: \"\\u12G4\") }",
        "{ probe(label: \"\\u12\") }",   "{ probe(label: \"a\nb\") }",
        "{ probe(label: \"a\rb\") }",    "{ probe(label: \"a\x01z\") }",
        "{ probe(label: \"\\uD800\") }", "{ probe(label: \"\\uD800\\u0041\") }",
        "{ probe(label: \"\\uDC00\") }", "{ probe(label: \"\\u0000\") }",
        "{ probe(label: \"open) }",      "{ probe(label: \"\"\"block\"\"\") }",
        "{ probe(label: \"\\",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_NULL_MESSAGE(label_of(BAD[i]), BAD[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result, BAD[i]);
    }
}

// Sec 7.1.2 "Request errors": they come before execution begins. Thus the `data` entry must not be present, and the
// `errors` entry must hold at least one error map with a `message`.
void test_request_error_carries_errors_and_no_data(void)
{
    static const char *const BAD[] = {
        "",                      // No operation at all.
        "{",                     // An unterminated selection set.
        "{ user(id: 4 ) { name", // An unterminated inner set.
        "{ user(id) { name } }", // An Argument with no `: Value`.

        "{ a } { b }",    // A second definition.
        "{ a } trailing", // Junk past the end of the operation.
        "notquery { a }", // Sec 2.3: the server executes only the query OperationType.
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        const char *got = run(BAD[i]);
        TEST_ASSERT_FALSE_MESSAGE(GraphQLV.ok, BAD[i]);
        TEST_ASSERT_NOT_EQUAL_MESSAGE(PROTOCORE_GQL_OK, GraphQLV.result, BAD[i]);
        TEST_ASSERT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (got), .cap = MMGR_CARCER_MAX,
                                               .other = ("\"data\""), .other_cap = MMGR_CARCER_MAX)),
            BAD[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (got), .cap = MMGR_CARCER_MAX,
                                               .other = ("\"errors\""), .other_cap = MMGR_CARCER_MAX)),
            BAD[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (got), .cap = MMGR_CARCER_MAX,
                                               .other = ("\"message\""), .other_cap = MMGR_CARCER_MAX)),
            BAD[i]);
    }
}

// The grammar that this module declares out of scope. Each construct is legal GraphQL, but parses as a sec 7.1.2
// request error, and the parser does not silently ignore it.
void test_out_of_scope_grammar_is_a_request_error(void)
{
    static const char *const OUT[] = {
        "mutation { likeStory(storyID: 12345) { story { likeCount } } }", // sec 2.3, Example No. 5
        "subscription { newMessage { body } }",                           // sec 2.3
        "{ user(id: 4) { ...userFields } }",                              // sec 2.8 fragments
        "query Q($id: Int) { user(id: $id) { name } }",                   // sec 2.10 variables
        "{ user(id: 4) @skip(if: true) { name } }",                       // sec 2.12 directives
        "{ zuck: user(id: 4) { name } }",                                 // sec 2.7 aliases
        "{ f(list: [1, 2]) }",                                            // sec 2.9.7 list values
        "{ f(obj: {a: 1}) }",                                             // sec 2.9.8 input objects
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(OUT) / EMBED_SIZEOF(OUT[0]); i++)
    {
        const char *got = run(OUT[i]);
        TEST_ASSERT_FALSE_MESSAGE(GraphQLV.ok, OUT[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result, OUT[i]);
        TEST_ASSERT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (got), .cap = MMGR_CARCER_MAX,
                                               .other = ("\"data\""), .other_cap = MMGR_CARCER_MAX)),
            OUT[i]);
    }
}

// Sec 2.1.4 comments run to the line terminator, and sec 2.1.5 commas are insignificant. Thus both are `Ignored` tokens
// (sec 2.1.7), and neither changes the operation. Example No. 9 carries a comment.
void test_comments_and_commas_are_ignored(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"id\":4,\"firstName\":\"Mark\",\"lastName\":\"Zuckerberg\"}}",
                             run("# `me` could represent the currently logged in viewer.\n"
                                 "{ id, firstName, lastName }\n"));
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"picture\":2000100}}", run("{ picture(width: 200 height: 100) } # tail"));
}

// A leaf whose resolver declines completes as null (sec 6.4.3 with a failed value resolution). Thus an
// unknown field never breaks the shape of the response.
void test_unresolved_leaf_completes_as_null(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"id\":4,\"unknownField\":null},\"errors\":[{\"message\":\"the field has no "
                             "value\",\"path\":[\"unknownField\"]}]}",
                             run("{ id unknownField }"));
    TEST_ASSERT_TRUE(GraphQLV.ok);
}

// The compile-time bounds are request errors (sec 7.1.2), not truncated results.
void test_a_value_with_no_form_in_its_type_is_a_field_error(void)
{
    static const struct
    {
        protocore_gql_value value;
        const char *text; // EMBED_NULL for a field error
    } CASE[] = {
        {{.type = PROTOCORE_GQL_INT, .i = 2147483647LL}, "2147483647"},
        {{.type = PROTOCORE_GQL_INT, .i = -2147483648LL}, "-2147483648"},
        {{.type = PROTOCORE_GQL_INT, .i = 2147483648LL}, EMBED_NULL},
        {{.type = PROTOCORE_GQL_INT, .i = -2147483649LL}, EMBED_NULL},
        {{.type = PROTOCORE_GQL_FLOAT, .f = 123456789.5}, "123456789.5"},
        {{.type = PROTOCORE_GQL_FLOAT, .f = 0.1}, "0.1"},
        {{.type = PROTOCORE_GQL_FLOAT, .f = __builtin_inf()}, EMBED_NULL},
        {{.type = PROTOCORE_GQL_FLOAT, .f = -__builtin_inf()}, EMBED_NULL},
        {{.type = PROTOCORE_GQL_FLOAT, .f = __builtin_nan("")}, EMBED_NULL},
    };
    GraphQLV.request.document = "{ a { b } }";
    GraphQLV.request.len = EMBED_SIZEOF("{ a { b } }") - 1u;
    GraphQLV.request.resolver = given_resolver;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASE) / EMBED_SIZEOF(CASE[0]); i++)
    {
        g_given = CASE[i].value;
        GraphQL.execute(protocore_graphql_span());
        TEST_ASSERT_TRUE(GraphQLV.ok);
        if (CASE[i].text == EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_STRING("{\"data\":{\"a\":{\"b\":null}},\"errors\":[{\"message\":\"the field has no "
                                     "value\",\"path\":[\"a\",\"b\"]}]}",
                                     g_out);
            continue;
        }
        const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = CASE[i].text, .cap = MMGR_CARCER_MAX);
        TEST_ASSERT_EQUAL_MEMORY(CASE[i].text, g_out + EMBED_SIZEOF("{\"data\":{\"a\":{\"b\":") - 1u, n);
        TEST_ASSERT_EQUAL_STRING("}}}", g_out + EMBED_SIZEOF("{\"data\":{\"a\":{\"b\":") - 1u + n);
    }
}

// Each capacity below the whole answer gives nothing, also where the errors list gets cut.
void test_an_errors_list_fits_whole_or_not_at_all(void)
{
    (void)run("{ x y { z } id }");
    const embed_word whole = GraphQLV.n;
    TEST_ASSERT_EQUAL_STRING(
        "{\"data\":{\"x\":null,\"y\":{\"z\":null},\"id\":4},\"errors\":[{\"message\":\"the field has no "
        "value\",\"path\":[\"x\"]},{\"message\":\"the field has no value\",\"path\":[\"y\",\"z\"]}]}",
        g_out);
    for (embed_word cap = 1u; cap <= whole; cap++)
    {
        GraphQLV.response.cap = cap;
        GraphQL.execute(protocore_graphql_span());
        TEST_ASSERT_FALSE(GraphQLV.ok);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_OVERFLOW, GraphQLV.result);
    }
    GraphQLV.response.cap = whole + 1u;
    GraphQL.execute(protocore_graphql_span());
    TEST_ASSERT_TRUE(GraphQLV.ok);
}

void test_bounds_are_request_errors(void)
{
    // PROTOCORE_GQL_MAX_DEPTH levels of nested sets parse; one more does not. The root set is level 1.
    char deep[256];
    embed_word n = 0;
    for (int d = 0; d < PROTOCORE_GQL_MAX_DEPTH; d++)
    {
        deep[n++] = '{';
        deep[n++] = 'a';
    }
    for (int d = 0; d < PROTOCORE_GQL_MAX_DEPTH; d++)
    {
        deep[n++] = '}';
    }
    deep[n] = '\0';
    (void)run(deep);
    TEST_ASSERT_TRUE_MESSAGE(GraphQLV.ok, deep);

    n = 0;
    for (int d = 0; d <= PROTOCORE_GQL_MAX_DEPTH; d++)
    {
        deep[n++] = '{';
        deep[n++] = 'a';
    }
    for (int d = 0; d <= PROTOCORE_GQL_MAX_DEPTH; d++)
    {
        deep[n++] = '}';
    }
    deep[n] = '\0';
    (void)run(deep);
    TEST_ASSERT_FALSE_MESSAGE(GraphQLV.ok, deep);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_LIMIT, GraphQLV.result);

    // More fields than the node pool holds.
    char wide[4 * PROTOCORE_GQL_MAX_NODES + 8];
    n = 0;
    wide[n++] = '{';
    for (int f = 0; f <= PROTOCORE_GQL_MAX_NODES; f++)
    {
        wide[n++] = ' ';
        wide[n++] = 'a';
        wide[n++] = (char)('0' + (f % 10));
        wide[n++] = (char)('a' + (f / 10));
    }
    wide[n++] = '}';
    wide[n] = '\0';
    (void)run(wide);
    TEST_ASSERT_FALSE(GraphQLV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_LIMIT, GraphQLV.result);
}

// A response that does not fit reports the overflow, and does not send a truncated map.
void test_short_buffer_reports_overflow(void)
{
    char small[8];
    GraphQLV.request.document = "{ user(id: 4) { name } }";
    GraphQLV.request.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (GraphQLV.request.document), .cap = MMGR_CARCER_MAX);
    GraphQLV.request.resolver = resolver;
    GraphQLV.response.out = small;
    GraphQLV.response.cap = EMBED_SIZEOF(small);
    GraphQL.execute(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_OVERFLOW, GraphQLV.result);
    TEST_ASSERT_EQUAL_UINT(0u, GraphQLV.n);
}

// The call refuses a null document or a null response buffer, and does not write through it.
void test_null_inputs_are_refused(void)
{
    GraphQLV.request.document = EMBED_NULL;
    GraphQLV.request.len = 0;
    GraphQLV.request.resolver = resolver;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result);

    GraphQLV.request.document = "{ id }";
    GraphQLV.request.len = 6;
    GraphQLV.response.out = EMBED_NULL;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);

    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = 0;
    GraphQL.execute(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);
}

// An accessor asked about arguments it was never handed reports absence with a zeroed result.
void test_argument_accessor_without_values_reports_absence(void)
{
    GraphQLV.argument.values = EMBED_NULL;
    GraphQLV.argument.name = "id";
    GraphQL.arg_int(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);
    TEST_ASSERT_EQUAL_INT64(0, GraphQLV.i64);

    GraphQL.arg_str(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);
    TEST_ASSERT_NULL(GraphQLV.text);

    GraphQL.arg_bool(protocore_graphql_span());
    TEST_ASSERT_FALSE(GraphQLV.ok);
    TEST_ASSERT_FALSE(GraphQLV.b);
}

// Execute @p doc with the probe resolver, and give the ok of the call.
static embed_bool probe_run(const char *doc)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_probe), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_probe)));
    GraphQLV.request.document = doc;
    GraphQLV.request.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (doc), .cap = MMGR_CARCER_MAX);
    GraphQLV.request.resolver = probe_resolver;
    GraphQLV.response.out = g_out;
    GraphQLV.response.cap = EMBED_SIZEOF(g_out);
    GraphQL.execute(protocore_graphql_span());
    return GraphQLV.ok;
}

// The document that a case builds, and the count of its octets.
static char g_doc[640];
static embed_word g_doc_n;

// Append @p text to g_doc.
static void doc_put(const char *text)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(g_doc_n + n < EMBED_SIZEOF(g_doc));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_doc + g_doc_n), .src = (text), .bytes = (n));
    g_doc_n += n;
    g_doc[g_doc_n] = '\0';
}

// Append @p count copies of @p fill to g_doc.
static void doc_fill(char fill, embed_word count)
{
    TEST_ASSERT_TRUE(g_doc_n + count < EMBED_SIZEOF(g_doc));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_doc + g_doc_n), .val = (embed_u8)(fill), .bytes = (count));
    g_doc_n += count;
    g_doc[g_doc_n] = '\0';
}

// Start g_doc again with @p text.
static void doc_start(const char *text)
{
    g_doc_n = 0;
    g_doc[0] = '\0';
    doc_put(text);
}

// Sec 2.9.1: an IntValue has an optional NegativeSign. Sec 2.9.2: a FloatValue has a FractionalPart, an ExponentPart,
// or both, and the ExponentPart has an optional sign. A FloatValue is not an Int (sec 3.5.1). A NegativeSign with no
// digit after it is not a number.
void test_number_values_follow_sec_2_9_1_and_2_9_2(void)
{
    TEST_ASSERT_TRUE(probe_run("{ probe(count: -7) }"));
    TEST_ASSERT_TRUE(g_probe.int_ok);
    TEST_ASSERT_EQUAL_INT64(-7, g_probe.i);
    TEST_ASSERT_TRUE(probe_run("{ probe(count: 0) }"));
    TEST_ASSERT_TRUE(g_probe.int_ok);
    TEST_ASSERT_EQUAL_INT64(0, g_probe.i);

    static const char *const FLOATS[] = {
        "{ probe(count: 1.5) }",     "{ probe(count: -0.25) }",        "{ probe(count: 1e50) }",
        "{ probe(count: 1E+2) }",    "{ probe(count: 6.0221413e23) }", "{ probe(count: 6.123456789e-1) }",
        "{ probe(count: -1.5e-3) }", "{ probe(count: 0.0e0) }",        "{ probe(count: 1e-4000) }",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(FLOATS) / EMBED_SIZEOF(FLOATS[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(probe_run(FLOATS[i]), FLOATS[i]);
        TEST_ASSERT_FALSE_MESSAGE(g_probe.int_ok, FLOATS[i]);
    }

    static const struct
    {
        const char *doc;
        embed_i64 value;
    } INTS[] = {{"{ probe(count: 2147483647) }", 2147483647}, {"{ probe(count: -2147483648) }", -2147483647LL - 1}};
    for (embed_word i = 0; i < EMBED_SIZEOF(INTS) / EMBED_SIZEOF(INTS[0]); i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(probe_run(INTS[i].doc), INTS[i].doc);
        TEST_ASSERT_EQUAL_INT64(INTS[i].value, g_probe.i);
    }

    // A number has no leading zero, no part with no digit, and no letter or point behind it. An Int has 32 bits
    // (sec 3.5.1), and a Float is finite (sec 3.5.2).
    static const char *const REFUSED[] = {
        "{ probe(count: -) }",
        "{ probe(count: 01) }",
        "{ probe(count: -00) }",
        "{ probe(count: 1.) }",
        "{ probe(count: .5) }",
        "{ probe(count: 1.e3) }",
        "{ probe(count: 1e) }",
        "{ probe(count: 1e+) }",
        "{ probe(count: 0x12) }",
        "{ probe(count: 123L) }",
        "{ probe(count: 1.23.4) }",
        "{ probe(count: 1.5f) }",
        "{ probe(count: 2147483648) }",
        "{ probe(count: -2147483649) }",
        "{ probe(count: 99999999999999999999) }",
        "{ probe(count: 1e4000) }",
        "{ probe(count: 7",
        "{ probe(count: 1.5",
        "{ probe(count: 1e",
        "{ probe(count: 1.",
        "{ probe(count: -",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(probe_run(REFUSED[i]), REFUSED[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result, REFUSED[i]);
    }
}

// Sec 2.9.3: a BooleanValue is the keyword true or false. Sec 2.9.5: a NullValue is the keyword null, and it is not a
// Boolean. An EnumValue (sec 2.9.6) is out of scope, and it is a request error. An EnumValue longer than the longest
// keyword is the same request error.
void test_boolean_and_null_values_follow_sec_2_9_3_and_2_9_5(void)
{
    TEST_ASSERT_TRUE(probe_run("{ probe(flag: false) }"));
    TEST_ASSERT_TRUE(g_probe.bool_ok);
    TEST_ASSERT_FALSE(g_probe.b);

    TEST_ASSERT_TRUE(probe_run("{ probe(flag: null) }"));
    TEST_ASSERT_FALSE(g_probe.bool_ok);

    TEST_ASSERT_FALSE(probe_run("{ probe(flag: RED) }"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result);
    TEST_ASSERT_FALSE(probe_run("{ probe(flag: MOBILE_WEB) }"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result);
}

// Sec 2.1.9: a Name starts with a letter or '_', and not with a digit. An Argument (sec 2.6) and an operation Name
// (sec 2.3) are Names.
void test_a_name_that_starts_with_a_digit_is_a_request_error(void)
{
    TEST_ASSERT_FALSE(probe_run("{ probe(1count: 7) }"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result);
    TEST_ASSERT_FALSE(probe_run("query 1Q { id }"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_PARSE, GraphQLV.result);
}

// A Name of PROTOCORE_GQL_NAME_MAX - 1 octets fits with its terminator, and one octet more is a request error of the
// limit. More Arguments than PROTOCORE_GQL_MAX_ARGS is the same error.
void test_name_and_argument_bounds_are_request_errors(void)
{
    doc_start("{ ");
    doc_fill('n', PROTOCORE_GQL_NAME_MAX - 1);
    doc_put(" }");
    TEST_ASSERT_TRUE_MESSAGE(probe_run(g_doc), g_doc);

    doc_start("{ ");
    doc_fill('n', PROTOCORE_GQL_NAME_MAX);
    doc_put(" }");
    TEST_ASSERT_FALSE(probe_run(g_doc));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_LIMIT, GraphQLV.result);

    doc_start("{ probe(");
    for (int a = 0; a <= PROTOCORE_GQL_MAX_ARGS; a++)
    {
        const char name[] = {'a', (char)('a' + (a % 26)), (char)('a' + (a / 26)), ':', ' ', '1', ' ', '\0'};
        doc_put(name);
    }
    doc_put(") }");
    TEST_ASSERT_FALSE(probe_run(g_doc));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_GQL_ERR_LIMIT, GraphQLV.result);
}

// The string pool holds PROTOCORE_GQL_STRBUF octets with the terminator of each String. A String that fills it
// exactly fits. One octet more is a request error of the limit, and so is an escape whose UTF-8 octets do not fit.
void test_the_string_pool_bound_is_a_request_error(void)
{
    doc_start("{ probe(label: \"");
    doc_fill('x', PROTOCORE_GQL_STRBUF - 1);
    doc_put("\") }");
    TEST_ASSERT_TRUE(probe_run(g_doc));
    TEST_ASSERT_TRUE(g_probe.str_ok);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_GQL_STRBUF - 1,
                           EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_probe.s), .cap = MMGR_CARCER_MAX));

    static const char *const TAILS[] = {"x", "\\n", "\\u00e9"};
    static const embed_word FILL[] = {PROTOCORE_GQL_STRBUF - 1, PROTOCORE_GQL_STRBUF - 1, PROTOCORE_GQL_STRBUF - 2};
    for (embed_word i = 0; i < EMBED_SIZEOF(TAILS) / EMBED_SIZEOF(TAILS[0]); i++)
    {
        doc_start("{ probe(label: \"");
        doc_fill('x', FILL[i]);
        doc_put(TAILS[i]);
        doc_put("\") }");
        TEST_ASSERT_FALSE_MESSAGE(probe_run(g_doc), TAILS[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_GQL_ERR_LIMIT, GraphQLV.result, TAILS[i]);
    }
}

// RFC 8259 sec 7: the carriage return and the reverse solidus take their named escapes. Each other C0 control takes
// \u and four hex digits. A String leaf with no text is the empty JSON string.
void test_control_characters_leave_as_json_escapes(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"aControl\":\"a\\rb\\u0001c\\u001f\\\\\"}}", run("{ aControl }"));
    TEST_ASSERT_EQUAL_STRING("{\"data\":{\"aNullString\":\"\"}}", run("{ aNullString }"));
}

// The dotted path of a resolver call (sec 6.4.2) has PROTOCORE_GQL_PATH_MAX octets with its terminator. A path past it
// ends the execution with an overflow, and the call sends no response. The first document reaches the bound with the
// '.' of its last field. The second document reaches it with the first octet of the Name of that field.
void test_a_path_past_its_bound_is_an_overflow(void)
{
    const embed_word name = PROTOCORE_GQL_NAME_MAX - 1;
    const embed_word third = PROTOCORE_GQL_PATH_MAX - 2 - (name + 1 + name + 1);
    TEST_ASSERT_TRUE(third + 1 <= name);
    for (embed_word extra = 1; extra <= 2; extra++)
    {
        doc_start("{ ");
        doc_fill('a', name);
        doc_put(" { ");
        doc_fill('b', name);
        doc_put(" { ");
        doc_fill('c', third + 2 - extra);
        doc_put(" { d } } } }");
        (void)run(g_doc);
        TEST_ASSERT_FALSE_MESSAGE(GraphQLV.ok, g_doc);
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_GQL_ERR_OVERFLOW, GraphQLV.result, g_doc);
        TEST_ASSERT_EQUAL_UINT(0u, GraphQLV.n);
    }
}
