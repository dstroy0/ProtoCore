// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file graphql.h
 * @brief Zero-heap GraphQL executor over a query subset (PROTOCORE_ENABLE_GRAPHQL).
 *
 * The standard is the GraphQL specification of the GraphQL Foundation, at spec.graphql.org. Each section in this module
 * is of the **October 2021** release. No RFC has GraphQL.
 *
 * The parser puts the document into fixed pools with the grammar of sec 2, and it takes no heap. The executor has the
 * algorithms of sec 6, and it writes the response map of sec 7.1 in the JSON form of sec 7.2.1. The client gives the
 * shape of the answer (sec 2.4).
 *
 * **No schema.** There is no type system (sec 3). A Field with a SelectionSet (`obj { a b }`, sec 2.5) has the result
 * of that set. A Field with none is a leaf, and its value comes from the resolver (ResolveFieldValue, sec 6.4.2). The
 * Arguments on the path (sec 2.6) stay in scope. Thus a resolver for `sensor.value` reads `id` from
 * `sensor(id: 2) { value }`. The application has one function: the value of the leaf at a dotted path.
 *
 * Supported: one operation, as the query shorthand (`{...}`) or as `query [Name] {...}` (sec 2.3), and nested selection
 * sets (sec 2.4). The values are Int, Float, String, Boolean and Null (sec 2.9.1 to sec 2.9.5).
 *
 * Not supported, and a request error: mutations and subscriptions (sec 2.3), fragments (sec 2.8), variables (sec 2.10),
 * directives (sec 2.12) and aliases (sec 2.7). List values (sec 2.9.7), input objects (sec 2.9.8), block strings
 * (sec 2.9.4) and lists of objects (sec 3.11) are request errors too.
 *
 * An Int has 32 bits (sec 3.5.1), and a Float is finite (sec 3.5.2). A value outside that is a request error in an
 * argument, and a field error in a result. A field error gives null and an entry in `errors` (sec 6.4.4). A `\uXXXX`
 * escape of a lone surrogate or of U+0000 is a request error, because a String here is UTF-8 text that a NUL ends.
 *
 * A document that does not parse is a request error (sec 7.1.2). The execution does not begin, and the response map has
 * `errors` and no `data`.
 *
 * Bounds are compile-time (PROTOCORE_GQL_*); parsing and execution allocate nothing.
 *
 * The module exports one symbol, @ref GraphQL. Everything in graphql.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_GRAPHQL_H
#define PROTOCORE_GRAPHQL_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_GRAPHQL

EMBED_BEGIN_DECLS

/** @brief The scalar kinds a resolved leaf or an argument carries (GraphQL spec sec 3.5). */
EMBED_ENUM_BYTE(protocore_gql_type,
                PROTOCORE_GQL_NULL = 0, ///< the Null value (sec 2.9.5).
                PROTOCORE_GQL_INT,      ///< Int (sec 3.5.1), read from @c i.
                PROTOCORE_GQL_FLOAT,    ///< Float (sec 3.5.2), read from @c f.
                PROTOCORE_GQL_BOOL,     ///< Boolean (sec 3.5.4), read from @c b.
                PROTOCORE_GQL_STR,      ///< String (sec 3.5.3), read from @c s, NUL-terminated and stable for the call.
);

/** @brief One scalar: a resolved field value, or an argument's Value (spec sec 2.9). */
typedef struct
{
    protocore_gql_type type; ///< which member below holds the value.
    long long i;             ///< the Int.
    double f;                ///< the Float.
    embed_bool b;            ///< the Boolean.
    const char *s;           ///< the String.
} protocore_gql_value;

/** @brief The argument values in scope at a resolved field (spec sec 6.4.1 coercedValues). */
struct protocore_gql_args;

/**
 * @brief ResolveFieldValue (spec sec 6.4.2): the scalar at dotted @p path, e.g. "device.uptime".
 *
 * Fills @p out and returns true. False is a field error (sec 6.4.4): the field is null, and `errors` has its path.
 * For a value that is null, give the type PROTOCORE_GQL_NULL and return true.
 *
 * @p args names the argument values in scope, read back through ::GraphQLNs::arg_int,
 * ::GraphQLNs::arg_str and ::GraphQLNs::arg_bool.
 */
typedef embed_bool (*protocore_gql_resolver_fn)(const char *path, const struct protocore_gql_args *args,
                                                protocore_gql_value *out);

/** @brief What one execute reports. */
EMBED_ENUM_BYTE(protocore_gql_result,
                PROTOCORE_GQL_OK = 0,           ///< Executed; the response map holds `data` (spec sec 7.1.1).
                PROTOCORE_GQL_ERR_PARSE = -1,   ///< Request error (sec 7.1.2): the document does not parse.
                PROTOCORE_GQL_ERR_LIMIT = -2,   ///< Request error (sec 7.1.2): a PROTOCORE_GQL_* bound was exceeded.
                PROTOCORE_GQL_ERR_OVERFLOW = -3 ///< The serialized response did not fit the buffer.
);

/** @brief ExecuteRequest (spec sec 6.1): the document to run and the resolver its leaves call. */
typedef struct
{
    const char *document;               ///< the ExecutableDocument source text (sec 2.2)
    embed_word len;                     ///< how many octets of it there are
    protocore_gql_resolver_fn resolver; ///< ResolveFieldValue (sec 6.4.2); EMBED_NULL gives each leaf a field error
} GraphQLRequestArgs;

/** @brief Where the response map is serialized (spec sec 7.1, in the sec 7.2.1 JSON form). */
typedef struct
{
    char *out;      ///< the buffer the response is written into
    embed_word cap; ///< how much room it has, the NUL included
} GraphQLResponseArgs;

/** @brief One Argument read by name out of the values in scope (spec sec 2.6). */
typedef struct
{
    const struct protocore_gql_args *values; ///< the argument values a resolver was handed (sec 6.4.1)
    const char *name;                        ///< the argument's Name, matched case-sensitively (sec 2.1.9)
} GraphQLArgumentArgs;

/**
 * @brief The GraphQL executor (GraphQL spec, October 2021 release; not an IETF standard).
 *
 * A caller sets the members a call takes, invokes it through ::GraphQL, and reads the outcome off
 * the same handle. A resolver running inside an execute sets @c argument and reads @c ok with
 * @c i64, @c text or @c b.
 *
 * No slot member: one document executes at a time. Thus no call names a row.
 *
 * @var GraphQLVars::request
 *                             the document an execute runs and the resolver its leaves call (sec 6.1)
 * @var GraphQLVars::response
 *                             where an execute serializes the response map (sec 7.1)
 * @var GraphQLVars::argument
 *                             the argument an accessor reads, and the values it reads from (sec 2.6)
 * @var GraphQLVars::ok
 *                             a call's true/false outcome: an execute succeeded, or an argument was
 *                           present with the type the accessor asked for
 * @var GraphQLVars::n
 *                             octets an execute wrote to @c response.out, excluding the NUL, 0 if
 *                           nothing was emitted
 * @var GraphQLVars::result
 *                             an execute's outcome code
 * @var GraphQLVars::i64
 *                             the Int an arg_int read (sec 3.5.1), 0 when @c ok is false
 * @var GraphQLVars::text
 *                             the String an arg_str read (sec 3.5.3), EMBED_NULL when @c ok is false
 * @var GraphQLVars::b
 *                             the Boolean an arg_bool read (sec 3.5.4), false when @c ok is false
 * @var GraphQLNs::execute
 *                           parse @c request, execute its operation, and serialize the response map
 *                           into @c response (sec 6.1)
 * @var GraphQLNs::arg_int
 *                           read @c argument as an Int
 * @var GraphQLNs::arg_str
 *                           read @c argument as a String
 * @var GraphQLNs::arg_bool
 *                           read @c argument as a Boolean
 */
typedef struct
{
    GraphQLRequestArgs request;   ///< what an execute runs
    GraphQLResponseArgs response; ///< where its response lands
    GraphQLArgumentArgs argument; ///< what an accessor reads
    embed_bool ok;
    embed_word n;
    protocore_gql_result result;
    long long i64;
    const char *text;
    embed_bool b;
} GraphQLVars;

/** @brief The operands and the outcome. */
extern GraphQLVars GraphQLV;

/** @brief The entries. */
typedef struct
{
    void (*const execute)(embed_u8 *work);
    void (*const arg_int)(embed_u8 *work);
    void (*const arg_str)(embed_u8 *work);
    void (*const arg_bool)(embed_u8 *work);
} GraphQLNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in GraphQLV, or a region of the borrow at a fixed offset.
void protocore_graph_ql_execute(embed_u8 *work);
void protocore_graph_ql_arg_int(embed_u8 *work);
void protocore_graph_ql_arg_str(embed_u8 *work);
void protocore_graph_ql_arg_bool(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `GraphQL.execute(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const GraphQLNs GraphQL EMBED_UNUSED = {
    .execute = protocore_graph_ql_execute,
    .arg_int = protocore_graph_ql_arg_int,
    .arg_str = protocore_graph_ql_arg_str,
    .arg_bool = protocore_graph_ql_arg_bool,
};

/**
 * @brief The PROTOCORE_GRAPHQL_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_graphql_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GRAPHQL

#endif // PROTOCORE_GRAPHQL_H
