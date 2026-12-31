// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file graphql.c
 * @brief The GraphQL executor: the sec 2 parse, the sec 6 execution, the sec 7 response.
 *
 * Sections cite the GraphQL specification, October 2021 release, published by the GraphQL
 * Foundation at spec.graphql.org. It is not an IETF standard and has no RFC number.
 *
 * A recursive-descent parse over the sec 2 grammar fills the fixed field and argument pools. Then ExecuteSelectionSet
 * (sec 6.3) and ExecuteField (sec 6.4) walk the parsed selection sets. They write the sec 7.1 response map in the sec
 * 7.2.1 JSON form. For each scalar leaf they call the resolver (sec 6.4.2), with the argument values from the path (sec
 * 6.4.1). No heap; every pool is BSS that one storage instance owns.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_GRAPHQL

#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "services/iot/graphql/graphql.h"

#include "ascii_persona_bitorum/ascii_persona_bitorum.h" // The calls ascii.in and ascii.lower: the HexDigit test and value.
#include "cellularum_laboro/cellularum_laboro.h" // The calls cellul.eq, cellul.len and cellul.span_not: compares and runs.
#include "memoria_operor/memoria_operor.h" // The call memor.cpy: the spans that a name and a decoded String move with.
#include "verba_scribo/verba_scribo.h"     // The verba_* calls: the text and number writers that the builders chain.

EMBED_BEGIN_DECLS

// The argument values in scope at a field (spec sec 6.4.1): indices into the document's argument
// pool, in the order the path collected them.
typedef struct protocore_gql_args
{
    const int *idx; ///< the argument-pool entries that are in scope
    int count;      ///< how many of them
} protocore_gql_args;

// One Field of a selection set (spec sec 2.5). It has its Name, the slice of the argument pool that its Arguments
// occupy, its sub-SelectionSet, and the next Selection beside it.
typedef struct
{
    char name[PROTOCORE_GQL_NAME_MAX];
    int first_arg;
    int n_args;
    int first_child;   // -1 when the field is a scalar leaf
    int next_sib;      // -1 when the field is last in its selection set
    embed_bool failed; // the execution gave a field error (sec 6.4.4)
} GqlField;

// One Argument (spec sec 2.6): `Name : Value`.
typedef struct
{
    char name[PROTOCORE_GQL_NAME_MAX];
    protocore_gql_value val;
} GqlArgument;

// The cursor over the document source text (spec sec 2.1).
typedef struct
{
    const char *p; // the next octet to read
    const char *e; // one past the last
} GqlLexer;

// The response serializer (spec sec 7.2.1): a bump cursor over the caller's buffer. It latches @c ovf the first time an
// append would pass the end, and writes nothing after that. The text of a number or of a \u escape goes into @c text
// first, which the module context holds.
typedef struct
{
    char *o;
    embed_word cap;
    embed_word n;
    embed_bool ovf;
    char *text;
    embed_word text_cap;
} GqlWriter;

// The parsed ExecutableDocument (spec sec 2.2). It has the field and argument pools that make up its selection sets,
// and the decoded String octets that those arguments point into. It also has the root selection set, and the first
// request error (spec sec 7.1.2). The parse reads a keyword or an operation Name into @c word, and then drops it.
typedef struct
{
    GqlField fields[PROTOCORE_GQL_MAX_NODES];
    GqlArgument args[PROTOCORE_GQL_MAX_ARGS];
    char strings[PROTOCORE_GQL_STRBUF];
    char word[PROTOCORE_GQL_NAME_MAX];
    int n_fields;
    int n_args;
    int str_len;
    int root;
    int failures; // the fields with a field error
    protocore_gql_result err;
} GqlDocument;

// The state of the operation in execution (spec sec 6.2.1). It has the argument-pool entries in scope on the path from
// the root. It also has the resolver that a leaf calls, and the dotted path of that call. The serializer writes the
// text of a number or of a \u escape into @c scalar_text. The longest is a 64-bit Int, at 20 octets.
typedef struct
{
    int scope[PROTOCORE_GQL_MAX_ARGS];
    int scope_n;
    protocore_gql_resolver_fn resolver;
    char path[PROTOCORE_GQL_PATH_MAX];
    char scalar_text[40];
} GqlExecution;

/**
 * @brief The executor's compile-time storage: the parse pools and the operation in execution.
 *
 * All of it BSS. Thus a query costs no heap.
 */
struct GraphQLStorage
{
    GqlDocument doc;   ///< the parsed document (spec sec 2.2)
    GqlExecution exec; ///< the operation in execution (spec sec 6.2.1)
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define GRAPHQL_OFF_CTX 0u
EMBED_STATIC_ASSERT(GRAPHQL_OFF_CTX + EMBED_SIZEOF(struct GraphQLStorage) <= PROTOCORE_GRAPHQL_BORROW,
                    "PROTOCORE_GRAPHQL_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define GRAPHQL_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct GraphQLStorage *)(const void *)((w) + GRAPHQL_OFF_CTX),                        \
        default: (struct GraphQLStorage *)(void *)((w) + GRAPHQL_OFF_CTX))

// ---- lexer ----------------------------------------------------------------

// The Ignored octets that a run skips (spec sec 2.1.7): white space (sec 2.1.2), line terminators (sec 2.1.3) and
// commas (sec 2.1.5). The NUL ends the set.
static const char kIgnored[] = " \t\n\r,";

// NameContinue (spec sec 2.1.9): the Latin ASCII letters, the ASCII Digits and '_'. The NUL ends the set.
static const char kNameContinue[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";

// The ASCII Digits (spec sec 2.9.1). The NUL ends the set.
static const char kDigits[] = "0123456789";

// The octets after which a run of JSON string text stops (RFC 8259 sec 7): the quotation mark, the reverse solidus and
// each C0 control. The NUL ends the set.
static const char kJsonStop[] =
    "\"\\\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15"
    "\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";

// The longest keyword that a Value can be, "false", and its terminator fit in this count of octets. The read of a
// longer bareword, such as an EnumValue (sec 2.9.6), stops at this bound. That bareword is a request error of the
// parse.
static const embed_word kKeywordCap = 8u;

// The octets from the cursor to the end of the document.
static embed_word lexer_left(const GqlLexer *lx)
{
    return (embed_word)(lx->e - lx->p);
}

// Step over Ignored tokens (spec sec 2.1.7): a run of white space, line terminators and commas, and a comment through
// to its line terminator (sec 2.1.4). A NUL is not a SourceCharacter (sec 2.1), and the document ends at it.
static void skip_ignored(GqlLexer *lx)
{
    for (;;)
    {
        lx->p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = lx->p, .cap = lexer_left(lx), .other = kIgnored,
                            .other_cap = EMBED_SIZEOF(kIgnored));
        if (lx->p >= lx->e || *lx->p != '#')
        {
            return;
        }
        const char *const eol =
            EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = lx->p, .cap = lexer_left(lx), .byte = (embed_u8)'\n');
        lx->p = lx->e;
        if (eol)
        {
            lx->p = eol;
        }
    }
}

// The next lexical token's first octet, or '\0' at the end of the document.
static char peek(GqlLexer *lx)
{
    skip_ignored(lx);
    if (lx->p >= lx->e)
    {
        return '\0';
    }
    return *lx->p;
}

// NameStart (spec sec 2.1.9): a Latin ASCII letter or '_'.
static embed_bool is_name_start(char c)
{
    return EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_ALPHA, .byte = (embed_u8)c) || c == '_';
}

// Raise a request error (spec sec 7.1.2). A more specific error from before stays.
static void flag_request_error(embed_u8 *work)
{
    if (GRAPHQL_CTX(work)->doc.err == PROTOCORE_GQL_OK)
    {
        GRAPHQL_CTX(work)->doc.err = PROTOCORE_GQL_ERR_PARSE;
    }
}

// Claim the next field entry, cleared; -1 when the pool is full.
static int new_field(embed_u8 *work)
{
    GqlDocument *doc = &GRAPHQL_CTX(work)->doc;
    if (doc->n_fields >= PROTOCORE_GQL_MAX_NODES)
    {
        doc->err = PROTOCORE_GQL_ERR_LIMIT;
        return -1;
    }
    GqlField *f = &doc->fields[doc->n_fields];
    f->name[0] = '\0';
    f->first_arg = -1;
    f->n_args = 0;
    f->first_child = -1;
    f->next_sib = -1;
    f->failed = EMBED_FALSE;
    return doc->n_fields++;
}

// Read one Name (spec sec 2.1.9) into @p out, which holds @p cap octets.
//
// @p cap is the size of @p out. The smaller of @p cap and PROTOCORE_GQL_NAME_MAX is the limit. The call parse_value()
// passes kKeywordCap, for the keywords "true", "false" and "null". Thus a longer bareword in an argument position, such
// as `{ f(a: LONGENUMVALUE) }`, does not write past that limit. The name and its terminator must fit in the limit. The
// test `run >= limit` stays correct for a limit of 0.
static embed_bool parse_name(embed_u8 *work, GqlLexer *lx, char *out, embed_word cap)
{
    skip_ignored(lx);
    if (lx->p >= lx->e || !is_name_start(*lx->p))
    {
        return EMBED_FALSE;
    }
    embed_word limit = (embed_word)PROTOCORE_GQL_NAME_MAX;
    if (cap < limit)
    {
        limit = cap;
    }
    const embed_word run = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = lx->p, .cap = lexer_left(lx),
                                      .other = kNameContinue, .other_cap = EMBED_SIZEOF(kNameContinue));
    if (run >= limit)
    {
        GRAPHQL_CTX(work)->doc.err = PROTOCORE_GQL_ERR_LIMIT;
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = lx->p, .bytes = run);
    out[run] = '\0';
    lx->p += run;
    return EMBED_TRUE;
}

// The count of digits at the cursor. The parse of a number reads each of them as a step of its arithmetic.
static embed_word digit_run(const GqlLexer *lx)
{
    return EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = lx->p, .cap = lexer_left(lx), .other = kDigits,
                      .other_cap = EMBED_SIZEOF(kDigits));
}

// The octets that end a run of plain StringCharacters (sec 2.9.4): the quotation mark, the backslash, and each C0
// control but the tab. A line feed and a carriage return are LineTerminators (sec 2.1.3). The other controls are not
// SourceCharacters (sec 2.1). The NUL ends the set, and cellul.span_not also stops at a NUL of the source.
static const char kStringStop[] =
    "\"\\\x01\x02\x03\x04\x05\x06\x07\x08\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16"
    "\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";

// The first and the last value of the first 16-bit unit of a UTF-16 pair, and of the second unit (RFC 2781 sec 2.2).
static const long kLeadFirst = 0xD800L;
static const long kLeadLast = 0xDBFFL;
static const long kTrailFirst = 0xDC00L;
static const long kTrailLast = 0xDFFFL;

// The code point of an EscapedCharacter (sec 2.9.4, the table of the Semantics), or -1 for an octet that the
// EscapedCharacter set does not hold. Such an octet does not parse.
static int escape_decode(char esc)
{
    int ch = -1;
    switch (esc)
    {
    case '"':
    case '\\':
    case '/':
        ch = esc;
        break;
    case 'b':
        ch = '\b';
        break;
    case 'f':
        ch = '\f';
        break;
    case 'n':
        ch = '\n';
        break;
    case 'r':
        ch = '\r';
        break;
    case 't':
        ch = '\t';
        break;
    default:
        break;
    }
    return ch;
}

// The 16-bit value of the four HexDigits of an EscapedUnicode at @p src (sec 2.9.4), or -1 where one of the four is
// not a HexDigit. The caller makes sure that @p src holds four octets.
static long escaped_unicode(const char *src)
{
    long value = 0L;
    for (embed_word i = 0u; i < 4u; i++)
    {
        const embed_u8 digit = (embed_u8)src[i];
        if (!EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_HEX, .byte = digit))
        {
            return -1L;
        }
        const embed_u8 lower = EMBED_CALL(ascii.lower, AsciiCfg, .byte = digit);
        long nibble = (long)lower - (long)'a' + 10L;
        if (lower <= (embed_u8)'9')
        {
            nibble = (long)lower - (long)'0';
        }
        value = (value << 4) | nibble;
    }
    return value;
}

// Append the code point @p cp to @p out at @p n as UTF-8 (RFC 3629 sec 3). EMBED_FALSE when the octets and a
// terminator do not fit in @p cap.
static embed_bool utf8_put(char *out, int *n, int cap, long cp)
{
    // The count of octets comes first. The lead octet takes the high bits, and each continuation octet takes six.
    int count = 4;
    if (cp < 0x10000L)
    {
        count = 3;
    }
    if (cp < 0x800L)
    {
        count = 2;
    }
    if (cp < 0x80L)
    {
        count = 1;
    }
    if (*n + count > cap - 1)
    {
        return EMBED_FALSE;
    }
    static const long kLeadMark[] = {0x00L, 0x00L, 0xC0L, 0xE0L, 0xF0L};
    char *const at = out + *n;
    at[0] = (char)(embed_u8)(kLeadMark[count] | (cp >> (6 * (count - 1))));
    for (int k = 1; k < count; k++)
    {
        at[k] = (char)(embed_u8)(0x80L | ((cp >> (6 * (count - 1 - k))) & 0x3FL));
    }
    *n += count;
    return EMBED_TRUE;
}

// Refuse a String with @p err, and give EMBED_FALSE.
static embed_bool string_refuse(embed_u8 *work, protocore_gql_result err)
{
    GRAPHQL_CTX(work)->doc.err = err;
    return EMBED_FALSE;
}

// Decode the escape after a backslash (sec 2.9.4) into @p out at @p n, with lx->p on the octet after the backslash.
//
// `\u` takes four HexDigits, and the code point is their value. A `\u` of the first unit of a UTF-16 pair, with a `\u`
// of the second unit after it, is one code point (RFC 2781 sec 2.2). UTF-8 has no form for a lone surrogate (RFC 3629
// sec 3). Thus the request does not parse. The pool holds text that a NUL ends. Thus a `\u0000` does not parse either,
// because it ends the String early.
static embed_bool parse_escape(embed_u8 *work, GqlLexer *lx, char *out, int *n, int cap)
{
    if (lx->p >= lx->e)
    {
        return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
    }
    if (*lx->p != 'u')
    {
        const int ch = escape_decode(*lx->p);
        lx->p++;
        if (ch < 0)
        {
            return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
        }
        if (!utf8_put(out, n, cap, (long)ch))
        {
            return string_refuse(work, PROTOCORE_GQL_ERR_LIMIT);
        }
        return EMBED_TRUE;
    }
    lx->p++;
    long cp = -1L;
    if (lexer_left(lx) >= 4u)
    {
        cp = escaped_unicode(lx->p);
    }
    if (cp < 0L)
    {
        return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
    }
    lx->p += 4;
    if (cp >= kLeadFirst && cp <= kLeadLast)
    {
        long trail = -1L;
        if (lexer_left(lx) >= 6u && lx->p[0] == '\\' && lx->p[1] == 'u')
        {
            trail = escaped_unicode(lx->p + 2);
        }
        if (trail < kTrailFirst || trail > kTrailLast)
        {
            return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
        }
        cp = 0x10000L + ((cp - kLeadFirst) << 10) + (trail - kTrailFirst);
        lx->p += 6;
    }
    if ((cp >= kTrailFirst && cp <= kTrailLast) || cp == 0L)
    {
        return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
    }
    if (!utf8_put(out, n, cap, cp))
    {
        return string_refuse(work, PROTOCORE_GQL_ERR_LIMIT);
    }
    return EMBED_TRUE;
}

// The digits of the largest Int (sec 3.5.1), and the largest magnitude of a negative one
#define GQL_INT_DIGITS 10u
#define GQL_INT_MOST 2147483648u

// The count of the octets at @p at that belong to an IntValue (sec 2.9.1) or a FloatValue (sec 2.9.2), or 0 where the
// grammar has no such number. A Digit, a point and a NameStart cannot follow a number. The braces of the document are
// around each value. Thus a number at the end of the document is an error too.
static embed_word number_length(GqlLexer at, embed_bool *is_float)
{
    const char *const first = at.p;
    at.p += *at.p == '-' ? 1 : 0;
    const embed_word whole = digit_run(&at);
    if (whole == 0u || (whole > 1u && *at.p == '0'))
    {
        return 0u;
    }
    at.p += whole;
    *is_float = EMBED_FALSE;
    if (lexer_left(&at) != 0u && *at.p == '.')
    {
        at.p++;
        const embed_word fraction = digit_run(&at);
        if (fraction == 0u)
        {
            return 0u;
        }
        at.p += fraction;
        *is_float = EMBED_TRUE;
    }
    if (lexer_left(&at) != 0u && (*at.p == 'e' || *at.p == 'E'))
    {
        at.p++;
        at.p += lexer_left(&at) != 0u && (*at.p == '+' || *at.p == '-') ? 1 : 0;
        const embed_word exponent = digit_run(&at);
        if (exponent == 0u)
        {
            return 0u;
        }
        at.p += exponent;
        *is_float = EMBED_TRUE;
    }
    if (lexer_left(&at) == 0u || *at.p == '.' || is_name_start(*at.p))
    {
        return 0u;
    }
    return (embed_word)(at.p - first); // explicit cast: the end is behind the start
}

// Read the number at the cursor. An Int outside 32 bits (sec 3.5.1) and a Float with no finite value (sec 3.5.2) are
// request errors.
static embed_bool parse_number(embed_u8 *work, GqlLexer *lx, protocore_gql_value *v)
{
    embed_bool is_float = EMBED_FALSE;
    const embed_word length = number_length(*lx, &is_float);
    const embed_bool negative = (embed_bool)(*lx->p == '-');
    const embed_word digits = length - (negative ? 1u : 0u);
    embed_bool good = (embed_bool)(length != 0u);
    if (good && is_float)
    {
        v->type = PROTOCORE_GQL_FLOAT;
        v->f = EMBED_CALL(cellul.to_double, TransfiguroCfg, .src = lx->p, .end = EMBED_NULL);
        good = (embed_bool)!EMBED_CALL(verba_fractio.is_inf, VerbaFractioCfg, .real = v->f);
    }
    else if (good && digits <= GQL_INT_DIGITS)
    {
        embed_u64 total = 0u;
        for (embed_word k = length - digits; k < length; k++)
        {
            total = total * 10u + (embed_u64)(lx->p[k] - '0'); // explicit cast: a digit is 0 to 9
        }
        v->type = PROTOCORE_GQL_INT;
        v->i = negative ? -(long long)total : (long long)total; // explicit casts: 10 digits fit in 64 bits
        good = (embed_bool)(total < GQL_INT_MOST + (negative ? 1u : 0u));
    }
    else
    {
        good = EMBED_FALSE;
    }
    if (!good)
    {
        GRAPHQL_CTX(work)->doc.err = PROTOCORE_GQL_ERR_PARSE;
        return EMBED_FALSE;
    }
    lx->p += length;
    return EMBED_TRUE;
}

// Read one Value (spec sec 2.9): StringValue, IntValue, FloatValue, BooleanValue or NullValue.
static embed_bool parse_value(embed_u8 *work, GqlLexer *lx, protocore_gql_value *v)
{
    char c = peek(lx);
    if (c == '"')
    {
        // StringValue (sec 2.9.4): a list of StringCharacters between quotation marks. A run of plain characters
        // moves whole. Each escape decodes on its own. A LineTerminator, a control that is not a SourceCharacter and
        // the end of the document refuse the request. The block string is out of scope, and its three quotation
        // marks refuse the request too.
        lx->p++; // opening quote
        if (lexer_left(lx) >= 2u && lx->p[0] == '"' && lx->p[1] == '"')
        {
            return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
        }
        // The String decodes in place, at the free end of the string pool of the document. The room includes the
        // terminator. A String that does not fit is a request error of the limit, and the pool keeps no part of it.
        GqlDocument *doc = &GRAPHQL_CTX(work)->doc;
        char *const text = doc->strings + doc->str_len;
        const int room = PROTOCORE_GQL_STRBUF - doc->str_len;
        int n = 0;
        for (;;)
        {
            const embed_word plain = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = lx->p, .cap = lexer_left(lx),
                                                .other = kStringStop, .other_cap = EMBED_SIZEOF(kStringStop));
            if ((embed_word)n + plain + 1u > (embed_word)room)
            {
                return string_refuse(work, PROTOCORE_GQL_ERR_LIMIT);
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text + n, .src = lx->p, .bytes = plain);
            n += (int)plain; // plain is below room, which an int holds
            lx->p += plain;
            if (lx->p >= lx->e || *lx->p != '\\')
            {
                break;
            }
            lx->p++; // the backslash
            if (!parse_escape(work, lx, text, &n, room))
            {
                return EMBED_FALSE;
            }
        }
        if (lx->p >= lx->e || *lx->p != '"')
        {
            return string_refuse(work, PROTOCORE_GQL_ERR_PARSE);
        }
        lx->p++; // closing quote
        text[n] = '\0';
        doc->str_len += n + 1;
        v->type = PROTOCORE_GQL_STR;
        v->s = text;
        return EMBED_TRUE;
    }
    if (c == '-' || (c >= '0' && c <= '9'))
    {
        return parse_number(work, lx, v);
    }
    // BooleanValue (sec 2.9.3) and NullValue (sec 2.9.5): the keywords true, false and null.
    char *const kw = GRAPHQL_CTX(work)->doc.word;
    if (parse_name(work, lx, kw, kKeywordCap))
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = kw, .other = "true", .cap = EMBED_SIZEOF("true"),
                       .ci = EMBED_FALSE))
        {
            v->type = PROTOCORE_GQL_BOOL;
            v->b = EMBED_TRUE;
            return EMBED_TRUE;
        }
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = kw, .other = "false", .cap = EMBED_SIZEOF("false"),
                       .ci = EMBED_FALSE))
        {
            v->type = PROTOCORE_GQL_BOOL;
            v->b = EMBED_FALSE;
            return EMBED_TRUE;
        }
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = kw, .other = "null", .cap = EMBED_SIZEOF("null"),
                       .ci = EMBED_FALSE))
        {
            v->type = PROTOCORE_GQL_NULL;
            return EMBED_TRUE;
        }
    }
    GRAPHQL_CTX(work)->doc.err = PROTOCORE_GQL_ERR_PARSE;
    return EMBED_FALSE;
}

static int parse_selection_set(embed_u8 *work, GqlLexer *lx, int depth);

// Read one Field (spec sec 2.5): `Name Arguments? SelectionSet?`.
static int parse_field(embed_u8 *work, GqlLexer *lx, int depth)
{
    GqlDocument *doc = &GRAPHQL_CTX(work)->doc;
    int idx = new_field(work);
    if (idx < 0)
    {
        return -1;
    }
    if (!parse_name(work, lx, doc->fields[idx].name, EMBED_SIZEOF(doc->fields[idx].name)))
    {
        flag_request_error(work);
        return -1;
    }
    // Arguments (sec 2.6): `( Name : Value list )`.
    if (peek(lx) == '(')
    {
        lx->p++; // '('
        int first = -1;
        int count = 0;
        while (peek(lx) != ')')
        {
            if (doc->n_args >= PROTOCORE_GQL_MAX_ARGS)
            {
                doc->err = PROTOCORE_GQL_ERR_LIMIT;
                return -1;
            }
            GqlArgument *a = &doc->args[doc->n_args];
            if (!parse_name(work, lx, a->name, EMBED_SIZEOF(a->name)))
            {
                flag_request_error(work);
                return -1;
            }
            if (peek(lx) != ':')
            {
                doc->err = PROTOCORE_GQL_ERR_PARSE;
                return -1;
            }
            lx->p++; // ':'
            if (!parse_value(work, lx, &a->val))
            {
                return -1;
            }
            if (first < 0)
            {
                first = doc->n_args;
            }
            count++;
            doc->n_args++;
        }
        lx->p++; // ')'
        doc->fields[idx].first_arg = first;
        doc->fields[idx].n_args = count;
    }
    // A sub-SelectionSet makes the field composite; without one it is a scalar leaf.
    if (peek(lx) == '{')
    {
        doc->fields[idx].first_child = parse_selection_set(work, lx, depth + 1);
    }
    if (doc->err != PROTOCORE_GQL_OK)
    {
        return -1;
    }
    return idx;
}

// Read one SelectionSet (spec sec 2.4): `{ Selection list }`. Returns the first field, the rest
// chained through next_sib in document order.
static int parse_selection_set(embed_u8 *work, GqlLexer *lx, int depth)
{
    GqlDocument *doc = &GRAPHQL_CTX(work)->doc;
    if (depth > PROTOCORE_GQL_MAX_DEPTH)
    {
        doc->err = PROTOCORE_GQL_ERR_LIMIT;
        return -1;
    }
    if (peek(lx) != '{')
    {
        doc->err = PROTOCORE_GQL_ERR_PARSE;
        return -1;
    }
    lx->p++; // '{'
    int first = -1;
    int prev = -1;
    while (peek(lx) != '}')
    {
        if (lx->p >= lx->e)
        {
            doc->err = PROTOCORE_GQL_ERR_PARSE;
            return -1;
        }
        int f = parse_field(work, lx, depth);
        if (f < 0)
        {
            return -1;
        }
        if (first < 0)
        {
            first = f;
        }
        else
        {
            doc->fields[prev].next_sib = f;
        }
        prev = f;
    }
    lx->p++; // '}'
    return first;
}

// Read the Document (spec sec 2.2): one OperationDefinition, either the sec 2.3 query shorthand
// `{...}` or `query Name? {...}`. A mutation or subscription keyword raises a request error.
static embed_bool parse_document(embed_u8 *work, GqlLexer *lx)
{
    GqlDocument *doc = &GRAPHQL_CTX(work)->doc;
    char c = peek(lx);
    if (c != '{')
    {
        if (!parse_name(work, lx, doc->word, EMBED_SIZEOF(doc->word)) ||
            !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = doc->word, .other = "query", .cap = EMBED_SIZEOF("query"),
                        .ci = EMBED_FALSE))
        {
            doc->err = PROTOCORE_GQL_ERR_PARSE; // only the query OperationType
            return EMBED_FALSE;
        }
        // The operation Name is optional (sec 2.3).
        if ((peek(lx) != '{') && !parse_name(work, lx, doc->word, EMBED_SIZEOF(doc->word)))
        {
            flag_request_error(work);
            return EMBED_FALSE;
        }
    }
    doc->root = parse_selection_set(work, lx, 1);
    if (doc->err != PROTOCORE_GQL_OK)
    {
        return EMBED_FALSE;
    }
    if (peek(lx) != '\0') // a second definition, or junk at the end
    {
        doc->err = PROTOCORE_GQL_ERR_PARSE;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// ---- response serializer (spec sec 7.2.1) ---------------------------------

static void w_raw(GqlWriter *w, const char *s, embed_word len)
{
    if (w->ovf)
    {
        return;
    }
    if (w->n + len > w->cap)
    {
        w->ovf = EMBED_TRUE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->o + w->n, .src = s, .bytes = len);
    w->n += len;
}

static void w_str(GqlWriter *w, const char *s)
{
    w_raw(w, s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = w->cap + 1));
}

// Append the escape of the octet @p ch, which kJsonStop holds (RFC 8259 sec 7). The quotation mark, the reverse solidus
// and the line and tab controls take their named escapes. Each other C0 control takes \uXXXX.
static void w_json_escape(GqlWriter *w, embed_u8 ch)
{
    switch (ch)
    {
    case '"':
        w_raw(w, "\\\"", 2);
        break;
    case '\\':
        w_raw(w, "\\\\", 2);
        break;
    case '\n':
        w_raw(w, "\\n", 2);
        break;
    case '\r':
        w_raw(w, "\\r", 2);
        break;
    case '\t':
        w_raw(w, "\\t", 2);
        break;
    default: {
        // The six octets of \uXXXX fit in the text of the writer. Thus neither write reaches its cap.
        embed_word at =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = w->text, .cap = w->text_cap, .at = 0u, .text = "\\u");
        at = EMBED_CALL(verba_numerus.hex, VerbaNumerusCfg, .out = w->text, .cap = w->text_cap, .at = at,
                        .val = (embed_u64)ch, .min = 4);
        w_raw(w, w->text, at);
        break;
    }
    }
}

// Append @p s as a JSON string, in quotes. A run of plain octets moves whole, and each octet that kJsonStop holds takes
// its escape. The read stops one octet past the cap of the response, because the writer latches the overflow there.
static void w_json_str(GqlWriter *w, const char *s)
{
    w_raw(w, "\"", 1);
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = w->cap + 1u);
    embed_word at = 0u;
    while (at < len)
    {
        const embed_word plain = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + at, .cap = len - at,
                                            .other = kJsonStop, .other_cap = EMBED_SIZEOF(kJsonStop));
        w_raw(w, s + at, plain);
        at += plain;
        if (at < len)
        {
            w_json_escape(w, (embed_u8)s[at]);
            at++;
        }
    }
    w_raw(w, "\"", 1);
}

// CoerceResult (spec sec 6.4.3) for the scalars that this module carries, in the sec 7.2.1 JSON forms. Int and Float
// are numbers, Boolean is true/false, String is in quotes, and Null is null. The text of a number fits in the text of
// the writer: 20 octets for an Int, and at most 13 for a Float of 6 significant digits.
// The significant digits of a Float. A double keeps each decimal number of 15 digits.
#define GQL_FLOAT_DIGITS 15

// Tell if the value of a resolver has a form in its type. An Int has 32 bits (sec 3.5.1), and a Float is finite
// (sec 3.5.2).
static embed_bool scalar_is_good(const protocore_gql_value *v)
{
    if (v->type == PROTOCORE_GQL_INT)
    {
        return (embed_bool)(v->i >= -(long long)GQL_INT_MOST && v->i < (long long)GQL_INT_MOST);
    }
    return (embed_bool)(v->type != PROTOCORE_GQL_FLOAT ||
                        (!EMBED_CALL(verba_fractio.is_nan, VerbaFractioCfg, .real = v->f) &&
                         !EMBED_CALL(verba_fractio.is_inf, VerbaFractioCfg, .real = v->f)));
}

static void w_scalar(GqlWriter *w, const protocore_gql_value *v)
{
    switch (v->type)
    {
    case PROTOCORE_GQL_INT: {
        const embed_word at = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = w->text, .cap = w->text_cap,
                                         .at = 0u, .sval = (embed_i64)(v->i));
        w_raw(w, w->text, at);
        break;
    }
    case PROTOCORE_GQL_FLOAT: {
        const embed_word at = EMBED_CALL(verba_fractio.g, VerbaFractioCfg, .out = w->text, .cap = w->text_cap, .at = 0u,
                                         .real = v->f, .sig = GQL_FLOAT_DIGITS);
        w_raw(w, w->text, at);
        break;
    }
    case PROTOCORE_GQL_BOOL:
        if (v->b)
        {
            w_str(w, "true");
        }
        else
        {
            w_str(w, "false");
        }
        break;
    case PROTOCORE_GQL_STR:
        if (v->s)
        {
            w_json_str(w, v->s);
        }
        else
        {
            w_raw(w, "\"\"", 2u);
        }
        break;
    default:
        w_str(w, "null");
        break;
    }
}

// ---- execution (spec sec 6) -----------------------------------------------

static void execute_selection_set(embed_u8 *work, GqlWriter *w, int first, int path_len);

// ExecuteField (spec sec 6.4): write the field's response key, then complete its value (sec 6.4.3). Execute its
// sub-selection set, or resolve the leaf (sec 6.4.2). The call extends the dotted path and the arguments in scope for
// the duration of the field, and unwinds them on the way out.
static void execute_field(embed_u8 *work, GqlWriter *w, int idx, int path_len)
{
    GqlExecution *ex = &GRAPHQL_CTX(work)->exec;
    GqlField *field = &GRAPHQL_CTX(work)->doc.fields[idx];

    // extend the dotted path: [parent].name
    int plen = path_len;
    if (plen > 0)
    {
        if (plen + 1 >= PROTOCORE_GQL_PATH_MAX)
        {
            w->ovf = EMBED_TRUE;
            return;
        }
        ex->path[plen++] = '.';
    }
    int nl = (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = field->name, .cap = EMBED_SIZEOF(field->name));
    if (plen + nl >= PROTOCORE_GQL_PATH_MAX)
    {
        w->ovf = EMBED_TRUE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ex->path + plen, .src = field->name, .bytes = (embed_word)nl);
    plen += nl;
    ex->path[plen] = '\0';

    // CoerceArgumentValues (spec sec 6.4.1): this field's arguments join the values in scope.
    int pushed = 0;
    for (int a = 0; a < field->n_args; a++)
    {
        // The count scope_n cannot reach the cap. The arrays scope[] and args[] are both PROTOCORE_GQL_MAX_ARGS long,
        // and parse_field refuses to record argument number PROTOCORE_GQL_MAX_ARGS. The fields on one root-to-leaf path
        // own disjoint slices of that pool. Thus the guard never bites.
        if (ex->scope_n < PROTOCORE_GQL_MAX_ARGS)
        {
            ex->scope[ex->scope_n++] = field->first_arg + a;
            pushed++;
        }
    }

    // The response key is the field's Name: aliases (sec 2.7) are out of scope.
    w_json_str(w, field->name);
    w_raw(w, ":", 1);

    if (field->first_child >= 0)
    {
        execute_selection_set(work, w, field->first_child, plen);
    }
    else
    {
        protocore_gql_value v;
        v.type = PROTOCORE_GQL_NULL;
        protocore_gql_args view = {ex->scope, ex->scope_n};
        if (ex->resolver && ex->resolver(ex->path, &view, &v) && scalar_is_good(&v))
        {
            w_scalar(w, &v);
        }
        else
        {
            // Sec 6.4.4: the field is null, and the errors list has an entry for it
            field->failed = EMBED_TRUE;
            GRAPHQL_CTX(work)->doc.failures++;
            w_str(w, "null");
        }
    }

    ex->scope_n -= pushed;
    ex->path[path_len] = '\0';
}

// ExecuteSelectionSet (spec sec 6.3): every field of the set becomes one entry of a response map,
// in the order the document lists them.
static void execute_selection_set(embed_u8 *work, GqlWriter *w, int first, int path_len)
{
    w_raw(w, "{", 1);
    embed_bool leading = EMBED_TRUE;
    for (int c = first; c >= 0; c = GRAPHQL_CTX(work)->doc.fields[c].next_sib)
    {
        if (!leading)
        {
            w_raw(w, ",", 1);
        }
        leading = EMBED_FALSE;
        execute_field(work, w, c, path_len);
    }
    w_raw(w, "}", 1);
}

// Write the path of a failed field: each name of the dotted path as a String of a list (sec 7.1.2).
static void w_path(GqlWriter *w, const char *path)
{
    const char *at = path;
    embed_word left = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_GQL_PATH_MAX);
    w_raw(w, "[\"", 2u);
    while (left != 0u)
    {
        const embed_word name =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = at, .cap = left, .other = ".", .other_cap = 2u);
        w_raw(w, at, name); // a Name has letters, digits and '_', and thus no escape
        at += name;
        left -= name;
        if (left != 0u)
        {
            w_raw(w, "\",\"", 3u);
            at++;
            left--;
        }
    }
    w_raw(w, "\"]", 2u);
}

// Write the entry of each failed field under @p first. The walk has the order and the paths of the execution.
static void w_field_errors(embed_u8 *work, GqlWriter *w, int first, embed_word path_len)
{
    char *const path = GRAPHQL_CTX(work)->exec.path;
    for (int c = first; c >= 0 && GRAPHQL_CTX(work)->doc.failures != 0; c = GRAPHQL_CTX(work)->doc.fields[c].next_sib)
    {
        const GqlField *const field = &GRAPHQL_CTX(work)->doc.fields[c];
        const embed_word name =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = field->name, .cap = EMBED_SIZEOF(field->name));
        embed_word end = path_len;
        // The execution had each of these paths in the same buffer. Thus each one fits.
        if (end != 0u)
        {
            path[end] = '.';
            end++;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path + end, .src = field->name, .bytes = name);
        end += name;
        path[end] = '\0';
        if (field->failed)
        {
            GRAPHQL_CTX(work)->doc.failures--;
            w_str(w, "{\"message\":\"the field has no value\",\"path\":");
            w_path(w, path);
            w_str(w, GRAPHQL_CTX(work)->doc.failures != 0 ? "}," : "}");
        }
        if (field->first_child >= 0)
        {
            w_field_errors(work, w, field->first_child, end);
        }
    }
}

// ---- calls ----------------------------------------------------------------

// The argument named ns->argument.name among the values in scope, or EMBED_NULL. The compare of names is case-sensitive
// (spec sec 2.1.9).
static const GqlArgument *arg_lookup(embed_u8 *work)
{
    const protocore_gql_args *view = GraphQLV.argument.values;
    if (!view || !GraphQLV.argument.name)
    {
        return EMBED_NULL;
    }
    for (int k = 0; k < view->count; k++)
    {
        const GqlArgument *a = &GRAPHQL_CTX(work)->doc.args[view->idx[k]];
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = a->name, .other = GraphQLV.argument.name,
                       .cap = EMBED_SIZEOF(a->name), .ci = EMBED_FALSE))
        {
            return a;
        }
    }
    return EMBED_NULL;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_GRAPHQL_BORROW persistent bytes
} GraphQLOwnCtx;
static GraphQLOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(graphql_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_GRAPHQL_BORROW));
LocusCarcerum(graphql_span_site, MMGR_MINIMUM_SECURITY(graphql_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_graphql_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&graphql_span_site.graphql_span_cells, PROTOCORE_GRAPHQL_BORROW);
    }
    return s_own.borrow;
}

// Read the named argument as an Int (spec sec 3.5.1).
void protocore_graph_ql_arg_int(embed_u8 *work)
{
    const GqlArgument *a = arg_lookup(work);
    GraphQLV.i64 = 0;
    GraphQLV.ok = EMBED_FALSE;
    if (a && a->val.type == PROTOCORE_GQL_INT)
    {
        GraphQLV.i64 = a->val.i;
        GraphQLV.ok = EMBED_TRUE;
    }
}

// Read the named argument as a String (spec sec 3.5.3).
void protocore_graph_ql_arg_str(embed_u8 *work)
{
    const GqlArgument *a = arg_lookup(work);
    GraphQLV.text = EMBED_NULL;
    GraphQLV.ok = EMBED_FALSE;
    if (a && a->val.type == PROTOCORE_GQL_STR)
    {
        GraphQLV.text = a->val.s;
        GraphQLV.ok = EMBED_TRUE;
    }
}

// Read the named argument as a Boolean (spec sec 3.5.4).
void protocore_graph_ql_arg_bool(embed_u8 *work)
{
    const GqlArgument *a = arg_lookup(work);
    GraphQLV.b = EMBED_FALSE;
    GraphQLV.ok = EMBED_FALSE;
    if (a && a->val.type == PROTOCORE_GQL_BOOL)
    {
        GraphQLV.b = a->val.b;
        GraphQLV.ok = EMBED_TRUE;
    }
}

// ExecuteRequest (spec sec 6.1): parse the document, execute its query operation (sec 6.2.1), and
// serialize the response map (sec 7.1) into ns->response.
void protocore_graph_ql_execute(embed_u8 *work)
{
    GqlDocument *doc = &GRAPHQL_CTX(work)->doc;
    GqlExecution *ex = &GRAPHQL_CTX(work)->exec;

    doc->n_fields = 0;
    doc->n_args = 0;
    doc->str_len = 0;
    doc->root = -1;
    doc->failures = 0;
    doc->err = PROTOCORE_GQL_OK;
    ex->scope_n = 0;
    // Latched here. Thus a resolver can set the argument members mid-walk, and the walk does not change.
    ex->resolver = GraphQLV.request.resolver;
    ex->path[0] = '\0';

    const char *query = GraphQLV.request.document;
    char *out = GraphQLV.response.out;
    const embed_word cap = GraphQLV.response.cap;
    GraphQLV.n = 0;
    GraphQLV.ok = EMBED_FALSE;

    if (!query || !out || cap == 0)
    {
        GraphQLV.result = PROTOCORE_GQL_ERR_PARSE;
        return;
    }

    GqlLexer lx = {query, query + GraphQLV.request.len};

    if (!parse_document(work, &lx))
    {
        // A request error comes before execution begins. Thus the response map carries a non-empty errors list and no
        // data entry (spec sec 7.1, sec 7.1.2). Every error is a map with a message entry (sec 7.1.2 "Error result
        // format").
        const char *msg = "syntax error";
        if (doc->err == PROTOCORE_GQL_ERR_LIMIT)
        {
            msg = "query exceeds a configured limit";
        }
        GqlWriter w = {out, cap, 0, EMBED_FALSE, ex->scalar_text, EMBED_SIZEOF(ex->scalar_text)};
        w_str(&w, "{\"errors\":[{\"message\":");
        w_json_str(&w, msg);
        w_str(&w, "}]}");
        if (!w.ovf && w.n < cap)
        {
            out[w.n] = '\0';
            GraphQLV.n = w.n;
        }
        // Each path that makes parse_document() return false sets doc->err.
        GraphQLV.result = doc->err;
        return;
    }

    GqlWriter w = {out, cap, 0, EMBED_FALSE, ex->scalar_text, EMBED_SIZEOF(ex->scalar_text)};
    w_str(&w, "{\"data\":");
    execute_selection_set(work, &w, doc->root, 0);
    // Sec 7.1.2: the list is there only when it has an entry. After an overflow there is no response at all.
    if (doc->failures != 0 && !w.ovf)
    {
        w_str(&w, ",\"errors\":[");
        w_field_errors(work, &w, doc->root, 0u);
        w_raw(&w, "]", 1);
    }
    w_str(&w, "}");
    if (w.ovf || w.n >= cap)
    {
        // A resolver reads its arguments through this same handle. Thus ok carries the last accessor's
        // verdict by the time the walk ends. The execute states its own here.
        GraphQLV.ok = EMBED_FALSE;
        GraphQLV.result = PROTOCORE_GQL_ERR_OVERFLOW;
        return;
    }
    out[w.n] = '\0';
    GraphQLV.n = w.n;
    GraphQLV.result = PROTOCORE_GQL_OK;
    GraphQLV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
GraphQLVars GraphQLV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GRAPHQL
