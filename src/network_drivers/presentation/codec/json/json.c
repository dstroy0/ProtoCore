// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file json.c
 * @brief Implementation of the zero-heap JSON writer and top-level reader.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_JSON

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "json.h"
#include "memoria_operor/memoria_operor.h"
#include "verba_scribo/verba_scribo.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// protocore_json_writer
// ---------------------------------------------------------------------------

// The caller owns each operand. Thus there is no context, and no entry reads the borrow that it takes.

// The entries that this file calls before their definitions.
void protocore_json_key(const embed_u8 *work);
void protocore_json_put_bool(const embed_u8 *work);
void protocore_json_put_int(const embed_u8 *work);
void protocore_json_put_null(const embed_u8 *work);
void protocore_json_put_raw(const embed_u8 *work);
void protocore_json_put_str(const embed_u8 *work);
void protocore_json_put_uint(const embed_u8 *work);

void protocore_json_init(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.init_args.w;
    char *buf = JsonV.init_args.buf;
    embed_word cap = JsonV.init_args.cap;

    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != EMBED_NULL && cap >= 1) ? EMBED_TRUE : EMBED_FALSE;
    w->after_key = EMBED_FALSE;
    w->depth = 0;
    for (embed_word i = 0; i < JSON_MAX_DEPTH; i++)
    {
        w->need_comma[i] = EMBED_FALSE;
    }
    if (w->ok)
    {
        w->buf[0] = '\0';
    }
}

// Take the offset @p at that a text writer of MMgr gave. A text that did not fit gives the capacity. The document then
// keeps its length, and the writer writes no more.
static void json_took(protocore_json_writer *w, embed_word at)
{
    if (at >= w->cap)
    {
        w->ok = EMBED_FALSE;
    }
    else
    {
        w->len = at;
    }
    w->buf[w->len] = '\0';
}

// Append @p text as it is.
static void json_put(protocore_json_writer *w, const char *text)
{
    if (w->ok)
    {
        json_took(
            w, EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = w->buf, .cap = w->cap, .at = w->len, .text = text));
    }
}

// Append @p text as a JSON string, with its quotes and its escapes (RFC 8259 sec 7). EMBED_NULL gives an empty string.
static void json_put_string(protocore_json_writer *w, const char *text)
{
    if (w->ok)
    {
        json_took(
            w, EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = w->buf, .cap = w->cap, .at = w->len, .text = text));
    }
}

static void json_value_prefix(protocore_json_writer *w)
{
    if (w->after_key)
    {
        w->after_key = EMBED_FALSE; // a value right after protocore_json_key(w): the comma was its own
        return;
    }
    if (w->depth > 0)
    {
        embed_word lvl = (embed_word)(w->depth - 1);
        if (w->need_comma[lvl])
        {
            json_put(w, ",");
        }
        w->need_comma[lvl] = EMBED_TRUE;
    }
}

static void json_push(protocore_json_writer *w, const char *open)
{
    json_value_prefix(w);
    json_put(w, open);
    if (w->depth < JSON_MAX_DEPTH)
    {
        w->need_comma[w->depth] = EMBED_FALSE;
        w->depth++;
    }
    else
    {
        w->ok = EMBED_FALSE; // more open containers than JSON_MAX_DEPTH
    }
}

static void json_pop(protocore_json_writer *w, const char *close)
{
    json_put(w, close);
    if (w->depth > 0)
    {
        w->depth--;
    }
    else
    {
        w->ok = EMBED_FALSE; // unbalanced close
    }
}

void protocore_json_begin_object(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.begin_object_args.w;

    json_push(w, "{");
}
void protocore_json_end_object(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.end_object_args.w;

    json_pop(w, "}");
}
void protocore_json_begin_array(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.begin_array_args.w;

    json_push(w, "[");
}
void protocore_json_end_array(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.end_array_args.w;

    json_pop(w, "]");
}

void protocore_json_key(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.key_args.w;
    const char *k = JsonV.key_args.k;

    json_value_prefix(w);
    json_put_string(w, k);
    json_put(w, ":");
    w->after_key = EMBED_TRUE; // the next value has no comma of its own
}

void protocore_json_put_str(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_str_args.w;
    const char *v = JsonV.put_str_args.v;

    json_value_prefix(w);
    json_put_string(w, v);
}

void protocore_json_put_int(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_int_args.w;

    json_value_prefix(w);
    if (w->ok)
    {
        // Explicit cast widens the long to the width that the writer takes
        json_took(w, EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = w->buf, .cap = w->cap, .at = w->len,
                                .sval = (embed_i64)JsonV.put_int_args.v));
    }
}

void protocore_json_put_uint(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_uint_args.w;

    json_value_prefix(w);
    if (w->ok)
    {
        // Explicit cast widens the unsigned long to the width that the writer takes
        json_took(w, EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = w->buf, .cap = w->cap, .at = w->len,
                                .val = (embed_u64)JsonV.put_uint_args.v));
    }
}

void protocore_json_put_bool(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_bool_args.w;
    embed_bool v = JsonV.put_bool_args.v;

    json_value_prefix(w);
    json_put(w, v ? "true" : "false");
}

void protocore_json_put_null(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_null_args.w;

    json_value_prefix(w);
    json_put(w, "null");
}

void protocore_json_put_raw(const embed_u8 *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_raw_args.w;
    const char *literal = JsonV.put_raw_args.literal;

    // A member with no value is not a member (RFC 8259 sec 4)
    if (literal == EMBED_NULL || literal[0] == '\0')
    {
        w->ok = EMBED_FALSE;
        return;
    }
    json_value_prefix(w);
    json_put(w, literal);
}

void protocore_json_kv_str(const embed_u8 *work)
{
    protocore_json_writer *w = JsonV.kv_str_args.w;
    const char *k = JsonV.kv_str_args.k;
    const char *v = JsonV.kv_str_args.v;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_str_args.w = w;
    JsonV.put_str_args.v = v;
    protocore_json_put_str(work);
}
void protocore_json_kv_int(const embed_u8 *work)
{
    protocore_json_writer *w = JsonV.kv_int_args.w;
    const char *k = JsonV.kv_int_args.k;
    long v = JsonV.kv_int_args.v;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_int_args.w = w;
    JsonV.put_int_args.v = v;
    protocore_json_put_int(work);
}
void protocore_json_kv_uint(const embed_u8 *work)
{
    protocore_json_writer *w = JsonV.kv_uint_args.w;
    const char *k = JsonV.kv_uint_args.k;
    unsigned long v = JsonV.kv_uint_args.v;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_uint_args.w = w;
    JsonV.put_uint_args.v = v;
    protocore_json_put_uint(work);
}
void protocore_json_kv_bool(const embed_u8 *work)
{
    protocore_json_writer *w = JsonV.kv_bool_args.w;
    const char *k = JsonV.kv_bool_args.k;
    embed_bool v = JsonV.kv_bool_args.v;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_bool_args.w = w;
    JsonV.put_bool_args.v = v;
    protocore_json_put_bool(work);
}
void protocore_json_kv_null(const embed_u8 *work)
{
    protocore_json_writer *w = JsonV.kv_null_args.w;
    const char *k = JsonV.kv_null_args.k;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_null_args.w = w;
    protocore_json_put_null(work);
}
void protocore_json_kv_raw(const embed_u8 *work)
{
    protocore_json_writer *w = JsonV.kv_raw_args.w;
    const char *k = JsonV.kv_raw_args.k;
    const char *literal = JsonV.kv_raw_args.literal;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_raw_args.w = w;
    JsonV.put_raw_args.literal = literal;
    protocore_json_put_raw(work);
}

// ---------------------------------------------------------------------------
// Reader (top-level object members)
// ---------------------------------------------------------------------------

// The text that the reader walks: the next octet, and the terminator of the document. The terminator is readable. Thus
// each read of at[0] is in bounds.
typedef struct
{
    const char *at;
    const char *end;
} JsonText;

// One piece of a string: a run of the document with no escape, or the octets of one escape. A count of 0 is the end.
typedef struct
{
    const char *octets;
    embed_word count;
    char decoded[4]; // the UTF-8 form of one escape
} JsonPiece;

// The largest magnitude that get_int gives. The conversion of MMgr has the width of a word, and the caller takes a
// long. Either one can be the smaller, thus this is the smaller of the two bounds.
#define JSON_WORD_MAX ((embed_word) ~(embed_word)0u >> 1)
#define JSON_LONG_MAX (~0ul >> 1)
static const embed_word JSON_INT_MAX =
    ((embed_u64)JSON_LONG_MAX < (embed_u64)JSON_WORD_MAX) ? (embed_word)JSON_LONG_MAX : JSON_WORD_MAX;

// The octets that can come behind a number or a literal name, and the whitespace of RFC 8259 sec 2.
static const char JSON_AFTER_VALUE[] = " \t\r\n,]}";
static const char JSON_WHITESPACE[] = " \t\r\n";

static embed_word text_room(const JsonText *text)
{
    // Explicit cast takes a distance inside the document, which is not negative
    return (embed_word)(text->end - text->at);
}

// The count of octets at the start of @p text that @p set has.
static embed_word text_span(const JsonText *text, const char *set)
{
    return EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text->at, .cap = text_room(text), .other = set);
}

// The count of octets at the start of @p text that @p set does not have.
static embed_word text_span_not(const JsonText *text, const char *set)
{
    return EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = text->at, .cap = text_room(text), .other = set);
}

static void skip_whitespace(JsonText *text)
{
    text->at += text_span(text, JSON_WHITESPACE);
}

// Read the four hexadecimal digits at @p text into @p value, and step past them. False when they are not there.
static embed_bool json_hex4(JsonText *text, embed_u32 *value)
{
    if (text_span(text, "0123456789abcdefABCDEF") < 4u)
    {
        return EMBED_FALSE;
    }
    // Each digit is a step of the value. The low four bits of a letter are its place behind 9.
    *value = 0u;
    for (embed_word digit = 0u; digit < 4u; digit++)
    {
        // Explicit cast reads the digit with no sign
        const embed_u32 octet = (embed_u8)text->at[digit];
        *value = (*value << 4) | ((octet & 0x0Fu) + ((octet > (embed_u32)'9') ? 9u : 0u));
    }
    text->at += 4;
    return EMBED_TRUE;
}

// Write the code point @p point as UTF-8 to @p piece (RFC 3629 sec 3).
static void json_utf8(embed_u32 point, JsonPiece *piece)
{
    // The first octet has the high bits of the point behind a mark of the length. Each other octet has six bits.
    static const embed_u8 MARK[4] = {0x00u, 0xC0u, 0xE0u, 0xF0u};
    piece->count = (point < 0x80u) ? 1u : (point < 0x800u) ? 2u : (point < 0x10000u) ? 3u : 4u;
    for (embed_word octet = piece->count - 1u; octet > 0u; octet--)
    {
        // Explicit cast keeps the low six bits with their mark
        piece->decoded[octet] = (char)(0x80u | (point & 0x3Fu));
        point >>= 6;
    }
    // Explicit cast keeps the bits that the mark leaves free
    piece->decoded[0] = (char)(MARK[piece->count - 1u] | point);
}

// Decode the \u escape whose digits start at @p text. RFC 8259 sec 7: a point above U+FFFF is a pair of surrogates. A
// surrogate with no partner names no character, and gives U+FFFD. False for bad digits, and for U+0000, which ends a C
// text.
static embed_bool json_unicode(JsonText *text, JsonPiece *piece)
{
    embed_u32 point = 0u;
    if (!json_hex4(text, &point) || point == 0u)
    {
        return EMBED_FALSE;
    }
    if (point >= 0xD800u && point <= 0xDFFFu)
    {
        JsonText next = *text;
        embed_u32 low = 0u;
        embed_bool pair = point <= 0xDBFFu && text->at[0] == '\\' && text->at[1] == 'u';
        if (pair)
        {
            next.at += 2;
            pair = json_hex4(&next, &low) && low >= 0xDC00u && low <= 0xDFFFu;
        }
        if (pair)
        {
            text->at = next.at;
        }
        point = pair ? 0x10000u + ((point - 0xD800u) << 10) + (low - 0xDC00u) : 0xFFFDu;
    }
    json_utf8(point, piece);
    return EMBED_TRUE;
}

// Take the next piece of the string whose octets start at @p text. The end of the string gives a count of 0, and the
// step goes past the closing quote. False for a string with no end, and for an escape that RFC 8259 sec 7 does not
// have.
static embed_bool json_piece(JsonText *text, JsonPiece *piece)
{
    static const char ESCAPES[] = "\"\\/bfnrt";
    static const char MEANS[] = "\"\\/\b\f\n\r\t";
    piece->octets = text->at;
    piece->count = text_span_not(text, "\"\\");
    text->at += piece->count;
    if (piece->count != 0u)
    {
        return EMBED_TRUE;
    }
    if (text->at[0] != '\\')
    {
        const embed_bool closed = text->at[0] == '"';
        text->at += closed ? 1 : 0;
        return closed;
    }
    piece->octets = piece->decoded;
    text->at++;
    if (text->at[0] == 'u')
    {
        text->at++;
        return json_unicode(text, piece);
    }
    if (text->at[0] == '\0')
    {
        return EMBED_FALSE;
    }
    // Explicit cast gives the search the octet of the text, with no sign
    const char *const escape = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = ESCAPES, .cap = EMBED_SIZEOF(ESCAPES),
                                          .byte = (embed_u8)text->at[0]);
    if (escape == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    piece->decoded[0] = MEANS[escape - ESCAPES];
    piece->count = 1u;
    text->at++;
    return EMBED_TRUE;
}

// Step past the string at @p text, which starts at its opening quote. False when it has no end.
static embed_bool skip_string(JsonText *text)
{
    do
    {
        // The step goes past the opening quote, or past a backslash and the octet that it escapes
        text->at += (text->at[0] == '\\' && text_room(text) > 1u) ? 2 : 1;
        text->at += text_span_not(text, "\"\\");
    } while (text->at[0] == '\\');
    if (text->at[0] != '"')
    {
        return EMBED_FALSE;
    }
    text->at++;
    return EMBED_TRUE;
}

// Step past the value at @p text. False when it has no end. A bracket inside a string is not a bracket of the value.
static embed_bool skip_value(JsonText *text)
{
    embed_word depth = 0u;
    do
    {
        if (depth != 0u)
        {
            text->at += text_span_not(text, "\"{}[]");
        }
        switch (text->at[0])
        {
        case '"':
            if (!skip_string(text))
            {
                return EMBED_FALSE;
            }
            break;
        case '{':
        case '[':
            depth++;
            text->at++;
            break;
        case '}':
        case ']':
            if (depth == 0u)
            {
                return EMBED_FALSE;
            }
            depth--;
            text->at++;
            break;
        case '\0':
            return EMBED_FALSE;
        default:
            text->at += text_span_not(text, JSON_AFTER_VALUE); // a number or a literal name
            break;
        }
    } while (depth != 0u);
    return EMBED_TRUE;
}

// Step past the member name at @p text, which starts at its opening quote. The flag @p same tells whether the name is
// the @p key_len octets at @p key. RFC 8259 sec 8.3: the compare decodes each escape of the name. False when the name
// is no string.
static embed_bool json_name(JsonText *text, const char *key, embed_word key_len, embed_bool *same)
{
    embed_word matched = 0u;
    JsonPiece piece;
    *same = EMBED_TRUE;
    text->at++;
    do
    {
        if (!json_piece(text, &piece))
        {
            return EMBED_FALSE;
        }
        *same = *same && piece.count <= key_len - matched &&
                EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = piece.octets, .other = key + matched,
                           .cap = piece.count, .ci = EMBED_FALSE) == piece.count;
        matched += *same ? piece.count : 0u;
    } while (piece.count != 0u);
    *same = *same && matched == key_len;
    return EMBED_TRUE;
}

// Put @p value at the end of a text that is no JSON, and give false.
static embed_bool json_broken(JsonText *value)
{
    value->at = value->end;
    return EMBED_FALSE;
}

// Find the value of the member @p key in the object @p json, and put @p value at its first octet. False when the object
// does not have the member, and when the text up to it is no JSON. A whole object that does not have the member leaves
// @p value at the closing brace.
static embed_bool json_find_value(const char *json, const char *key, JsonText *value)
{
    if (json == EMBED_NULL || key == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    value->at = json;
    value->end = json + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = json, .cap = MMGR_CARCER_MAX);
    const embed_word key_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = MMGR_CARCER_MAX);
    skip_whitespace(value);
    char before = '{'; // each member has the opening brace or a comma in front of it
    while (value->at[0] == before)
    {
        embed_bool same = EMBED_FALSE;
        value->at++;
        skip_whitespace(value);
        if (before == '{' && value->at[0] == '}')
        {
            return EMBED_FALSE; // the object is empty
        }
        if (value->at[0] != '"' || !json_name(value, key, key_len, &same))
        {
            return json_broken(value);
        }
        skip_whitespace(value);
        if (value->at[0] != ':')
        {
            return json_broken(value);
        }
        value->at++;
        skip_whitespace(value);
        if (same)
        {
            return EMBED_TRUE;
        }
        if (!skip_value(value))
        {
            return json_broken(value);
        }
        skip_whitespace(value);
        before = ',';
    }
    return EMBED_FALSE;
}

// Give the string at @p text to the @p cap octets at @p out. False when it does not fit with its terminator.
static embed_bool json_copy_string(JsonText *text, char *out, embed_word cap)
{
    embed_word length = 0u;
    JsonPiece piece;
    text->at++;
    do
    {
        if (!json_piece(text, &piece) || piece.count >= cap - length)
        {
            return EMBED_FALSE;
        }
        if (piece.count != 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + length, .src = piece.octets, .bytes = piece.count);
            length += piece.count;
        }
    } while (piece.count != 0u);
    out[length] = '\0';
    return EMBED_TRUE;
}

void protocore_json_get_str(const embed_u8 *work)
{
    (void)work;
    char *out = JsonV.get_str_args.out;
    const embed_word out_cap = JsonV.get_str_args.out_cap;
    JsonText value;

    JsonV.ok = out != EMBED_NULL && out_cap != 0u &&
               json_find_value(JsonV.get_str_args.json, JsonV.get_str_args.key, &value) && value.at[0] == '"';
    if (JsonV.ok && !json_copy_string(&value, out, out_cap))
    {
        // A part of a string is another string. Thus the caller gets none.
        out[0] = '\0';
        JsonV.ok = EMBED_FALSE;
    }
}

// The length of the number or the literal name at @p value, or 0 when the document ends before the octet behind it.
static embed_word json_token(const JsonText *value)
{
    const embed_word length = text_span_not(value, JSON_AFTER_VALUE);
    return (length == text_room(value)) ? 0u : length;
}

void protocore_json_get_int(const embed_u8 *work)
{
    (void)work;
    long *out = JsonV.get_int_args.out;
    JsonText value;

    JsonV.ok = EMBED_FALSE;
    if (out == EMBED_NULL || !json_find_value(JsonV.get_int_args.json, JsonV.get_int_args.key, &value))
    {
        return;
    }
    // RFC 8259 sec 6: a minus, then digits with no zero in front of them. A fraction and an exponent make no integer
    // here.
    const embed_word length = json_token(&value);
    const embed_bool negative = value.at[0] == '-';
    value.at += negative ? 1 : 0;
    const embed_word digits = text_span(&value, "0123456789");
    if (digits == 0u || digits + (negative ? 1u : 0u) != length || (digits > 1u && value.at[0] == '0'))
    {
        return;
    }
    // The conversion gives all ones for a number past the word. Thus one compare refuses each number past the bound.
    const embed_word magnitude =
        EMBED_CALL(cellul.to_ulong_in, TransfiguroCfg, .src = value.at, .end = EMBED_NULL, .base = 10u);
    if (magnitude > JSON_INT_MAX)
    {
        return;
    }
    // Explicit cast keeps the magnitude, which the compare holds in a long
    *out = negative ? -(long)magnitude : (long)magnitude;
    JsonV.ok = EMBED_TRUE;
}

// True when the value of @p length octets at @p value is the literal name @p name of @p name_len octets.
static embed_bool json_literal(const JsonText *value, embed_word length, const char *name, embed_word name_len)
{
    return length == name_len && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = value->at, .other = name,
                                            .cap = name_len, .ci = EMBED_FALSE) == name_len;
}

void protocore_json_get_bool(const embed_u8 *work)
{
    (void)work;
    embed_bool *out = JsonV.get_bool_args.out;
    JsonText value;

    JsonV.ok = EMBED_FALSE;
    if (out == EMBED_NULL || !json_find_value(JsonV.get_bool_args.json, JsonV.get_bool_args.key, &value))
    {
        return;
    }
    const embed_word length = json_token(&value);
    const embed_bool is_true = json_literal(&value, length, "true", 4u);
    if (is_true || json_literal(&value, length, "false", 5u))
    {
        *out = is_true;
        JsonV.ok = EMBED_TRUE;
    }
}

// The count of octets that the number at @p value takes, or 0 when RFC 8259 sec 6 has no such number. A number has a
// minus, digits with no zero in front of them, a fraction, and an exponent. Only the digits are necessary.
static embed_word json_number(const JsonText *value)
{
    JsonText step = *value;
    step.at += (step.at[0] == '-') ? 1 : 0;
    const embed_word whole = text_span(&step, "0123456789");
    if (whole == 0u || (whole > 1u && step.at[0] == '0'))
    {
        return 0u;
    }
    step.at += whole;
    if (step.at[0] == '.')
    {
        step.at++;
        const embed_word fraction = text_span(&step, "0123456789");
        if (fraction == 0u)
        {
            return 0u;
        }
        step.at += fraction;
    }
    if (step.at[0] == 'e' || step.at[0] == 'E')
    {
        step.at++;
        step.at += (step.at[0] == '+' || step.at[0] == '-') ? 1 : 0;
        const embed_word exponent = text_span(&step, "0123456789");
        if (exponent == 0u)
        {
            return 0u;
        }
        step.at += exponent;
    }
    // Explicit cast takes a distance inside the document, which is not negative
    return (embed_word)(step.at - value->at);
}

void protocore_json_get_double(const embed_u8 *work)
{
    (void)work;
    double *out = JsonV.get_double_args.out;
    JsonText value;

    JsonV.ok = EMBED_FALSE;
    if (out == EMBED_NULL || !json_find_value(JsonV.get_double_args.json, JsonV.get_double_args.key, &value))
    {
        return;
    }
    const embed_word length = json_number(&value);
    if (length != 0u && length == json_token(&value))
    {
        *out = EMBED_CALL(cellul.to_double, TransfiguroCfg, .src = value.at, .end = EMBED_NULL);
        JsonV.ok = EMBED_TRUE;
    }
}

// The digits of a number, and how many of them are in front of its point after the exponent. That count can be below 0,
// and it can be past the last digit.
typedef struct
{
    const char *whole;
    embed_word whole_count;
    const char *fraction;
    embed_word fraction_count;
    embed_i64 places;
} JsonDigits;

// Past this magnitude an exponent only makes zeros. The bound keeps the sum of the places inside its type.
#define JSON_EXPONENT_MOST 0x3FFFFFFFu
// get_ceiling gives no magnitude above this one. One more digit fits into 63 bits then.
#define JSON_CEILING_MOST 9000000000000000000ULL
// The largest power of ten below that bound has this many zeros
#define JSON_CEILING_ZEROS 18u

// Take the number at @p value apart. The caller did the check with json_number, thus each part has its digits.
static JsonDigits json_digits(const JsonText *value)
{
    static const char DIGITS[] = "0123456789";
    JsonText step = *value;
    JsonDigits digits = {.whole = step.at, .whole_count = text_span(&step, DIGITS), .fraction = step.at};
    step.at += digits.whole_count;
    if (step.at[0] == '.')
    {
        step.at++;
        digits.fraction = step.at;
        digits.fraction_count = text_span(&step, DIGITS);
        step.at += digits.fraction_count;
    }
    digits.places = (embed_i64)digits.whole_count; // explicit cast: a count inside the document
    if (step.at[0] == 'e' || step.at[0] == 'E')
    {
        const embed_bool down = (embed_bool)(step.at[1] == '-');
        step.at += (down || step.at[1] == '+') ? 2 : 1;
        const embed_word read =
            EMBED_CALL(cellul.to_ulong_in, TransfiguroCfg, .src = step.at, .end = EMBED_NULL, .base = 10u);
        // Explicit cast: the bound has 30 bits
        const embed_i64 exponent = (embed_i64)(read < JSON_EXPONENT_MOST ? read : JSON_EXPONENT_MOST);
        digits.places += down ? -exponent : exponent;
    }
    return digits;
}

// True when each of the @p count digits at @p digits is 0.
static embed_bool json_zeros(const char *digits, embed_word count)
{
    return (embed_bool)(EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = digits, .cap = count, .other = "0") == count);
}

void protocore_json_get_ceiling(const embed_u8 *work)
{
    (void)work;
    embed_i64 *const out = JsonV.get_ceiling_args.out;
    JsonText value;

    JsonV.ok = EMBED_FALSE;
    if (out == EMBED_NULL || !json_find_value(JsonV.get_ceiling_args.json, JsonV.get_ceiling_args.key, &value))
    {
        return;
    }
    const embed_word length = json_number(&value);
    if (length == 0u || length != json_token(&value))
    {
        return;
    }
    const embed_bool negative = (embed_bool)(value.at[0] == '-');
    value.at += negative ? 1 : 0;
    JsonDigits digits = json_digits(&value);
    digits.places += (embed_i64)JsonV.get_ceiling_args.decimals; // explicit cast: a count below 256
    const embed_word count = digits.whole_count + digits.fraction_count;
    // Explicit cast: a count of places that is not below 0
    const embed_u64 places = digits.places > 0 ? (embed_u64)digits.places : 0u;
    const embed_word taken = places < count ? (embed_word)places : count; // explicit cast: below the count
    embed_u64 total = 0u;
    // Each digit is a step of the value
    for (embed_word at = 0u; at < taken; at++)
    {
        if (total > JSON_CEILING_MOST / 10u)
        {
            return;
        }
        const char digit = at < digits.whole_count ? digits.whole[at] : digits.fraction[at - digits.whole_count];
        total = total * 10u + (embed_u64)(digit - '0'); // explicit cast: a digit is 0 to 9
    }
    // A place behind the last digit has a 0. A number of 20 digits or more is past the bound.
    const embed_u64 zeros = total != 0u ? places - taken : 0u;
    if (zeros > JSON_CEILING_ZEROS)
    {
        return;
    }
    for (embed_u64 at = 0u; at < zeros; at++)
    {
        if (total > JSON_CEILING_MOST / 10u)
        {
            return;
        }
        total *= 10u;
    }
    // The digits behind the point round a positive number up. A negative one loses them.
    const embed_word whole_taken = taken < digits.whole_count ? taken : digits.whole_count;
    const embed_word fraction_taken = taken - whole_taken;
    const embed_bool exact =
        (embed_bool)(json_zeros(digits.whole + whole_taken, digits.whole_count - whole_taken) &&
                     json_zeros(digits.fraction + fraction_taken, digits.fraction_count - fraction_taken));
    // Explicit casts: the magnitude is below 2^63
    *out = negative ? -(embed_i64)total : (embed_i64)total + (exact ? 0 : 1);
    JsonV.ok = EMBED_TRUE;
}

void protocore_json_lacks(const embed_u8 *work)
{
    (void)work;
    JsonText value = {"", ""}; // a call with no document has no closing brace
    JsonV.ok = !json_find_value(JsonV.lacks_args.json, JsonV.lacks_args.key, &value) && value.at[0] == '}';
}

/** @brief The operands and the outcome. */
JsonVars JsonV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_JSON
