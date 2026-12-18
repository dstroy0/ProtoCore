// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file json.c
 * @brief Implementation of the zero-heap JSON writer and top-level reader.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_JSON

#include "cellularum_laboro/cellularum_laboro.h"
#include "json.h"
#include "shared/hex/hex.h"            // PROTOCORE_HEX: the shared digit tables
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

// Longest member name protocore_json_find_member will scan for.
#define JSON_KEY_MAX 256

// ---------------------------------------------------------------------------
// protocore_json_writer
// ---------------------------------------------------------------------------

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_json_key(const uint8_t *work);
void protocore_json_put_bool(const uint8_t *work);
void protocore_json_put_int(const uint8_t *work);
void protocore_json_put_null(const uint8_t *work);
void protocore_json_put_raw(const uint8_t *work);
void protocore_json_put_str(const uint8_t *work);
void protocore_json_put_uint(const uint8_t *work);

void protocore_json_init(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.init_args.w;
    char *buf = JsonV.init_args.buf;
    size_t cap = JsonV.init_args.cap;

    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != NULL && cap >= 1) ? EMBED_TRUE : EMBED_FALSE;
    w->after_key = EMBED_FALSE;
    w->depth = 0;
    for (size_t i = 0; i < JSON_MAX_DEPTH; i++)
    {
        w->need_comma[i] = EMBED_FALSE;
    }
    if (w->ok)
    {
        w->buf[0] = '\0';
    }
}

static void json_put(protocore_json_writer *w, char c)
{
    if (!w->ok)
    {
        return;
    }
    if (w->len + 1 >= w->cap) // leave room for the NUL
    {
        w->ok = EMBED_FALSE;
        return;
    }
    w->buf[w->len++] = c;
    w->buf[w->len] = '\0';
}

static void json_emit_raw(protocore_json_writer *w, const char *s)
{
    if (!s)
    {
        return;
    }
    for (; *s; s++)
    {
        json_put(w, *s);
    }
}

static void json_put_escaped(protocore_json_writer *w, const char *s)
{
    if (!s)
    {
        return;
    }
    for (; *s; s++)
    {
        unsigned char c = (unsigned char)*s;
        switch (c)
        {
        case '"':
            json_put(w, '\\');
            json_put(w, '"');
            break;
        case '\\':
            json_put(w, '\\');
            json_put(w, '\\');
            break;
        case '\n':
            json_put(w, '\\');
            json_put(w, 'n');
            break;
        case '\r':
            json_put(w, '\\');
            json_put(w, 'r');
            break;
        case '\t':
            json_put(w, '\\');
            json_put(w, 't');
            break;
        case '\b':
            json_put(w, '\\');
            json_put(w, 'b');
            break;
        case '\f':
            json_put(w, '\\');
            json_put(w, 'f');
            break;
        default:
            if (c < 0x20)
            {
                // Control char -> \u00XX
                json_put(w, '\\');
                json_put(w, 'u');
                json_put(w, '0');
                json_put(w, '0');
                json_put(w, PROTOCORE_HEX.lower[(c >> 4) & 0x0f]);
                json_put(w, PROTOCORE_HEX.lower[c & 0x0f]);
            }
            else
            {
                json_put(w, (char)c);
            }
            break;
        }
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
        size_t lvl = (size_t)(w->depth - 1);
        if (w->need_comma[lvl])
        {
            json_put(w, ',');
        }
        w->need_comma[lvl] = EMBED_TRUE;
    }
}

static void json_push(protocore_json_writer *w, char open)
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
        w->ok = EMBED_FALSE; // nesting too deep
    }
}

static void json_pop(protocore_json_writer *w, char close)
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

void protocore_json_begin_object(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.begin_object_args.w;

    json_push(w, '{');
}
void protocore_json_end_object(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.end_object_args.w;

    json_pop(w, '}');
}
void protocore_json_begin_array(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.begin_array_args.w;

    json_push(w, '[');
}
void protocore_json_end_array(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.end_array_args.w;

    json_pop(w, ']');
}

void protocore_json_key(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.key_args.w;
    const char *k = JsonV.key_args.k;

    json_value_prefix(w);
    json_put(w, '"');
    json_put_escaped(w, k);
    json_put(w, '"');
    json_put(w, ':');
    w->after_key = EMBED_TRUE; // suppress the following value's own comma
}

void protocore_json_put_str(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_str_args.w;
    const char *v = JsonV.put_str_args.v;

    json_value_prefix(w);
    json_put(w, '"');
    json_put_escaped(w, v);
    json_put(w, '"');
}

void protocore_json_put_int(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_int_args.w;
    long v = JsonV.put_int_args.v;

    char tmp[24];
    size_t sb_tmp = 0;
    sb_tmp = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = tmp, .cap = sizeof(tmp), .at = sb_tmp,
                        .sval = (int64_t)(v));
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = tmp, .cap = sizeof(tmp), .at = sb_tmp) == 0)
    {
        tmp[0] = '\0';
    }
    json_value_prefix(w);
    json_emit_raw(w, tmp);
}

void protocore_json_put_uint(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_uint_args.w;
    unsigned long v = JsonV.put_uint_args.v;

    char tmp[24];
    size_t sb_tmp2 = 0;
    sb_tmp2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = tmp, .cap = sizeof(tmp), .at = sb_tmp2,
                         .val = (uint32_t)(v));
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = tmp, .cap = sizeof(tmp), .at = sb_tmp2) == 0)
    {
        tmp[0] = '\0';
    }
    json_value_prefix(w);
    json_emit_raw(w, tmp);
}

void protocore_json_put_bool(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_bool_args.w;
    embed_bool v = JsonV.put_bool_args.v;

    json_value_prefix(w);
    json_emit_raw(w, v ? "true" : "false");
}

void protocore_json_put_null(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_null_args.w;

    json_value_prefix(w);
    json_emit_raw(w, "null");
}

void protocore_json_put_raw(const uint8_t *work)
{
    (void)work;
    protocore_json_writer *w = JsonV.put_raw_args.w;
    const char *literal = JsonV.put_raw_args.literal;

    json_value_prefix(w);
    json_emit_raw(w, literal);
}

void protocore_json_kv_str(const uint8_t *work)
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
void protocore_json_kv_int(const uint8_t *work)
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
void protocore_json_kv_uint(const uint8_t *work)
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
void protocore_json_kv_bool(const uint8_t *work)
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
void protocore_json_kv_null(const uint8_t *work)
{
    protocore_json_writer *w = JsonV.kv_null_args.w;
    const char *k = JsonV.kv_null_args.k;

    JsonV.key_args.w = w;
    JsonV.key_args.k = k;
    protocore_json_key(work);
    JsonV.put_null_args.w = w;
    protocore_json_put_null(work);
}
void protocore_json_kv_raw(const uint8_t *work)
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

static embed_bool is_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static const char *skip_ws(const char *p)
{
    while (*p && is_ws(*p))
    {
        p++;
    }
    return p;
}

// p points at the opening quote; returns the pointer just past the closing quote
// (or at the terminating NUL if unterminated). Honors backslash escapes.
static const char *skip_string(const char *p)
{
    p++; // opening quote
    while (*p)
    {
        if (*p == '\\' && p[1])
        {
            p += 2;
            continue;
        }
        if (*p == '"')
        {
            return p + 1;
        }
        p++;
    }
    return p;
}

// Skip one JSON object or array at p to the bracket that closes it. A string inside it may hold brackets. Returns the
// pointer just past the close, or the terminator of an unterminated container.
static const char *skip_container(const char *p)
{
    const char open = *p;
    const char close = (open == '{') ? '}' : ']';
    int depth = 0;
    while (*p)
    {
        if (*p == '"')
        {
            p = skip_string(p);
            continue;
        }
        if (*p == open)
        {
            depth++;
        }
        else if (*p == close)
        {
            depth--;
            if (depth == 0)
            {
                return p + 1;
            }
        }
        p++;
    }
    return p;
}

// Skip one JSON value starting at p (ws already consumed). Returns the pointer
// just past the value.
static const char *skip_value(const char *p)
{
    if (*p == '"')
    {
        return skip_string(p);
    }
    if (*p == '{' || *p == '[')
    {
        return skip_container(p);
    }
    // primitive: number / true / false / null
    while (*p && *p != ',' && *p != '}' && *p != ']' && !is_ws(*p))
    {
        p++;
    }
    return p;
}

// Locate the value of a top-level @p key in object @p json. Returns a pointer to
// the first character of the value (ws-skipped), or NULL if not found.
static const char *json_find_value(const char *json, const char *key)
{
    if (!json || !key)
    {
        return NULL;
    }
    const char *p = skip_ws(json);
    if (*p != '{')
    {
        return NULL;
    }
    p++; // into the object

    size_t keylen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = JSON_KEY_MAX);
    while (EMBED_TRUE)
    {
        p = skip_ws(p);
        if (*p == '}' || *p == '\0')
        {
            return NULL;
        }
        if (*p != '"')
        {
            return NULL; // expected a member name
        }

        const char *kstart = p + 1;
        const char *kend = skip_string(p); // just past closing quote
        size_t klen = (kend > kstart) ? (size_t)((kend - 1) - kstart) : 0;
        embed_bool match = (klen == keylen) && (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = kstart, .other = key,
                                                           .cap = klen, .ci = EMBED_FALSE) == klen);

        p = skip_ws(kend);
        if (*p != ':')
        {
            return NULL;
        }
        p = skip_ws(p + 1);

        if (match)
        {
            return p;
        }

        p = skip_value(p);
        p = skip_ws(p);
        if (*p == ',')
        {
            p++;
            continue;
        }
        return NULL; // '}' or malformed
    }
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

EMBED_ENUM_BYTE(JsonEsc,
                JSON_ESC_LITERAL_C, // *c_out holds one char for the caller's common write path
                JSON_ESC_EMITTED,   // UTF-8 bytes already written to out; caller advances p and continues
                JSON_ESC_TRUNCATED  // sequence would overflow out_cap; caller returns
);

// Decode a \uXXXX sequence with p at the 'u'. A high surrogate (0xD800..0xDBFF) followed by a low
// surrogate combines into one code point (0x10000..0x10FFFF); an unpaired/lone surrogate becomes
// U+FFFD. On success returns the code point and leaves p on the last consumed byte. Returns -1 for
// malformed / short hex, leaving p unchanged so the caller emits a literal '?'.
// Read the four hex digits at src[0..3] into a 16-bit value; -1 if any is absent or non-hex.
static int json_hex4(const char *src)
{
    int h0 = src[0] ? hex_val(src[0]) : -1;
    int h1 = (h0 >= 0 && src[1]) ? hex_val(src[1]) : -1;
    int h2 = (h1 >= 0 && src[2]) ? hex_val(src[2]) : -1;
    int h3 = (h2 >= 0 && src[3]) ? hex_val(src[3]) : -1;
    if (h3 < 0)
    {
        return -1;
    }
    return (h0 << 12) | (h1 << 8) | (h2 << 4) | h3;
}

static long json_decode_u(const char **pp)
{
    const char *p = *pp;      // advanced locally, published back to the caller on the success path
    int v = json_hex4(p + 1); // p at 'u'; the four hex digits are p[1..4]
    if (v < 0)
    {
        return -1;
    }
    unsigned cp = (unsigned)v;
    p += 4; // consume the four hex digits (p now at the last one)
    if (cp >= 0xD800 && cp <= 0xDBFF)
    {
        // A high surrogate pairs with a following \uXXXX low surrogate (0xDC00..0xDFFF).
        int lo = (p[1] == '\\' && p[2] == 'u') ? json_hex4(p + 3) : -1;
        if (lo >= 0xDC00 && lo <= 0xDFFF)
        {
            cp = 0x10000u + ((cp - 0xD800u) << 10) + ((unsigned)lo - 0xDC00u);
            p += 6; // consume the low surrogate's \uXXXX too
        }
        else
        {
            cp = 0xFFFDu; // unpaired high surrogate
        }
    }
    else if (cp >= 0xDC00 && cp <= 0xDFFF)
    {
        cp = 0xFFFDu; // lone low surrogate
    }
    *pp = p;
    return (long)cp;
}

// Encode code point cp as UTF-8 into out at *i (bounded by out_cap): <= 0x7F one byte, then 2/3/4
// bytes. Returns EMITTED on success, or TRUNCATED (writing a NUL) if the whole sequence will not fit.
static JsonEsc json_emit_utf8(unsigned cp, char *out, size_t *i, size_t out_cap)
{
    unsigned char u8[4];
    int un;
    if (cp < 0x80u)
    {
        u8[0] = (unsigned char)cp;
        un = 1;
    }
    else if (cp < 0x800u)
    {
        u8[0] = (unsigned char)(0xC0u | (cp >> 6));
        u8[1] = (unsigned char)(0x80u | (cp & 0x3Fu));
        un = 2;
    }
    else if (cp < 0x10000u)
    {
        u8[0] = (unsigned char)(0xE0u | (cp >> 12));
        u8[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        u8[2] = (unsigned char)(0x80u | (cp & 0x3Fu));
        un = 3;
    }
    else
    {
        u8[0] = (unsigned char)(0xF0u | (cp >> 18));
        u8[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
        u8[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        u8[3] = (unsigned char)(0x80u | (cp & 0x3Fu));
        un = 4;
    }
    if (*i + (size_t)un >= out_cap)
    {
        out[*i] = '\0'; // the whole UTF-8 sequence must fit; truncate cleanly
        return JSON_ESC_TRUNCATED;
    }
    for (int k = 0; k < un; k++)
    {
        out[(*i)++] = (char)u8[k];
    }
    return JSON_ESC_EMITTED;
}

// Decode one JSON string escape. On entry p points at the escape char (just past the '\'). Simple
// escapes and malformed \u yield LITERAL_C (resolved char in *c_out); a valid \uXXXX emits its UTF-8
// bytes directly (EMITTED) or reports TRUNCATED when the whole sequence will not fit. p is left on
// the last consumed byte so the caller can advance past it uniformly.
static JsonEsc json_decode_escape(const char **p, char *out, size_t *i, size_t out_cap, char *c_out)
{
    switch (**p)
    {
    case 'n':
        *c_out = '\n';
        return JSON_ESC_LITERAL_C;
    case 't':
        *c_out = '\t';
        return JSON_ESC_LITERAL_C;
    case 'r':
        *c_out = '\r';
        return JSON_ESC_LITERAL_C;
    case 'b':
        *c_out = '\b';
        return JSON_ESC_LITERAL_C;
    case 'f':
        *c_out = '\f';
        return JSON_ESC_LITERAL_C;
    case '"':
        *c_out = '"';
        return JSON_ESC_LITERAL_C;
    case '\\':
        *c_out = '\\';
        return JSON_ESC_LITERAL_C;
    case '/':
        *c_out = '/';
        return JSON_ESC_LITERAL_C;
    case 'u':
        break; // \uXXXX handled below
    default:
        *c_out = **p;
        return JSON_ESC_LITERAL_C;
    }

    // \uXXXX -> UTF-8. <= 0x7F stays one byte; 0x80..0x7FF / 0x800..0xFFFF and (via a surrogate pair)
    // 0x10000..0x10FFFF emit 2/3/4 bytes. Malformed / short hex -> '?', rescanned as literals.
    long cp = json_decode_u(p);
    if (cp < 0)
    {
        *c_out = '?';
        return JSON_ESC_LITERAL_C;
    }
    return json_emit_utf8((unsigned)cp, out, i, out_cap);
}

void protocore_json_get_str(const uint8_t *work)
{
    (void)work;
    const char *json = JsonV.get_str_args.json;
    const char *key = JsonV.get_str_args.key;
    char *out = JsonV.get_str_args.out;
    size_t out_cap = JsonV.get_str_args.out_cap;

    if (!out || out_cap == 0)
    {
        JsonV.ok = EMBED_FALSE;
        return;
    }
    const char *v = json_find_value(json, key);
    if (!v || *v != '"')
    {
        JsonV.ok = EMBED_FALSE;
        return;
    }

    const char *p = v + 1;
    size_t i = 0;
    while (*p && *p != '"')
    {
        char c = *p;
        if (c == '\\' && p[1])
        {
            p++;
            JsonEsc r = json_decode_escape(&p, out, &i, out_cap, &c);
            if (r == JSON_ESC_TRUNCATED)
            {
                JsonV.ok = EMBED_TRUE;
                return;
            }
            if (r == JSON_ESC_EMITTED)
            {
                p++; // past the last consumed hex digit
                continue;
            }
        }
        if (i + 1 < out_cap)
        {
            out[i++] = c;
        }
        else
        {
            out[i] = '\0'; // truncate to capacity
            JsonV.ok = EMBED_TRUE;
            return;
        }
        p++;
    }
    out[i] = '\0';
    JsonV.ok = EMBED_TRUE;
}

void protocore_json_get_int(const uint8_t *work)
{
    (void)work;
    const char *json = JsonV.get_int_args.json;
    const char *key = JsonV.get_int_args.key;
    long *out = JsonV.get_int_args.out;

    if (!out)
    {
        JsonV.ok = EMBED_FALSE;
        return;
    }
    const char *v = json_find_value(json, key);
    if (!v || *v == '"') // must be a bare number, not a string
    {
        JsonV.ok = EMBED_FALSE;
        return;
    }
    const char *end = NULL;
    long val = EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = v, .end = &end);
    if (end == v)
    {
        JsonV.ok = EMBED_FALSE; // no digits parsed
        return;
    }
    *out = val;
    JsonV.ok = EMBED_TRUE;
}

void protocore_json_get_bool(const uint8_t *work)
{
    (void)work;
    const char *json = JsonV.get_bool_args.json;
    const char *key = JsonV.get_bool_args.key;
    embed_bool *out = JsonV.get_bool_args.out;

    if (!out)
    {
        JsonV.ok = EMBED_FALSE;
        return;
    }
    const char *v = json_find_value(json, key);
    if (!v)
    {
        JsonV.ok = EMBED_FALSE;
        return;
    }
    if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = v, .other = "true", .cap = 4, .ci = EMBED_FALSE) &&
        (v[4] == '\0' || v[4] == ',' || v[4] == '}' || v[4] == ']' || is_ws(v[4])))
    {
        *out = EMBED_TRUE;
        JsonV.ok = EMBED_TRUE;
        return;
    }
    if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = v, .other = "false", .cap = 5, .ci = EMBED_FALSE) &&
        (v[5] == '\0' || v[5] == ',' || v[5] == '}' || v[5] == ']' || is_ws(v[5])))
    {
        *out = EMBED_FALSE;
        JsonV.ok = EMBED_TRUE;
        return;
    }
    JsonV.ok = EMBED_FALSE;
}

/** @brief The operands and the outcome. */
JsonVars JsonV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_JSON
