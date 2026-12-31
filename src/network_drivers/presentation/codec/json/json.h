// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file json.h
 * @brief Layer 6 (Presentation) - zero-heap JSON: a bounded writer and top-level reader.
 *
 * A small JSON helper for the usual IoT shapes: an object of strings, numbers and booleans, with a bounded count of
 * open containers. It allocates nothing. The writer formats into a buffer of the caller, and the reader scans a
 * document in place. For a full DOM use ArduinoJson, which allocates on the heap.
 *
 * ## Writing
 * @code
 *   char buf[128];
 *   protocore_json_writer w;
 *   JsonV.init_args.w = &w;
 *   JsonV.init_args.buf = buf;
 *   JsonV.init_args.cap = EMBED_SIZEOF(buf);
 *   Json.init(work);
 *   JsonV.begin_object_args.w = &w;
 *   Json.begin_object(work);
 *   JsonV.kv_int_args.w = &w;
 *   JsonV.kv_int_args.k = "count";
 *   JsonV.kv_int_args.v = 3;
 *   Json.kv_int(work);
 *   JsonV.end_object_args.w = &w;
 *   Json.end_object(work);
 *   if (protocore_json_ok(&w)) send_text(conn, 200, "application/json", protocore_json_c_str(&w)); // {"count":3}
 * @endcode
 *
 * ## Reading (the members of the outer object)
 * @code
 *   char ssid[33];
 *   JsonV.get_str_args.json = body;
 *   JsonV.get_str_args.key = "ssid";
 *   JsonV.get_str_args.out = ssid;
 *   JsonV.get_str_args.out_cap = EMBED_SIZEOF(ssid);
 *   Json.get_str(work);
 *   if (JsonV.ok) { ... }
 * @endcode
 *
 * The reader gives a value whole or not at all. A string that does not fit, or that has no closing quote, gives an
 * empty text and ok false. A number with a fraction, with an exponent or past a long gives ok false.
 */

#ifndef PROTOCORE_JSON_H
#define PROTOCORE_JSON_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_JSON

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/**
 * @brief Builds a JSON document into a fixed caller buffer, no heap.
 *
 * The writer puts the commas, the quotes and the escapes. A piece that does not fit ends the document. More open
 * containers than JSON_MAX_DEPTH end it too. The call protocore_json_ok() is then false. The call
 * protocore_json_c_str() gives the pieces before that one, with a NUL at their end.
 *
 * The caller owns the struct and the buffer. Its members are for the writer alone: a caller uses the calls below.
 */
typedef struct
{
    char *buf;
    embed_word cap;
    embed_word len;
    embed_bool ok;
    embed_bool after_key;                  // a key is in front of the next value, which has no comma
    embed_u8 depth;                        // open containers
    embed_bool need_comma[JSON_MAX_DEPTH]; // for each open container: it has an item
} protocore_json_writer;

/** @brief False after any overflow / structural error. */
EMBED_INLINE embed_bool protocore_json_ok(const protocore_json_writer *w)
{
    return w->ok;
}

/** @brief Bytes written so far (excludes the NUL). */
EMBED_INLINE embed_word protocore_json_length(const protocore_json_writer *w)
{
    return w->len;
}

/** @brief NUL-terminated output (truncated if !protocore_json_ok()). */
EMBED_INLINE const char *protocore_json_c_str(const protocore_json_writer *w)
{
    return w->buf;
}

/** @brief What init takes: w, buf, cap. */
typedef struct
{
    protocore_json_writer *w;
    char *buf;
    embed_word cap;
} JsonInitArgs;

/** @brief What begin_object takes: w. */
typedef struct
{
    protocore_json_writer *w;
} JsonBeginObjectArgs;

/** @brief What end_object takes: w. */
typedef struct
{
    protocore_json_writer *w;
} JsonEndObjectArgs;

/** @brief What begin_array takes: w. */
typedef struct
{
    protocore_json_writer *w;
} JsonBeginArrayArgs;

/** @brief What end_array takes: w. */
typedef struct
{
    protocore_json_writer *w;
} JsonEndArrayArgs;

/** @brief What key takes: w, k. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
} JsonKeyArgs;

/** @brief What put_str takes: w, v. */
typedef struct
{
    protocore_json_writer *w;
    const char *v;
} JsonPutStrArgs;

/** @brief What put_int takes: w, v. */
typedef struct
{
    protocore_json_writer *w;
    long v;
} JsonPutIntArgs;

/** @brief What put_uint takes: w, v. */
typedef struct
{
    protocore_json_writer *w;
    unsigned long v;
} JsonPutUintArgs;

/** @brief What put_bool takes: w, v. */
typedef struct
{
    protocore_json_writer *w;
    embed_bool v;
} JsonPutBoolArgs;

/** @brief What put_null takes: w. */
typedef struct
{
    protocore_json_writer *w;
} JsonPutNullArgs;

/** @brief What put_raw takes: w, literal. */
typedef struct
{
    protocore_json_writer *w;
    const char *literal;
} JsonPutRawArgs;

/** @brief What kv_str takes: w, k, v. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
    const char *v;
} JsonKvStrArgs;

/** @brief What kv_int takes: w, k, v. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
    long v;
} JsonKvIntArgs;

/** @brief What kv_uint takes: w, k, v. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
    unsigned long v;
} JsonKvUintArgs;

/** @brief What kv_bool takes: w, k, v. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
    embed_bool v;
} JsonKvBoolArgs;

/** @brief What kv_null takes: w, k. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
} JsonKvNullArgs;

/** @brief What kv_raw takes: w, k, literal. */
typedef struct
{
    protocore_json_writer *w;
    const char *k;
    const char *literal;
} JsonKvRawArgs;

/** @brief What get_str takes: json, key, out, out_cap. */
typedef struct
{
    const char *json;
    const char *key;
    char *out;
    embed_word out_cap;
} JsonGetStrArgs;

/** @brief What get_int takes: json, key, out. */
typedef struct
{
    const char *json;
    const char *key;
    long *out;
} JsonGetIntArgs;

/** @brief What get_bool takes: json, key, out. */
typedef struct
{
    const char *json;
    const char *key;
    embed_bool *out;
} JsonGetBoolArgs;

/** @brief What get_double takes: json, key, out. */
typedef struct
{
    const char *json;
    const char *key;
    double *out;
} JsonGetDoubleArgs;

/** @brief What get_ceiling takes: json, key, out, decimals. With 3 decimals, the result is in thousandths. */
typedef struct
{
    const char *json;
    const char *key;
    embed_i64 *out;
    embed_u8 decimals;
} JsonGetCeilingArgs;

/** @brief What lacks takes: json, key. */
typedef struct
{
    const char *json;
    const char *key;
} JsonLacksArgs;

/**
 * @brief Layer 6 (Presentation) - zero-heap JSON: a bounded writer and top-level reader.
 *
 * A caller sets the members that a call takes. It then calls through ::Json with a borrow, and reads the outcome off
 * ::JsonV.
 *
 * @code{.c}
 *   JsonV.init_args.w = ...;
 *   JsonV.init_args.buf = ...;
 *   JsonV.init_args.cap = ...;
 *   Json.init(work);
 * @endcode
 *
 * @var JsonVars::init_args
 *                           what init takes: w, buf, cap
 * @var JsonVars::begin_object_args
 *                                   what begin_object takes: w
 * @var JsonVars::end_object_args
 *                                 what end_object takes: w
 * @var JsonVars::begin_array_args
 *                                  what begin_array takes: w
 * @var JsonVars::end_array_args
 *                                what end_array takes: w
 * @var JsonVars::key_args
 *                          what key takes: w, k
 * @var JsonVars::put_str_args
 *                              what put_str takes: w, v
 * @var JsonVars::put_int_args
 *                              what put_int takes: w, v
 * @var JsonVars::put_uint_args
 *                               what put_uint takes: w, v
 * @var JsonVars::put_bool_args
 *                               what put_bool takes: w, v
 * @var JsonVars::put_null_args
 *                               what put_null takes: w
 * @var JsonVars::put_raw_args
 *                              what put_raw takes: w, literal
 * @var JsonVars::kv_str_args
 *                             what kv_str takes: w, k, v
 * @var JsonVars::kv_int_args
 *                             what kv_int takes: w, k, v
 * @var JsonVars::kv_uint_args
 *                              what kv_uint takes: w, k, v
 * @var JsonVars::kv_bool_args
 *                              what kv_bool takes: w, k, v
 * @var JsonVars::kv_null_args
 *                              what kv_null takes: w, k
 * @var JsonVars::kv_raw_args
 *                             what kv_raw takes: w, k, literal
 * @var JsonVars::get_str_args
 *                              what get_str takes: json, key, out, out_cap
 * @var JsonVars::get_int_args
 *                              what get_int takes: json, key, out
 * @var JsonVars::get_bool_args
 *                               what get_bool takes: json, key, out
 * @var JsonVars::get_double_args
 *                                 what get_double takes: json, key, out
 * @var JsonVars::get_ceiling_args
 *                                  what get_ceiling takes: json, key, out, decimals
 * @var JsonVars::lacks_args
 *                            what lacks takes: json, key
 * @var JsonVars::ok
 *                    a call's true/false outcome
 * @var JsonNs::init
 *                    bind the writer to a buffer of the caller. The capacity has room for the NUL
 * @var JsonNs::begin_object
 *                            open `{`, as a value or an element where that applies
 * @var JsonNs::end_object
 *                          close `}`
 * @var JsonNs::begin_array
 *                           open `[`
 * @var JsonNs::end_array
 *                         close `]`
 * @var JsonNs::key
 *                   an object member name (`"k":`); one value call follows it
 * @var JsonNs::put_str
 *                       a quoted, escaped string value
 * @var JsonNs::put_int
 *                       a signed integer value
 * @var JsonNs::put_uint
 *                        an unsigned integer value
 * @var JsonNs::put_bool
 *                        `true` or `false`
 * @var JsonNs::put_null
 *                        `null`
 * @var JsonNs::put_raw
 *                       a pre-formatted literal, verbatim
 * @var JsonNs::kv_str
 *                      `"k":"v"`, escaped
 * @var JsonNs::kv_int
 *                      `"k":<int>`
 * @var JsonNs::kv_uint
 *                       `"k":<uint>`
 * @var JsonNs::kv_bool
 *                       `"k":true|false`
 * @var JsonNs::kv_null
 *                       `"k":null`
 * @var JsonNs::kv_raw
 *                      `"k":<literal>`
 * @var JsonNs::get_str
 *                       a top-level string member, unescaped into out and bounded by
 * @var JsonNs::get_int
 *                       a top-level member that parses as an integer
 * @var JsonNs::get_bool
 *                        a top-level member that is a JSON boolean
 * @var JsonNs::get_double
 *                          a top-level member that is a JSON number
 * @var JsonNs::get_ceiling
 *                           the smallest integer that is not below a top-level member that is a JSON number. It
 *                           comes from the digits, with no float between. The call refuses a result past 9 * 10^18
 * @var JsonNs::lacks
 *                     true when the document is a whole object that does not have the member. A get that fails and a
 *                     lacks that fails name a member that is there with another value, or a text that is no JSON
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    JsonInitArgs init_args;
    JsonBeginObjectArgs begin_object_args;
    JsonEndObjectArgs end_object_args;
    JsonBeginArrayArgs begin_array_args;
    JsonEndArrayArgs end_array_args;
    JsonKeyArgs key_args;
    JsonPutStrArgs put_str_args;
    JsonPutIntArgs put_int_args;
    JsonPutUintArgs put_uint_args;
    JsonPutBoolArgs put_bool_args;
    JsonPutNullArgs put_null_args;
    JsonPutRawArgs put_raw_args;
    JsonKvStrArgs kv_str_args;
    JsonKvIntArgs kv_int_args;
    JsonKvUintArgs kv_uint_args;
    JsonKvBoolArgs kv_bool_args;
    JsonKvNullArgs kv_null_args;
    JsonKvRawArgs kv_raw_args;
    JsonGetStrArgs get_str_args;
    JsonGetIntArgs get_int_args;
    JsonGetBoolArgs get_bool_args;
    JsonGetDoubleArgs get_double_args;
    JsonGetCeilingArgs get_ceiling_args;
    JsonLacksArgs lacks_args;
    embed_bool ok;
} JsonVars;

/** @brief The operands and the outcome. */
extern JsonVars JsonV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
    void (*const begin_object)(const embed_u8 *work);
    void (*const end_object)(const embed_u8 *work);
    void (*const begin_array)(const embed_u8 *work);
    void (*const end_array)(const embed_u8 *work);
    void (*const key)(const embed_u8 *work);
    void (*const put_str)(const embed_u8 *work);
    void (*const put_int)(const embed_u8 *work);
    void (*const put_uint)(const embed_u8 *work);
    void (*const put_bool)(const embed_u8 *work);
    void (*const put_null)(const embed_u8 *work);
    void (*const put_raw)(const embed_u8 *work);
    void (*const kv_str)(const embed_u8 *work);
    void (*const kv_int)(const embed_u8 *work);
    void (*const kv_uint)(const embed_u8 *work);
    void (*const kv_bool)(const embed_u8 *work);
    void (*const kv_null)(const embed_u8 *work);
    void (*const kv_raw)(const embed_u8 *work);
    void (*const get_str)(const embed_u8 *work);
    void (*const get_int)(const embed_u8 *work);
    void (*const get_bool)(const embed_u8 *work);
    void (*const get_double)(const embed_u8 *work);
    void (*const get_ceiling)(const embed_u8 *work);
    void (*const lacks)(const embed_u8 *work);
} JsonNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in JsonV, or a region of the borrow at a fixed offset.
void protocore_json_init(const embed_u8 *work);
void protocore_json_begin_object(const embed_u8 *work);
void protocore_json_end_object(const embed_u8 *work);
void protocore_json_begin_array(const embed_u8 *work);
void protocore_json_end_array(const embed_u8 *work);
void protocore_json_key(const embed_u8 *work);
void protocore_json_put_str(const embed_u8 *work);
void protocore_json_put_int(const embed_u8 *work);
void protocore_json_put_uint(const embed_u8 *work);
void protocore_json_put_bool(const embed_u8 *work);
void protocore_json_put_null(const embed_u8 *work);
void protocore_json_put_raw(const embed_u8 *work);
void protocore_json_kv_str(const embed_u8 *work);
void protocore_json_kv_int(const embed_u8 *work);
void protocore_json_kv_uint(const embed_u8 *work);
void protocore_json_kv_bool(const embed_u8 *work);
void protocore_json_kv_null(const embed_u8 *work);
void protocore_json_kv_raw(const embed_u8 *work);
void protocore_json_get_str(const embed_u8 *work);
void protocore_json_get_int(const embed_u8 *work);
void protocore_json_get_bool(const embed_u8 *work);
void protocore_json_get_double(const embed_u8 *work);
void protocore_json_get_ceiling(const embed_u8 *work);
void protocore_json_lacks(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Json.init(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const JsonNs Json EMBED_UNUSED = {
    .init = protocore_json_init,
    .begin_object = protocore_json_begin_object,
    .end_object = protocore_json_end_object,
    .begin_array = protocore_json_begin_array,
    .end_array = protocore_json_end_array,
    .key = protocore_json_key,
    .put_str = protocore_json_put_str,
    .put_int = protocore_json_put_int,
    .put_uint = protocore_json_put_uint,
    .put_bool = protocore_json_put_bool,
    .put_null = protocore_json_put_null,
    .put_raw = protocore_json_put_raw,
    .kv_str = protocore_json_kv_str,
    .kv_int = protocore_json_kv_int,
    .kv_uint = protocore_json_kv_uint,
    .kv_bool = protocore_json_kv_bool,
    .kv_null = protocore_json_kv_null,
    .kv_raw = protocore_json_kv_raw,
    .get_str = protocore_json_get_str,
    .get_int = protocore_json_get_int,
    .get_bool = protocore_json_get_bool,
    .get_double = protocore_json_get_double,
    .get_ceiling = protocore_json_get_ceiling,
    .lacks = protocore_json_lacks,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_JSON

#endif // PROTOCORE_JSON_H
