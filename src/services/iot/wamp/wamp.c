// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wamp.c
 * @brief The WAMP message builders, over the Json writer, and the positional element reader.
 *
 * A build opens a JSON list on the caller's buffer. It writes the message type code (WAMP sec 3.3), and then each
 * element of that message. The result is the count of the bytes. A read goes through one received list element by
 * element, and slices, converts or copies the element at its position.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WAMP

#include "services/iot/wamp/wamp.h"

#include "network_drivers/presentation/codec/json/json.h" // Json: the bounded writer a build emits through

#include "cellularum_laboro/cellularum_laboro.h" // The calls cellul.len, cellul.span and cellul.span_not.
#include "memoria_operor/memoria_operor.h"       // The call memor.cpy.
#include "server/core/worker/worker.h"           // The plain pool, which lends the digits of an id.
#include "verba_scribo/verba_scribo.h"           // The call verba_numerus.u64.

EMBED_BEGIN_DECLS

// The bytes of the text of a uint64: 20 decimal digits at most, and the terminator.
#define WAMP_U64_TEXT 21u
EMBED_STATIC_ASSERT(WAMP_U64_TEXT + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_WAMP,
                    "PROTOCORE_PLAIN_WORK_WAMP must cover the digits of an integer");

// Emit a uint64 as a JSON number. The digits go in a borrow from the temporary tier, which the call gives back before
// it returns. A refused borrow fails the writer, as a full buffer does.
static void emit_uint(const embed_u8 *work, protocore_json_writer *w, embed_u64 v)
{
    char *const digits = (char *)protocore_plain_guard()->temporary_buf_alloc(WAMP_U64_TEXT, protocore_plain_owner());
    if (digits == EMBED_NULL)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    const embed_word end =
        EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = digits, .cap = WAMP_U64_TEXT, .at = 0u, .val = v);
    digits[end] = '\0'; // the text of each uint64 fits in the borrow
    JsonV.put_raw_args.w = w;
    JsonV.put_raw_args.literal = digits;
    Json.put_raw(work);
    protocore_plain_guard()->buf_release(digits, protocore_plain_owner());
}

// Bind the writer to ns->out and open the list with its message type code (WAMP sec 3.3).
static void begin_msg(const embed_u8 *work, protocore_json_writer *w, int code)
{
    JsonV.init_args.w = w;
    JsonV.init_args.buf = WampV.out.buf;
    JsonV.init_args.cap = WampV.out.cap;
    Json.init(work);
    JsonV.begin_array_args.w = w;
    Json.begin_array(work);
    JsonV.put_int_args.w = w;
    JsonV.put_int_args.v = code;
    Json.put_int(work);
}

// Close out a build: the byte count in ns->n, 0 unless the writer stayed inside the buffer.
static void finish(const embed_u8 *work, protocore_json_writer *w)
{
    JsonV.end_array_args.w = w;
    Json.end_array(work);
    WampV.ok = protocore_json_ok(w);
    WampV.n = WampV.ok ? protocore_json_length(w) : 0;
}

// Append Arguments|list and ArgumentsKw|dict at the end of the message. With neither of them, the message ends before
// them. ArgumentsKw has the position after Arguments. Thus a payload with keywords only gets `[]` for its Arguments.
static void emit_args(const embed_u8 *work, protocore_json_writer *w)
{
    const char *args = WampV.payload.arguments;
    const char *kwargs = WampV.payload.arguments_kw;
    if (!args && !kwargs)
    {
        return;
    }
    JsonV.put_raw_args.w = w;
    JsonV.put_raw_args.literal = args ? args : "[]";
    Json.put_raw(work);
    if (kwargs)
    {
        JsonV.put_raw_args.w = w;
        JsonV.put_raw_args.literal = kwargs;
        Json.put_raw(work);
    }
}

// ---- builders ----

// [HELLO, Realm|uri, Details|dict] (WAMP sec 3.4.1.1).
void protocore_wamp_build_hello(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf || !WampV.uri.realm)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_HELLO);
    JsonV.put_str_args.w = &w;
    JsonV.put_str_args.v = WampV.uri.realm;
    Json.put_str(work);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.details ? WampV.payload.details : "{}";
    Json.put_raw(work);
    finish(work, &w);
}

// [GOODBYE, Details|dict, Reason|uri] (WAMP sec 3.4.1.4).
void protocore_wamp_build_goodbye(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf || !WampV.uri.reason)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_GOODBYE);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.details ? WampV.payload.details : "{}";
    Json.put_raw(work);
    JsonV.put_str_args.w = &w;
    JsonV.put_str_args.v = WampV.uri.reason;
    Json.put_str(work);
    finish(work, &w);
}

// [SUBSCRIBE, Request|id, Options|dict, Topic|uri] (WAMP sec 3.4.2.3).
void protocore_wamp_build_subscribe(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf || !WampV.uri.topic)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_SUBSCRIBE);
    emit_uint(work, &w, WampV.id.request);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.options ? WampV.payload.options : "{}";
    Json.put_raw(work);
    JsonV.put_str_args.w = &w;
    JsonV.put_str_args.v = WampV.uri.topic;
    Json.put_str(work);
    finish(work, &w);
}

// [UNSUBSCRIBE, Request|id, SUBSCRIBED.Subscription|id] (WAMP sec 3.4.2.5).
void protocore_wamp_build_unsubscribe(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_UNSUBSCRIBE);
    emit_uint(work, &w, WampV.id.request);
    emit_uint(work, &w, WampV.id.subscription);
    finish(work, &w);
}

// [PUBLISH, Request|id, Options|dict, Topic|uri] and its payload tail (WAMP sec 3.4.2.1).
void protocore_wamp_build_publish(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf || !WampV.uri.topic)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_PUBLISH);
    emit_uint(work, &w, WampV.id.request);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.options ? WampV.payload.options : "{}";
    Json.put_raw(work);
    JsonV.put_str_args.w = &w;
    JsonV.put_str_args.v = WampV.uri.topic;
    Json.put_str(work);
    emit_args(work, &w);
    finish(work, &w);
}

// [CALL, Request|id, Options|dict, Procedure|uri] and its payload tail (WAMP sec 3.4.3.1).
void protocore_wamp_build_call(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf || !WampV.uri.procedure)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_CALL);
    emit_uint(work, &w, WampV.id.request);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.options ? WampV.payload.options : "{}";
    Json.put_raw(work);
    JsonV.put_str_args.w = &w;
    JsonV.put_str_args.v = WampV.uri.procedure;
    Json.put_str(work);
    emit_args(work, &w);
    finish(work, &w);
}

// [REGISTER, Request|id, Options|dict, Procedure|uri] (WAMP sec 3.4.3.3).
void protocore_wamp_build_register(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf || !WampV.uri.procedure)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_REGISTER);
    emit_uint(work, &w, WampV.id.request);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.options ? WampV.payload.options : "{}";
    Json.put_raw(work);
    JsonV.put_str_args.w = &w;
    JsonV.put_str_args.v = WampV.uri.procedure;
    Json.put_str(work);
    finish(work, &w);
}

// [UNREGISTER, Request|id, REGISTERED.Registration|id] (WAMP sec 3.4.3.5).
void protocore_wamp_build_unregister(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_UNREGISTER);
    emit_uint(work, &w, WampV.id.request);
    emit_uint(work, &w, WampV.id.registration);
    finish(work, &w);
}

// [YIELD, INVOCATION.Request|id, Options|dict] and its payload tail (WAMP sec 3.4.3.8).
void protocore_wamp_build_yield(const embed_u8 *work)
{
    WampV.ok = EMBED_FALSE;
    WampV.n = 0;
    if (!WampV.out.buf)
    {
        return;
    }
    protocore_json_writer w = {0};
    begin_msg(work, &w, WAMP_YIELD);
    emit_uint(work, &w, WampV.id.request);
    JsonV.put_raw_args.w = &w;
    JsonV.put_raw_args.literal = WampV.payload.options ? WampV.payload.options : "{}";
    Json.put_raw(work);
    emit_args(work, &w);
    finish(work, &w);
}

// ---- positional reader ----

// The white space that JSON allows around a token (RFC 8259 sec 2).
static const char kJsonWs[] = " \t\n\r";
// The octets that end a bare token: the separators of a list and of an object, and the white space.
static const char kTokenEnd[] = ",]} \t\n\r";
// The octets that end a run inside a string: the quotation mark and the backslash (RFC 8259 sec 7).
static const char kStringStop[] = "\"\\";
// The octets that stop the walk over an object, and over an array: a string, and a bracket of the same kind.
static const char kObjectStop[] = "\"{}";
static const char kArrayStop[] = "\"[]";

// The index past the white space at s[i]. Each scan reads s up to @p len, the index of its terminator.
static embed_word skip_ws(const char *s, embed_word len, embed_word i)
{
    return i + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = kJsonWs,
                          .other_cap = EMBED_SIZEOF(kJsonWs));
}

// Scan a JSON string at s[i]=='"'. Give the index past the closing quote, or 0 on an unterminated string. An escape
// takes the octet after its backslash.
static embed_word scan_string(const char *s, embed_word len, embed_word i)
{
    i++; // past the opening quote
    while (i < len)
    {
        i += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = kStringStop,
                        .other_cap = EMBED_SIZEOF(kStringStop));
        if (i >= len)
        {
            return 0;
        }
        if (s[i] == '"')
        {
            return i + 1;
        }
        if (i + 1 >= len)
        {
            return 0;
        }
        i += 2; // the backslash and the octet that it escapes
    }
    return 0;
}

// Scan one JSON object or array at s[i] to the bracket that closes it. A string inside it may hold brackets. Give the
// index past the close, or 0 on an unterminated container or string. The depth changes only at a bracket of the same
// kind, and the walk jumps between those brackets and the strings.
static embed_word scan_container(const char *s, embed_word len, embed_word i)
{
    const char open = s[i];
    const char *const stops = (open == '{') ? kObjectStop : kArrayStop;
    int depth = 0;
    while (i < len)
    {
        i += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = stops,
                        .other_cap = EMBED_SIZEOF(kObjectStop));
        if (i >= len)
        {
            return 0;
        }
        if (s[i] == '"')
        {
            i = scan_string(s, len, i);
            if (!i)
            {
                return 0;
            }
            continue;
        }
        depth += (s[i] == open) ? 1 : -1;
        if (depth == 0)
        {
            return i + 1;
        }
        i++;
    }
    return 0;
}

// Scan one JSON value at s[i], with no white space before it. Give the index past it, or 0 on an error.
static embed_word scan_value(const char *s, embed_word len, embed_word i)
{
    if (s[i] == '"')
    {
        return scan_string(s, len, i);
    }
    if (s[i] == '{' || s[i] == '[')
    {
        return scan_container(s, len, i);
    }
    // A bare token: a number, true, false or null.
    const embed_word token = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + i, .cap = len - i,
                                        .other = kTokenEnd, .other_cap = EMBED_SIZEOF(kTokenEnd));
    return token ? i + token : 0;
}

// Slice the raw element at ns->parse.index out of the received list (WAMP sec 3.3) into ns->text
// and ns->n.
void protocore_wamp_element(const embed_u8 *work)
{
    (void)work;
    WampV.ok = EMBED_FALSE;
    WampV.text = EMBED_NULL;
    WampV.n = 0;
    const char *msg = WampV.parse.msg;
    if (!msg)
    {
        return;
    }
    // The read measures the message once. Each scan below reads up to its terminator and no further.
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = msg, .cap = PROTOCORE_WORD_MAX);
    embed_word i = skip_ws(msg, len, 0);
    if (msg[i] != '[')
    {
        return;
    }
    i++;
    for (embed_word idx = 0;; idx++)
    {
        i = skip_ws(msg, len, i);
        if (msg[i] == ']' || msg[i] == '\0')
        {
            return; // the list has fewer elements
        }
        embed_word s = i;
        embed_word e = scan_value(msg, len, i);
        if (!e)
        {
            return;
        }
        if (idx == WampV.parse.index)
        {
            WampV.text = msg + s;
            WampV.n = e - s;
            WampV.ok = EMBED_TRUE;
            return;
        }
        i = skip_ws(msg, len, e);
        if (msg[i] != ',')
        {
            return; // ']' (the index is past the end), NUL, or malformed
        }
        i++;
    }
}

// Read the element at ns->parse.index as an id, decimal digits only (WAMP sec 2.1.2), into ns->u64.
void protocore_wamp_get_id(const embed_u8 *work)
{
    WampV.u64 = 0;
    protocore_wamp_element(work);
    if (!WampV.ok)
    {
        return;
    }
    // An element has one octet or more, because scan_value gives an index past its start or fails.
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = WampV.text, .cap = WampV.n,
                                         .other = "0123456789", .other_cap = EMBED_SIZEOF("0123456789"));
    if (digits != WampV.n)
    {
        WampV.ok = EMBED_FALSE;
        return;
    }
    // An id is at most 2^53 (WAMP sec 2.1.2). The value stops at that bound, and the read refuses a larger one. Thus
    // it cannot wrap around a uint64.
    const embed_u64 most = (embed_u64)1u << 53;
    embed_u64 v = 0;
    for (embed_word i = 0; i < WampV.n; i++)
    {
        v = v * 10u + (embed_u64)(WampV.text[i] - '0'); // a digit, which the span above proved
        if (v > most)
        {
            WampV.ok = EMBED_FALSE;
            return;
        }
    }
    WampV.u64 = v;
}

// Read the message type code, element 0 of the list (WAMP sec 3.5), into ns->i32.
void protocore_wamp_get_type(const embed_u8 *work)
{
    WampV.i32 = 0;
    WampV.parse.index = 0;
    protocore_wamp_get_id(work);
    if (WampV.ok)
    {
        WampV.i32 = (embed_i32)WampV.u64;
    }
}

// Copy the URI element at ns->parse.index into ns->parse.uri_out, the quotes stripped. WAMP sec
// 2.1.1 bars whitespace and `#` from URI components. Thus the copy carries no escape to undo.
void protocore_wamp_get_uri(const embed_u8 *work)
{
    char *out = WampV.parse.uri_out;
    const embed_word cap = WampV.parse.uri_cap;
    if (!out || cap == 0)
    {
        WampV.ok = EMBED_FALSE;
        return;
    }
    protocore_wamp_element(work);
    if (!WampV.ok)
    {
        return;
    }
    WampV.ok = EMBED_FALSE;
    const char *s = WampV.text;
    const embed_word n = WampV.n;
    // An element that starts with a quote also ends with one, because scan_string gives the index past the closing
    // quote or fails.
    if (s[0] != '"')
    {
        return;
    }
    const embed_word body = n - 2;
    if (body + 1 > cap) // room for the NUL
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s + 1, .bytes = body);
    out[body] = '\0';
    WampV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
WampVars WampV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WAMP
