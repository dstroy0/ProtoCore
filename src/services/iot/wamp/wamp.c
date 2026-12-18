// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wamp.c
 * @brief The WAMP message builders, over the Json writer, and the positional element reader.
 *
 * A build opens a JSON list on the caller's buffer, emits the message type code (WAMP sec 3.3),
 * then the elements that message's layout names, and reports the byte count. A read scans one
 * received list element by element and slices, converts, or copies the one at the named position.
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

// Emit a uint64 as a JSON number. The digits go in a borrow from the temporary tier, which the call gives back before
// it returns. A refused borrow fails the writer, as a full buffer does.
static void emit_uint(const uint8_t *work, protocore_json_writer *w, uint64_t v)
{
    char *const digits = (char *)protocore_plain_guard()->temporary_buf_alloc(WAMP_U64_TEXT, protocore_plain_owner());
    if (digits == NULL)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    const size_t end =
        EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = digits, .cap = WAMP_U64_TEXT, .at = 0u, .val = v);
    digits[end < WAMP_U64_TEXT ? end : 0u] = '\0';
    JsonV.put_raw_args.w = w;
    JsonV.put_raw_args.literal = digits;
    Json.put_raw(work);
    protocore_plain_guard()->buf_release(digits, protocore_plain_owner());
}

// Bind the writer to ns->out and open the list with its message type code (WAMP sec 3.3).
static void begin_msg(const uint8_t *work, protocore_json_writer *w, int code)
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
static void finish(const uint8_t *work, protocore_json_writer *w)
{
    JsonV.end_array_args.w = w;
    Json.end_array(work);
    WampV.ok = protocore_json_ok(w);
    WampV.n = WampV.ok ? protocore_json_length(w) : 0;
}

// Append the trailing Arguments|list and ArgumentsKw|dict, both left off when neither is set.
// ArgumentsKw sits one position past Arguments. Thus a keyword-only payload emits `[]` to hold it.
static void emit_args(const uint8_t *work, protocore_json_writer *w)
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
void protocore_wamp_build_hello(const uint8_t *work)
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
void protocore_wamp_build_goodbye(const uint8_t *work)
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
void protocore_wamp_build_subscribe(const uint8_t *work)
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
void protocore_wamp_build_unsubscribe(const uint8_t *work)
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
void protocore_wamp_build_publish(const uint8_t *work)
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
void protocore_wamp_build_call(const uint8_t *work)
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
void protocore_wamp_build_register(const uint8_t *work)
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
void protocore_wamp_build_unregister(const uint8_t *work)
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
void protocore_wamp_build_yield(const uint8_t *work)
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
static size_t skip_ws(const char *s, size_t len, size_t i)
{
    return i + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = kJsonWs,
                          .other_cap = sizeof(kJsonWs));
}

// Scan a JSON string at s[i]=='"'. Give the index past the closing quote, or 0 on an unterminated string. An escape
// takes the octet after its backslash.
static size_t scan_string(const char *s, size_t len, size_t i)
{
    i++; // past the opening quote
    while (i < len)
    {
        i += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = kStringStop,
                        .other_cap = sizeof(kStringStop));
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
static size_t scan_container(const char *s, size_t len, size_t i)
{
    const char open = s[i];
    const char *const stops = (open == '{') ? kObjectStop : kArrayStop;
    int depth = 0;
    while (i < len)
    {
        i += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = stops,
                        .other_cap = sizeof(kObjectStop));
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
static size_t scan_value(const char *s, size_t len, size_t i)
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
    const size_t token = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + i, .cap = len - i, .other = kTokenEnd,
                                    .other_cap = sizeof(kTokenEnd));
    return token ? i + token : 0;
}

// Slice the raw element at ns->parse.index out of the received list (WAMP sec 3.3) into ns->text
// and ns->n.
void protocore_wamp_element(const uint8_t *work)
{
    (void)work;
    WampV.ok = EMBED_FALSE;
    WampV.text = NULL;
    WampV.n = 0;
    const char *msg = WampV.parse.msg;
    if (!msg)
    {
        return;
    }
    // The read measures the message once. Each scan below reads up to its terminator and no further.
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = msg, .cap = SIZE_MAX);
    size_t i = skip_ws(msg, len, 0);
    if (msg[i] != '[')
    {
        return;
    }
    i++;
    for (size_t idx = 0;; idx++)
    {
        i = skip_ws(msg, len, i);
        if (msg[i] == ']' || msg[i] == '\0')
        {
            return; // ran out before reaching the index
        }
        size_t s = i;
        size_t e = scan_value(msg, len, i);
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
void protocore_wamp_get_id(const uint8_t *work)
{
    WampV.u64 = 0;
    protocore_wamp_element(work);
    // n == 0 is defensive only: scan_value() either fails (0, rejected inside wamp_element) or returns
    // an index strictly past where it started. Thus a sliced element is never empty.
    if (!WampV.ok || WampV.n == 0)
    {
        WampV.ok = EMBED_FALSE;
        return;
    }
    const size_t digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = WampV.text, .cap = WampV.n,
                                     .other = "0123456789", .other_cap = sizeof("0123456789"));
    if (digits != WampV.n)
    {
        WampV.ok = EMBED_FALSE;
        return;
    }
    // An id is at most 2^53 (WAMP sec 2.1.2). The value stops at that bound, and the read refuses a larger one. Thus
    // it cannot wrap around a uint64.
    const uint64_t most = (uint64_t)1u << 53;
    uint64_t v = 0;
    for (size_t i = 0; i < WampV.n; i++)
    {
        v = v * 10u + (uint64_t)(WampV.text[i] - '0'); // a digit, which the span above proved
        if (v > most)
        {
            WampV.ok = EMBED_FALSE;
            return;
        }
    }
    WampV.u64 = v;
}

// Read the message type code, element 0 of the list (WAMP sec 3.5), into ns->i32.
void protocore_wamp_get_type(const uint8_t *work)
{
    WampV.i32 = 0;
    WampV.parse.index = 0;
    protocore_wamp_get_id(work);
    if (WampV.ok)
    {
        WampV.i32 = (int32_t)WampV.u64;
    }
}

// Copy the URI element at ns->parse.index into ns->parse.uri_out, the quotes stripped. WAMP sec
// 2.1.1 bars whitespace and `#` from URI components. Thus the copy carries no escape to undo.
void protocore_wamp_get_uri(const uint8_t *work)
{
    char *out = WampV.parse.uri_out;
    const size_t cap = WampV.parse.uri_cap;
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
    const size_t n = WampV.n;
    // The trailing-quote arm is defensive only: an element that starts with '"' was scanned by
    // scan_string(), which returns the index just past the CLOSING quote or fails outright. Thus
    // s[n-1] is always '"' once s[0] is.
    if (n < 2 || s[0] != '"' || s[n - 1] != '"')
    {
        return;
    }
    const size_t body = n - 2;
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
