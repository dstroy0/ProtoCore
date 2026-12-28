// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_parser.c
 * @brief Standalone HTTP/1.1 request parser - implementation.
 *
 * No dependency on transport or session. Consumes one byte at a
 * time through http_parser_feed(). The presentation layer pulls the bytes
 * out of its transport buffer.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP_PARSER

#include "ascii_persona_bitorum/ascii_persona_bitorum.h" // The class and the value of a hex digit.
#include "cellularum_laboro/cellularum_laboro.h"
#include "http_parser.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_tokens/http_tokens.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "shared/ip/ip.h"              // validate a recovered proxy client IP (v4/v6)
#include "shared/octets/octets.h"

HttpReq http_pool[CONN_POOL_SLOTS] PROTOCORE_POOL_PLACEMENT;

// Streaming-body hooks (OTA / file upload), owned by one instance (internal linkage). Null unless the application
// installs them. One named owner, which other TUs cannot get to. The `http_pool[]` request table is the shared cross-TU
// substrate. Not gated, because the setter stores them in every build. PROTOCORE_ENABLE_STREAM_BODY decides only if the
// feed path calls them.
typedef struct
{
    HttpStreamBeginCb stream_begin;
    HttpStreamDataCb stream_data;
    HttpStreamAbortCb stream_abort;
} HttpParserCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HTTP_PARSER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    HTTP_PARSER_OFF_CTX + EMBED_SIZEOF(HttpParserCtx) <= PROTOCORE_HTTP_PARSER_BORROW,
    "PROTOCORE_HTTP_PARSER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    HTTP_PARSER_OFF_CTX % EMBED_ALIGNOF(HttpParserCtx) == 0,
    "HTTP_PARSER_OFF_CTX is not a multiple of alignof(HttpParserCtx) - HTTP_PARSER_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define HTTP_PARSER_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const HttpParserCtx *)(const void *)((w) + HTTP_PARSER_OFF_CTX),                            \
        default: (HttpParserCtx *)(void *)((w) + HTTP_PARSER_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_HTTP_PARSER_BORROW persistent bytes
} HttpParserOwnCtx;
static HttpParserOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_parser_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_PARSER_BORROW));
LocusCarcerum(http_parser_span_site, MMGR_MINIMUM_SECURITY(http_parser_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_http_parser_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&http_parser_span_site.http_parser_span_cells,
                                                              PROTOCORE_HTTP_PARSER_BORROW);
    }
    return s_own.span;
}

// The entries that this file calls before their definitions.

void protocore_http_parser_set_stream_hooks(embed_u8 *work, HttpStreamBeginCb begin, HttpStreamDataCb data,
                                            HttpStreamAbortCb abort)
{

    HTTP_PARSER_CTX(work)->stream_begin = begin;
    HTTP_PARSER_CTX(work)->stream_data = data;
    HTTP_PARSER_CTX(work)->stream_abort = abort;
}

// ---------------------------------------------------------------------------
// RFC 7230 character-class table (hot path)
// ---------------------------------------------------------------------------
//
// The per-byte parser classifies every request byte. Thus the code folds the three character classes below into one
// 256-entry table, built at compile time, in flash .rodata. A hot-path check is then a single table load + a mask bit.
// It does not need range compares + a 15-case switch:
//
// ```
//   0x01 tchar       - method + header field-name (RFC 7230 §3.2.6)
//   0x02 vchar       - request-target path/query bytes (RFC 5234 VCHAR = %x21-7E)
//   0x04 field-value - header field-value bytes (RFC 7230 §3.2: VCHAR/SP/HTAB/obs-text)
// ```

#define PROTOCORE_CC_TCHAR 0x01
#define PROTOCORE_CC_VCHAR 0x02
#define PROTOCORE_CC_FIELD_VALUE 0x04

// The 256-entry class table, one const byte per input octet (lands in flash .rodata). Written out as a
// literal. Thus it is data the compiler places and not code it has to fold.
// Each entry ORs the classes that octet belongs to. Regenerate via tools if the character classes ever change:
//
// ```
//   tchar = ALPHA/DIGIT/"!#$%&'*+-.^_`|~"  vchar = %x21-7E  field-value = HTAB/%x20-7E/obs-text(%x80-FF)
// ```
static const embed_u8 kCharClass[256] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x07, 0x06, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x06, 0x06, 0x07, 0x07, 0x06, 0x07, 0x07, 0x06, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x06, 0x06, 0x06, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x06, 0x07, 0x06, 0x07, 0x00, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
};

static inline embed_bool is_tchar(embed_u8 b)
{
    return (kCharClass[b] & PROTOCORE_CC_TCHAR) != 0;
}
static inline embed_bool is_vchar(embed_u8 b)
{
    return (kCharClass[b] & PROTOCORE_CC_VCHAR) != 0;
}
static inline embed_bool is_field_value_char(embed_u8 b)
{
    return (kCharClass[b] & PROTOCORE_CC_FIELD_VALUE) != 0;
}

/**
 * @brief Split a raw query string into key=value pairs.
 *
 * Operates in place on `req->query[]`. An `&` separates the pairs, and the
 * first `=` splits key and value. The code truncates keys or values longer
 * than their limits, with no error. The path stays valid.
 */
static void parse_query_params(HttpReq *req)
{
    const char *qs = req->query;
    embed_word len = req->query_idx;
    embed_word i = 0;

    while (i < len && req->query_count < MAX_QUERY_PARAMS)
    {
        QueryParam *qp = &req->query_params[req->query_count];
        embed_word key_idx = 0;
        embed_word val_idx = 0;
        embed_bool in_val = EMBED_FALSE;

        while (i < len)
        {
            char c = qs[i++];
            if (c == '&')
            {
                break;
            }
            if (c == '=' && !in_val)
            {
                in_val = EMBED_TRUE;
                continue;
            }
            if (!in_val && key_idx < QUERY_KEY_LEN - 1)
            {
                qp->key[key_idx++] = c;
            }
            else if (in_val && val_idx < QUERY_VAL_LEN - 1)
            {
                qp->val[val_idx++] = c;
            }
        }

        // A pair with no name does not count, and the next pair takes its entry. Thus each pair ends its two texts, and
        // no octet of the pair before it stays in them.
        qp->key[key_idx] = '\0';
        qp->val[val_idx] = '\0';
        if (key_idx > 0)
        {
            req->query_count++;
        }
    }
}

void protocore_http_parser_reset(const embed_u8 *work, HttpReq *req)
{
    (void)work;
    embed_u8 id = req->slot_id;

#if PROTOCORE_ENABLE_STREAM_BODY
    // A streamed body that never got to PARSE_COMPLETE stops here (peer reset / timeout / error). Let the sink release
    // its resource before we wipe the state. The normal-completion reset runs while parse_state==PARSE_COMPLETE, and
    // the handler already finished the sink. Thus this fires only on abort.
    if (req->body_streaming && req->parse_state != PARSE_COMPLETE && HTTP_PARSER_CTX(work)->stream_abort)
    {
        HTTP_PARSER_CTX(work)->stream_abort(req);
    }
#endif
    *req = (HttpReq){0}; // zero all fields
    req->slot_id = id;   // restore the connection identity
    req->parse_state = PARSE_METHOD;
}

// Stores one byte of a header name. The scratch key always takes it, and the header entry takes it while one is free.
// The parser caps an over-long key with no error, because that is a capacity limit, and not an error. A truncated key
// cannot match the short Host/Content-Length names. Thus long but valid header names (CORS,
// Sec-WebSocket-Extensions, ...) continue to work. The value path does the same.
static inline void header_key_store(HttpReq *p, char c)
{
    const embed_u8 h = p->header_count;
    if (p->current_token_idx >= MAX_KEY_LEN - 1)
    {
        return;
    }
    p->cur_key[p->current_token_idx] = c;
    if (h < MAX_HEADERS)
    {
        p->headers[h].key[p->current_token_idx] = c;
    }
    p->current_token_idx++;
}

#if PROTOCORE_CAPTURE_LONG_HEADERS
// True when the name of @p len characters at @p name is @p want. RFC 9110 sec 5.1: a field name has no case.
static embed_bool header_name_is(const char *name, embed_word len, const char *want, embed_word want_len)
{
    return (embed_bool)(len == want_len && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = name, .other = want,
                                                      .cap = len, .ci = EMBED_TRUE) == len);
}

// Point the capture at the buffer of the header @p name, or at no buffer.
static void long_header_begin(HttpReq *p, const char *name, embed_word len)
{
    p->long_at = EMBED_NULL;
    p->long_cap = 0u;
    p->long_idx = 0u;
#if PROTOCORE_CAPTURE_AUTH_HEADER
    if (header_name_is(name, len, "Authorization", EMBED_SIZEOF("Authorization") - 1u))
    {
        p->long_at = p->authorization;
        p->long_cap = EMBED_SIZEOF(p->authorization);
    }
#endif
#if PROTOCORE_CAPTURE_DAV_HEADERS
    if (header_name_is(name, len, "Destination", EMBED_SIZEOF("Destination") - 1u))
    {
        p->long_at = p->destination;
        p->long_cap = EMBED_SIZEOF(p->destination);
    }
    if (header_name_is(name, len, "If", EMBED_SIZEOF("If") - 1u))
    {
        p->long_at = p->if_header;
        p->long_cap = EMBED_SIZEOF(p->if_header);
    }
#endif
}

// Store @p len bytes of the value. False when they do not fit. An Authorization value is an exception. The parser cuts
// it, and the credential then fails its check.
static embed_bool long_header_store(HttpReq *p, const char *value, embed_word len)
{
    if (p->long_at == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    const embed_word room = (embed_word)p->long_cap - 1u - p->long_idx;
    const embed_word take = len < room ? len : room;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->long_at + p->long_idx, .src = value, .bytes = take);
    // Explicit cast narrows the sum, which the capacity holds within 16 bits
    p->long_idx = (embed_u16)(p->long_idx + take);
    p->long_at[p->long_idx] = '\0';
#if PROTOCORE_CAPTURE_AUTH_HEADER
    if (p->long_at == p->authorization)
    {
        return EMBED_TRUE;
    }
#endif
    return (embed_bool)(take == len);
}

// End the value at its last character that is not white space (RFC 9112 sec 5.1).
static void long_header_end(HttpReq *p)
{
    if (p->long_at == EMBED_NULL)
    {
        return;
    }
    while (p->long_idx > 0u && (p->long_at[p->long_idx - 1u] == ' ' || p->long_at[p->long_idx - 1u] == '\t'))
    {
        p->long_idx--;
    }
    p->long_at[p->long_idx] = '\0';
    p->long_at = EMBED_NULL;
}

embed_bool protocore_http_parser_keep_header(const embed_u8 *work, HttpReq *req, const char *name, embed_word name_len,
                                             const char *value, embed_word value_len)
{
    (void)work;
    long_header_begin(req, name, name_len);
    const embed_bool kept = long_header_store(req, value, value_len);
    long_header_end(req);
    return kept;
}
#endif // PROTOCORE_CAPTURE_LONG_HEADERS

// Stores one byte of a header value. The scratch value always takes it, and the header entry takes it while one is
// free. The parser truncates an over-long value with no error. That is a capacity limit, and not an error. A header
// with a buffer of its own is the exception, and a value that does not fit there refuses the request.
static inline void header_val_store(HttpReq *p, char c)
{
#if PROTOCORE_CAPTURE_LONG_HEADERS
    if (!long_header_store(p, &c, 1u))
    {
        p->parse_state = PARSE_ERROR;
        return;
    }
#endif
    if (p->current_token_idx >= MAX_VAL_LEN - 1)
    {
        return;
    }
    const embed_u8 h = p->header_count;
    p->cur_val[p->current_token_idx] = c;
    if (h < MAX_HEADERS)
    {
        p->headers[h].val[p->current_token_idx] = c;
    }
    p->current_token_idx++;
}

// The most digits of a Content-Length that the parser reads. A longer run is past each body that this server takes,
// a streamed upload to flash included.
#define HTTP_LENGTH_DIGITS 9u
EMBED_STATIC_ASSERT(999999999ULL <= (unsigned long long)(embed_word)-1, "HTTP_LENGTH_DIGITS must fit in an embed_word");

// RFC 9112 sec 6.3: "If a message is received without Transfer-Encoding and with an invalid Content-Length header
// field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error".
//
// RFC 9112 sec 6.3: "If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad
// Request) status code and then close the connection."
//
// Reads a Content-Length value. RFC 7230 sec 3.3.2: Content-Length = 1*DIGIT. False for an empty value, a non-digit
// or a run of more than HTTP_LENGTH_DIGITS digits.
static inline embed_bool content_length_read(const char *text, embed_word *value)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MAX_VAL_LEN);
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text, .cap = len, .other = "0123456789");
    // to_ulong wraps on a run that does not fit its word. Thus the read refuses a run past HTTP_LENGTH_DIGITS before
    // it converts, and a length past a 32-bit word never wraps to a short body.
    if (len == 0u || digits != len || len > HTTP_LENGTH_DIGITS)
    {
        *value = 0u;
        return EMBED_FALSE;
    }
    // Explicit cast puts the word, which holds a count of bytes, into the embed_word of the request
    *value = (embed_word)EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = text, .end = EMBED_NULL);
    return EMBED_TRUE;
}

// What the Transfer-Encoding fields of a request name, in HttpReq.transfer_codings.
#define HTTP_CODING_FIELD 0x01u   ///< The request has a Transfer-Encoding field.
#define HTTP_CODING_CHUNKED 0x02u ///< The final coding is chunked.
#define HTTP_CODING_OTHER 0x04u   ///< The request has a coding that this server does not decode.
#define HTTP_CODING_BAD 0x08u     ///< A coding comes after chunked, or the value does not fit in the scratch.

// A longer name must not become one of the two names that frame a body when the parser cuts it.
EMBED_STATIC_ASSERT(MAX_KEY_LEN > EMBED_SIZEOF("Transfer-Encoding"),
                    "MAX_KEY_LEN must hold more than Transfer-Encoding");

// Reads the codings of one Transfer-Encoding value of @p len characters. RFC 9112 sec 6.1: a sender applies chunked one
// time, as the final coding. RFC 9110 sec 5.6.1.2: a recipient ignores the empty elements of a list.
static void transfer_codings_read(HttpReq *p, embed_word len)
{
    const embed_word chunked_len = EMBED_SIZEOF("chunked") - 1u;
    p->transfer_codings |= HTTP_CODING_FIELD;
    embed_word at = 0u;
    while (at < len)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p->cur_val + at, .cap = len - at, .other = " \t,");
        if (at == len)
        {
            return;
        }
        if ((p->transfer_codings & HTTP_CODING_CHUNKED) != 0u)
        {
            p->transfer_codings |= HTTP_CODING_BAD;
        }
        const char *const coding = p->cur_val + at;
        const embed_word name_len =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = coding, .cap = len - at, .other = " \t,");
        const embed_word pad = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = coding + name_len,
                                          .cap = len - at - name_len, .other = " \t");
        const embed_word element =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = coding, .cap = len - at, .other = ",");
        const embed_bool chunked =
            (embed_bool)(name_len == chunked_len && name_len + pad == element &&
                         EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = coding, .other = "chunked", .cap = chunked_len,
                                    .ci = EMBED_TRUE) == chunked_len);
        p->transfer_codings |= chunked ? HTTP_CODING_CHUNKED : HTTP_CODING_OTHER;
        at += element;
    }
}

embed_bool protocore_http_continue_due(HttpReq *req)
{
    if (!req->expects_continue || (req->parse_state != PARSE_BODY && req->parse_state != PARSE_CHUNK_SIZE))
    {
        return EMBED_FALSE;
    }
    req->expects_continue = EMBED_FALSE;
    // "A server that receives a 100-continue expectation in an HTTP/1.0 request MUST ignore that expectation." It MAY
    // omit the response when it already has some of the content.
    return (embed_bool)(req->version != HTTP_10 && req->body_bytes_read == 0u);
}

// RFC 9112 sec 6.3: when chunked is not final, "the server MUST respond with the 400 (Bad Request) status code and then
// close the connection."
//
// RFC 9112 sec 6.1: "A server that receives a request message with a transfer coding it does not understand SHOULD
// respond with 501 (Not Implemented)."
//
// RFC 9112 sec 6.1: an HTTP/1.0 message with this field is one that a server "MUST treat the message as if the framing
// is faulty".
//
// RFC 9112 sec 6.1, on a request with both frames: "the server MUST close the connection after responding to such a
// request to avoid the potential attacks."
//
// RFC 9112 sec 7.1, on parameters of chunked: "Their presence SHOULD be treated as an error."
//
// The state after a header section with a Transfer-Encoding field. RFC 9112 sec 6.1: such a field in an HTTP/1.0
// message is a framing error. Sec 6.3 rule 3 makes it an error beside a Content-Length, and rule 4 makes it an error
// when chunked is not the final coding. A coding that this server does not decode gets 501.
static ParseState transfer_codings_state(const HttpReq *p)
{
    if (p->version != HTTP_11 || p->content_length_count > 0u || (p->transfer_codings & HTTP_CODING_BAD) != 0u ||
        (p->transfer_codings & HTTP_CODING_CHUNKED) == 0u)
    {
        return PARSE_ERROR;
    }
    return (p->transfer_codings & HTTP_CODING_OTHER) != 0u ? PARSE_NOT_IMPLEMENTED : PARSE_CHUNK_SIZE;
}

// The fields that only describe the client software, and that no code of the library reads. An application that reads
// one of them needs a table that has room for each field of its clients.
static const char *const CLIENT_FIELDS[] = {
    "Accept",   "Accept-Language",           "Cache-Control", "DNT", "Pragma",
    "Priority", "Upgrade-Insecure-Requests", "User-Agent",
};
static const char *const CLIENT_PREFIXES[] = {"Sec-Fetch-", "Sec-CH-"};

static embed_bool is_client_field(const char *name)
{
    for (embed_word k = 0u; k < EMBED_SIZEOF(CLIENT_FIELDS) / EMBED_SIZEOF(CLIENT_FIELDS[0]); k++)
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = CLIENT_FIELDS[k], .cap = MAX_KEY_LEN,
                       .ci = EMBED_TRUE))
        {
            return EMBED_TRUE;
        }
    }
    for (embed_word k = 0u; k < EMBED_SIZEOF(CLIENT_PREFIXES) / EMBED_SIZEOF(CLIENT_PREFIXES[0]); k++)
    {
        if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = name, .other = CLIENT_PREFIXES[k], .cap = MAX_KEY_LEN,
                       .ci = EMBED_TRUE))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_bool protocore_http_header_room(HttpReq *req, const char *name)
{
    if (req->header_count < MAX_HEADERS)
    {
        return EMBED_TRUE;
    }
    if (is_client_field(name))
    {
        req->headers_lost |= PROTOCORE_HEADERS_LOST_CLIENT;
        return EMBED_FALSE;
    }
    for (embed_word k = MAX_HEADERS; k > 0u; k--)
    {
        if (is_client_field(req->headers[k - 1u].key))
        {
            // The entries behind it move down by one. Thus the table keeps the order of the fields.
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = &req->headers[k - 1u], .src = &req->headers[k],
                       .bytes = (MAX_HEADERS - k) * EMBED_SIZEOF(Header));
            req->header_count--;
            req->headers_lost |= PROTOCORE_HEADERS_LOST_CLIENT;
            return EMBED_TRUE;
        }
    }
    req->headers_lost |= PROTOCORE_HEADERS_LOST_OTHER;
    return EMBED_FALSE;
}

// RFC 9112 sec 9.6: "A server that receives a "close" connection option MUST initiate closure of the connection (see
// below) after it sends the final response to the request that contained the "close" connection option."
//
// Notes the options of one Connection field. RFC 9112 sec 9.6 needs the close option of each line. The scratch
// can cut a list, and the option can be in the lost part. Thus such a connection closes.
static void connection_options_read(HttpReq *p, embed_word len, embed_bool cut)
{
    const embed_bool close = (embed_bool)(cut || PROTOCORE_HTTP_LIST_HAS(p->cur_val, len, "close"));
    p->connection_options |= close ? PROTOCORE_CONNECTION_CLOSE : 0u;
    p->connection_options |= PROTOCORE_HTTP_LIST_HAS(p->cur_val, len, "keep-alive") ? PROTOCORE_CONNECTION_KEEP : 0u;
    p->connection_options |= PROTOCORE_HTTP_LIST_HAS(p->cur_val, len, "upgrade") ? PROTOCORE_CONNECTION_UPGRADE : 0u;
}

// The characters of a reg-name (RFC 3986 sec 3.2.2: unreserved and sub-delims). An IP-literal also has ":".
#define HTTP_HOST_NAME "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;="
#define HTTP_HOST_LITERAL HTTP_HOST_NAME ":"

// The length of the reg-name at the start of @p text. An escape has a "%" and two hex digits.
static embed_word host_name_span(const char *text, embed_word len)
{
    embed_word at = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text, .cap = len, .other = HTTP_HOST_NAME);
    // Explicit casts read the characters as the octets of the class test
    while (len - at > 2u && text[at] == '%' &&
           EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_HEX, .byte = (embed_u8)text[at + 1u]) &&
           EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_HEX, .byte = (embed_u8)text[at + 2u]))
    {
        at += 3u;
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text + at, .cap = len - at, .other = HTTP_HOST_NAME);
    }
    return at;
}

// True when @p text is a host with an optional port. RFC 9110 sec 7.2: Host = uri-host [ ":" port ]. An empty value is
// correct for a target with no authority. The scratch cuts a long name. Then the part in it must be correct.
static embed_bool host_value_ok(const char *text, embed_word len, embed_bool cut)
{
    embed_word at = 0u;
    if (len > 0u && text[0] == '[')
    {
        at =
            1u + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text + 1, .cap = len - 1u, .other = HTTP_HOST_LITERAL);
        if (at == len)
        {
            return cut;
        }
        if (at == 1u || text[at] != ']')
        {
            return EMBED_FALSE;
        }
        at++;
    }
    else
    {
        at = host_name_span(text, len);
    }
    if (at == len)
    {
        return EMBED_TRUE;
    }
    if (text[at] != ':')
    {
        return (embed_bool)(cut && text[at] == '%');
    }
    at++;
    return (embed_bool)(at + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text + at, .cap = len - at,
                                        .other = "0123456789") ==
                        len);
}

// Ends one header line at its CR. It terminates the scratch value, counts Host, checks Content-Length and refuses
// Transfer-Encoding. It sets the next state: PARSE_EXPECT_LF, or PARSE_ERROR on a framing error.
static inline void header_line_end(HttpReq *p)
{
    const embed_u8 h = p->header_count;

    // Terminate the scratch value. Thus detection sees a clean C string. RFC 9112 sec 5.1: `field-line =
    // field-name ":" OWS field-value OWS`. The value does not include the OWS after the last non-whitespace
    // octet. The code before this drops the OWS at the start.
    embed_word vlen = p->current_token_idx < MAX_VAL_LEN ? p->current_token_idx : MAX_VAL_LEN - 1;
    while (vlen > 0 && (p->cur_val[vlen - 1] == ' ' || p->cur_val[vlen - 1] == '\t'))
    {
        vlen--;
    }
    p->cur_val[vlen] = '\0';
    if (h < MAX_HEADERS)
    {
        p->headers[h].val[vlen] = '\0';
    }
    // The scratch has no more room. Thus the value can have more characters than the scratch has.
    const embed_bool cut = (embed_bool)(p->current_token_idx >= MAX_VAL_LEN - 1);
#if PROTOCORE_CAPTURE_LONG_HEADERS
    long_header_end(p);
#endif

    // Host / Content-Length detection works off the scratch copies. Thus
    // it is correct even for headers past MAX_HEADERS (RFC 7230 sec 5.4,
    // sec 3.3.2).
    const embed_bool is_host = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = p->cur_key, .other = "Host",
                                          .cap = MAX_KEY_LEN, .ci = EMBED_TRUE);
    if (is_host)
    {
        p->host_count++;
        // RFC 9112 sec 3.2: "a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header
        // field and to any request message that contains more than one Host header field line or a Host header field
        // with an invalid field value."
        if (!p->target_host && !host_value_ok(p->cur_val, vlen, cut))
        {
            p->parse_state = PARSE_ERROR;
            return;
        }
    }

    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = p->cur_key, .other = "Content-Length", .cap = MAX_KEY_LEN,
                   .ci = EMBED_TRUE))
    {
        embed_word cl = 0;
        const embed_bool valid = content_length_read(p->cur_val, &cl);
        // A non-numeric value, or a second Content-Length whose value
        // disagrees with the first, is a fatal framing error (request
        // smuggling vector) -> 400. A value that the scratch cut can have
        // another number behind its white space.
        if (cut || !valid || (p->content_length_count > 0 && cl != p->content_length))
        {
            p->parse_state = PARSE_ERROR;
            return;
        }
        p->content_length = cl;
        p->content_length_count++;
    }

    // The end of the header section decides what the codings mean for the body. Until then, a Content-Length can still
    // come, and a second Transfer-Encoding adds to the list of the first.
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = p->cur_key, .other = "Transfer-Encoding", .cap = MAX_KEY_LEN,
                   .ci = EMBED_TRUE))
    {
        transfer_codings_read(p, vlen);
        p->transfer_codings |= cut ? HTTP_CODING_BAD : 0u;
    }

    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = p->cur_key, .other = "Connection", .cap = MAX_KEY_LEN,
                   .ci = EMBED_TRUE))
    {
        connection_options_read(p, vlen, cut);
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = p->cur_key, .other = "Expect", .cap = MAX_KEY_LEN,
                   .ci = EMBED_TRUE) &&
        PROTOCORE_HTTP_LIST_HAS(p->cur_val, vlen, "100-continue"))
    {
        p->expects_continue = EMBED_TRUE;
    }

    // RFC 9112 sec 3.2.2: the host of the target replaces the value of this line.
    if (is_host && p->target_host)
    {
        // Header 0 has the host.
    }
    else if (h < MAX_HEADERS)
    {
        p->header_count++;
    }
    else if (protocore_http_header_room(p, p->cur_key))
    {
        // The scratch has the whole line, because the parser fills it for each field.
        Header *const entry = &p->headers[p->header_count];
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = entry->key, .src = p->cur_key, .cap = EMBED_SIZEOF(entry->key));
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = entry->val, .src = p->cur_val, .cap = EMBED_SIZEOF(entry->val));
        p->header_count++;
    }

    p->parse_state = PARSE_EXPECT_LF;
    p->current_token_idx = 0;
}

#if PROTOCORE_ENABLE_STREAM_BODY
// Takes one byte of a streamed body. It reuses body[] as a flush buffer: it fills it, then hands whole chunks to the
// sink. The total has no BODY_BUF_SIZE cap, since the body never lives in RAM all at once.
static inline void body_stream_byte(const embed_u8 *work, HttpReq *p, embed_u8 byte)
{
    p->body[p->body_len++] = byte;
    if (p->body_len == BODY_BUF_SIZE && HTTP_PARSER_CTX(work)->stream_data)
    {
        HTTP_PARSER_CTX(work)->stream_data(p, p->body, p->body_len);
    }
    if (p->body_len == BODY_BUF_SIZE)
    {
        p->body_len = 0;
    }
}
#endif

// Puts one octet of the body into the buffer of the request, or gives it to the sink of a streamed body.
static inline void body_store(const embed_u8 *work, HttpReq *p, embed_u8 byte)
{
    (void)work;
    p->body_bytes_read++;
#if PROTOCORE_ENABLE_STREAM_BODY
    if (p->body_streaming)
    {
        body_stream_byte(work, p, byte);
        return;
    }
#endif
    if (p->body_len < BODY_BUF_SIZE)
    {
        p->body[p->body_len++] = byte;
    }
}

// Ends the body and the request.
static void body_end(const embed_u8 *work, HttpReq *p)
{
    (void)work;
#if PROTOCORE_ENABLE_STREAM_BODY
    if (p->body_streaming)
    {
        if (p->body_len > 0u && HTTP_PARSER_CTX(work)->stream_data)
        {
            HTTP_PARSER_CTX(work)->stream_data(p, p->body, p->body_len); // flush the tail
        }
        p->body_len = 0u;
    }
#endif
    p->body[p->body_len] = '\0';
    p->content_length = p->body_bytes_read;
    p->parse_state = PARSE_COMPLETE;
}

// The most octets of a body. A Content-Length of HTTP_LENGTH_DIGITS digits has the same limit.
#define HTTP_BODY_MAX 999999999u
// The hex digits that the largest chunk-size needs. The digits after these are zeros in front of it.
#define HTTP_CHUNK_DIGITS 8u

// Counts one octet of a chunk extension, of the trailer section or of the zeros in front of a chunk-size. RFC 9112 sec
// 7.1.1 tells a server to limit them, because the parser drops each one.
static void chunk_extra_count(HttpReq *p)
{
    p->chunk_extra++;
    if (p->chunk_extra > PROTOCORE_HTTP_CHUNK_EXTRA_MAX)
    {
        p->parse_state = PARSE_ERROR;
    }
}

// Takes one octet of a chunk-size line, from its first digit to its CR or to the ";" of an extension. RFC 9112 sec 7.1:
// "recipients MUST anticipate potentially large hexadecimal numerals".
static void chunk_size_byte(HttpReq *p, char c)
{
    // Explicit cast reads the character as the octet of the class test
    const embed_u8 lower = EMBED_CALL(ascii.lower, AsciiCfg, .byte = (embed_u8)c);
    if (EMBED_CALL(ascii.in, AsciiCfg, .type = MMGR_ASCII_HEX, .byte = lower))
    {
        // Explicit casts widen the digit, which is '0' or more, or 'a' or more
        const embed_word digit =
            lower <= (embed_u8)'9' ? (embed_word)lower - (embed_word)'0' : (embed_word)lower - (embed_word)'a' + 10u;
        if (p->chunk_left > (HTTP_BODY_MAX >> 4))
        {
            p->parse_state = PARSE_ENTITY_TOO_LARGE;
            return;
        }
        p->chunk_left = (p->chunk_left << 4) | digit;
        p->current_token_idx++;
        if (p->current_token_idx > HTTP_CHUNK_DIGITS)
        {
            chunk_extra_count(p);
        }
        return;
    }
    if (p->current_token_idx == 0u)
    {
        p->parse_state = PARSE_ERROR; // a chunk-size has one digit or more
        return;
    }
    switch (c)
    {
    case '\r':
        p->parse_state = PARSE_CHUNK_LF;
        break;
    case ';':
        p->parse_state = PARSE_CHUNK_EXTENSION;
        break;
    case ' ':
    case '\t':
        p->parse_state = PARSE_CHUNK_SPACE;
        break;
    default:
        p->parse_state = PARSE_ERROR;
        break;
    }
}

// Starts the data of a chunk, or the trailer section after the last chunk. The body must fit in the buffer, or in the
// limit of a streamed body.
static void chunk_begin(HttpReq *p)
{
    if (p->chunk_left == 0u)
    {
        p->parse_state = PARSE_TRAILER;
        return;
    }
    embed_word room = BODY_BUF_SIZE;
#if PROTOCORE_ENABLE_STREAM_BODY
    room = p->body_streaming ? HTTP_BODY_MAX : room;
#endif
    p->parse_state = p->chunk_left > room - p->body_bytes_read ? PARSE_ENTITY_TOO_LARGE : PARSE_CHUNK_DATA;
}

// The characters of "HTTP/1.1". The scratch of the header values holds them, because no header came yet.
#define HTTP_VERSION_LEN (EMBED_SIZEOF("HTTP/1.1") - 1u)

// Reads the version at the end of the request line. RFC 9112 sec 2.3: HTTP-version = "HTTP" "/" DIGIT "." DIGIT, with
// its case. RFC 9110 sec 6.2: a server takes a higher minor version as the highest one that it knows. Another major
// version gets 505 (sec 15.6.6).
static void version_end(HttpReq *p)
{
    // The compare reads whole words. Thus the text that it takes is longer than the part that it compares.
    const embed_word name_len = EMBED_SIZEOF("HTTP/") - 1u;
    const char *const text = p->cur_val;
    if (p->current_token_idx != HTTP_VERSION_LEN || text[name_len + 1u] != '.' ||
        !protocore_octets_eq(text, "HTTP/1.1", name_len) ||
        !EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = text, .at = name_len) ||
        !EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = text, .at = name_len + 2u))
    {
        p->parse_state = PARSE_ERROR;
        return;
    }
    if (text[name_len] != '1')
    {
        p->parse_state = PARSE_BAD_VERSION;
        return;
    }
    p->version = text[name_len + 2u] == '0' ? HTTP_10 : HTTP_11;
    p->current_token_idx = 0u;
    p->parse_state = PARSE_EXPECT_LF;
}

// Goes to the state @p next when @p good, and to PARSE_ERROR when not.
static inline void state_when(HttpReq *p, embed_bool good, ParseState next)
{
    p->parse_state = good ? next : PARSE_ERROR;
}

// Goes to the part of the request line after a path or an authority, which @p end ends.
static inline void target_part_end(HttpReq *p, char end)
{
    p->parse_state = end == '?' ? PARSE_QUERY : PARSE_VERSION;
}

// True when the path so far is @p want, with no case.
static embed_bool path_so_far_is(const HttpReq *p, const char *want, embed_word len)
{
    return (embed_bool)(p->path_idx == len && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = p->path, .other = want,
                                                         .cap = len, .ci = EMBED_TRUE) == len);
}

// Takes one byte of the path of a request target. RFC 9112 sec 3.2: a target starts with a '/', or it is a "*", or it
// is the absolute-form with a scheme and an authority before the path.
static void target_path_byte(HttpReq *p, char c)
{
    if (c == ' ' || c == '?')
    {
        if (p->path[0] != '/' && p->path[0] != '*')
        {
            p->parse_state = PARSE_ERROR; // no path, or a form that is not one of the three
            return;
        }
        target_part_end(p, c);
        return;
    }
    if (c == '/' && p->path[0] != '/' && (path_so_far_is(p, "http:/", 6u) || path_so_far_is(p, "https:/", 7u)))
    {
        // The authority goes into the Host header, and the path starts again behind it.
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->headers[0].key, .src = "Host", .bytes = EMBED_SIZEOF("Host"));
        EMBED_CALL(memor.set, MemoriaCfg, .dst = p->path, .val = 0u, .bytes = p->path_idx);
        p->path_idx = 0u;
        p->target_host = EMBED_TRUE;
        p->parse_state = PARSE_AUTHORITY;
        return;
    }
    if (p->path_idx < MAX_PATH_LEN - 1)
    {
        p->path[p->path_idx++] = c;
        return;
    }
    p->parse_state = PARSE_URI_TOO_LONG;
}

// RFC 9112 sec 3.2.2: "the origin server MUST ignore the received Host header field (if any) and instead use the host
// information of the request-target." The same section: "A server MUST accept the absolute-form in requests".
//
// Takes one byte of the authority of a target in absolute-form. RFC 9110 sec 4.2.1 refuses an empty host, and
// sec 4.2.4 makes user information an error. A target with no path asks for "/" (sec 4.2.3).
static void target_authority_byte(HttpReq *p, char c)
{
    if (c != '/' && c != '?' && c != ' ' && c != '@')
    {
        header_val_store(p, c);
        return;
    }
    if (c == '@' || p->current_token_idx == 0u)
    {
        p->parse_state = PARSE_ERROR;
        return;
    }
    p->headers[0].val[p->current_token_idx] = '\0';
    if (!host_value_ok(p->headers[0].val, p->current_token_idx, (embed_bool)(p->current_token_idx >= MAX_VAL_LEN - 1)))
    {
        p->parse_state = PARSE_ERROR;
        return;
    }
    p->header_count = 1u;
    p->current_token_idx = 0u;
    p->path[0] = '/';
    p->path_idx = 1u;
    if (c == '/')
    {
        p->parse_state = PARSE_PATH;
        return;
    }
    target_part_end(p, c);
}

// RFC 9112 sec 2.2: "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset
// of US-ASCII".
//
// RFC 9112 sec 2.2: "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR
// with SP before processing the element". This parser takes the first choice.
//
// RFC 9112 sec 2.2: "A recipient that receives whitespace between the start-line and the first header field MUST either
// reject the message as invalid or consume each whitespace-preceded line". This parser rejects it.
//
// RFC 9112 sec 2.2: "a server that is expecting to receive and parse a request-line SHOULD ignore at least one empty
// line (CRLF)" in front of it.
//
// RFC 9112 sec 2.2: for octets that do not match the grammar, "the server SHOULD respond with a 400 (Bad Request)
// response and close the connection."
//
// RFC 9112 sec 3: "A server that receives a request-target longer than any URI it wishes to parse MUST respond with a
// 414 (URI Too Long) status code".
//
// RFC 9112 sec 3: "A server that receives a method longer than any that it implements SHOULD respond with a 501 (Not
// Implemented) status code."
//
// RFC 9112 sec 3.2: "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a
// 301 (Moved Permanently) redirect". The same section: "A recipient SHOULD NOT attempt to autocorrect and then process
// the request without a redirect".
//
// RFC 9112 sec 5.1: "A server MUST reject, with a response status code of 400 (Bad Request), any received request
// message that contains whitespace between a header field name and colon."
//
// RFC 9112 sec 5.2: "A server that receives an obs-fold in a request message that is not within a "message/http"
// container MUST either reject the message by sending a 400 (Bad Request)". This parser rejects it.
//
// RFC 9112 sec 6.1: "A recipient MUST be able to parse the chunked transfer coding (Section 7.1)". RFC 9112 sec 7.1: "A
// recipient MUST be able to parse and decode the chunked transfer coding."
//
// RFC 9112 sec 7.1.1: "A recipient MUST ignore unrecognized chunk extensions."
//
// RFC 9112 sec 7.1.2: "A recipient MUST NOT merge a received trailer field into the header section unless its
// corresponding header field definition explicitly permits". This parser drops each trailer field.
void protocore_http_parser_feed(const embed_u8 *work, HttpReq *req, embed_u8 byte)
{
    (void)work;
    HttpReq *p = req;

    // The terminal states (PARSE_COMPLETE and each refusal) have no case below. Thus they fall through to `default:`
    // and no-op - no separate guard switch on the per-byte hot path.
    char c = (char)byte;

    switch (p->parse_state)
    {
    case PARSE_METHOD:
        if (c == ' ')
        {
            p->parse_state = PARSE_PATH;
            p->current_token_idx = 0;
        }
        else if (c == '\r' && p->current_token_idx == 0u)
        {
            // RFC 9112 sec 2.2: a server ignores an empty line in front of the request-line.
            p->parse_state = PARSE_BLANK_LF;
        }
        else if (!is_tchar(byte))
        {
            // RFC 7230 §3.1.1: method = token; any non-tchar is malformed
            p->parse_state = PARSE_ERROR;
        }
        else if (p->current_token_idx < EMBED_SIZEOF(p->method) - 1)
        {
            p->method[p->current_token_idx++] = c;
        }
        else
        {
            p->parse_state = PARSE_NOT_IMPLEMENTED; // RFC 9112 sec 3: longer than each method of this server
        }
        break;

    case PARSE_BLANK_LF:
        state_when(p, (embed_bool)(c == '\n'), PARSE_METHOD);
        break;

    case PARSE_PATH:
    case PARSE_AUTHORITY:
        if (c != ' ' && !is_vchar(byte))
        {
            // RFC 3986 sec 3.3: each character is visible ASCII, or a percent escape has it.
            p->parse_state = PARSE_ERROR;
        }
        else if (p->parse_state == PARSE_AUTHORITY)
        {
            target_authority_byte(p, c);
        }
        else
        {
            target_path_byte(p, c);
        }
        break;

    case PARSE_QUERY:
        if (c == ' ')
        {
            parse_query_params(p);
            p->parse_state = PARSE_VERSION;
        }
        else if (!is_vchar(byte))
        {
            // Control chars and NUL are not valid bytes in a query string
            p->parse_state = PARSE_ERROR;
        }
        else if (p->query_idx < MAX_QUERY_LEN - 1)
        {
            p->query[p->query_idx++] = c;
        }
        else
        {
            p->parse_state = PARSE_URI_TOO_LONG; // RFC 9112 sec 3: the query is a part of the request-target
        }
        break;

    case PARSE_VERSION:
        if (c == '\r')
        {
            version_end(p);
        }
        else if (p->current_token_idx < HTTP_VERSION_LEN)
        {
            p->cur_val[p->current_token_idx++] = c;
        }
        else
        {
            p->parse_state = PARSE_ERROR;
        }
        break;

    case PARSE_EXPECT_LF:
        if (c == '\n')
        {
            p->parse_state = PARSE_HEADER_KEY;
            p->current_token_idx = 0;
        }
        else
        {
            p->parse_state = PARSE_ERROR;
        }
        break;

    case PARSE_HEADER_KEY:
        if (c == '\r')
        {
            if (p->current_token_idx == 0)
            {
                // Blank line - end of headers
                p->parse_state = PARSE_EXPECT_BODY_LF;
            }
            else
            {
                // CR mid-key: malformed (RFC 7230 §3.2 requires CRLF after value)
                p->parse_state = PARSE_ERROR;
            }
        }
        else if (c == ':')
        {
            // Terminate the scratch key. Thus Host / Content-Length detection works, also when the parser does not
            // store this header (header_count < MAX).
            embed_word k = p->current_token_idx < MAX_KEY_LEN ? p->current_token_idx : MAX_KEY_LEN - 1;
            p->cur_key[k] = '\0';
            p->parse_state = PARSE_HEADER_VAL;
            p->current_token_idx = 0;
#if PROTOCORE_CAPTURE_LONG_HEADERS
            // Some values are longer than MAX_VAL_LEN. Each of them goes whole into a buffer of its own.
            long_header_begin(p, p->cur_key, k);
#endif
        }
        else if (!is_tchar(byte))
        {
            // RFC 7230 §3.2: field-name = token; any non-tchar is malformed
            p->parse_state = PARSE_ERROR;
        }
        else
        {
            header_key_store(p, c);
        }
        break;

    case PARSE_HEADER_VAL:
        // Strip leading OWS (SP or HTAB) after the colon - RFC 9110 §5.6.3
        if ((c == ' ' || c == '\t') && p->current_token_idx == 0)
        {
            break;
        }
        if (c == '\r')
        {
            header_line_end(p);
        }
        else if (!is_field_value_char(byte))
        {
            // RFC 7230 §3.2: control chars and NUL are not valid in field values
            p->parse_state = PARSE_ERROR;
        }
        else
        {
            header_val_store(p, c);
        }
        break;

    case PARSE_EXPECT_BODY_LF:
        /*
         * Consumes the LF of the blank-line CRLF that ends the header block.
         * Decides the next state based on Content-Length:
         *   > BODY_BUF_SIZE → 413 Payload Too Large
         *   == 0            → PARSE_COMPLETE (no body)
         *   else            → PARSE_BODY
         */
        if (c == '\n')
        {
            // RFC 7230 §5.4: a request MUST NOT carry more than one Host header, and the parser always enforces that.
            // An HTTP/1.1 request MUST carry exactly one Host header. The parser enforces that only with
            // PROTOCORE_ENFORCE_HOST_HEADER on.
            embed_bool host_violation = (p->host_count > 1);
#if PROTOCORE_ENFORCE_HOST_HEADER
            if (p->version == HTTP_11 && p->host_count == 0)
            {
                host_violation = EMBED_TRUE;
            }
#endif
            const embed_bool coded = (embed_bool)(p->transfer_codings != 0u);
            const ParseState body_state = coded ? transfer_codings_state(p) : PARSE_BODY;
            if (host_violation)
            {
                p->parse_state = PARSE_ERROR;
            }
            else if (coded && body_state != PARSE_CHUNK_SIZE)
            {
                p->parse_state = body_state;
            }
#if PROTOCORE_ENABLE_STREAM_BODY
            // Streaming sink (OTA / upload): the parser has all headers here. Thus the hook can match
            // method/path/Authorization, and begin a sink (Update or a file). If it accepts, the body streams in
            // chunks, and the size cap does not apply. The matching route handler still runs at COMPLETE.
            else if ((coded || p->content_length > 0) && HTTP_PARSER_CTX(work)->stream_begin &&
                     HTTP_PARSER_CTX(work)->stream_begin(p))
            {
                p->body_streaming = EMBED_TRUE;
                p->parse_state = body_state;
            }
#endif
            else if (coded)
            {
                p->parse_state = body_state;
            }
            else if (p->content_length > BODY_BUF_SIZE)
            {
                p->parse_state = PARSE_ENTITY_TOO_LARGE;
            }
            else if (p->content_length == 0)
            {
                p->body[0] = '\0';
                p->parse_state = PARSE_COMPLETE;
            }
            else
            {
                p->parse_state = PARSE_BODY;
            }
        }
        else
        {
            p->parse_state = PARSE_ERROR;
        }
        break;

    case PARSE_BODY:
        // Body is opaque data - no character validation.
        body_store(work, p, byte);
        if (p->body_bytes_read >= p->content_length)
        {
            body_end(work, p);
        }
        break;

        // The chunked coding (RFC 9112 sec 7.1):
        // chunked-body = *chunk last-chunk trailer-section CRLF
        // chunk        = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
    case PARSE_CHUNK_SIZE:
        chunk_size_byte(p, c);
        break;

    case PARSE_CHUNK_SPACE:
        // Sec 7.1.1: only the ";" of an extension can follow this white space.
        if (c != ' ' && c != '\t')
        {
            state_when(p, (embed_bool)(c == ';'), PARSE_CHUNK_EXTENSION);
        }
        chunk_extra_count(p);
        break;

    case PARSE_CHUNK_EXTENSION:
        // Sec 7.1.1: a recipient ignores an extension that it does not know, and this parser knows none.
        if (c == '\r')
        {
            p->parse_state = PARSE_CHUNK_LF;
            break;
        }
        state_when(p, is_field_value_char(byte), PARSE_CHUNK_EXTENSION);
        chunk_extra_count(p);
        break;

    case PARSE_CHUNK_LF:
        if (c == '\n')
        {
            chunk_begin(p);
        }
        else
        {
            p->parse_state = PARSE_ERROR;
        }
        break;

    case PARSE_CHUNK_DATA:
        body_store(work, p, byte);
        p->chunk_left--;
        if (p->chunk_left == 0u)
        {
            p->parse_state = PARSE_CHUNK_DATA_CR;
        }
        break;

    case PARSE_CHUNK_DATA_CR:
        state_when(p, (embed_bool)(c == '\r'), PARSE_CHUNK_DATA_LF);
        break;

    case PARSE_CHUNK_DATA_LF:
        p->current_token_idx = 0u; // the next chunk-size has no digit yet
        state_when(p, (embed_bool)(c == '\n'), PARSE_CHUNK_SIZE);
        break;

        // The trailer section. Sec 7.1.2: a recipient does not merge a trailer field into the header section. This
        // parser checks the form of each field and drops it.
    case PARSE_TRAILER:
        if (c == '\r')
        {
            p->parse_state = PARSE_LAST_LF;
            break;
        }
        state_when(p, is_tchar(byte), PARSE_TRAILER_NAME);
        chunk_extra_count(p);
        break;

    case PARSE_TRAILER_NAME:
        if (c == ':')
        {
            p->parse_state = PARSE_TRAILER_VALUE;
            break;
        }
        state_when(p, is_tchar(byte), PARSE_TRAILER_NAME);
        chunk_extra_count(p);
        break;

    case PARSE_TRAILER_VALUE:
        if (c == '\r')
        {
            p->parse_state = PARSE_TRAILER_LF;
            break;
        }
        state_when(p, is_field_value_char(byte), PARSE_TRAILER_VALUE);
        chunk_extra_count(p);
        break;

    case PARSE_TRAILER_LF:
        state_when(p, (embed_bool)(c == '\n'), PARSE_TRAILER);
        break;

    case PARSE_LAST_LF:
        if (c == '\n')
        {
            body_end(work, p);
        }
        else
        {
            p->parse_state = PARSE_ERROR;
        }
        break;

    default:
        break;
    }
}

const char *protocore_http_parser_get_header(const embed_u8 *work, const HttpReq *req, const char *key)
{
    (void)work;

#if PROTOCORE_CAPTURE_DAV_HEADERS
    // The entry of the table below has the first MAX_VAL_LEN - 1 characters of these two. The buffer has the whole
    // value, also when the table was full.
    const embed_word key_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = MAX_KEY_LEN);
    if (req->destination[0] != '\0' && header_name_is(key, key_len, "Destination", EMBED_SIZEOF("Destination") - 1u))
    {
        return req->destination;
    }
    if (req->if_header[0] != '\0' && header_name_is(key, key_len, "If", EMBED_SIZEOF("If") - 1u))
    {
        return req->if_header;
    }
#endif
    for (embed_u8 i = 0; i < req->header_count; i++)
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->headers[i].key, .other = key, .cap = MAX_KEY_LEN,
                       .ci = EMBED_TRUE))
        {
            return req->headers[i].val;
        }
    }
    return EMBED_NULL;
}

embed_bool protocore_http_parser_get_cookie(const embed_u8 *work, const HttpReq *req, const char *name, char *out,
                                            embed_word out_size)
{
    if (out == EMBED_NULL || out_size == 0)
    {
        return EMBED_FALSE;
    }
    out[0] = '\0';
    if (req == EMBED_NULL || name == EMBED_NULL || name[0] == '\0')
    {
        return EMBED_FALSE;
    }

    // RFC 6265 4.2.1: the request "Cookie" header is "name1=value1; name2=value2". Names are case-sensitive. A value
    // can have DQUOTE marks around it.
    const char *http_parser_text = HttpParser.get_header(work, req, "Cookie");
    const char *c = http_parser_text;
    if (c == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_word clen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = c, .cap = MAX_VAL_LEN);
    const embed_word nlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name,
                                       .cap = MAX_VAL_LEN); // a matchable cookie-name span cannot exceed a header value

    embed_word at = 0;
    while (at < clen) // each pair consumes at least its ';'. Thus clen bounds the trips
    {
        const char *semi = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = c + at, .cap = clen - at, .other = ";",
                                      .other_cap = EMBED_SIZEOF(";"), .ci = EMBED_FALSE);
        const embed_word stop = semi ? (embed_word)(semi - c) : clen;

        embed_word a = at;
        while (a < stop && (c[a] == ' ' || c[a] == '\t')) // the OWS this pair opens with
        {
            a++;
        }

        const char *eqp = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = c + a, .cap = stop - a, .other = "=",
                                     .other_cap = EMBED_SIZEOF("="), .ci = EMBED_FALSE);
        const embed_word eq = eqp ? (embed_word)(eqp - c) : stop;
        const embed_bool named = eqp && eq - a == nlen &&
                                 EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = c + a, .other = name, .cap = nlen,
                                            .ci = EMBED_FALSE) == nlen;
        if (named)
        {
            embed_word v = eq + 1u;
            embed_word end = stop;
            while (end > v && (c[end - 1] == ' ' || c[end - 1] == '\t')) // OWS at the end
            {
                end--;
            }
            embed_word vlen = end - v;
            if (vlen >= 2u && c[v] == '"' && c[end - 1u] == '"') // a DQUOTE-wrapped cookie-value
            {
                v++;
                vlen -= 2u;
            }
            if (vlen >= out_size)
            {
                vlen = out_size - 1u;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = c + v, .bytes = vlen);
            out[vlen] = '\0';
            return EMBED_TRUE;
        }
        at = stop + 1u;
    }
    return EMBED_FALSE;
}

// Extract and validate a Forwarded / X-Forwarded-For client-address token from [s, s+n) into out (canonical text).
// Accepts IPv4 with an optional ":port", a bracketed IPv6 "[2001:db8::1]:port" (RFC 7239 §6), and a bare IPv6 (the
// de-facto X-Forwarded-For form). protocore_ip_parse confirms the candidate. Thus "unknown", an obfuscated "_id"
// identifier (RFC 7239 §6.3), or each malformed token returns false. Returns true, and writes the RFC 5952 canonical
// address, on success.
static embed_bool fwd_extract_client(const char *s, embed_word n, char *out, embed_word cap)
{
    // Trim the OWS at both ends, and a DQUOTE pair around the value (RFC 7239 quotes the v6+port form).
    while (n > 0 && (*s == ' ' || *s == '\t'))
    {
        s++;
        n--;
    }
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'))
    {
        n--;
    }
    if (n >= 2 && s[0] == '"' && s[n - 1] == '"')
    {
        s++;
        n -= 2;
    }
    if (n == 0)
    {
        return EMBED_FALSE;
    }

    char tok[PROTOCORE_IP_STR_MAX];
    embed_word tlen = 0;
    if (s[0] == '[')
    {
        // Bracketed IPv6: take the text between '[' and ']', and ignore a ":port" after it. Reachable. MAX_VAL_LEN-1
        // (47) bounds n only when this is the whole stored header value. Through "Forwarded: for=[...]", the "for="
        // prefix uses 4 of those 47 bytes before the measure of n. That caps the bracket content at 43, short of the 46
        // that trip this guard.
        //
        // But the code also calls fwd_extract_client() directly on X-Forwarded-For, with no "for=" prefix. Thus all 47
        // bytes are available there. '[' + 46 non-']' content bytes drive tlen to EMBED_SIZEOF(tok)-1 (45), and trip
        // the guard on the 46th byte.
        embed_word i = 1;
        for (; i < n && s[i] != ']'; i++)
        {
            if (tlen + 1 >= EMBED_SIZEOF(tok))
            {
                return EMBED_FALSE;
            }
            tok[tlen++] = s[i];
        }
        if (i >= n) // unterminated bracket
        {
            return EMBED_FALSE;
        }
    }
    else
    {
        // A single colon means "IPv4:port" (the address is up to the colon). Two or more colons mean a bare IPv6
        // literal. The code keeps it whole, and removes no port.
        const char *first_colon = (const char *)protocore_octet_find(s, n, ':');
        const char *second_colon =
            first_colon
                ? (const char *)protocore_octet_find(first_colon + 1, n - (embed_word)(first_colon + 1 - s), ':')
                : EMBED_NULL;
        const embed_word take = (first_colon && !second_colon) ? (embed_word)(first_colon - s) : n;
        if (take == 0 || take + 1 > EMBED_SIZEOF(tok))
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tok, .src = s, .bytes = take);
        tlen = take;
    }
    tok[tlen] = '\0';

    protocore_ip ip;
    IpV.args.text = tok;
    IpV.args.out = &ip;
    Ip.parse(protocore_http_parser_span()); // rejects "unknown" / "_obf" / malformed
    if (!IpV.ok)
    {
        return EMBED_FALSE;
    }
    IpV.args.ip = &ip;
    IpV.args.buf = out;
    IpV.args.cap = cap;
    Ip.format(protocore_http_parser_span());
    return IpV.n > 0; // false if out is too small for the canonical text
}

// Index just after the DQUOTE that closes the one at @p i. RFC 7230 §3.2.6 gives the grammar:
// `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE`, and `quoted-pair = "\" octet`. Thus
// the closing DQUOTE is the first one with no backslash before it.
static embed_word fwd_skip_quoted(const char *s, embed_word n, embed_word i)
{
    embed_word at = i + 1u;
    while (at < n) // each trip moves past one quoted-pair
    {
        const char *dq = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = s + at, .cap = n - at, .other = "\"",
                                    .other_cap = EMBED_SIZEOF("\""), .ci = EMBED_FALSE);
        if (!dq)
        {
            return n;
        }
        const embed_word quoted = (embed_word)(dq - (s + at));
        const char *bs = quoted ? EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = s + at, .cap = quoted, .other = "\\",
                                             .other_cap = EMBED_SIZEOF("\\"), .ci = EMBED_FALSE)
                                : EMBED_NULL;
        if (!bs)
        {
            return (embed_word)(dq - s) + 1u;
        }
        at = (embed_word)(bs - s) + 2u;
    }
    return n;
}

// Index of the first @p stop octet outside a `quoted-string`, or @p n. The parameter @p stop is a one-octet literal.
// Thus its needle capacity is the octet and its NUL.
static embed_word fwd_split(const char *s, embed_word n, const char *stop)
{
    embed_word at = 0;
    while (at < n) // each trip moves past one `quoted-string`
    {
        const char *hit = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = s + at, .cap = n - at, .other = stop,
                                     .other_cap = 2u, .ci = EMBED_FALSE);
        if (!hit)
        {
            return n;
        }
        const embed_word plain = (embed_word)(hit - (s + at));
        const char *dq = plain ? EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = s + at, .cap = plain, .other = "\"",
                                            .other_cap = EMBED_SIZEOF("\""), .ci = EMBED_FALSE)
                               : EMBED_NULL;
        if (!dq)
        {
            return (embed_word)(hit - s);
        }
        at = fwd_skip_quoted(s, n, (embed_word)(dq - s));
    }
    return n;
}

// RFC 7239 §4: forwarded-element = [ forwarded-pair ] *( ";" [ forwarded-pair ] ),
// forwarded-pair = token "=" value, and "the parameter names are case-insensitive". The ABNF puts
// no OWS around "=" or ";". Thus the name is the whole span before "=" and a longer token ending in
// it never answers. The value span lands in @p vlen.
static const char *fwd_param(const char *el, embed_word n, const char *name, embed_word nlen, embed_word *vlen)
{
    embed_word at = 0;
    while (at < n) // each trip moves past one ';'
    {
        const embed_word stop = at + fwd_split(el + at, n - at, ";");
        const embed_word eq = at + fwd_split(el + at, stop - at, "=");
        if (eq < stop && eq - at == nlen &&
            EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = el + at, .other = name, .cap = nlen, .ci = EMBED_TRUE) ==
                nlen)
        {
            *vlen = stop - (eq + 1u);
            return el + eq + 1u;
        }
        at = stop + 1u;
    }
    return EMBED_NULL;
}

// RFC 7239 §4: `value = token / quoted-string`. Thus a parameter value can arrive quoted.
static embed_bool fwd_value_is(const char *v, embed_word n, const char *lit, embed_word litlen)
{
    if (n >= 2u && v[0] == '"' && v[n - 1u] == '"')
    {
        v++;
        n -= 2u;
    }
    return n == litlen &&
           EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = v, .other = lit, .cap = litlen, .ci = EMBED_TRUE) == litlen;
}

embed_bool protocore_http_parser_forwarded_client(const embed_u8 *work, const HttpReq *req, char *ip_out,
                                                  embed_word ip_cap, embed_bool *is_https)
{
    if (is_https)
    {
        *is_https = EMBED_FALSE;
    }
    if (!ip_out || ip_cap == 0 || !req)
    {
        return EMBED_FALSE;
    }
    ip_out[0] = '\0';

    // Prefer RFC 7239 "Forwarded" (the leftmost element is the original client):
    //
    // ```
    //   Forwarded: for=192.0.2.60;proto=https, for=198.51.100.1
    // ```
    const char *http_parser_text = HttpParser.get_header(work, req, "Forwarded");
    const char *fwd = http_parser_text;
    if (fwd)
    {
        // RFC 7239 §4: `Forwarded = 1#forwarded-element`, and the leftmost one holds what the first proxy added. A ','
        // inside a `quoted-string` does not end it.
        const embed_word hlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = fwd, .cap = MAX_VAL_LEN);
        const embed_word elen = fwd_split(fwd, hlen, ",");
        if (is_https)
        {
            embed_word plen = 0;
            const char *proto = fwd_param(fwd, elen, "proto", 5u, &plen);
            if (proto)
            {
                *is_https = fwd_value_is(proto, plen, "https", 5u);
            }
        }
        embed_word flen = 0;
        const char *f = fwd_param(fwd, elen, "for", 3u, &flen);
        if (f && fwd_extract_client(f, flen, ip_out, ip_cap))
        {
            return EMBED_TRUE;
        }
    }

    // De-facto X-Forwarded-For (comma list; leftmost = original client) + X-Forwarded-Proto.
    if (is_https)
    {
        http_parser_text = HttpParser.get_header(work, req, "X-Forwarded-Proto");
        const char *xfp = http_parser_text;
        if (xfp && EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = xfp, .other = "https", .cap = 5, .ci = EMBED_TRUE))
        {
            *is_https = EMBED_TRUE;
        }
    }
    const char *http_parser_text2 = HttpParser.get_header(work, req, "X-Forwarded-For");
    const char *xff = http_parser_text2;
    if (xff)
    {
        const char *end = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = xff, .cap = MAX_VAL_LEN, .other = ",",
                                     .other_cap = EMBED_SIZEOF(","), .ci = EMBED_FALSE);
        embed_word len =
            end ? (embed_word)(end - xff) : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = xff, .cap = MAX_VAL_LEN);
        if (fwd_extract_client(xff, len, ip_out, ip_cap))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

const char *protocore_http_parser_get_query(const embed_u8 *work, const HttpReq *req, const char *key)
{
    (void)work;

    for (embed_u8 i = 0; i < req->query_count; i++)
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->query_params[i].key, .other = key, .cap = QUERY_KEY_LEN,
                       .ci = EMBED_FALSE))
        {
            return req->query_params[i].val;
        }
    }
    return EMBED_NULL;
}

embed_bool protocore_http_parser_get_form(const embed_u8 *work, const HttpReq *req, const char *key, char *out,
                                          embed_word out_size)
{
    if (out == EMBED_NULL || out_size == 0)
    {
        return EMBED_FALSE;
    }
    out[0] = '\0';
    if (req == EMBED_NULL || key == EMBED_NULL)
    {
        return EMBED_FALSE;
    }

    // Only urlencoded bodies (allow a "; charset=..." suffix at the end).
    const char *http_parser_text = HttpParser.get_header(work, req, "Content-Type");
    const char *ct = http_parser_text;
    if (ct == EMBED_NULL || !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = ct,
                                        .other = "application/x-www-form-urlencoded", .cap = 33, .ci = EMBED_TRUE))
    {
        return EMBED_FALSE;
    }

    const char *body = (const char *)req->body;
    embed_word len = req->body_len;
    embed_word key_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key,
                                    .cap = len + 1); // a matchable body key cannot exceed the body length
    embed_word i = 0;

    while (i < len)
    {
        embed_word ks = i;
        while (i < len && body[i] != '=' && body[i] != '&')
        {
            i++;
        }
        embed_bool key_matches =
            (i - ks == key_len) && (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = body + ks, .other = key,
                                               .cap = key_len, .ci = EMBED_FALSE) == key_len);

        embed_word vs = i;
        embed_word ve = i;
        if (i < len && body[i] == '=')
        {
            vs = ++i;
            while (i < len && body[i] != '&')
            {
                i++;
            }
            ve = i;
        }
        // Each scan above stops at a '&' or at the end. Thus an index inside the body is at a '&'.
        if (i < len)
        {
            i++;
        }

        if (key_matches)
        {
            embed_word vlen = ve - vs;
            if (vlen > out_size - 1)
            {
                vlen = out_size - 1;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = body + vs, .bytes = vlen);
            out[vlen] = '\0';
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

const char *protocore_http_parser_get_param(const embed_u8 *work, const HttpReq *req, const char *key)
{
    (void)work;

    if (req == EMBED_NULL || key == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    for (embed_u8 i = 0; i < req->path_param_count; i++)
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->path_params[i].key, .other = key, .cap = QUERY_KEY_LEN,
                       .ci = EMBED_FALSE))
        {
            return req->path_params[i].val;
        }
    }
    return EMBED_NULL;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

#endif // PROTOCORE_ENABLE_HTTP_PARSER
