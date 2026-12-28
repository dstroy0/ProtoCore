// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_fields.c
 * @brief The header section of an HTTP/2 or HTTP/3 request, as an HttpReq. See http_fields.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3 || (PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS)

#include "cellularum_laboro/cellularum_laboro.h" // cellul.span: the name and length reads
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_fields/http_fields.h"
#include "network_drivers/presentation/http/http_tokens/http_tokens.h"

EMBED_BEGIN_DECLS

// The bits of a header section. RFC 9113 sec 8.3 and RFC 9114 sec 4.3 define five request pseudo-headers, and three of
// them are mandatory. Each has one bit. Thus a repeat is an AND that is not zero, and the mandatory set is one XOR at
// the end of the section.
enum
{
    FIELD_METHOD = 1u << 0,
    FIELD_SCHEME = 1u << 1,
    FIELD_PATH = 1u << 2,
    FIELD_AUTHORITY = 1u << 3,
    FIELD_PROTOCOL = 1u << 4,
    FIELD_REQUIRED = FIELD_METHOD | FIELD_SCHEME | FIELD_PATH,
    FIELD_REGULAR = 1u << 5,  ///< a field that is not a pseudo-header came, and no pseudo-header can follow it
    FIELD_MALFORMED = 1u << 6 ///< the section is malformed
};

// The bytes of a field name: an RFC 9110 token without the uppercase letters that RFC 9113 sec 8.2.1 forbids. The
// set has no ':', because a ':' is legal only as the pseudo-header marker of sec 8.3 at index 0.
static const char NAME_BYTES[] = "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz";

// The most digits of a Content-Length that this server reads. A longer run is past each body that it takes, and its
// value can wrap an embed_word.
#define LENGTH_DIGITS 9u
EMBED_STATIC_ASSERT(999999999ULL <= (unsigned long long)PROTOCORE_WORD_MAX, "LENGTH_DIGITS must fit in an embed_word");

// True when the text of @p len characters at @p text is @p want.
static embed_bool text_is(const char *text, embed_word len, const char *want, embed_word want_len)
{
    return (embed_bool)(len == want_len &&
                        EMBED_CALL(memor.cmp, MemoriaCfg, .src = text, .other = want, .bytes = want_len) == 0);
}

// text_is with the length of a literal.
#define TEXT_IS(text_, len_, literal_) text_is((text_), (len_), (literal_), EMBED_SIZEOF(literal_) - 1u)

// RFC 9113 sec 8.2.1 and 8.3: a name of one or more bytes of NAME_BYTES, after one ':' at index 0 at most.
static embed_bool name_ok(const char *name, embed_word len)
{
    embed_word lead = 0u;
    if (len > 0u && name[0] == ':')
    {
        lead = 1u;
    }
    if (len == lead)
    {
        return EMBED_FALSE;
    }
    const embed_word run =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = name + lead, .cap = len - lead, .other = NAME_BYTES);
    return (embed_bool)(run == len - lead);
}

// RFC 9113 sec 8.2.1: a field value has no NUL, CR or LF. It does not start or end with a space or a horizontal tab.
static embed_bool value_ok(const char *value, embed_word len)
{
    if (len == 0u)
    {
        return EMBED_TRUE;
    }
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = value, .bytes = len, .val = 0x00u) != EMBED_NULL ||
        EMBED_CALL(memor.chr, MemoriaCfg, .src = value, .bytes = len, .val = 0x0Au) != EMBED_NULL ||
        EMBED_CALL(memor.chr, MemoriaCfg, .src = value, .bytes = len, .val = 0x0Du) != EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const char first = value[0];
    const char last = value[len - 1u];
    return (embed_bool)(first != ' ' && first != '\t' && last != ' ' && last != '\t');
}

// The first refusal of a request stays. A later field does not change it.
static void refuse(HttpReq *req, ParseState state)
{
    if (req->parse_state == PARSE_METHOD)
    {
        req->parse_state = state;
    }
}

// RFC 9113 sec 8.2.2 and RFC 9114 sec 4.2: these fields are for one connection of HTTP/1.1, and make a message
// malformed. TE is legal only with the value "trailers".
static embed_bool connection_specific(const char *name, embed_word len, const char *value, embed_word value_len)
{
    if (TEXT_IS(name, len, "te"))
    {
        return (embed_bool)!TEXT_IS(value, value_len, "trailers");
    }
    return (embed_bool)(TEXT_IS(name, len, "connection") || TEXT_IS(name, len, "proxy-connection") ||
                        TEXT_IS(name, len, "keep-alive") || TEXT_IS(name, len, "transfer-encoding") ||
                        TEXT_IS(name, len, "upgrade"));
}

// The bit of a pseudo-header, or 0 for a name that is not one of the five. An undefined pseudo-header is malformed.
static embed_u8 pseudo_bit(const char *name, embed_word len)
{
    if (TEXT_IS(name, len, ":method"))
    {
        return FIELD_METHOD;
    }
    if (TEXT_IS(name, len, ":scheme"))
    {
        return FIELD_SCHEME;
    }
    if (TEXT_IS(name, len, ":path"))
    {
        return FIELD_PATH;
    }
    if (TEXT_IS(name, len, ":authority"))
    {
        return FIELD_AUTHORITY;
    }
    if (TEXT_IS(name, len, ":protocol"))
    {
        return FIELD_PROTOCOL;
    }
    return 0u;
}

// Copies @p len bytes into a field of @p cap bytes with a NUL. A text of @p cap bytes or more gives EMBED_FALSE, and
// the call writes nothing.
static embed_bool copy_whole(char *dst, embed_word cap, const char *src, embed_word len)
{
    if (len >= cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = len);
    dst[len] = '\0';
    return EMBED_TRUE;
}

// Adds an entry to the header table. The HTTP/1.1 parser has the same capacity limits. A longer name or value keeps its
// first bytes. A full table makes room as the HTTP/1.1 parser does, and the request goes on.
static void add_header(HttpReq *req, const char *name, embed_word name_len, const char *value, embed_word value_len)
{
    (void)copy_whole(req->cur_key, EMBED_SIZEOF(req->cur_key), name,
                     name_len < EMBED_SIZEOF(req->cur_key) ? name_len : EMBED_SIZEOF(req->cur_key) - 1u);
    if (!protocore_http_header_room(req, req->cur_key))
    {
        return;
    }
    Header *const entry = &req->headers[req->header_count];
    req->header_count++;
    (void)copy_whole(entry->key, EMBED_SIZEOF(entry->key), name,
                     name_len < EMBED_SIZEOF(entry->key) ? name_len : EMBED_SIZEOF(entry->key) - 1u);
    (void)copy_whole(entry->val, EMBED_SIZEOF(entry->val), value,
                     value_len < EMBED_SIZEOF(entry->val) ? value_len : EMBED_SIZEOF(entry->val) - 1u);
}

// The Content-Length of the request. A value that is not 1*DIGIT, or a second value, is malformed (RFC 9110 sec 8.6).
// A run of more than LENGTH_DIGITS digits, or a length past BODY_BUF_SIZE, gives 413, as in the HTTP/1.1 parser.
static void take_content_length(HttpReq *req, embed_u8 *seen, const char *value, embed_word len)
{
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value, .cap = len, .other = "0123456789");
    if (req->content_length_count > 0u || len == 0u || digits != len)
    {
        *seen |= FIELD_MALFORMED;
        return;
    }
    req->content_length_count = 1u;
    if (len > LENGTH_DIGITS)
    {
        refuse(req, PARSE_ENTITY_TOO_LARGE);
        return;
    }
    // The value has no NUL after it, and to_ulong reads to the first byte that is not a digit. Thus each of the digits
    // is one step of the value here. LENGTH_DIGITS digits fit in an embed_word, and the value does not wrap.
    embed_word total = 0u;
    for (embed_word i = 0u; i < len; i++)
    {
        total = total * 10u + (embed_word)(embed_u8)(value[i] - '0'); // Explicit casts widen one digit, 0 to 9
    }
    req->content_length = total;
    if (total > BODY_BUF_SIZE)
    {
        refuse(req, PARSE_ENTITY_TOO_LARGE);
    }
}

// The ":path" of the request. RFC 9113 sec 8.3.1 and RFC 9114 sec 4.3.1: it starts with a '/', or it is a "*". A path
// or a query too long for its field gives 414, as in the HTTP/1.1 parser. A cut path can name another resource.
static void take_path(HttpReq *req, embed_u8 *seen, const char *value, embed_word len)
{
    if (len == 0u || (value[0] != '/' && value[0] != '*'))
    {
        *seen |= FIELD_MALFORMED;
        return;
    }
    const char *const mark =
        (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = value, .bytes = len, .val = (embed_u8)'?');
    const embed_word path_len = mark != EMBED_NULL ? (embed_word)(mark - value) : len;
    if (!copy_whole(req->path, EMBED_SIZEOF(req->path), value, path_len))
    {
        refuse(req, PARSE_URI_TOO_LONG);
        return;
    }
    req->path_idx = path_len;
    if (mark == EMBED_NULL)
    {
        return;
    }
    const embed_word query_len = len - path_len - 1u;
    if (!copy_whole(req->query, EMBED_SIZEOF(req->query), mark + 1, query_len))
    {
        refuse(req, PARSE_URI_TOO_LONG);
        return;
    }
    req->query_idx = query_len;
}

// A pseudo-header. A name that is not one of the five, a second copy of one, and one after an ordinary field are
// malformed. One AND finds the last two.
static void take_pseudo(HttpReq *req, embed_u8 *seen, const char *name, embed_word name_len, const char *value,
                        embed_word len)
{
    const embed_u8 bit = pseudo_bit(name, name_len);
    if (bit == 0u || (*seen & (bit | FIELD_REGULAR)) != 0u)
    {
        *seen |= FIELD_MALFORMED;
        return;
    }
    *seen |= bit;
    if (bit == FIELD_METHOD)
    {
        // RFC 9110 sec 15.6.2: 501 is the answer to a method that the server does not know. A cut method can name
        // another one.
        if (!copy_whole(req->method, EMBED_SIZEOF(req->method), value, len))
        {
            refuse(req, PARSE_NOT_IMPLEMENTED);
        }
    }
    else if (bit == FIELD_PATH)
    {
        take_path(req, seen, value, len);
    }
    else if (bit == FIELD_AUTHORITY)
    {
        add_header(req, "host", 4u, value, len);
    }
    // The dispatcher does not read :scheme and :protocol. Their bits are sufficient.
}

void protocore_http_fields_take(const embed_u8 *work, HttpReq *req, embed_u8 *seen, const char *name,
                                embed_word name_len, const char *value, embed_word value_len)
{
    (void)work;
    if ((*seen & FIELD_MALFORMED) != 0u)
    {
        return; // the verdict does not change
    }
    if (!name_ok(name, name_len) || !value_ok(value, value_len))
    {
        *seen |= FIELD_MALFORMED;
        return;
    }
    if (name[0] == ':')
    {
        take_pseudo(req, seen, name, name_len, value, value_len);
        return;
    }
    *seen |= FIELD_REGULAR;
    if (connection_specific(name, name_len, value, value_len))
    {
        *seen |= FIELD_MALFORMED;
        return;
    }
    add_header(req, name, name_len, value, value_len);
#if PROTOCORE_CAPTURE_LONG_HEADERS
    // The HTTP/1.1 parser gives 400 for a value that does not fit the buffer of its header.
    if (!HttpParser.keep_header(protocore_http_parser_span(), req, name, name_len, value, value_len))
    {
        refuse(req, PARSE_ERROR);
    }
#endif
    if (TEXT_IS(name, name_len, "content-length"))
    {
        take_content_length(req, seen, value, value_len);
    }
    if (TEXT_IS(name, name_len, "expect") && PROTOCORE_HTTP_LIST_HAS(value, value_len, "100-continue"))
    {
        req->expects_continue = EMBED_TRUE;
    }
}

// The request has its last byte. RFC 9113 sec 8.1.1 and RFC 9114 sec 4.1.2: a body with another length than the
// Content-Length makes the request malformed.
static void complete(HttpReq *req)
{
    const embed_bool whole = (embed_bool)(req->content_length_count == 0u || req->content_length == req->body_len);
    req->parse_state = whole ? PARSE_COMPLETE : PARSE_ERROR;
}

embed_bool protocore_http_fields_end(const embed_u8 *work, HttpReq *req, embed_u8 *seen, embed_bool last)
{
    (void)work;
    const embed_u8 bits = *seen;
    *seen = 0u;
    // RFC 9113 sec 8.3.1: ":method", ":scheme" and ":path" are mandatory.
    if ((bits & (FIELD_REQUIRED | FIELD_MALFORMED)) != FIELD_REQUIRED)
    {
        req->parse_state = PARSE_ERROR;
        return EMBED_FALSE;
    }
    if (req->parse_state != PARSE_METHOD)
    {
        return EMBED_TRUE; // a field gave the refusal, and it stays
    }
    if (last)
    {
        complete(req);
    }
    else
    {
        req->parse_state = PARSE_BODY;
    }
    return EMBED_TRUE;
}

void protocore_http_fields_body(const embed_u8 *work, HttpReq *req, const embed_u8 *data, embed_word len,
                                embed_bool last)
{
    (void)work;
    if (req->parse_state != PARSE_BODY)
    {
        return; // the request has its verdict
    }
    if (len > BODY_BUF_SIZE - req->body_len)
    {
        req->parse_state = PARSE_ENTITY_TOO_LARGE;
        return;
    }
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = req->body + req->body_len, .src = data, .bytes = len);
        req->body_len += len;
        req->body[req->body_len] = 0u;
        req->body_bytes_read += len;
    }
    if (last)
    {
        complete(req);
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3 || (PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS)
