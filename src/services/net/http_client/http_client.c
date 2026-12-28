// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_client.c
 * @brief Layer 7 - the user agent (RFC 9110 sec 3.5): target URI split, request build, response
 *        frame, and the exchange that runs them over the shared outbound transport.
 *
 * RFC 9112 sec 2.1 gives the message its shape: a start-line, field lines, an empty line, and an
 * optional message body. Each pure call owns one part of that. The exchange runs them in order over
 * ::TcpClient, with the TLS record layer under it when the target URI is https (RFC 9112 sec 9.7).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "shared/log/log.h"   // PROTOCORE_LOGD: the debug lines

#if PROTOCORE_ENABLE_HTTP_CLIENT

#include "server/core/worker/worker.h" // The persistent end that holds the key material of this module.
#include "services/net/http_client/http_client.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // ::TcpClient, the shared outbound transport
#include "server/clock/clock.h"                          // ::Clock and pcdelay
#endif
#include "ascii_persona_bitorum/ascii_persona_bitorum.h" // The value of a hex digit of a chunk-size (ascii.lower).
// The text reads: cellul.len, diff, span, span_not, span_last, digit and to_ulong.
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h" // The octet moves and searches (memor.cpy, move_down, cmp, chr).
#include "network_drivers/presentation/http/http_tokens/http_tokens.h" // The unfold of a header section.
#include "shared/mime/mime.h"          // PROTOCORE_MIME_OCTET_STREAM: the Content-Type default (RFC 9110 sec 8.3)
#include "verba_scribo/verba_scribo.h" // verba_scribo: the message builder
#ifdef PROTOCORE_HTTP_CLIENT_DEBUG
#endif
// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

// Stage tracing at the debug level of the log: where an exchange stalls.
static const mmgr_field CL_LOG_TARGET[] = {{MMGR_FK_LIT, 0, EMBED_SIZEOF("[hc] host=") - 1, "[hc] host="},
                                           MMGR_STR,
                                           {MMGR_FK_LIT, 0, EMBED_SIZEOF(" port=") - 1, " port="},
                                           MMGR_U32,
                                           {MMGR_FK_LIT, 0, EMBED_SIZEOF(" https=") - 1, " https="},
                                           MMGR_U32,
                                           {MMGR_FK_LIT, 0, EMBED_SIZEOF(" path=") - 1, " path="},
                                           MMGR_STR,
                                           MMGR_END};
static const mmgr_field CL_LOG_OPEN[] = {
    {MMGR_FK_LIT, 0, EMBED_SIZEOF("[hc] open cid=") - 1, "[hc] open cid="}, MMGR_I64, MMGR_END};
static const mmgr_field CL_LOG_MSG[] = {
    {MMGR_FK_LIT, 0, EMBED_SIZEOF("[hc] msg_len=") - 1, "[hc] msg_len="}, MMGR_U32, MMGR_END};

// The uri-host, the origin-form request target, and the request message the exchange builds.
#define HTTP_CLIENT_HOST_CAP 80
#define HTTP_CLIENT_PATH_CAP 160
#define HTTP_CLIENT_REQ_CAP 768

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

// --- the borrow, carved above the capability gate ---------------------------
//
// The borrow belongs to the MODULE, and the network does not own it. It has the same size, offset and
// alignment with a stack or without one. The header http_client.h declares the span on each build. Thus
// the storage that the span names must not go under `#if PROTOCORE_HAS_NET_STACK`, or a caller that asks
// for the borrow does not link. Only the entries go under the capability.
/**
 * @brief The user agent's compile-time storage: one exchange's buffers and its connection.
 *
 * All of it BSS. Thus an exchange costs no heap and nothing lands on a task stack.
 */
struct HttpClientStorage
{
    embed_u8 rx[PROTOCORE_HTTP_CLIENT_BUF_SIZE]; ///< the received message, start-line first (RFC 9112 sec 2.1)
    char host[HTTP_CLIENT_HOST_CAP];             ///< the uri-host a split writes (RFC 9110 sec 4)
    char path[HTTP_CLIENT_PATH_CAP];             ///< the origin-form request target (RFC 9112 sec 3.2.1)
    char req[HTTP_CLIENT_REQ_CAP];               ///< the request message a build writes
    int cid;                                     ///< the outbound connection id, -1 when none
};

// ---------------------------------------------------------------------------
// The one instance
// ---------------------------------------------------------------------------

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HTTP_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    HTTP_CLIENT_OFF_CTX + EMBED_SIZEOF(struct HttpClientStorage) <= PROTOCORE_HTTP_CLIENT_BORROW,
    "PROTOCORE_HTTP_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define HTTP_CLIENT_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct HttpClientStorage *)(const void *)((w) + HTTP_CLIENT_OFF_CTX),                 \
        default: (struct HttpClientStorage *)(void *)((w) + HTTP_CLIENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_HTTP_CLIENT_BORROW persistent bytes
} HttpClientOwnCtx;
static HttpClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_CLIENT_BORROW));
LocusCarcerum(http_client_span_site, MMGR_MAXIMUM_SECURITY(http_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_http_client_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&http_client_span_site.http_client_span_cells,
                                                               PROTOCORE_HTTP_CLIENT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        HTTP_CLIENT_CTX(s_own.span)->cid = -1;
    }
    return s_own.span;
}

// ---------------------------------------------------------------------------
// The target URI (RFC 9110 sec 7.1)
// ---------------------------------------------------------------------------

// The octets that no URI holds (RFC 3986 sec 2): the controls, the space and DEL. A CR LF in the target ends the
// request-line. The rest of the target then goes out as field lines or as a second request.
#define HTTP_CLIENT_URI_NEVER                                                                                          \
    "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C" \
    "\x1D"                                                                                                             \
    "\x1E\x1F\x20\x7F"

// The most digits of a port, which has 16 bits.
#define HTTP_CLIENT_PORT_DIGITS 5u

// Split the target URI into the authority to dial and the origin-form request target to send.
// Scheme defaults are RFC 9110 sec 4.2.1 (http, port 80) and sec 4.2.2 (https, port 443); an empty
// path component sends "/" (RFC 9112 sec 3.2.1).
void protocore_http_client_parse_target_uri(const embed_u8 *work)
{
    (void)work;
    HttpClientVars *ns = &HttpClientV;
    ns->ok = EMBED_FALSE;
    if (!ns->target.url || !ns->target.host || !ns->target.path)
    {
        return;
    }

    const char *p = ns->target.url;
    if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = p, .other = "https://", .cap = EMBED_SIZEOF("https://"),
                   .ci = EMBED_FALSE))
    {
        ns->target.https = EMBED_TRUE;
        ns->target.port = 443;
        p += EMBED_SIZEOF("https://") - 1;
    }
    else if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = p, .other = "http://", .cap = EMBED_SIZEOF("http://"),
                        .ci = EMBED_FALSE)) // NOSONAR: a user agent dials http:// too
    {
        ns->target.https = EMBED_FALSE;
        ns->target.port = 80;
        p += EMBED_SIZEOF("http://") - 1; // NOSONAR(c:S5332): the length of the scheme that the caller gave
    }
    else
    {
        return;
    }

    const embed_word cap = ns->target.host_cap + ns->target.path_cap + HTTP_CLIENT_PORT_DIGITS + 1u;
    const embed_word left = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = p, .cap = cap);
    if (left == cap ||
        EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = left, .other = HTTP_CLIENT_URI_NEVER) != left)
    {
        return;
    }

    // RFC 3986 sec 3.2: the authority ends at the path, the query or the fragment. RFC 9110 sec 4.2.1 rejects an
    // empty uri-host, and sec 4.2.4 lets no sender give userinfo.
    const embed_word authority = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = left, .other = "/?#");
    const embed_word hlen = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = authority, .other = ":@");
    if (hlen == 0u || hlen >= ns->target.host_cap || p[hlen] == '@')
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ns->target.host, .src = p, .bytes = hlen);
    ns->target.host[hlen] = '\0';

    // Optional ":" port, decimal, bounded by the 16-bit port field.
    if (hlen != authority)
    {
        const char *const port = p + hlen + 1u;
        const embed_word room = authority - hlen - 1u;
        const embed_word digits =
            EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = port, .cap = room, .other = "0123456789");
        if (digits == 0u || digits != room || digits > HTTP_CLIENT_PORT_DIGITS)
        {
            return;
        }
        const embed_word value = EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = port, .end = EMBED_NULL);
        if (value > 0xFFFFu)
        {
            return;
        }
        // Explicit cast narrows a value that the test above bounds to 16 bits
        ns->target.port = (embed_u16)value;
    }

    // absolute-path [ "?" query ]. An empty path sends "/" (RFC 9112 sec 3.2.1). The fragment stays with the user agent
    // (RFC 9110 sec 7.1).
    const char *const rest = p + authority;
    const embed_word plen =
        EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = rest, .cap = left - authority, .other = "#");
    embed_word lead = 0u;
    if (rest[0] != '/')
    {
        lead = 1u;
    }
    if (lead + plen >= ns->target.path_cap)
    {
        return;
    }
    ns->target.path[0] = '/';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ns->target.path + lead, .src = rest, .bytes = plen);
    ns->target.path[lead + plen] = '\0';
    ns->ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The request message (RFC 9112 sec 2.1, sec 3)
// ---------------------------------------------------------------------------

// Write "method SP request-target SP HTTP/1.1" and the field lines, then the content. Host carries
// the port only when it is not the scheme's default (RFC 9110 sec 7.2, sec 4.2.1 / 4.2.2).
void protocore_http_client_build_request(const embed_u8 *work)
{
    (void)work;
    HttpClientVars *ns = &HttpClientV;
    ns->n = 0;
    if (!ns->request.method || !ns->target.host || !ns->target.path || !ns->request.out || ns->request.cap == 0)
    {
        return;
    }

    const embed_bool default_port =
        (ns->target.https && ns->target.port == 443) || (!ns->target.https && ns->target.port == 80);
    char hosthdr[HTTP_CLIENT_HOST_CAP + 8];
    embed_word sb_host = 0;
    sb_host = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hosthdr, .cap = EMBED_SIZEOF(hosthdr), .at = sb_host,
                         .text = ns->target.host);
    if (!default_port)
    {
        sb_host = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hosthdr, .cap = EMBED_SIZEOF(hosthdr),
                             .at = sb_host, .text = ":");
        sb_host = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = hosthdr, .cap = EMBED_SIZEOF(hosthdr),
                             .at = sb_host, .val = (embed_u32)ns->target.port);
    }
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = hosthdr, .cap = EMBED_SIZEOF(hosthdr), .at = sb_host) == 0)
    {
        return; // the Host field does not hold the name, and a request with another name is not this one
    }

    const embed_bool has_content = (ns->request.body != EMBED_NULL) && (ns->request.body_len != 0);
    char *const sb_out_out = ns->request.out;
    const embed_word sb_out_cap = ns->request.cap;
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                        .text = ns->request.method);
    sb_out =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                        .text = ns->target.path);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                        .text = " HTTP/1.1\r\nHost: ");
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                        .text = hosthdr);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                        .text = "\r\nUser-Agent: PC");
    if (has_content)
    {
        sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                            .text = "\r\nContent-Type: ");
        sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                            .text = ns->request.content_type ? ns->request.content_type : PROTOCORE_MIME_OCTET_STREAM);
        sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                            .text = "\r\nContent-Length: ");
        sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                            .val = (embed_u32)ns->request.body_len);
    }
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out,
                        .text = "\r\nConnection: close\r\n\r\n");
    embed_word hlen = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out);

    // The builder latches ok false on the first append that would overflow cap, and reports 0 for a
    // frame that did not fit.
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_out_out, .cap = sb_out_cap, .at = sb_out))
    {
        return;
    }
    if (!has_content)
    {
        ns->n = hlen;
        return;
    }
    if (ns->request.body_len > ns->request.cap - hlen)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ns->request.out + hlen, .src = ns->request.body,
               .bytes = ns->request.body_len);
    ns->n = hlen + ns->request.body_len;
}

// ---------------------------------------------------------------------------
// The response message (RFC 9112 sec 4, sec 5, sec 6.3, sec 7.1)
// ---------------------------------------------------------------------------

// The most hex digits of a chunk-size that the decode reads. A longer run names a chunk past each buffer, and its
// value can wrap an embed_word.
#define HTTP_CLIENT_CHUNK_DIGITS (EMBED_SIZEOF(embed_word) * 2u - 1u)

// The most digits of a Content-Length that the parse converts. A longer run is past each buffer. Thus the parse takes
// it as the largest length, and to_ulong does not wrap it to a short one.
#define HTTP_CLIENT_LENGTH_DIGITS 9u
EMBED_STATIC_ASSERT(999999999ULL <= (unsigned long long)(embed_word)-1,
                    "HTTP_CLIENT_LENGTH_DIGITS must fit an embed_word");

// The offset of the first LF in @p b[at..n), or @p n when there is none. The caller holds @p at below @p n.
static embed_word line_feed_at(const embed_u8 *b, embed_word n, embed_word at)
{
    const embed_u8 *const lf = EMBED_CALL(memor.chr, MemoriaCfg, .src = b + at, .bytes = n - at, .val = '\n');
    if (!lf)
    {
        return n;
    }
    return (embed_word)(lf - b);
}

// The offset of the CR of the CRLFCRLF that ends the field section (RFC 9112 sec 2.1), or @p n when the section is not
// whole.
static embed_word field_section_end(const embed_u8 *b, embed_word n)
{
    embed_word at = 0u;
    for (;;)
    {
        const embed_word lf = line_feed_at(b, n, at);
        if (lf + 2u >= n)
        {
            return n;
        }
        // Each LF that ends a line steps the search. Thus the search reads each byte at most once. The message begins
        // with its HTTP-version. Thus an octet comes before each LF.
        if (b[lf - 1u] == '\r' && b[lf + 1u] == '\r' && b[lf + 2u] == '\n')
        {
            return lf - 1u;
        }
        at = lf + 1u;
    }
}

// The field-line value for @p name in the field section [buf, end), past the colon and the leading
// OWS, or EMBED_NULL. RFC 9112 sec 5.1 allows no whitespace between field-name and colon. Thus the colon
// must sit immediately after the name. Field names are case-insensitive (sec 5).
static const char *field_value(const embed_u8 *buf, const embed_u8 *end, const char *name)
{
    const embed_word n = (embed_word)(end - buf);
    const embed_word nlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = n + 1u);
    embed_word at = 0u;
    while (at + nlen + 1u < n)
    {
        // Explicit cast reads the octets of the field section as text
        const char *const line = (const char *)(buf + at);
        if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = line, .other = name, .cap = nlen, .ci = EMBED_TRUE) ==
                nlen &&
            line[nlen] == ':')
        {
            const embed_word ows = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = line + nlen + 1u,
                                              .cap = n - at - nlen - 1u, .other = " \t");
            return line + nlen + 1u + ows;
        }
        at = line_feed_at(buf, n, at) + 1u;
    }
    return EMBED_NULL;
}

// The value of the next field line @p name behind @p value, or EMBED_NULL. The last line of the section has no LF.
static const char *next_field_value(const char *value, const embed_u8 *end, const char *name)
{
    // Explicit casts read the text as the octets of the section, and count the octets up to its end
    const embed_u8 *const from = (const embed_u8 *)value;
    const embed_word left = (embed_word)(end - from);
    const embed_u8 *const lf =
        left > 0u ? EMBED_CALL(memor.chr, MemoriaCfg, .src = from, .bytes = left, .val = '\n') : EMBED_NULL;
    return lf != EMBED_NULL ? field_value(lf + 1, end, name) : EMBED_NULL;
}

// RFC 9112 sec 6.3 item 4: chunked frames the body only when it is the final transfer coding. The test takes the
// field value to its line end, drops the OWS at its end, and tests the last coding name.
static embed_bool chunked_is_final(const char *value, const char *end)
{
    const embed_word line =
        EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = value, .cap = (embed_word)(end - value), .other = "\r\n");
    const embed_word trail = EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = value, .cap = line, .other = " \t");
    const embed_word vlen = line - trail;
    const embed_word nlen = EMBED_SIZEOF("chunked") - 1u;
    if (vlen < nlen)
    {
        return EMBED_FALSE;
    }
    const char *last = value + vlen - nlen;
    if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = last, .other = "chunked", .cap = nlen, .ci = EMBED_TRUE) !=
        nlen)
    {
        return EMBED_FALSE;
    }
    return (last == value) || last[-1] == ',' || last[-1] == ' ' || last[-1] == '\t';
}

// The value of the chunk-size of @p digits hex digits at @p text. The caller counts the run with cellul.span, and
// bounds it by HTTP_CLIENT_CHUNK_DIGITS. Thus the value does not wrap.
static embed_word chunk_size_value(const embed_u8 *text, embed_word digits)
{
    embed_word value = 0u;
    for (embed_word i = 0u; i < digits; i++)
    {
        // Each digit is a step of the value. Thus this loop reads each byte, and makes no class test.
        const embed_u8 lower = EMBED_CALL(ascii.lower, AsciiCfg, .byte = text[i]);
        embed_word nibble = (embed_word)lower - (embed_word)'a' + 10u;
        if (lower <= (embed_u8)'9')
        {
            nibble = (embed_word)lower - (embed_word)'0';
        }
        value = (value << 4) | nibble;
    }
    return value;
}

// The result of the decode of one chunk.
typedef enum
{
    HTTP_CHUNK_NEXT, ///< the chunk and its CRLF are whole, and another chunk can follow
    HTTP_CHUNK_END,  ///< the last-chunk, which ends the body
    HTTP_CHUNK_CUT,  ///< the message ends inside the chunk or its line
    HTTP_CHUNK_BAD,  ///< the chunk breaks the grammar of RFC 9112 sec 7.1
} HttpChunkStep;

// RFC 9112 sec 7.1: decode the chunk at @p *in, and move its chunk-data down to @p *out. A chunk-size is 1*HEXDIG, and
// a chunk-ext, BWS or the CR of the line follows it (sec 7.1.1). CRLF follows the chunk-data. On HTTP_CHUNK_NEXT the
// call sets @p *in to the next chunk. HTTP_CHUNK_CUT keeps the octets that arrived, as a short Content-Length body
// does.
static HttpChunkStep decode_chunk(embed_u8 *buf, embed_word len, embed_word *in, embed_word *out)
{
    const embed_word at = *in;
    // Explicit cast reads the octets of the message as the text of the chunk-size line
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = (const char *)(buf + at), .cap = len - at,
                                         .other = "0123456789abcdefABCDEF");
    if (at + digits == len)
    {
        return HTTP_CHUNK_CUT; // the message ends in the chunk-size
    }
    const embed_u8 after = buf[at + digits];
    if (digits == 0u || digits > HTTP_CLIENT_CHUNK_DIGITS ||
        !(after == '\r' || after == ';' || after == ' ' || after == '\t'))
    {
        return HTTP_CHUNK_BAD;
    }
    embed_word chunk_size = chunk_size_value(buf + at, digits);
    const embed_word lf = line_feed_at(buf, len, at + digits);
    if (lf == len)
    {
        return HTTP_CHUNK_CUT; // the message ends in the chunk-size line
    }
    if (chunk_size == 0u)
    {
        return HTTP_CHUNK_END;
    }
    const embed_word data = lf + 1u;
    if (chunk_size > len - data)
    {
        chunk_size = len - data;
    }
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = buf + *out, .src = buf + data, .bytes = chunk_size);
    *out += chunk_size;
    const embed_word crlf = data + chunk_size;
    const embed_word rest = len - crlf;
    if (rest == 0u || (rest == 1u && buf[crlf] == '\r'))
    {
        return HTTP_CHUNK_CUT; // the message ends in the chunk-data or its CRLF
    }
    if (buf[crlf] != '\r' || buf[crlf + 1u] != '\n')
    {
        return HTTP_CHUNK_BAD;
    }
    *in = crlf + 2u;
    return HTTP_CHUNK_NEXT;
}

// RFC 9112 sec 7.1: decode the chunked coding in place from @p off, chunk after chunk, until the last-chunk. It writes
// the decoded octet count to @p decoded, and to @p cut whether the last-chunk did not come. A chunk that breaks the
// grammar gives FALSE, and the call writes nothing.
static embed_bool decode_chunked(embed_u8 *buf, embed_word len, embed_word off, embed_word *decoded, embed_bool *cut)
{
    embed_word in = off;
    embed_word out = off;
    HttpChunkStep step = HTTP_CHUNK_NEXT;
    while (step == HTTP_CHUNK_NEXT && in < len)
    {
        step = decode_chunk(buf, len, &in, &out);
    }
    if (step == HTTP_CHUNK_BAD)
    {
        return EMBED_FALSE;
    }
    *decoded = out - off;
    *cut = (embed_bool)(step != HTTP_CHUNK_END);
    return EMBED_TRUE;
}

// RFC 9110 sec 8.6: Content-Length = 1*DIGIT, with OWS before the CR of its line. A value that breaks this gives FALSE.
// A run of more than HTTP_CLIENT_LENGTH_DIGITS digits gives PROTOCORE_WORD_MAX, which the caller clamps to the octets
// that came. The octet before @p end is the CR that ends the field section. Thus the runs of digits and OWS end before
// @p end.
static embed_bool content_length_read(const char *value, const char *end, embed_word *want)
{
    const embed_word room = (embed_word)(end - value);
    const embed_word digits =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value, .cap = room, .other = "0123456789");
    const embed_word ows =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value + digits, .cap = room - digits, .other = " \t");
    if (digits == 0u || value[digits + ows] != '\r')
    {
        return EMBED_FALSE;
    }
    if (digits > HTTP_CLIENT_LENGTH_DIGITS)
    {
        *want = PROTOCORE_WORD_MAX;
        return EMBED_TRUE;
    }
    // Explicit cast puts the word, which holds a count of octets, into an embed_word
    *want = (embed_word)EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = value, .end = EMBED_NULL);
    return EMBED_TRUE;
}

// What status_line_code answers for octets that are not a status-line.
#define HTTP_CLIENT_NO_STATUS (-1)
// The status codes that change how a message ends (RFC 9110 sec 15).
#define HTTP_CLIENT_SWITCHING_PROTOCOLS 101
#define HTTP_CLIENT_FIRST_FINAL_STATUS 200
#define HTTP_CLIENT_NO_CONTENT 204
#define HTTP_CLIENT_NOT_MODIFIED 304

// The status code of the response that starts at @p head, or HTTP_CLIENT_NO_STATUS.
// status-line = HTTP-version SP status-code SP [ reason-phrase ], status-code = 3DIGIT (RFC 9112 sec 4).
static embed_i32 status_line_code(const embed_u8 *head, embed_word len)
{
    if (len < 12u || EMBED_CALL(memor.cmp, MemoriaCfg, .src = head, .other = "HTTP/1.", .bytes = 7) != 0)
    {
        return HTTP_CLIENT_NO_STATUS;
    }
    // The version has 8 octets, and the test above holds 4 octets after it.
    const embed_u8 *const sp = head + EMBED_SIZEOF("HTTP/1.1") - 1u;
    if (*sp != ' ' || !EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = (const char *)sp, .at = 1) ||
        !EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = (const char *)sp, .at = 2) ||
        !EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = (const char *)sp, .at = 3))
    {
        return HTTP_CLIENT_NO_STATUS;
    }
    const embed_i32 status = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
    // RFC 9110 sec 15: every valid status code is in 100..599
    return status < 100 || status > 599 ? HTTP_CLIENT_NO_STATUS : status;
}

// RFC 9112 sec 8: "A client that receives an incomplete response message, which can occur when a connection is closed
// prematurely or when decoding a supposedly chunked transfer coding fails, MUST record the message as incomplete."
//
// RFC 9112 sec 6.3: "If the sender closes the connection or the recipient times out before the indicated number of
// octets are received, the recipient MUST consider the message to be incomplete and close the connection."
//
// The Content-Length of the section, and whether it has one. FALSE is a framing error. RFC 9112 sec 6.3: with an
// invalid value, or with values that are not the same, "the recipient MUST treat it as an unrecoverable error". RFC
// 9112 sec 6.3: "If it is in a response message received by a user agent, the user agent MUST close the connection to
// the server and discard the received response."
static embed_bool content_length_field(const embed_u8 *head, const embed_u8 *end, embed_bool *found, embed_word *want)
{
    const char *value = field_value(head, end, "Content-Length");
    *found = (embed_bool)(value != EMBED_NULL);
    *want = 0u;
    if (value == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    // Explicit cast reads the octet behind the section, which is its CR, as text
    const char *const stop = (const char *)end + 1;
    if (!content_length_read(value, stop, want))
    {
        return EMBED_FALSE;
    }
    for (value = next_field_value(value, end, "Content-Length"); value != EMBED_NULL;
         value = next_field_value(value, end, "Content-Length"))
    {
        embed_word other = 0u;
        if (!content_length_read(value, stop, &other) || other != *want)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Read the status-line and frame the message body (RFC 9112 sec 6.3). Item 1: a 1xx, a 204 and a 304 end at the empty
// line. Items 4, 6 and 8: chunked frames the body when it is the final coding. Else Content-Length frames it. Else it
// is the octets that came before the close.
void protocore_http_client_parse_response(const embed_u8 *work)
{
    (void)work;
    HttpClientVars *ns = &HttpClientV;
    ns->body_off = 0;
    ns->body_len = 0;
    ns->incomplete = EMBED_FALSE;
    embed_u8 *buf = ns->message.buf;
    const embed_word len = ns->message.len;
    if (!buf)
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_RESPONSE;
        return;
    }

    // The empty line that ends the field section (RFC 9112 sec 2.1).
    const embed_u8 *head = buf;
    embed_i32 status = status_line_code(head, len);
    embed_word section_end = status == HTTP_CLIENT_NO_STATUS ? len : field_section_end(buf, len);
    // RFC 9110 sec 15.2: a server can send interim responses before the final one, and the client steps over them. A
    // 101 is the last response of HTTP on the connection (sec 15.2.2).
    while (section_end < len && status < HTTP_CLIENT_FIRST_FINAL_STATUS && status != HTTP_CLIENT_SWITCHING_PROTOCOLS)
    {
        const embed_word next = section_end + 4u;
        head = buf + next;
        status = status_line_code(head, len - next);
        section_end = status == HTTP_CLIENT_NO_STATUS ? len : next + field_section_end(head, len - next);
    }
    if (section_end == len)
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_RESPONSE;
        return;
    }
    const embed_u8 *const hdr_end = buf + section_end;
    const embed_word head_at = (embed_word)(head - buf); // explicit cast: the head is in the message
    protocore_http_unfold(buf + head_at, section_end - head_at);

    const embed_word off = section_end + 4u;
    const embed_word avail = len - off;
    ns->body_off = off;
    ns->status = status;
    if (status == HTTP_CLIENT_SWITCHING_PROTOCOLS || status == HTTP_CLIENT_NO_CONTENT ||
        status == HTTP_CLIENT_NOT_MODIFIED)
    {
        return;
    }

    // RFC 9112 sec 6.3 items 4 and 5: a body framing that does not parse is an unrecoverable error. The user agent
    // discards the response.
    const char *te = field_value(head, hdr_end, "Transfer-Encoding");
    // More than one line is one list (RFC 9110 sec 5.3). Thus the last line has the final coding.
    for (const char *next = te; next != EMBED_NULL; next = next_field_value(next, hdr_end, "Transfer-Encoding"))
    {
        te = next;
    }
    if (te && chunked_is_final(te, (const char *)hdr_end))
    {
        embed_word decoded = 0u;
        // RFC 9112 sec 9.8: after an incomplete close, only the zero-length chunk tells that the body is whole.
        if (!decode_chunked(buf, len, off, &decoded, &ns->incomplete) || (ns->message.cut && ns->incomplete))
        {
            ns->status = (embed_i32)HTTP_CLIENT_ERR_RESPONSE;
            return;
        }
        ns->body_len = decoded;
        return;
    }

    // Transfer-Encoding overrides Content-Length (RFC 9112 sec 6.3 item 3). Thus this reads only when
    // the chunked branch did not take it.
    embed_bool has_length = EMBED_FALSE;
    embed_word want = 0u;
    if (!te && !content_length_field(head, hdr_end, &has_length, &want))
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_RESPONSE;
        return;
    }
    if (has_length)
    {
        // RFC 9112 sec 9.8: an incomplete close leaves a message whole only when all of its Content-Length came.
        if (ns->message.cut && want > avail)
        {
            ns->status = (embed_i32)HTTP_CLIENT_ERR_RESPONSE;
            return;
        }
        ns->body_len = avail;
        ns->incomplete = (embed_bool)(want > avail);
        if (want < avail)
        {
            ns->body_len = want;
        }
        return;
    }

    // RFC 9112 sec 9.8: a message that ends at the close is whole only with the close_notify of the server.
    if (ns->message.cut)
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_RESPONSE;
        return;
    }
    ns->body_len = avail;
    ns->incomplete = ns->message.open; // RFC 9112 sec 6.3 rule 8: the close is the end of this body
}

// ---------------------------------------------------------------------------
// https server authentication (RFC 9110 sec 4.2.2)
// ---------------------------------------------------------------------------
// The exchange (RFC 9110 sec 3.9): active OPEN, request, response
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK

// The library's monotonic millisecond count. Clock.ms is where the last reading landed, and every
// loop below runs with no dispatch pass in it. Thus this call takes the reading.
static embed_u32 now_ms(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

// The peer closed and its wire ring has no octets: no further octet can arrive (RFC 9112 sec 6.3
// item 8, the close-delimited body).
static embed_bool peer_done(embed_u8 *work)
{
    TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        return EMBED_FALSE;
    }
    TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
    TcpClient.available(protocore_tcp_client_span());
    return TcpClientV.n == 0;
}

// Tear the connection down and free its id (RFC 9112 sec 9.6: the "close" connection option the
// request carried).
static void close_conn(embed_u8 *work)
{
    if (HTTP_CLIENT_CTX(work)->cid >= 0)
    {
        TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
        TcpClient.close(protocore_tcp_client_span());
        HTTP_CLIENT_CTX(work)->cid = -1;
    }
}

// One exchange: split the target URI, build the request message, open the connection, and send. Then
// read until the parse frames the body or the deadline passes. Fills status, body and body_len.
static void exchange(embed_u8 *work)
{
    HttpClientVars *ns = &HttpClientV;
    ns->status = 0;
    ns->incomplete = EMBED_FALSE;
    ns->body = EMBED_NULL;
    ns->body_len = 0;
    ns->body_off = 0;

    ns->target.host = HTTP_CLIENT_CTX(work)->host;
    ns->target.host_cap = EMBED_SIZEOF(HTTP_CLIENT_CTX(work)->host);
    ns->target.path = HTTP_CLIENT_CTX(work)->path;
    ns->target.path_cap = EMBED_SIZEOF(HTTP_CLIENT_CTX(work)->path);
    protocore_http_client_parse_target_uri(work);
    if (!ns->ok)
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_URL;
        return;
    }
    PROTOCORE_LOGD(CL_LOG_TARGET,
                   ((const mmgr_fval[]){MMGR_VSTR(HTTP_CLIENT_CTX(work)->host), MMGR_VU32(ns->target.port),
                                        MMGR_VU32(ns->target.https ? 1u : 0u), MMGR_VSTR(HTTP_CLIENT_CTX(work)->path)}),
                   4);
    ns->request.out = HTTP_CLIENT_CTX(work)->req;
    ns->request.cap = EMBED_SIZEOF(HTTP_CLIENT_CTX(work)->req);
    protocore_http_client_build_request(work);
    const embed_word reqlen = ns->n;
    if (reqlen == 0)
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_URL;
        return;
    }

    const embed_u32 deadline = now_ms() + PROTOCORE_HTTP_CLIENT_TIMEOUT_MS;

    // The name resolves first, a step at a time, inside the same deadline. Then the dial makes the active OPEN (RFC
    // 9293 sec 3.9.1.1) through the shared transport. The host lives in the storage of this module. Thus it outlives
    // the steps.
    for (;;)
    {
        DialV.dial.host = HTTP_CLIENT_CTX(work)->host;
        DialV.dial.port = ns->target.port;
        DialV.dial.timeout_ms = PROTOCORE_HTTP_CLIENT_TIMEOUT_MS;
        DialV.dial.secure = ns->target.https;
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY)
        {
            break;
        }
        if ((embed_i32)(deadline - now_ms()) <= 0)
        {
            ns->status = (embed_i32)HTTP_CLIENT_ERR_TIMEOUT;
            return;
        }
        pcdelay(5);
    }
    HTTP_CLIENT_CTX(work)->cid = (int)DialV.i32;
    PROTOCORE_LOGD(CL_LOG_OPEN, ((const mmgr_fval[]){MMGR_VI64(HTTP_CLIENT_CTX(work)->cid)}), 1);
    if (HTTP_CLIENT_CTX(work)->cid < 0)
    {
        ns->status = (embed_i32)(HTTP_CLIENT_CTX(work)->cid == PROTOCORE_TCP_CLIENT_NO_TLS ? HTTP_CLIENT_ERR_TLS
                                                                                           : HTTP_CLIENT_ERR_CONNECT);
        return;
    }

    // The open connects a step at a time; the request waits for it to come up.
    for (;;)
    {
        TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
        TcpClient.connected(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            break;
        }
        // The transport ends an open with no answer at the same limit. Thus the deadline comes first, and an end
        // before it is a refusal.
        if ((embed_i32)(deadline - now_ms()) <= 0)
        {
            close_conn(work);
            ns->status = (embed_i32)HTTP_CLIENT_ERR_TIMEOUT;
            return;
        }
        TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
        TcpClient.is_closed(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            // The transport came up and the connection still ended. Then the TLS handshake failed.
            TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
            TcpClient.opened(protocore_tcp_client_span());
            const embed_bool in_handshake = (embed_bool)(ns->target.https && TcpClientV.ok);
            close_conn(work);
            ns->status = (embed_i32)(in_handshake ? HTTP_CLIENT_ERR_TLS : HTTP_CLIENT_ERR_CONNECT);
            return;
        }
        pcdelay(5);
    }

    embed_word msg_len = 0;

    {
        TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
        TcpClientV.io.data = HTTP_CLIENT_CTX(work)->req;
        TcpClientV.io.len = reqlen;
        TcpClient.send(protocore_tcp_client_span());
        if (!TcpClientV.ok)
        {
            close_conn(work);
            ns->status = (embed_i32)HTTP_CLIENT_ERR_SEND;
            return;
        }
        while ((embed_i32)(deadline - now_ms()) > 0)
        {
            TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
            TcpClientV.io.buf = HTTP_CLIENT_CTX(work)->rx + msg_len;
            TcpClientV.io.cap = EMBED_SIZEOF(HTTP_CLIENT_CTX(work)->rx) - msg_len;
            TcpClient.read(protocore_tcp_client_span());
            const embed_word got = TcpClientV.n;
            msg_len += got;
            if (msg_len >= EMBED_SIZEOF(HTTP_CLIENT_CTX(work)->rx))
            {
                break;
            }
            if (peer_done(work))
            {
                break;
            }
            if (got == 0)
            {
                pcdelay(5);
            }
        }
    }

    // Explicit cast narrows the length, which the message buffer holds below 2^32
    PROTOCORE_LOGD(CL_LOG_MSG, ((const mmgr_fval[]){MMGR_VU32((embed_u32)msg_len)}), 1);
    TcpClientV.cid = HTTP_CLIENT_CTX(work)->cid;
    TcpClient.ended(protocore_tcp_client_span());
    ns->message.cut = (embed_bool)(ns->target.https && !TcpClientV.ok);
    ns->message.open = (embed_bool)!peer_done(work);
    close_conn(work);

    if (msg_len == 0)
    {
        ns->status = (embed_i32)HTTP_CLIENT_ERR_TIMEOUT;
        return;
    }

    ns->message.buf = HTTP_CLIENT_CTX(work)->rx;
    ns->message.len = msg_len;
    protocore_http_client_parse_response(work);
    if (ns->status < 0)
    {
        return;
    }
    ns->body = HTTP_CLIENT_CTX(work)->rx + ns->body_off;
}

// RFC 9110 sec 9.3.1: GET requests a transfer of the target resource's selected representation. Thus
// the request encloses no content.
void protocore_http_client_get(embed_u8 *work)
{
    HttpClientV.request.method = "GET";
    HttpClientV.request.content_type = EMBED_NULL;
    HttpClientV.request.body = EMBED_NULL;
    HttpClientV.request.body_len = 0;
    exchange(work);
}

// RFC 9110 sec 9.3.3: POST asks the target resource to process the enclosed representation.
void protocore_http_client_post(embed_u8 *work)
{
    HttpClientV.request.method = "POST";
    exchange(work);
}

#else // no network stack: the exchange refuses and the pure calls stand alone

void protocore_http_client_get(embed_u8 *work) // NOSONAR(c:S995): the HttpClientNs table fixes it
{
    (void)work;
    HttpClientV.status = (embed_i32)HTTP_CLIENT_ERR_CONNECT;
    HttpClientV.body = EMBED_NULL;
    HttpClientV.body_len = 0;
}

void protocore_http_client_post(embed_u8 *work) // NOSONAR(c:S995): the HttpClientNs table fixes it
{
    (void)work;
    HttpClientV.status = (embed_i32)HTTP_CLIENT_ERR_CONNECT;
    HttpClientV.body = EMBED_NULL;
    HttpClientV.body_len = 0;
}

#endif // PROTOCORE_HAS_NET_STACK

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
HttpClientVars HttpClientV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP_CLIENT
