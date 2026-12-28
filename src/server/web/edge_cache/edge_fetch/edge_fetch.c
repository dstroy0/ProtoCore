// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_fetch.c
 * @brief CDN edge-cache tier - async origin-fetch engine. See edge_fetch.h.
 */

#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_EDGE_CACHE
#include "shared/http_date/http_date.h"

#include "ascii_persona_bitorum/ascii_persona_bitorum.h" // ascii.lower: the value of a hex digit of a chunk size
#include "cellularum_laboro/cellularum_laboro.h"         // cellul.has, span and to_ulong: the tokens and the lengths
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http_tokens/http_tokens.h" // The unfold of a header section.
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"

#include "proximus_operor/proximus_operor.h"             // proxim.read: the request into this fetch's buffer
#include "server/web/edge_cache/edge_cache/edge_cache.h" // edge_header_value
#include "services/net/http_client/http_client.h"        // HttpClient.parse_response

// The longest run of decimal digits in a Content-Length that this file reads. Nine digits stay below 10^9. Thus the
// value fits a word of 32 bits, and a longer run names a body that no fetch buffer holds.
#define EDGE_FETCH_LENGTH_DIGITS 9u
_Static_assert(PROTOCORE_EDGE_FETCH_BUF < 1000000000u, "a fetch buffer must hold less than 10^9 octets");

// The longest run of hex digits in a chunk size: one digit less than an embed_word holds. Thus the size, and the sum
// of the offset and the size, do not wrap.
#define EDGE_FETCH_CHUNK_DIGITS (EMBED_SIZEOF(embed_word) * 2u - 1u)

// The offset of the first LF at or after @p at in @p b[0..n), or @p n when no LF is there.
static embed_word line_feed_at(const embed_u8 *b, embed_word n, embed_word at)
{
    if (at >= n)
    {
        return n;
    }
    const embed_u8 *const lf = EMBED_CALL(memor.chr, MemoriaCfg, .src = b + at, .bytes = n - at, .val = '\n');
    if (!lf)
    {
        return n;
    }
    return (embed_word)(lf - b);
}

// Offset just past the CRLFCRLF header terminator, or 0 if the header block is not complete.
static embed_word head_end(const embed_u8 *b, embed_word n)
{
    embed_word at = 0;
    for (;;)
    {
        const embed_word lf = line_feed_at(b, n, at);
        if (lf + 2u >= n)
        {
            return 0;
        }
        // Each LF that ends a line steps the search. Thus the search reads each byte at most once.
        if (lf > 0u && b[lf - 1u] == '\r' && b[lf + 1u] == '\r' && b[lf + 2u] == '\n')
        {
            return lf + 3u;
        }
        at = lf + 1u;
    }
}

// After the final zero-length chunk's size line (offset j), true once the trailer section reaches the
// empty line (CRLF) that ends the message. False while the buffer is still short.
static embed_bool chunked_trailer_complete(const embed_u8 *b, embed_word n, embed_word j)
{
    for (;;)
    {
        if (j + 1 < n && b[j] == '\r' && b[j + 1] == '\n')
        {
            return EMBED_TRUE;
        }
        const embed_word lf = line_feed_at(b, n, j);
        if (lf >= n)
        {
            return EMBED_FALSE;
        }
        j = lf + 1u;
    }
}

// The value of the chunk size of @p digits hex digits at @p text. The caller counts the run with cellul.span.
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

// True if the chunked body @p b[0..n) reaches its last chunk, of zero length, and the CRLF after the trailer.
static embed_bool chunked_complete(const embed_u8 *b, embed_word n)
{
    embed_word i = 0;
    for (;;)
    {
        if (i >= n)
        {
            return EMBED_FALSE;
        }
        // Explicit cast reads the octets of the body as the text of the chunk-size line
        const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = (const char *)(b + i), .cap = n - i,
                                             .other = "0123456789abcdefABCDEF");
        // RFC 9112 sec 7.1: a chunk-size is 1*HEXDIG. A run past the bound names a chunk that no buffer holds.
        if (digits == 0u || digits > EDGE_FETCH_CHUNK_DIGITS)
        {
            return EMBED_FALSE;
        }
        const embed_word sz = chunk_size_value(b + i, digits);
        const embed_word lf = line_feed_at(b, n, i + digits); // past the chunk extensions, to the LF of the size line
        if (lf >= n)
        {
            return EMBED_FALSE;
        }
        const embed_word j = lf + 1u;
        if (sz == 0)
        {
            return chunked_trailer_complete(b, n, j);
        }
        // the chunk data and its CRLF, in a compare that cannot wrap
        if (sz > n - j || n - j - sz < 2u)
        {
            return EMBED_FALSE;
        }
        i = j + sz + 2u;
    }
}

// The octets of a status line up to the end of the status: "HTTP/1.1 304".
#define EDGE_FETCH_STATUS_AT 8u
#define EDGE_FETCH_STATUS_LEN 4u

// RFC 9112 sec 6.3: an answer with the status 204 or 304 ends at its header section. The Content-Length of a 304
// tells of a body that the origin does not send (RFC 9110 sec 8.6).
static embed_bool has_no_body(const embed_u8 *head, embed_word len)
{
    if (len < EDGE_FETCH_STATUS_AT + EDGE_FETCH_STATUS_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const status = head + EDGE_FETCH_STATUS_AT;
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = status, .other = " 204",
                                   .bytes = EDGE_FETCH_STATUS_LEN) == 0 ||
                        EMBED_CALL(memor.cmp, MemoriaCfg, .src = status, .other = " 304",
                                   .bytes = EDGE_FETCH_STATUS_LEN) == 0);
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_bool protocore_edge_fetcher_edge_resp_complete(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                                     embed_bool conn_closed, embed_word *head_len)
{
    embed_word h = head_end(buf, len);
    *head_len = h;
    if (h == 0)
    {
        return conn_closed; // no whole header block yet (a closed peer ends the wait)
    }
    if (has_no_body(buf, h))
    {
        return EMBED_TRUE;
    }
    // RFC 9112 sec 6.3 rule 3: "the Transfer-Encoding overrides the Content-Length."
    char te[40];
    EdgeCacheV.header_value_args.hdrs = (const char *)buf;
    EdgeCacheV.header_value_args.len = h;
    EdgeCacheV.header_value_args.name = "Transfer-Encoding";
    EdgeCacheV.header_value_args.out = te;
    EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(te);
    EdgeCache.header_value(work);
    // RFC 9112 sec 7: the names of the transfer codings are case-insensitive
    if (EdgeCacheV.ok && EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = te, .cap = EMBED_SIZEOF(te), .other = "chunked",
                                    .other_cap = EMBED_SIZEOF("chunked"), .ci = EMBED_TRUE))
    {
        return chunked_complete(buf + h, len - h);
    }
    char v[24];
    EdgeCacheV.header_value_args.hdrs = (const char *)buf;
    EdgeCacheV.header_value_args.len = h;
    EdgeCacheV.header_value_args.name = "Content-Length";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(v);
    EdgeCache.header_value(work);
    if (EdgeCacheV.ok)
    {
        const embed_word digits =
            EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = v, .cap = EMBED_SIZEOF(v), .other = "0123456789");
        if (digits > EDGE_FETCH_LENGTH_DIGITS)
        {
            return EMBED_FALSE; // a body that no fetch buffer holds is never whole
        }
        if (digits > 0u)
        {
            // Explicit cast puts the word, which holds at most nine digits, into the embed_word of the body
            const embed_word cl = (embed_word)EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = v, .end = EMBED_NULL);
            return len - h >= cl;
        }
    }
    return conn_closed; // close-delimited body
}

void protocore_edge_fetcher_begin(const embed_u8 *work, EdgeFetch *f, const EdgeFetchTransport *t, const char *host,
                                  embed_u16 port, const void *request, embed_word req_len, embed_u32 now_ms)
{
    (void)work;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = f, .val = 0, .bytes = EMBED_SIZEOF(*f));
    f->cid = -1;
    f->start_ms = now_ms;
    f->st = EDGE_FETCH_STATUS_PENDING;
    if (request == EMBED_NULL || req_len == 0 || req_len > EMBED_SIZEOF(f->buf))
    {
        f->st = EDGE_FETCH_STATUS_FAILED;
        return;
    }
    f->host = host;
    f->port = port;
    f->cid = t->open(t->ctx, host, port, PROTOCORE_EDGE_FETCH_TIMEOUT_MS);
    if (f->cid == PROTOCORE_EDGE_FETCH_OPEN_BUSY)
    {
        f->cid = -1;
        f->dialing = EMBED_TRUE; // the pump calls open again until the name resolves
    }
    else if (f->cid < 0)
    {
        f->st = EDGE_FETCH_STATUS_FAILED;
        return;
    }
    // The connection is not up yet. Nothing arrived to occupy the response buffer. Thus the
    // request waits at the head of it until the pump finds the transport connected.
    EMBED_CALL(proxim.read, ProximusCfg, .dst = f->buf, .at = request, .size = req_len);
    f->req_len = (embed_u32)req_len;
}

EdgeFetchStatus protocore_edge_fetcher_pump(const embed_u8 *work, EdgeFetch *f, const EdgeFetchTransport *t,
                                            embed_u32 now_ms)
{
    if (f->st != EDGE_FETCH_STATUS_PENDING)
    {
        return f->st;
    }

    if (f->dialing)
    {
        const int cid = t->open(t->ctx, f->host, f->port, PROTOCORE_EDGE_FETCH_TIMEOUT_MS);
        if (cid == PROTOCORE_EDGE_FETCH_OPEN_BUSY)
        {
            if (now_ms - f->start_ms >= PROTOCORE_EDGE_FETCH_TIMEOUT_MS)
            {
                f->st = EDGE_FETCH_STATUS_FAILED;
            }
            return f->st;
        }
        f->dialing = EMBED_FALSE;
        if (cid < 0)
        {
            f->st = EDGE_FETCH_STATUS_FAILED;
            return f->st;
        }
        f->cid = cid;
    }

    if (!f->sent)
    {
        if (t->closed(t->ctx, f->cid))
        {
            f->st = EDGE_FETCH_STATUS_FAILED;
            return f->st;
        }
        if (!t->connected(t->ctx, f->cid))
        {
            if (now_ms - f->start_ms >= PROTOCORE_EDGE_FETCH_TIMEOUT_MS)
            {
                f->st = EDGE_FETCH_STATUS_FAILED;
            }
            return f->st;
        }
        if (!t->send(t->ctx, f->cid, f->buf, f->req_len))
        {
            f->st = EDGE_FETCH_STATUS_FAILED;
            return f->st;
        }
        f->sent = EMBED_TRUE;
        f->got = 0; // the buffer now takes the response
    }

    // This test comes before the reads. Thus each octet of an origin that closed is there for them.
    const embed_bool ended = t->closed(t->ctx, f->cid);
    while (f->got < EMBED_SIZEOF(f->buf))
    {
        embed_word n = t->read(t->ctx, f->cid, f->buf + f->got, EMBED_SIZEOF(f->buf) - f->got);
        if (n == 0)
        {
            break;
        }
        f->got += n;
    }
    // More octets can follow a full buffer. Thus the close does not make such an answer whole.
    const embed_bool closed = (embed_bool)(ended && f->got < EMBED_SIZEOF(f->buf));

    embed_word hl = 0;
    protocore_http_unfold(f->buf, head_end(f->buf, f->got)); // a section that is not whole has the length zero
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(work, f->buf, f->got, closed, &hl);
    if (edge_fetcher_ok)
    {
        HttpClientV.message.buf = f->buf;
        HttpClientV.message.len = f->got;
        // The test above took the answer as whole. The marks of another exchange must not stay.
        HttpClientV.message.cut = EMBED_FALSE;
        HttpClientV.message.open = EMBED_FALSE;
        // parse_response reads the caller's buffer and holds nothing. Thus it takes no borrow.
        HttpClient.parse_response(work);
        int status = (int)HttpClientV.status;
        if (status < 0 || HttpClientV.incomplete) // a cache keeps no part of a body as the whole one
        {
            f->st = EDGE_FETCH_STATUS_FAILED;
            return f->st;
        }
        f->status = status;
        f->head_len = hl;
        f->body_off = HttpClientV.body_off;
        f->body_len = HttpClientV.body_len;
        f->st = EDGE_FETCH_STATUS_DONE;
        return f->st;
    }
    if (f->got >= EMBED_SIZEOF(f->buf)) // full but not complete -> too big to cache
    {
        f->st = EDGE_FETCH_STATUS_OVERSIZE;
        return f->st;
    }
    if (closed) // origin closed before a complete response
    {
        f->st = EDGE_FETCH_STATUS_FAILED;
        return f->st;
    }
    if (now_ms - f->start_ms >= PROTOCORE_EDGE_FETCH_TIMEOUT_MS)
    {
        f->st = EDGE_FETCH_STATUS_FAILED;
        return f->st;
    }
    return EDGE_FETCH_STATUS_PENDING;
}

void protocore_edge_fetcher_end(const embed_u8 *work, EdgeFetch *f, const EdgeFetchTransport *t)
{
    (void)work;

    if (f->cid >= 0)
    {
        t->close(t->ctx, f->cid);
        f->cid = -1;
    }
}

#endif // PROTOCORE_ENABLE_EDGE_CACHE
