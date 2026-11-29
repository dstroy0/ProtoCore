// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file edge_fetch.c
 * @brief CDN edge-cache tier - async origin-fetch engine. See edge_fetch.h.
 */

#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_EDGE_CACHE
#include "shared/http_date/http_date.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.has: the chunked token in a folded Transfer-Encoding
#include "memoria_operor/memoria_operor.h"
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"

#include "proximus_operor/proximus_operor.h"             // proxim.read: the request into this fetch's buffer
#include "server/web/edge_cache/edge_cache/edge_cache.h" // edge_header_value
#include "services/net/http_client/http_client.h"        // HttpClient.parse_response

// Offset just past the CRLFCRLF header terminator, or 0 if the header block is not complete.
static size_t head_end(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++)
    {
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n')
        {
            return i + 4;
        }
    }
    return 0;
}

static embed_bool hex_val(uint8_t c, int *v)
{
    if (c >= '0' && c <= '9')
    {
        *v = c - '0';
        return EMBED_TRUE;
    }
    c |= 0x20;
    if (c >= 'a' && c <= 'f')
    {
        *v = c - 'a' + 10;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// After the final zero-length chunk's size line (offset j), true once the trailer section reaches the
// empty line (CRLF) that ends the message. False while the buffer is still short.
static embed_bool chunked_trailer_complete(const uint8_t *b, size_t n, size_t j)
{
    for (;;)
    {
        if (j + 1 < n && b[j] == '\r' && b[j + 1] == '\n')
        {
            return EMBED_TRUE;
        }
        size_t k = j;
        while (k < n && b[k] != '\n')
        {
            k++;
        }
        if (k >= n)
        {
            return EMBED_FALSE;
        }
        j = k + 1;
    }
}

// True if the chunked body @p b[0..n) reaches its terminating zero-length chunk + trailer CRLF.
static embed_bool chunked_complete(const uint8_t *b, size_t n)
{
    size_t i = 0;
    for (;;)
    {
        size_t sz = 0;
        size_t j = i;
        embed_bool any = EMBED_FALSE;
        int v = 0;
        while (j < n && hex_val(b[j], &v))
        {
            sz = sz * 16 + (size_t)v;
            j++;
            any = EMBED_TRUE;
        }
        if (!any)
        {
            return EMBED_FALSE;
        }
        while (j < n && b[j] != '\n') // skip chunk extensions to the size-line LF
        {
            j++;
        }
        if (j >= n)
        {
            return EMBED_FALSE;
        }
        j++; // past LF
        if (sz == 0)
        {
            return chunked_trailer_complete(b, n, j);
        }
        size_t next = j + sz + 2; // chunk data + trailing CRLF
        if (next > n)
        {
            return EMBED_FALSE;
        }
        i = next;
    }
}

// Case-insensitive "does @p s contain 'chunked'".
static embed_bool has_chunked(const char *s)
{
    char low[40];
    size_t i = 0;
    // The `i + 1 < sizeof(low)` bound has no false arm to reach: has_chunked has internal linkage
    // and its one caller passes `char te[40]`, which edge_header_value NUL-terminates inside its
    // own capacity - so s is at most 39 characters and s[i] always short-circuits first. The bound
    // stays as the guard that keeps that true if the caller's buffer ever grows.
    for (; s[i] && i + 1 < sizeof(low); i++)
    {
        low[i] = (s[i] >= 'A' && s[i] <= 'Z') ? (char)(s[i] + 32) : s[i];
    }
    low[i] = '\0';
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = low, .cap = sizeof(low), .other = "chunked",
                      .other_cap = sizeof("chunked"), .ci = EMBED_FALSE);
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_bool protocore_edge_fetcher_edge_resp_complete(const uint8_t *work, const uint8_t *buf, size_t len,
                                                     embed_bool conn_closed, size_t *head_len)
{
    size_t h = head_end(buf, len);
    *head_len = h;
    if (h == 0)
    {
        return conn_closed; // no whole header block yet (a closed peer ends the wait)
    }
    char v[24];
    EdgeCacheV.header_value_args.hdrs = (const char *)buf;
    EdgeCacheV.header_value_args.len = h;
    EdgeCacheV.header_value_args.name = "Content-Length";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    EdgeCache.header_value(work);
    if (EdgeCacheV.ok)
    {
        size_t cl = 0;
        embed_bool any = EMBED_FALSE;
        for (const char *p = v; *p >= '0' && *p <= '9'; p++)
        {
            cl = cl * 10 + (size_t)(*p - '0');
            any = EMBED_TRUE;
        }
        if (any)
        {
            return len >= h + cl;
        }
    }
    char te[40];
    EdgeCacheV.header_value_args.hdrs = (const char *)buf;
    EdgeCacheV.header_value_args.len = h;
    EdgeCacheV.header_value_args.name = "Transfer-Encoding";
    EdgeCacheV.header_value_args.out = te;
    EdgeCacheV.header_value_args.out_cap = sizeof(te);
    EdgeCache.header_value(work);
    if (EdgeCacheV.ok && has_chunked(te))
    {
        return chunked_complete(buf + h, len - h);
    }
    return conn_closed; // close-delimited body
}

void protocore_edge_fetcher_begin(const uint8_t *work, EdgeFetch *f, const EdgeFetchTransport *t, const char *host,
                                  uint16_t port, const void *request, size_t req_len, uint32_t now_ms)
{
    (void)work;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = f, .val = 0, .bytes = sizeof(*f));
    f->cid = -1;
    f->start_ms = now_ms;
    f->st = EDGE_FETCH_STATUS_PENDING;
    if (request == NULL || req_len == 0 || req_len > sizeof(f->buf))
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
    f->req_len = (uint32_t)req_len;
}

EdgeFetchStatus protocore_edge_fetcher_pump(const uint8_t *work, EdgeFetch *f, const EdgeFetchTransport *t,
                                            uint32_t now_ms)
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
        f->got = 0; // the buffer goes back to taking the response
    }

    while (f->got < sizeof(f->buf))
    {
        size_t n = t->read(t->ctx, f->cid, f->buf + f->got, sizeof(f->buf) - f->got);
        if (n == 0)
        {
            break;
        }
        f->got += n;
    }
    embed_bool closed = t->closed(t->ctx, f->cid);

    size_t hl = 0;
    embed_bool edge_fetcher_ok = EdgeFetcher.edge_resp_complete(work, f->buf, f->got, closed, &hl);
    if (edge_fetcher_ok)
    {
        HttpClientV.message.buf = f->buf;
        HttpClientV.message.len = f->got;
        // parse_response reads the caller's buffer and holds nothing. Thus it takes no borrow.
        HttpClient.parse_response(work);
        int status = (int)HttpClientV.status;
        if (status < 0)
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
    if (f->got >= sizeof(f->buf)) // full but not complete -> too big to cache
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

void protocore_edge_fetcher_end(const uint8_t *work, EdgeFetch *f, const EdgeFetchTransport *t)
{
    (void)work;

    if (f->cid >= 0)
    {
        t->close(t->ctx, f->cid);
        f->cid = -1;
    }
}

#endif // PROTOCORE_ENABLE_EDGE_CACHE
