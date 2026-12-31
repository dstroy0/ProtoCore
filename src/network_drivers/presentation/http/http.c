// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http.c
 * @brief The HTTP root. See http.h.
 *
 * The one symbol this file exports is @ref Http.
 */

#include "network_drivers/presentation/http/http.h"
#include "cellularum_laboro/cellularum_laboro.h" // The bounded-run walks (str).
#include "network_drivers/presentation/http/auth/auth.h"
#include "network_drivers/presentation/http/route/http_route/http_route.h" // HttpRoutes.
#include "network_drivers/session/session.h"                               // The per-connection tables that this reads.

#include "network_drivers/transport/tcp/common/common.h"     // TcpConn and conn_pool: the connections of a response.
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of a response.
#include "protocore.h"                                       // The http_pool, and the request and route widths.

#include "proximus_operor/proximus_operor.h"         // A captured segment moves into our own buffer (proxim.read).
#include "server/core/worker/worker.h"               // The persistent end that holds the state of this module.
#include "server/io/webdav_handler/webdav_handler.h" // Dav: the code intercepts a DAV mount before the route loop.
#include "verba_scribo/verba_scribo.h"               // The code appends the Allow list, and does not format it.
#if PROTOCORE_ENABLE_AUTH_LOCKOUT
#include "server/clock/clock.h" // protocore_millis() stamps the attempt the lockout counts
#include "server/security/auth_lockout/auth_lockout.h"
#if PROTOCORE_ENABLE_FORWARDED_TRUST
#include "server/security/forwarded_trust/forwarded_trust.h"
#endif
#endif
#if PROTOCORE_ENABLE_CSRF
#include "server/security/csrf/csrf.h"
#endif
#if PROTOCORE_ENABLE_TLS
#include "network_drivers/tls/tls.h" // The code decrypts the records of a wss:// connection here (protocore_tls_read).
#endif

/**
 * @brief The root's compile-time storage: the handlers registered against it.
 *
 * All BSS. The blank template is in rodata. Thus a reset copies from it, and needs no temporary of
 * EMBED_SIZEOF(HttpStorage).
 */
struct HttpStorage
{
    Handler not_found; ///< what a request runs when no route matched
#if PROTOCORE_ENABLE_EDGE_CACHE
    embed_bool (*edge_poll)(embed_u8 slot); ///< the edge-cache async-fetch pump
#endif
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HTTP_OFF_CTX 0u
EMBED_STATIC_ASSERT(HTTP_OFF_CTX + EMBED_SIZEOF(struct HttpStorage) <= PROTOCORE_HTTP_BORROW,
                    "PROTOCORE_HTTP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define HTTP_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct HttpStorage *)(const void *)((w) + HTTP_OFF_CTX),                              \
        default: (struct HttpStorage *)(void *)((w) + HTTP_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_HTTP_BORROW persistent bytes
} HttpOwnCtx;
static HttpOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_BORROW));
LocusCarcerum(http_span_site, MMGR_MINIMUM_SECURITY(http_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_http_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&http_span_site.http_span_cells, PROTOCORE_HTTP_BORROW);
    }
    return s_own.borrow;
}

void protocore_http_set_not_found(embed_u8 *work)
{
    HTTP_CTX(work)->not_found = HttpV.cb;
}

// Every other owner protocore_server_reset() calls exposes this. Without it a handler registered here
// outlives the reset and answers requests the route table no longer knows about.
void protocore_http_reset(embed_u8 *work)
{
    static const struct HttpStorage blank = {0};
    *HTTP_CTX(work) = blank;
}

#if PROTOCORE_ENABLE_EDGE_CACHE
// Edge-cache async-fetch pump seam (see server/web/edge_cache/edge_cache_proxy). A cache miss suspends the client
// request. The poll of this connection then drives the origin fetch, which does not block.
void protocore_http_set_edge_poll(embed_u8 *work)
{
    HTTP_CTX(work)->edge_poll = HttpV.edge_poll;
}
#endif

/**
 * @brief Convert an HTTP status code to its standard reason phrase.
 *
 * Covers 24 codes, plus 4 more (207, 412, 423, 502) with WebDAV built in.
 * Unknown codes produce "Unknown" so callers never receive a null pointer.
 *
 * @param code HTTP status integer.
 * @return Pointer to a string-literal reason phrase; never null.
 */
void protocore_http_status_text(const embed_u8 *work)
{
    (void)work;
    const int code = HttpV.code;
    switch (code)
    {
    // RFC 9110 sec 15.3: the request succeeded
    case 200:
        HttpV.text = "OK";
        return;
    case 201:
        HttpV.text = "Created";
        return;
    case 204:
        HttpV.text = "No Content";
        return;
    case 206:
        HttpV.text = "Partial Content";
        return;
#if PROTOCORE_ENABLE_WEBDAV
    case 207:
        HttpV.text = "Multi-Status";
        return;
#endif
    // RFC 9110 sec 15.4: the client has more to do
    case 301:
        HttpV.text = "Moved Permanently";
        return;
    case 302:
        HttpV.text = "Found";
        return;
    case 303:
        HttpV.text = "See Other";
        return;
    case 304:
        HttpV.text = "Not Modified";
        return;
    case 307:
        HttpV.text = "Temporary Redirect";
        return;
    case 308:
        HttpV.text = "Permanent Redirect";
        return;
    // RFC 9110 sec 15.5: the request is at fault
    case 400:
        HttpV.text = "Bad Request";
        return;
    case 401:
        HttpV.text = "Unauthorized";
        return;
    case 403:
        HttpV.text = "Forbidden";
        return;
    case 404:
        HttpV.text = "Not Found";
        return;
    case 405:
        HttpV.text = "Method Not Allowed";
        return;
    case 408:
        HttpV.text = "Request Timeout";
        return;
    case 409:
        HttpV.text = "Conflict";
        return;
#if PROTOCORE_ENABLE_WEBDAV
    case 412:
        HttpV.text = "Precondition Failed";
        return;
    case 423:
        HttpV.text = "Locked";
        return;
#endif
    case 413:
        HttpV.text = "Payload Too Large";
        return;
    case 414:
        HttpV.text = "URI Too Long";
        return;
    case 416:
        HttpV.text = "Range Not Satisfiable";
        return;
    case 429:
        HttpV.text = "Too Many Requests";
        return;
    // RFC 9110 sec 15.6: the server is at fault
    case 500:
        HttpV.text = "Internal Server Error";
        return;
    case 501:
        HttpV.text = "Not Implemented";
        return;
    case 502:
        HttpV.text = "Bad Gateway";
        return;
    case 503:
        HttpV.text = "Service Unavailable";
        return;
    case 505:
        HttpV.text = "HTTP Version Not Supported";
        return;
    default:
        HttpV.text = "Unknown";
        return;
    }
}

/**
 * @brief Map a method string (from the parsed request line) to an HttpMethod enum.
 *
 * Returns HTTP_METHOD_UNKNOWN for each method that the server does not implement. Thus the dispatcher can answer 501
 * Not Implemented (RFC 7231 §6.5.2). It does not use GET in its place with no error.
 *
 * @param m Null-terminated method string, e.g. "POST".
 * @return Matching HttpMethod enum value, or HTTP_METHOD_UNKNOWN.
 */
void protocore_http_parse_method(const embed_u8 *work)
{
    (void)work;
    const char *m = HttpV.method_args.token;
    // The token of each compare bounds that compare, and the source buffer of @p m does not. One byte more than the
    // literal is enough to decide. A longer method scans to the bound, finds no terminator, and fails on length before
    // the compare of a byte. Thus this function stays correct for a caller that it does not constrain in other ways.
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "GET", .cap = EMBED_SIZEOF("GET"), .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_GET;
        return;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "POST", .cap = EMBED_SIZEOF("POST"),
                   .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_POST;
        return;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PUT", .cap = EMBED_SIZEOF("PUT"), .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_PUT;
        return;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "DELETE", .cap = EMBED_SIZEOF("DELETE"),
                   .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_DELETE;
        return;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PATCH", .cap = EMBED_SIZEOF("PATCH"),
                   .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_PATCH;
        return;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "HEAD", .cap = EMBED_SIZEOF("HEAD"),
                   .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_HEAD;
        return;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "OPTIONS", .cap = EMBED_SIZEOF("OPTIONS"),
                   .ci = EMBED_FALSE))
    {
        HttpV.method_of = HTTP_OPTIONS;
        return;
    }
    HttpV.method_of = HTTP_METHOD_UNKNOWN;
    return;
}

/**
 * @brief Canonical method token for an HttpMethod (for the Allow header).
 */
void protocore_http_method_name(const embed_u8 *work)
{
    (void)work;
    const HttpMethod m = HttpV.method_args.method;
    switch (m)
    {
    case HTTP_GET:
        HttpV.text = "GET";
        return;
    case HTTP_POST:
        HttpV.text = "POST";
        return;
    case HTTP_PUT:
        HttpV.text = "PUT";
        return;
    case HTTP_DELETE:
        HttpV.text = "DELETE";
        return;
    case HTTP_PATCH:
        HttpV.text = "PATCH";
        return;
    case HTTP_HEAD:
        HttpV.text = "HEAD";
        return;
    case HTTP_OPTIONS:
        HttpV.text = "OPTIONS";
        return;
    default:
        HttpV.text = "";
        return;
    }
}

/**
 * @brief Test if a route path matches an inbound request path.
 *
 * An exact route must match the whole path. A wildcard route matches when the
 * path agrees with all text before the last `*`.
 *
 * @param route       Registered route path, which can end in `*`.
 * @param is_wildcard True when the route registration ends with `*`.
 * @param req_path    Inbound request path from the parsed HTTP request line.
 * @return True if the route matches the request path.
 */
void protocore_http_path_matches(const embed_u8 *work)
{
    (void)work;
    const char *route = HttpV.route_args.route;
    const embed_bool is_wildcard = HttpV.route_args.is_wildcard;
    const char *req_path = HttpV.route_args.path;
    if (!is_wildcard)
    {
        HttpV.ok = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = route, .other = req_path, .cap = MAX_PATH_LEN,
                              .ci = EMBED_FALSE);
        return;
    }

    // Prefix match: compare all text before the '*'. A first difference AT the bound means that the whole prefix
    // agrees. The scan returns that when it finds no difference.
    embed_word prefix_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = route, .cap = MAX_PATH_LEN) - 1;
    HttpV.ok = EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = route, .other = req_path, .cap = prefix_len,
                          .ci = EMBED_FALSE) == prefix_len;
}

// Record one `:name` path parameter (key from the route segment, value from the path segment).
// No-op once the param table is full.
static void capture_path_param(HttpReq *req, const char *key, embed_word klen, const char *val, embed_word vlen)
{
    if (req->path_param_count >= MAX_PATH_PARAMS)
    {
        return;
    }
    QueryParam *qp = &req->path_params[req->path_param_count];
    req->path_param_count++;
    if (klen > QUERY_KEY_LEN - 1)
    {
        klen = QUERY_KEY_LEN - 1;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = qp->key, .at = key, .size = klen);
    qp->key[klen] = '\0';
    if (vlen > QUERY_VAL_LEN - 1)
    {
        vlen = QUERY_VAL_LEN - 1;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = qp->val, .at = val, .size = vlen);
    qp->val[vlen] = '\0';
}

/**
 * @brief Segment-by-segment match for routes with `:name` parameters.
 *
 * Walks @p route and @p path one `/`-delimited segment at a time. Literal segments must match exactly. A `:name`
 * segment captures the matching path segment into @p req->path_params. Both must contain the same number of segments.
 * No wildcard support: a route cannot have both `:name` and a `*` at its end.
 *
 * @return True on a full match (params captured); false otherwise.
 */
void protocore_http_match_path_params(const embed_u8 *work)
{
    (void)work;
    const char *route = HttpV.route_args.route;
    const char *path = HttpV.route_args.path;
    HttpReq *req = HttpV.route_args.req;
    req->path_param_count = 0;
    const char *r = route;
    const char *p = path;

    while (*r == '/' && *p == '/')
    {
        r++;
        p++;
        const char *rseg = r;
        while (*r && *r != '/')
        {
            r++;
        }
        embed_word rlen = (embed_word)(r - rseg);
        const char *pseg = p;
        while (*p && *p != '/')
        {
            p++;
        }
        embed_word plen = (embed_word)(p - pseg);

        if (rlen > 0 && rseg[0] == ':')
        {
            if (plen == 0)
            {
                HttpV.ok = EMBED_FALSE;
                return; // a `:name` segment must capture a non-empty value
            }
            capture_path_param(req, rseg + 1, rlen - 1, pseg, plen);
        }
        else if (rlen != plen || EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = rseg, .other = pseg, .cap = rlen,
                                            .ci = EMBED_FALSE) != rlen)
        {
            HttpV.ok = EMBED_FALSE;
            return; // literal segment mismatch
        }
    }

    // Both strings must be fully consumed (identical segment counts).
    HttpV.ok = (*r == '\0' && *p == '\0');
}

// True when the request on this connection used the HEAD method. Its response must carry the same headers as GET, but
// no message body (RFC 7231 §4.3.2). External linkage (declared in protocore.h), because the split handler TUs call it.
void protocore_http_req_is_head(const embed_u8 *work)
{
    (void)work;
    HttpV.ok = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = http_pool[HttpV.slot].method, .other = "HEAD",
                          .cap = EMBED_SIZEOF("HEAD"), .ci = EMBED_FALSE);
}

// Append a method token to a comma-separated Allow list, with no duplicates.
void protocore_http_allow_append(const embed_u8 *work)
{
    (void)work;
    char *buf = HttpV.allow.buf;
    const embed_word cap = HttpV.allow.cap;
    const char *m = HttpV.method_args.token;
    // method_name() hands back one of the seven method literals. Thus the longest of them is the
    // bound on @p m - the Allow buffer's capacity is the bound on `buf` and says nothing about it.
    //
    // The search runs to the NUL, and not to the capacity, because the caller sets only buf[0]. Thus each byte past the
    // text is an old stack value. A scan of those can match a method that the code never appended, and return early.
    // The Allow header then loses one method with no error.
    embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = buf, .cap = cap);
    if (!m[0] || EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = buf, .cap = len, .other = m,
                            .other_cap = EMBED_SIZEOF("OPTIONS"), .ci = EMBED_FALSE))
    {
        return;
    }
    if (len == 0)
    {
        embed_word sb_buf = 0;
        sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = m);
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_buf) == 0)
        {
            buf[0] = '\0';
        }
    }
    else
    {
        char *const sb1300_out = buf + len;
        const embed_word sb1300_cap = cap - len;
        embed_word sb1300 = 0;
        sb1300 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb1300_out, .cap = sb1300_cap, .at = sb1300,
                            .text = ", ");
        sb1300 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb1300_out, .cap = sb1300_cap, .at = sb1300, .text = m);
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb1300_out, .cap = sb1300_cap, .at = sb1300) == 0)
        {
            sb1300_out[0] = '\0';
        }
    }
}

// Send a terminal text/plain error response that closes the connection. It has the status reason (for example "405
// Method Not Allowed"), and one pre-formatted extra header (CRLF-terminated, for example "Allow: GET\r\n").
// Then it has Content-Type/Length and "Connection: close". The body is not empty.
//
// Begins the CONN_CLOSING dwell. Thus the bytes drain before the close. HEAD omits the body. One owner for the
// error-and-close path.
static void send_error_close(embed_u8 slot_id, const char *status, const char *extra_hdr, const char *body)
{
    if (!protocore_resp_open(slot_id))
    {
        return;
    }

    int blen = (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = body, .cap = 0xFFFF);
    char header[RESP_HDR_BUF_SIZE];
    embed_word sb_header = 0;
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "HTTP/1.1 ");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = status);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = extra_hdr);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "Content-Type: ");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = PROTOCORE_MIME_TEXT_PLAIN);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\nContent-Length: ");
    sb_header = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .sval = (embed_i64)(blen));
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\nConnection: close\r\n\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = EMBED_SIZEOF(header), .at = sb_header);

    // The last send also flushes. Thus the response leaves with or without a body after the header.
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    const embed_bool head_only = HttpV.ok;
    embed_bool sent = protocore_resp_head(slot_id, header, (embed_word)hlen, head_only);
    if (sent && !head_only)
    {
        sent = protocore_resp_body(slot_id, body, (embed_word)blen, EMBED_TRUE);
    }
    protocore_resp_close(slot_id, sent);
}

// Send 405 Method Not Allowed with the required Allow header (RFC 7231 §6.5.5).
static void send_method_not_allowed(embed_u8 slot_id, const char *allow)
{
    char extra[80];
    embed_word sb_extra = 0;
    sb_extra = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra,
                          .text = "Allow: ");
    sb_extra = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra,
                          .text = allow);
    sb_extra = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra,
                          .text = "\r\n");
    // The Allow list of the dispatcher has 64 octets at most. Thus the header always fits.
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra);
    send_error_close(slot_id, "405 Method Not Allowed", extra, "Method Not Allowed");
}

#if PROTOCORE_ENABLE_AUTH_LOCKOUT
// The peer's family-tagged source address for the connection in slot_id (unspecified on native /
// no pcb). Used as the auth-lockout bucket key - the full IPv4 or IPv6 address. Thus a v6 peer is
// never flattened onto a shared v4 bucket nor folded into a collideable hash.
static protocore_ip lockout_client_ip(embed_u8 slot_id)
{
    protocore_ip ip;
    ip.family = PROTOCORE_IP_NONE;
    ConnPoolV.slot = slot_id;
    ConnPoolV.out = &ip;
    ConnPool.remote_addr(protocore_conn_pool_span());
    return ip;
}

// 429 Too Many Requests with Retry-After (auth lockout active). Closes the
// connection - mirrors send_method_not_allowed's PCB lifecycle.
static void send_too_many_requests(embed_u8 slot_id, embed_u32 retry_after_s)
{
    char extra[40];
    embed_word sb_extra2 = 0;
    sb_extra2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra2,
                           .text = "Retry-After: ");
    sb_extra2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = extra, .cap = EMBED_SIZEOF(extra),
                           .at = sb_extra2, .val = (embed_u32)((unsigned long)retry_after_s));
    sb_extra2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra2,
                           .text = "\r\n");
    // A 32-bit count has 10 digits at most. Thus the header always fits.
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = extra, .cap = EMBED_SIZEOF(extra), .at = sb_extra2);
    send_error_close(slot_id, "429 Too Many Requests", extra, "Too Many Requests");
}
#endif // PROTOCORE_ENABLE_AUTH_LOCKOUT

static embed_bool route_admits(const HttpRoute *r, embed_u8 slot_id, HttpReq *req)
{
    if (!r->is_active)
    {
        return EMBED_FALSE;
    }
    embed_bool matched = EMBED_FALSE;
    if (r->is_regex)
    {
        matched = regex_match(r->path, req->path);
    }
    else
    {
        HttpV.route_args.route = r->path;
        HttpV.route_args.path = req->path;
        HttpV.route_args.req = req;
        HttpV.route_args.is_wildcard = r->is_wildcard;
        if (r->is_param)
        {
            Http.match_path_params(protocore_http_span());
        }
        else
        {
            Http.path_matches(protocore_http_span());
        }
        matched = HttpV.ok;
    }
    if (!matched)
    {
        return EMBED_FALSE;
    }
    // Per-route interface gate: a route bound to STA/AP is invisible on the
    // other interface (falls through to other routes / 404).
    ConnPoolV.slot = slot_id;
    ConnPool.iface(protocore_conn_pool_span());
    if (r->iface_filter != PROTOCORE_IF_ANY && r->iface_filter != ConnPoolV.if_kind)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

#if PROTOCORE_ENABLE_CSRF
static embed_bool protocore_csrf_gate(embed_u8 slot_id, HttpReq *req, HttpMethod method)
{
    // Built-in token endpoint: GET /csrf issues a signed token, and also sets it as the csrf cookie. Clients send it
    // back in X-CSRF-Token on requests that change state.
    if (method == HTTP_GET && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->path, .other = "/csrf",
                                         .cap = EMBED_SIZEOF("/csrf"), .ci = EMBED_FALSE))
    {
        char tok[CSRF_TOKEN_BUF];
        CsrfV.issue_args.out = tok;
        CsrfV.issue_args.cap = EMBED_SIZEOF(tok);
        Csrf.issue(protocore_csrf_span());
        if (CsrfV.n > 0)
        {
            set_cookie(slot_id, "csrf", tok, "Path=/; SameSite=Strict");
            char body[CSRF_TOKEN_BUF + 16];
            embed_word sb_body = 0;
            sb_body = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = body, .cap = EMBED_SIZEOF(body),
                                 .at = sb_body, .text = "{\"token\":\"");
            sb_body = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = body, .cap = EMBED_SIZEOF(body),
                                 .at = sb_body, .text = tok);
            sb_body = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = body, .cap = EMBED_SIZEOF(body),
                                 .at = sb_body, .text = "\"}");
            // The body has 16 octets more than the token at its longest. Thus the text always fits.
            (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = body, .cap = EMBED_SIZEOF(body), .at = sb_body);
            send_text(slot_id, 200, PROTOCORE_MIME_JSON, body);
        }
        else
        {
            send_text(slot_id, 500, PROTOCORE_MIME_TEXT_PLAIN, "CSRF unavailable");
        }
        return EMBED_TRUE;
    }

    // Enforce CSRF on every method that changes state: require a valid signed X-CSRF-Token header. GET / HEAD / OPTIONS
    // are exempt, because they do not change state.
    if (method == HTTP_POST || method == HTTP_PUT || method == HTTP_PATCH || method == HTTP_DELETE)
    {
        const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "X-CSRF-Token");
        const char *tok = http_parser_text;
        CsrfV.verify_args.token = tok;
        Csrf.verify(protocore_csrf_span());
        if (!tok || !CsrfV.valid)
        {
            send_text(slot_id, 403, PROTOCORE_MIME_TEXT_PLAIN, "CSRF token missing or invalid");
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
#endif // PROTOCORE_ENABLE_CSRF

#if PROTOCORE_ENABLE_WEBSOCKET
// RFC 6455 sec 4.2.2: "If this version does not match a version understood by the server, the server MUST abort the
// WebSocket handshake described in this section and instead send an appropriate HTTP error code"
//
// RFC 6455 sec 4.2.2: "If the requested service is not available, the server MUST send an appropriate HTTP error code
// (such as 404 Not Found) and abort the WebSocket handshake."
static void handle_ws_route(const embed_u8 *work, embed_u8 slot_id, const HttpReq *req, HttpMethod method,
                            const HttpRoute *r)
{
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Upgrade");
    const char *upgrade_hdr = http_parser_text;
    // RFC 6455 4.2.1: a valid handshake needs Upgrade: websocket AND a Connection
    // header that includes the "Upgrade" token.
    const embed_bool asks = (embed_bool)((req->connection_options & PROTOCORE_CONNECTION_UPGRADE) != 0u);
    embed_bool is_ws_upgrade = (method == HTTP_GET) && (upgrade_hdr != EMBED_NULL) &&
                               EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = upgrade_hdr, .other = "websocket",
                                          .cap = EMBED_SIZEOF("websocket"), .ci = EMBED_TRUE) &&
                               asks;
    if (!is_ws_upgrade)
    {
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "WebSocket upgrade required");
        return;
    }
    // RFC 6455 §4.2.1: the server supports only version 13; for other versions, 426.
    const char *http_parser_text3 = HttpParser.get_header(protocore_http_parser_span(), req, "Sec-WebSocket-Version");
    const char *ws_ver = http_parser_text3;
    if (ws_ver == EMBED_NULL || !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = ws_ver, .other = "13",
                                            .cap = EMBED_SIZEOF("13"), .ci = EMBED_FALSE))
    {
        ws_send_version_required(slot_id);
        return;
    }
    // RFC 6455 4.2.2 step 4, /resource name/: an id that names no handler set is a service that this server does not
    // provide. Thus answer 404, and abort the handshake. No connection opens, and 7.1.4 calls that state Closed.
    if (r->ws_id == PROTOCORE_WS_NONE)
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "No such WebSocket service");
        return;
    }
    const int refusal = ws_do_upgrade(work, slot_id, req, r->ws_id);
    if (refusal != 0)
    {
        const char *text = "Bad WebSocket handshake";
        text = refusal == 503 ? "Service Unavailable" : text;
        text = refusal == 403 ? "Origin not allowed" : text;
        send_text(slot_id, refusal, PROTOCORE_MIME_TEXT_PLAIN, text);
    }
}
#endif // PROTOCORE_ENABLE_WEBSOCKET

#if PROTOCORE_ENABLE_AUTH
static embed_bool proto_authorize_request(embed_u8 slot_id, HttpReq *req, const HttpRoute *r)
{
#if PROTOCORE_ENABLE_AUTH_LOCKOUT
    protocore_ip cip = lockout_client_ip(slot_id);
#if PROTOCORE_ENABLE_FORWARDED_TRUST
    // Behind a trusted reverse proxy, key the lockout on the original client (the proxy's Forwarded /
    // X-Forwarded-For), not the proxy's shared TCP address. Ignored for a direct/untrusted peer. Thus a
    // spoofed header can neither evade a lockout nor frame another address.
    {
        char fbuf[PROTOCORE_IP_STR_MAX];
        embed_bool http_parser_ok =
            HttpParser.forwarded_client(protocore_http_parser_span(), req, fbuf, EMBED_SIZEOF(fbuf), EMBED_NULL);
        const char *fwd = http_parser_ok ? fbuf : EMBED_NULL;
        protocore_ip eff;
        ForwardedTrustV.effective_ip_args.peer = &cip;
        ForwardedTrustV.effective_ip_args.fwd_ip_str = fwd;
        ForwardedTrustV.effective_ip_args.out = &eff;
        ForwardedTrust.effective_ip(protocore_forwarded_trust_span());
        cip = eff;
    }
#endif
    embed_u32 now = (embed_u32)Clock.ms;
    AuthLockoutV.args.ip = &cip;
    AuthLockoutV.args.now_ms = now;
    AuthLockout.remaining(protocore_auth_lockout_span());
    embed_u32 remain = AuthLockoutV.ms;
    if (remain > 0)
    {
        // The address has a lockout: 429 + Retry-After, and no credential check.
        send_too_many_requests(slot_id, (remain + 999) / 1000);
        return EMBED_FALSE;
    }
#endif
    // The own borrow of the auth module. The credential table that this decision reads, and the bytes of its digest
    // hash, are two regions of it. Thus the caller passes one span. It does not cut a second one for the hash behind a
    // table that it cannot see.
    embed_u8 *auth_ws = protocore_http_auth_span();
    AuthV.slot = slot_id;
    AuthV.req = req;
    AuthV.id = r->auth_id;
    AuthV.nonce_args.stale = EMBED_FALSE;
    Auth.check(auth_ws);
    embed_bool stale = AuthV.nonce_args.stale;
    embed_bool ok = AuthV.ok;
#if PROTOCORE_ENABLE_AUTH_LOCKOUT
    // A request with no credentials is not an attempt. Each browser sends one first, and the challenge answers it. The
    // parser keeps the captured value also for a field past the header table, and HTTP/2 fills the table alone. Thus
    // the gate looks in both.
    const embed_bool attempted =
        (embed_bool)(req->authorization[0] != '\0' ||
                     HttpParser.get_header(protocore_http_parser_span(), req, "Authorization") != EMBED_NULL);
    // A stale-nonce retry carries valid credentials. Thus it is not a failed
    // attempt: don't count it toward the lockout (nor reset the counter).
    if (ok)
    {
        AuthLockoutV.args.ip = &cip;
        AuthLockout.succeed(protocore_auth_lockout_span());
    }
    else if (attempted && !stale)
    {
        AuthLockoutV.args.ip = &cip;
        AuthLockoutV.args.now_ms = now;
        AuthLockout.fail(protocore_auth_lockout_span());
    }
#endif
    if (!ok)
    {
        AuthV.slot = slot_id;
        AuthV.id = r->auth_id;
        AuthV.nonce_args.stale = stale;
        Auth.challenge(auth_ws);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}
#endif // PROTOCORE_ENABLE_AUTH

static embed_bool dispatch_matched_route(const embed_u8 *work, embed_u8 slot_id, HttpReq *req, HttpMethod method,
                                         const HttpRoute *r, embed_bool *path_matched, char *allow_buf,
                                         embed_word allow_cap)
{
#if PROTOCORE_ENABLE_WEBSOCKET
    if (r->type == ROUTE_WS)
    {
        handle_ws_route(work, slot_id, req, method, r);
        return EMBED_TRUE;
    }
#endif // PROTOCORE_ENABLE_WEBSOCKET

#if PROTOCORE_ENABLE_SSE
    if (r->type == ROUTE_SSE)
    {
        if (!protocore_sse_do_upgrade(work, slot_id, req, r->sse_id))
        {
            send_text(slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN, "Service Unavailable");
        }
        return EMBED_TRUE;
    }
#endif // PROTOCORE_ENABLE_SSE

#if PROTOCORE_ENABLE_FILE_SERVING
    if (r->type == ROUTE_STATIC)
    {
        // Static mounts answer GET (and HEAD via GET); other methods → 405.
        if (method != HTTP_GET && method != HTTP_HEAD)
        {
            *path_matched = EMBED_TRUE;
            HttpV.allow.buf = allow_buf;
            HttpV.allow.cap = allow_cap;
            HttpV.method_args.token = "GET";
            Http.allow_append(protocore_http_span());
            HttpV.method_args.token = "HEAD";
            Http.allow_append(protocore_http_span());
            return EMBED_FALSE;
        }
        FileServingV.serve_static_request_args.slot_id = slot_id;
        FileServingV.serve_static_request_args.req = req;
        FileServingV.serve_static_request_args.r = r;
        FileServing.serve_static_request(protocore_file_serving_span());
        return EMBED_TRUE;
    }
#endif // PROTOCORE_ENABLE_FILE_SERVING

    // ROUTE_HTTP: the GET handler serves a HEAD request, with no response body (RFC 7231 §4.3.2).
    embed_bool method_ok = (r->method == method) || (method == HTTP_HEAD && r->method == HTTP_GET);
    if (!method_ok)
    {
        // Path matches but method differs - record it for a 405 + Allow.
        *path_matched = EMBED_TRUE;
        HttpV.method_args.method = r->method;
        Http.method_name(protocore_http_span());
        HttpV.allow.buf = allow_buf;
        HttpV.allow.cap = allow_cap;
        HttpV.method_args.token = HttpV.text;
        Http.allow_append(protocore_http_span());
        // A GET route also answers HEAD. Thus advertise it in Allow.
        if (r->method == HTTP_GET)
        {
            HttpV.allow.buf = allow_buf;
            HttpV.allow.cap = allow_cap;
            HttpV.method_args.token = "HEAD";
            Http.allow_append(protocore_http_span());
        }
        return EMBED_FALSE;
    }
#if PROTOCORE_ENABLE_AUTH
    if (r->auth_id != PROTOCORE_AUTH_NONE && !proto_authorize_request(slot_id, req, r))
    {
        return EMBED_TRUE; // 401/429 already sent
    }
#endif // PROTOCORE_ENABLE_AUTH
    r->callback(slot_id, req);
    return EMBED_TRUE;
}

void protocore_http_match_and_execute(embed_u8 *work)
{
    const embed_u8 slot_id = HttpV.slot;
    HttpReq *req = &http_pool[slot_id];
    HttpV.method_args.token = req->method;
    Http.parse_method(work);
    HttpMethod method = HttpV.method_of;

    // Start each request with no carried-over custom response headers or
    // captured path parameters.
    protocore_resp_extra_hdr(slot_id)[0] = '\0';
    req->path_param_count = 0;

    // Built-in rate limiter first (cheapest rejection under flood), then the
    // user middleware chain. Either may short-circuit with a response.
    if (rate_limit_check(slot_id))
    {
        return;
    }
    if (run_middleware(slot_id, req))
    {
        return;
    }

#if PROTOCORE_ENABLE_WEBDAV
    // A WebDAV mount owns its whole subtree and every method on it. That also includes PROPFIND/MKCOL/etc., which
    // Http.parse_method() does not know. Thus intercept before the unknown-method 501 and the normal route loop.
    DavV.try_serve_dav_args.slot_id = slot_id;
    DavV.try_serve_dav_args.req = req;
    Dav.try_serve_dav(protocore_webdav_handler_span());
    if (DavV.ok)
    {
        return;
    }
#endif

    // CORS preflight
    if (method == HTTP_OPTIONS && protocore_resp_cors_enabled())
    {
        send_empty(slot_id, 204);
        return;
    }

#if PROTOCORE_ENABLE_CSRF
    if (protocore_csrf_gate(slot_id, req, method))
    {
        return;
    }
#endif

    // RFC 7231 §6.5.2: a method the server does not implement → 501.
    if (method == HTTP_METHOD_UNKNOWN)
    {
        send_text(slot_id, 501, PROTOCORE_MIME_TEXT_PLAIN, "Not Implemented");
        return;
    }

    // For RFC 7231 §6.5.5: if a path matches but no method does, answer 405
    // with an Allow header listing the methods registered for that path.
    embed_bool path_matched = EMBED_FALSE;
    char allow_buf[64];
    allow_buf[0] = '\0';

    embed_u8 http_routes_value = HttpRoutes.count(protocore_http_route_span());
    for (embed_u8 i = 0; i < http_routes_value; i++)
    {
        const HttpRoute *http_routes_ptr = HttpRoutes.at(protocore_http_route_span(), i);
        const HttpRoute *r = http_routes_ptr;
        if (!route_admits(r, slot_id, req))
        {
            continue;
        }
        if (dispatch_matched_route(work, slot_id, req, method, r, &path_matched, allow_buf, EMBED_SIZEOF(allow_buf)))
        {
            return;
        }
    }

    // The path exists, but the route does not permit the method (RFC 7231 §6.5.5).
    if (path_matched)
    {
        send_method_not_allowed(slot_id, allow_buf);
        return;
    }

    if (HTTP_CTX(work)->not_found != EMBED_NULL)
    {
        HTTP_CTX(work)->not_found(slot_id, req);
    }
    else
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
    }
}

#if PROTOCORE_ENABLE_WEBSOCKET
// True when the frame parser of ws closed or failed.
static embed_bool ws_ended(const WsConn *ws)
{
    return ws->parse_state == WS_CLOSED || ws->parse_state == WS_ERROR;
}

// Gives a whole message to the handler of its route, then readies the parser for the next frame. The handler can end
// the connection. That state stays, and the caller then closes the connection.
static void ws_deliver(WsConn *ws)
{
    ws_dispatch_message(ws);
    if (!ws_ended(ws))
    {
        WsV.conn = ws;
        Ws.reset_frame(protocore_ws_span());
    }
}
#endif

#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_TLS
// Feeds n bytes to the frame parser of ws, and dispatches each frame when it completes. One TLS record can carry
// several frames. The feed stops when the connection closes or fails. An n of 0 or less feeds nothing.
static void ws_feed_bytes(WsConn *ws, const embed_u8 *bytes, int n)
{
    int k = 0;
    while (k < n && !ws_ended(ws))
    {
        WsV.conn = ws;
        WsV.byte = bytes[k];
        Ws.feed_byte(protocore_ws_span());
        if (ws->parse_state == WS_FRAME_READY)
        {
            ws_deliver(ws);
        }
        k++;
    }
}
#endif

embed_bool protocore_http_answer_held(embed_u8 slot)
{
#if PROTOCORE_ENABLE_FILE_SERVING
    FileServingV.holds_slot_args.slot = slot;
    FileServing.holds_slot(protocore_file_serving_span());
    if (FileServingV.ok)
    {
        return EMBED_TRUE;
    }
#endif
    return protocore_resp_holds_slot(slot);
}

void protocore_http_answer_pump(embed_u8 slot)
{
#if PROTOCORE_ENABLE_FILE_SERVING
    FileServingV.holds_slot_args.slot = slot;
    FileServing.holds_slot(protocore_file_serving_span());
    if (FileServingV.ok)
    {
        FileServingV.file_send_pump_args.slot_id = slot;
        FileServing.file_send_pump(protocore_file_serving_span());
        return;
    }
#endif
    if (protocore_resp_holds_slot(slot))
    {
        chunk_send_pump(slot);
    }
}

// RFC 9112 sec 9.6: after a close option, "The server MUST NOT process any further requests received on that
// connection." Such a connection is not active, and the pump parses an active one only.
//
// The poll pump of HTTP, installed as the on_poll of the HTTP ProtoHandler. Thus the worker dispatch loop pumps HTTP
// through the same seam as every other protocol, with no HTTP special case in the loop. Runs the file/chunk send pumps,
// the WebSocket and SSE drains, and the keep-alive re-parse. It also dispatches a completed request into the route
// table.
void protocore_http_poll_slot(embed_u8 *work)
{
    const embed_u8 i = HttpV.slot;
#if PROTOCORE_ENABLE_EDGE_CACHE
    // An edge-cache origin fetch in flight for this connection owns it. Pump the fetch, and skip the rest of the HTTP
    // pipeline until the fetch completes. The fetch then gives the cached response to send_chunked.
    if (HTTP_CTX(work)->edge_poll != EMBED_NULL && HTTP_CTX(work)->edge_poll(i))
    {
        return;
    }
#endif
    // A response in flight owns the connection. Page out the next window, and skip the rest of the pipeline until the
    // whole body is out.
    if (protocore_http_answer_held(i))
    {
        protocore_http_answer_pump(i);
        return;
    }

#if PROTOCORE_ENABLE_WEBSOCKET
    // WebSocket connection - drain ring buffer and dispatch ready frames
    WsV.slot = i;
    Ws.find(protocore_ws_span());
    WsConn *ws = WsV.found;
    if (ws)
    {
#if PROTOCORE_ENABLE_TLS
        ConnPoolV.slot = i;
        ConnPool.tls(protocore_conn_pool_span());
        if (ConnPoolV.ok)
        {
            // wss://: the bytes are ciphertext. Thus decrypt records here, and feed the frame parser. Dispatch each
            // completed frame when it finishes, because one TLS record can carry several WS frames.
            embed_u8 tbuf[256];
            int n = 0;
            embed_bool more = EMBED_TRUE;
            while (more)
            {
                n = protocore_tls_read(i, tbuf, EMBED_SIZEOF(tbuf));
                ws_feed_bytes(ws, tbuf, n);
                more = n > 0 && !ws_ended(ws);
            }
            if (ws_ended(ws) || n < 0)
            {
                ws_dispatch_close(ws);
                WsV.slot = i;
                Ws.free(protocore_ws_span());
                ConnPoolV.slot = i;
                ConnPool.close(protocore_conn_pool_span()); // the alert of TLS, then the FIN (RFC 6455 sec 7.1.1)
                HttpConnV.slot = i;
                HttpConn.reset(protocore_http_conn_span());
            }
            return;
        }
#endif // PROTOCORE_ENABLE_TLS

        // The parser stops at each whole message, and the ring keeps the octets behind it. Thus a second pass reads
        // the next message.
        WsV.conn = ws;
        Ws.parse(protocore_ws_span());
        while (ws->parse_state == WS_FRAME_READY)
        {
            ws_deliver(ws);
            WsV.conn = ws;
            Ws.parse(protocore_ws_span());
        }

        if (ws_ended(ws))
        {
            ws_dispatch_close(ws);
            WsV.slot = i;
            Ws.free(protocore_ws_span());
            // RFC 6455 5.5.1: close the underlying TCP connection after the close handshake. begin_close moves the
            // connection out of CONN_ACTIVE. Thus the parser does NOT read the post-close bytes as a new HTTP request.
            // The close-frame from the WS layer still flushes during the dwell.
            ConnPoolV.slot = i;
            ConnPool.begin_close(protocore_conn_pool_span());
            HttpConnV.slot = i;
            HttpConn.reset(protocore_http_conn_span());
        }
        return; // WS owns the connection; skip HTTP dispatch
    }
#endif // PROTOCORE_ENABLE_WEBSOCKET

#if PROTOCORE_ENABLE_SSE
    // SSE connection - stays open, nothing to parse from client
    SseV.slot = i;
    Sse.find(protocore_sse_span());
    if (SseV.conn)
    {
        return;
    }
#endif // PROTOCORE_ENABLE_SSE

#if PROTOCORE_ENABLE_KEEPALIVE
    // Keep-alive: after a response, a connection can already hold the next (pipelined) request in its ring buffer. No
    // new EVT_DATA then starts a parse. Drain it here on each tick, and dispatch it. A TLS connection holds that
    // request in the record that it opened. Its handshake and its HTTP/2 frames run on the events alone.
    ConnPoolV.slot = i;
    ConnPool.active(protocore_conn_pool_span());
    embed_bool live = ConnPoolV.ok;
#if PROTOCORE_ENABLE_TLS
    ConnPool.tls(protocore_conn_pool_span());
    live = live && (!ConnPoolV.ok || protocore_tls_established(i));
#if PROTOCORE_ENABLE_HTTP2
    live = live && !http_h2[i];
#endif
#endif
    if (live && http_pool[i].parse_state != PARSE_COMPLETE)
    {
        HttpConnV.slot = i;
        HttpConn.parse(protocore_http_conn_span());
    }
#endif

#if PROTOCORE_REQUEST_TIMEOUT_MS > 0
    // Slow-loris defense (the nginx client_header_timeout semantic): bound the request HEADER phase. A connection that
    // sent its first byte, but has no complete request headers in PROTOCORE_REQUEST_TIMEOUT_MS, gets 408 and a close.
    // That frees its pool entry. A trickle byte does NOT reset req_start_ms, as it does for the idle timeout. The code
    // arms it one time, on the first RX byte.
    //
    // Thus a slow partial header cannot keep a connection open forever, and fill the pool. The deadline applies only to
    // the header phase (parse_state < PARSE_BODY). Each header state comes before PARSE_BODY in the enum. Thus the
    // deadline never reaps a correct slow body. A large stream upload stays in PARSE_BODY for its whole duration. The
    // stream handler and the idle timer control it, and this deadline does not.
    //
    // The code above already returned for WebSocket / SSE.
    ConnPoolV.slot = i;
    ConnPool.active(protocore_conn_pool_span());
    if (ConnPoolV.ok && http_req_start_ms[i] != 0 && http_pool[i].parse_state < PARSE_BODY &&
        (Clock.ms - http_req_start_ms[i]) >= PROTOCORE_REQUEST_TIMEOUT_MS)
    {
        http_req_start_ms[i] = 0;
        clear_response_headers(i); // no dispatch emptied the queue for this request
        send_text(i, 408, PROTOCORE_MIME_TEXT_PLAIN, "Request Timeout"); // terminal error response -> connection closes
        return;
    }
#endif

    // A client can send its next request before it reads the last response. The response starts with its head, and the
    // send storage takes a head whole or not at all. Thus the request stays until the storage has room.
    ConnPoolV.slot = i;
    ConnPool.active(protocore_conn_pool_span());
    if (ConnPoolV.ok)
    {
        ConnPool.sndbuf(protocore_conn_pool_span());
        if (ConnPoolV.u16 < RESP_HDR_BUF_SIZE)
        {
            return;
        }
    }

    if (protocore_http_continue_due(&http_pool[i]))
    {
        protocore_resp_continue(i);
        return;
    }

    // HTTP connection
    if (http_pool[i].parse_state == PARSE_COMPLETE)
    {
        http_req_start_ms[i] = 0; // request complete: disarm; the next keep-alive request re-arms on its 1st byte
        HttpV.slot = i;
        Http.match_and_execute(work);
        embed_bool held = EMBED_FALSE;
#if PROTOCORE_ENABLE_EDGE_CACHE
        // A fetch that the middleware started needs the method, the version and the fields of the request for its
        // answer. The answer then ends the request.
        held = (embed_bool)(HTTP_CTX(work)->edge_poll != EMBED_NULL && HTTP_CTX(work)->edge_poll(i));
#endif
        if (!held && http_pool[i].parse_state == PARSE_COMPLETE)
        {
            HttpConnV.slot = i;
            HttpConn.reset(protocore_http_conn_span());
        }
    }
    else
    {
        HttpV.slot = i;
        Http.answer_refusal(work);
    }
}

void protocore_http_answer_refusal(const embed_u8 *work)
{
    (void)work;
    const embed_u8 slot = HttpV.slot;
    int code = 0;
    const char *reason = EMBED_NULL;
    switch (http_pool[slot].parse_state)
    {
    case PARSE_ERROR:
        code = 400;
        reason = "Bad Request";
        break;
    case PARSE_ENTITY_TOO_LARGE:
        code = 413;
        reason = "Payload Too Large";
        break;
    case PARSE_URI_TOO_LONG:
        code = 414;
        reason = "URI Too Long";
        break;
    case PARSE_NOT_IMPLEMENTED:
        code = 501;
        reason = "Not Implemented";
        break;
    case PARSE_BAD_VERSION:
        code = 505;
        reason = "HTTP Version Not Supported";
        break;
    default:
        return; // the request is not complete, or it has no refusal
    }
    // The dispatch empties the queue of the headers, and this request has no dispatch. The queue can have the cookie of
    // the client that had this connection before.
    clear_response_headers(slot);
    send_text(slot, code, PROTOCORE_MIME_TEXT_PLAIN, reason);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
HttpVars HttpV;
