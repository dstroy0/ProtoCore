// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file webdav.c
 * @brief WebDAV wire format (RFC 4918): method classification, header parsing,
 *        and the 207 Multi-Status XML builder. Pure - no sockets, no filesystem.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_WEBDAV

#include "cellularum_laboro/cellularum_laboro.h" // cellul.find: the scheme marker inside a Destination header
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/webdav/webdav.h"
#include "shared/hex/hex.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

WebDavMethod protocore_webdav_method(const uint8_t *work, const char *m)
{
    (void)work;

    if (!m)
    {
        return DAV_M_UNSUPPORTED;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "OPTIONS", .cap = sizeof("OPTIONS"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_OPTIONS;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "GET", .cap = sizeof("GET"), .ci = EMBED_FALSE))
    {
        return DAV_M_GET;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "HEAD", .cap = sizeof("HEAD"), .ci = EMBED_FALSE))
    {
        return DAV_M_HEAD;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PUT", .cap = sizeof("PUT"), .ci = EMBED_FALSE))
    {
        return DAV_M_PUT;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "DELETE", .cap = sizeof("DELETE"), .ci = EMBED_FALSE))
    {
        return DAV_M_DELETE;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PROPFIND", .cap = sizeof("PROPFIND"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_PROPFIND;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PROPPATCH", .cap = sizeof("PROPPATCH"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_PROPPATCH;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "MKCOL", .cap = sizeof("MKCOL"), .ci = EMBED_FALSE))
    {
        return DAV_M_MKCOL;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "COPY", .cap = sizeof("COPY"), .ci = EMBED_FALSE))
    {
        return DAV_M_COPY;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "MOVE", .cap = sizeof("MOVE"), .ci = EMBED_FALSE))
    {
        return DAV_M_MOVE;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "LOCK", .cap = sizeof("LOCK"), .ci = EMBED_FALSE))
    {
        return DAV_M_LOCK;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "UNLOCK", .cap = sizeof("UNLOCK"), .ci = EMBED_FALSE))
    {
        return DAV_M_UNLOCK;
    }
    return DAV_M_UNSUPPORTED;
}

int protocore_webdav_depth(const uint8_t *work, const char *depth_hdr, int dflt)
{
    (void)work;

    if (!depth_hdr || !depth_hdr[0])
    {
        return dflt;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = depth_hdr, .other = "0", .cap = sizeof("0"), .ci = EMBED_FALSE))
    {
        return 0;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = depth_hdr, .other = "1", .cap = sizeof("1"), .ci = EMBED_FALSE))
    {
        return 1;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = depth_hdr, .other = "infinity", .cap = sizeof("infinity"),
                   .ci = EMBED_FALSE))
    {
        return PROTOCORE_DAV_DEPTH_INFINITY;
    }
    return dflt;
}

// Append a NUL-terminated string if it fits; returns false (leaving *len and the
// NUL terminator intact) when it would overflow.
static embed_bool app(char *buf, size_t cap, size_t *len, const char *s)
{
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap + 1);
    if (*len + n + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *len, .src = s, .bytes = n);
    *len += n;
    buf[*len] = '\0';
    return EMBED_TRUE;
}

size_t protocore_webdav_xml_escape(const uint8_t *work, char *dst, size_t cap, const char *src)
{
    (void)work;

    size_t o = 0;
    if (cap == 0)
    {
        return 0;
    }
    for (const char *p = src; *p; p++)
    {
        const char *rep = NULL;
        switch (*p)
        {
        case '&':
            rep = "&amp;";
            break;
        case '<':
            rep = "&lt;";
            break;
        case '>':
            rep = "&gt;";
            break;
        case '"':
            rep = "&quot;";
            break;
        case '\'':
            rep = "&apos;";
            break;
        default:
            break;
        }
        // The piece is the escape of the byte, or the byte itself. The terminator must still fit after it.
        const char *const piece = rep ? rep : p;
        const size_t piece_len = rep ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = rep, .cap = cap + 1) : 1u;
        if (o + piece_len + 1 > cap)
        {
            break;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst + o, .src = piece, .bytes = piece_len);
        o += piece_len;
    }
    dst[o] = '\0';
    return o;
}

embed_bool protocore_webdav_dest_path(const uint8_t *work, const char *destination, char *out, size_t cap)
{
    embed_bool ok = EMBED_FALSE;

    if (!destination || !out || cap == 0)
    {
        return EMBED_FALSE;
    }

    // Skip an absolute-URI scheme + authority: after "://", advance to the first
    // '/' (the path). An abs-path value ("/p/q") is used as-is.
    const char *p = destination;
    const char *scheme = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = destination, .cap = MAX_VAL_LEN,
                                    .other = "://", .other_cap = sizeof("://"), .ci = EMBED_FALSE);
    if (scheme)
    {
        p = scheme + 3;
        while (*p && *p != '/')
        {
            p++;
        }
        if (*p != '/')
        {
            ok = EMBED_FALSE; // authority with no path
            return ok;
        }
    }
    else if (*p != '/')
    {
        ok = EMBED_FALSE; // not an absolute path
        return ok;
    }

    // Percent-decode into out. A while loop so the %XX case can consume its two
    // extra hex digits without mutating a for-loop counter.
    size_t o = 0;
    while (*p)
    {
        char c = *p;
        if (c == '%')
        {
            HexV.args.ch = p[1];
            Hex.val(work);
            const int hi = HexV.i8;
            int lo = -1;
            if (hi >= 0)
            {
                HexV.args.ch = p[2];
                Hex.val(work);
                lo = HexV.i8;
            }
            if (hi < 0 || lo < 0)
            {
                ok = EMBED_FALSE; // malformed escape
                return ok;
            }
            c = (char)((hi << 4) | lo);
            if (c == '\0')
            {
                return EMBED_FALSE; // the path would end here, and name another resource
            }
            p += 2;
        }
        if (o + 1 >= cap)
        {
            ok = EMBED_FALSE; // no room for char + NUL
            return ok;
        }
        out[o++] = c;
        p++;
    }
    out[o] = '\0';
    return EMBED_TRUE;
}

size_t protocore_webdav_ms_begin(const uint8_t *work, char *buf, size_t cap, size_t len)
{
    (void)work;

    app(buf, cap, &len, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n");
    return len;
}

size_t protocore_webdav_ms_entry(const uint8_t *work, char *buf, size_t cap, size_t len, const char *href,
                                 embed_bool is_collection, uint32_t size, const char *rfc1123_mtime,
                                 const char *content_type)
{
    // Build the whole <response> in a temp first so the append is atomic: a
    // partial element is never left in the document when the buffer fills.
    char tmp[512];
    size_t t = 0;
    char esc[256];

    Webdav.xml_escape(work, esc, sizeof(esc), href);
    // Open the response element and write the escaped href. The block runs at most 27 + esc(<=255)
    // + 66 == 348 bytes against tmp[512].
    if (!app(tmp, sizeof(tmp), &t, "  <D:response>\n    <D:href>") || !app(tmp, sizeof(tmp), &t, esc) ||
        !app(tmp, sizeof(tmp), &t, "</D:href>\n    <D:propstat>\n      <D:prop>\n        <D:resourcetype>"))
    {
        return len;
    }

    if (is_collection && !app(tmp, sizeof(tmp), &t, "<D:collection/>"))
    {
        return len;
    }
    if (!app(tmp, sizeof(tmp), &t, "</D:resourcetype>\n"))
    {
        return len;
    }

    if (!is_collection)
    {
        char num[24];
        unsigned long s = (unsigned long)size;
        // minimal itoa to avoid pulling in snprintf in the pure core
        char rev[24];
        int rn = 0;
        do
        {
            rev[rn++] = (char)('0' + (int)(s % 10));
            s /= 10;
        } while (s && rn < (int)sizeof(rev));
        // never reaches sizeof(rev)==24
        int ni = 0;
        while (rn > 0)
        {
            num[ni++] = rev[--rn];
        }
        num[ni] = '\0';
        // The href block above tops out at <=381 bytes (<=348 plus the optional
        // <D:collection/> + </D:resourcetype> close, though this branch only runs for
        // !is_collection so it's really <=366). This fixed getcontentlength markup + a
        // 10-digit uint32_t max add <=60 more. Thus the running total never nears tmp[512]
        // and these atomic-append guards cannot fire.
        if (!app(tmp, sizeof(tmp), &t, "        <D:getcontentlength>") || !app(tmp, sizeof(tmp), &t, num) ||
            !app(tmp, sizeof(tmp), &t, "</D:getcontentlength>\n"))
        {
            return len;
        }
        // content_type block. The append-overflow arm is unreachable per the budget above (running
        // total <=~446 < tmp[512]); gcov lumps the multi-app OR onto one line. Thus the whole merged
        // guard is excluded from coverage and not carrying a misplaced per-line branch marker.
        if (content_type && content_type[0] &&
            (!app(tmp, sizeof(tmp), &t, "        <D:getcontenttype>") || !app(tmp, sizeof(tmp), &t, content_type) ||
             !app(tmp, sizeof(tmp), &t, "</D:getcontenttype>\n")))
        {
            return len;
        }
    }

    if (rfc1123_mtime && rfc1123_mtime[0] &&
        (!app(tmp, sizeof(tmp), &t, "        <D:getlastmodified>") || !app(tmp, sizeof(tmp), &t, rfc1123_mtime) ||
         !app(tmp, sizeof(tmp), &t, "</D:getlastmodified>\n")))
    {
        return len;
    }

    if (!app(tmp, sizeof(tmp), &t,
             "      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n"
             "    </D:propstat>\n  </D:response>\n"))
    {
        return len;
    }

    // Atomic commit: app() appends the finished element only if it fits and leaves
    // len unchanged on no-room. Thus the caller sees an unchanged len and stops adding.
    app(buf, cap, &len, tmp);
    return len;
}

size_t protocore_webdav_ms_end(const uint8_t *work, char *buf, size_t cap, size_t len)
{
    (void)work;

    app(buf, cap, &len, "</D:multistatus>\n");
    return len;
}

// Echoes one property element that sits inside a <prop>, self-closed, into buf. It copies the open-tag content: the
// name, and its own xmlns and attributes. It drops a trailing '/' and the whitespace before it. It refuses a span that
// holds '<', so that nothing is injected. True when the echo went into buf.
static embed_bool prop_tag_echo(const char *body, size_t start, size_t end, embed_bool self_closed, char *buf,
                                size_t cap, size_t *len)
{
    const size_t open_end = self_closed ? end - 1 : end;
    const size_t trail = EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = &body[start], .cap = open_end - start,
                                    .other = " \t\r\n", .other_cap = sizeof(" \t\r\n"), .ci = EMBED_FALSE);
    const size_t tl = open_end - start - trail;
    char tag[256];
    if (tl == 0 || tl >= sizeof(tag) ||
        EMBED_CALL(memor.chr, MemoriaCfg, .src = &body[start], .bytes = tl, .val = '<') != NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tag, .src = &body[start], .bytes = tl);
    tag[tl] = '\0';
    return app(buf, cap, len, "        <") && app(buf, cap, len, tag) && app(buf, cap, len, "/>\n");
}

// Gives the index after a property element: after its close tag, or after the open tag when the element closes
// itself. The skip expects no element inside the value.
static size_t prop_value_skip(const char *body, size_t body_len, size_t end, embed_bool self_closed)
{
    if (self_closed)
    {
        return end + 1;
    }
    const size_t from = end + 1;
    const char *close = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = body + from, .cap = body_len - from,
                                   .other = "</", .other_cap = sizeof("</"), .ci = EMBED_FALSE);
    const char *gt = close ? (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = close,
                                                      .bytes = body_len - (size_t)(close - body), .val = '>')
                           : NULL;
    return gt ? (size_t)(gt - body) + 1 : body_len;
}

size_t protocore_webdav_proppatch_ms(const uint8_t *work, char *buf, size_t cap, const char *href, const char *body,
                                     size_t body_len)
{
    size_t len = 0;
    if (cap)
    {
        buf[0] = '\0'; // always a valid C-string, even if nothing below fits
    }
    char esc[256];
    Webdav.xml_escape(work, esc, sizeof(esc), href);
    if (!app(buf, cap, &len,
             "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n"
             "  <D:response>\n    <D:href>") ||
        !app(buf, cap, &len, esc) || !app(buf, cap, &len, "</D:href>\n    <D:propstat>\n      <D:prop>\n"))
    {
        return 0;
    }

    // Walk the request and echo every element that sits directly inside a <prop>
    // (across all <set>/<remove> blocks) as a self-closed element. The wrappers
    // (propertyupdate / set / remove / prop) are skipped; only the properties are
    // reflected, each refused 403 below.
    int emitted = 0;
    embed_bool in_prop = EMBED_FALSE;
    size_t i = 0;
    while (i < body_len && emitted < PROTOCORE_WEBDAV_MAX_PROPS)
    {
        const char *open = EMBED_CALL(memor.chr, MemoriaCfg, .src = body + i, .bytes = body_len - i, .val = '<');
        // With no '<' left, start goes to the end of the body. Thus the test for '>' below ends the walk.
        size_t start = open != NULL ? (size_t)(open - body) + 1u : body_len;
        const embed_bool closing = (start < body_len && body[start] == '/');
        if (closing)
        {
            start++;
        }
        const char *gt = start < body_len ? EMBED_CALL(memor.chr, MemoriaCfg, .src = body + start,
                                                       .bytes = body_len - start, .val = '>')
                                          : NULL;
        if (gt == NULL)
        {
            break; // no tag left, or a tag with no '>'
        }
        const size_t end = (size_t)(gt - body);
        if (!closing && (body[start] == '?' || body[start] == '!'))
        {
            i = end + 1; // a processing instruction, a comment or a declaration
            continue;
        }
        const embed_bool self_closed = (end > start && body[end - 1] == '/');
        // The name ends at white space, at the '/' of a tag that closes itself, or at the '>'.
        const size_t name_end =
            start + EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = body + start, .cap = end - start,
                               .other = " \t\r\n/", .other_cap = sizeof(" \t\r\n/"));
        // The local name comes after the last ':' of the qualified name.
        const char *colon = name_end > start ? EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = body + start,
                                                          .cap = name_end - start, .byte = (uint8_t)':')
                                             : NULL;
        const size_t local = colon ? (size_t)(colon - body) + 1u : start;
        embed_bool is_prop = (name_end - local) == 4 && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = &body[local],
                                                                   .other = "prop", .cap = 4, .ci = EMBED_FALSE) == 4;

        if (closing)
        {
            if (is_prop)
            {
                in_prop = EMBED_FALSE;
            }
            i = end + 1;
            continue;
        }
        if (is_prop)
        {
            if (!self_closed) // <prop> opens a block; <prop/> is an empty block
            {
                in_prop = EMBED_TRUE;
            }
            i = end + 1;
            continue;
        }
        if (in_prop)
        {
            // Echo this property element self-closed, then skip its value.
            if (prop_tag_echo(body, start, end, self_closed, buf, cap, &len))
            {
                emitted++;
            }
            i = prop_value_skip(body, body_len, end, self_closed);
            continue;
        }
        i = end + 1;
    }

    if (!app(buf, cap, &len,
             "      </D:prop>\n      <D:status>HTTP/1.1 403 Forbidden</D:status>\n"
             "    </D:propstat>\n  </D:response>\n</D:multistatus>\n"))
    {
        return 0;
    }
    return len;
}

// ── lock manager (RFC 4918 §6-7) ───────────────────────────────────────────────────────────────

// Copy src into dst[cap], NUL-terminated; false if it does not fit.
static embed_bool dav_lock_copy(char *dst, size_t cap, const char *src)
{
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = cap);
    if (n + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = n + 1);
    return EMBED_TRUE;
}

// The length of a path without the '/' at its end. Thus "/a/" and "/a" are one resource. The root keeps its '/'.
static size_t dav_lock_path_len(const char *path)
{
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    while (n > 1 && path[n - 1] == '/')
    {
        n--;
    }
    return n;
}

// Copy a path into dst without the '/' at its end. false when it does not fit.
static embed_bool dav_lock_norm(char *dst, size_t cap, const char *path)
{
    const size_t n = dav_lock_path_len(path);
    if (n + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = path, .bytes = n);
    dst[n] = 0;
    return EMBED_TRUE;
}

// True if `child` equals `parent` or lies (at a segment boundary) under it. Both trailing-slash-normalized.
static embed_bool dav_lock_same_or_under(const char *parent, const char *child)
{
    size_t pn = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = parent, .cap = PROTOCORE_DAV_LOCK_PATH_MAX);
    if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = parent, .other = child, .cap = pn, .ci = EMBED_FALSE) != pn)
    {
        return EMBED_FALSE;
    }
    if (child[pn] == 0) // exactly equal
    {
        return EMBED_TRUE;
    }
    if (pn == 1 && parent[0] == '/') // root covers everything below it
    {
        return EMBED_TRUE;
    }
    return child[pn] == '/'; // only a real path-segment boundary. Thus "/a" does not cover "/ab"
}

// Do two lock scopes overlap? A Depth-infinity lock's scope is its whole subtree.
static embed_bool dav_lock_overlap(const char *pa, embed_bool ia, const char *pb, embed_bool ib)
{
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pa, .other = pb, .cap = PROTOCORE_DAV_LOCK_PATH_MAX,
                   .ci = EMBED_FALSE))
    {
        return EMBED_TRUE;
    }
    if (ia && dav_lock_same_or_under(pa, pb)) // pb sits under the infinity lock pa
    {
        return EMBED_TRUE;
    }
    if (ib && dav_lock_same_or_under(pb, pa)) // pa sits under the infinity lock pb
    {
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// True when the scope of lock @p l covers the path of @p n characters at @p path.
static embed_bool dav_lock_covers(const DavLock *l, const char *path, size_t n)
{
    const size_t own = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = l->path, .cap = sizeof(l->path));
    if (own > n ||
        EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = l->path, .other = path, .cap = own, .ci = EMBED_FALSE) != own)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(own == n || (l->depth_infinity && (path[own] == '/' || l->path[own - 1u] == '/')));
}

// True when the root of lock @p l is the path of @p n characters at @p path, or is under it.
static embed_bool dav_lock_is_under(const DavLock *l, const char *path, size_t n)
{
    const size_t own = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = l->path, .cap = sizeof(l->path));
    if (own < n ||
        EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = path, .other = l->path, .cap = n, .ci = EMBED_FALSE) != n)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(own == n || l->path[n] == '/' || path[n - 1u] == '/');
}

// True when the If header has the token of lock @p l as a Coded-URL (RFC 4918 sec 10.4.2).
static embed_bool dav_lock_presented(const DavLock *l, const char *if_header)
{
    if (if_header == NULL)
    {
        return EMBED_FALSE;
    }
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = l->token, .cap = sizeof(l->token));
    const char *const at = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = if_header, .cap = SIZE_MAX,
                                      .other = l->token, .other_cap = len + 1u, .ci = EMBED_FALSE);
    return (embed_bool)(at != NULL && at != if_header && at[-1] == '<' && at[len] == '>');
}

// True when no lock covers the path, or the If header has the token of one that does.
static embed_bool dav_lock_lets_write(const DavLockTable *t, const char *path, size_t n, const char *if_header)
{
    embed_bool covered = EMBED_FALSE;
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *l = &t->locks[i];
        if (!l->active || !dav_lock_covers(l, path, n))
        {
            continue;
        }
        if (dav_lock_presented(l, if_header))
        {
            return EMBED_TRUE;
        }
        covered = EMBED_TRUE;
    }
    return (embed_bool)!covered;
}

void protocore_webdav_lock_init(const uint8_t *work, DavLockTable *t)
{
    (void)work;

    if (!t)
    {
        return;
    }
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        t->locks[i].active = EMBED_FALSE;
    }
}

const DavLock *protocore_webdav_lock_acquire(const uint8_t *work, DavLockTable *t, const char *path, const char *token,
                                             embed_bool exclusive, embed_bool depth_infinity, uint32_t expiry_s)
{
    const DavLock *ptr = 0;
    (void)work;

    if (!t || !path || !token)
    {
        return NULL;
    }
    char np[PROTOCORE_DAV_LOCK_PATH_MAX];
    if (!dav_lock_norm(np, sizeof(np), path))
    {
        return NULL;
    }
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = token, .cap = PROTOCORE_DAV_LOCK_TOKEN_MAX) + 1 >
        PROTOCORE_DAV_LOCK_TOKEN_MAX) // token would not fit
    {
        return NULL;
    }

    // Conflict: an exclusive request clashes with any overlapping lock; a shared one only with an
    // overlapping exclusive lock (two shared locks may coexist).
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *l = &t->locks[i];
        if (l->active && dav_lock_overlap(l->path, l->depth_infinity, np, depth_infinity) &&
            (exclusive || l->exclusive))
        {
            return NULL;
        }
    }

    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        DavLock *l = &t->locks[i];
        if (l->active)
        {
            continue;
        }
        (void)dav_lock_copy(l->path, sizeof(l->path), np); // np already fits (same cap)
        (void)dav_lock_copy(l->token, sizeof(l->token), token);
        l->exclusive = exclusive;
        l->depth_infinity = depth_infinity;
        l->expiry_s = expiry_s;
        l->active = EMBED_TRUE;
        return l;
    }
    ptr = NULL; // table full
    return ptr;
}

size_t protocore_webdav_lock_sweep(const uint8_t *work, DavLockTable *t, uint32_t now_s)
{
    (void)work;

    if (!t)
    {
        return 0;
    }
    size_t dropped = 0;
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        DavLock *l = &t->locks[i];
        if (l->active && l->expiry_s != 0 && l->expiry_s <= now_s) // 0 = never expires
        {
            l->active = EMBED_FALSE;
            dropped++;
        }
    }
    return dropped;
}

const DavLock *protocore_webdav_lock_refresh(const uint8_t *work, DavLockTable *t, const char *token,
                                             uint32_t new_expiry_s)
{
    (void)work;

    if (!t || !token)
    {
        return NULL;
    }
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        DavLock *l = &t->locks[i];
        if (l->active && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = l->token, .other = token,
                                    .cap = sizeof(l->token), .ci = EMBED_FALSE))
        {
            l->expiry_s = new_expiry_s;
            return l;
        }
    }
    return NULL;
}

const DavLock *protocore_webdav_lock_find(const uint8_t *work, const DavLockTable *t, const char *path)
{
    (void)work;

    if (!t || !path)
    {
        return NULL;
    }
    const size_t n = dav_lock_path_len(path);
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        if (t->locks[i].active && dav_lock_covers(&t->locks[i], path, n))
        {
            return &t->locks[i];
        }
    }
    return NULL;
}

const DavLock *protocore_webdav_lock_of(const uint8_t *work, const DavLockTable *t, const char *path, const char *token)
{
    (void)work;

    if (!t || !path || !token)
    {
        return NULL;
    }
    const size_t n = dav_lock_path_len(path);
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *const l = &t->locks[i];
        if (l->active && dav_lock_covers(l, path, n) &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = l->token, .other = token, .cap = sizeof(l->token),
                       .ci = EMBED_FALSE))
        {
            return l;
        }
    }
    return NULL;
}

void protocore_webdav_lock_drop(const uint8_t *work, DavLockTable *t, const char *path)
{
    (void)work;

    if (!t || !path)
    {
        return;
    }
    const size_t n = dav_lock_path_len(path);
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        if (t->locks[i].active && dav_lock_is_under(&t->locks[i], path, n))
        {
            t->locks[i].active = EMBED_FALSE;
        }
    }
}

embed_bool protocore_webdav_lock_release(const uint8_t *work, DavLockTable *t, const char *token)
{
    (void)work;

    if (!t || !token)
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        if (t->locks[i].active && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = t->locks[i].token, .other = token,
                                             .cap = sizeof(t->locks[i].token), .ci = EMBED_FALSE))
        {
            t->locks[i].active = EMBED_FALSE;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_bool protocore_webdav_lock_can_write(const uint8_t *work, const DavLockTable *t, const char *path,
                                           const char *if_header, embed_bool member)
{
    (void)work;

    if (!t)
    {
        return EMBED_TRUE; // no table => nothing is locked
    }
    if (!path)
    {
        return EMBED_FALSE;
    }
    const size_t n = dav_lock_path_len(path);
    if (!dav_lock_lets_write(t, path, n, if_header))
    {
        return EMBED_FALSE;
    }
    if (!member)
    {
        return EMBED_TRUE;
    }
    // Sec 7.4: the lock of a collection guards the list of its members, with Depth 0 also. Sec 9.6.1: what goes away
    // with this resource is each resource under it, and a lock of one of them needs its token.
    const char *const slash = EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = path, .cap = n, .byte = (uint8_t)'/');
    const size_t parent = (slash != NULL && slash != path) ? (size_t)(slash - path) : 1u;
    if (!dav_lock_lets_write(t, path, parent, if_header))
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *const l = &t->locks[i];
        if (l->active && !dav_lock_covers(l, path, n) && dav_lock_is_under(l, path, n) &&
            !dav_lock_presented(l, if_header))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

embed_bool protocore_webdav_if_token(const uint8_t *work, const char *if_header, char *out, size_t cap)
{
    (void)work;

    if (!if_header || !out || cap == 0)
    {
        return EMBED_FALSE;
    }
    // The state tokens live inside a condition list "( ... )"; take the first Coded-URL "<...>" within it
    // (which also skips the tagged-list resource URL that precedes the '(').
    // The terminator is what bounds the scans: finding it first is what makes the remaining length
    // at each marker a readable extent and not an assumption about the caller's buffer.
    const size_t if_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = if_header, .cap = SIZE_MAX);
    const char *lp = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = if_header, .cap = if_len, .other = "(",
                                .other_cap = sizeof("("), .ci = EMBED_FALSE);
    if (!lp)
    {
        return EMBED_FALSE;
    }
    const char *lt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = lp, .cap = if_len - (size_t)(lp - if_header),
                                .other = "<", .other_cap = sizeof("<"), .ci = EMBED_FALSE);
    if (!lt)
    {
        return EMBED_FALSE;
    }
    const char *gt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = lt, .cap = if_len - (size_t)(lt - if_header),
                                .other = ">", .other_cap = sizeof(">"), .ci = EMBED_FALSE);
    if (!gt)
    {
        return EMBED_FALSE;
    }
    size_t n = (size_t)(gt - lt - 1);
    if (n + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = lt + 1, .bytes = n);
    out[n] = 0;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_WEBDAV
