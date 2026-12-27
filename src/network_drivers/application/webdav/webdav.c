// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "verba_scribo/verba_scribo.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

WebDavMethod protocore_webdav_method(const embed_u8 *work, const char *m)
{
    (void)work;

    if (!m)
    {
        return DAV_M_UNSUPPORTED;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "OPTIONS", .cap = EMBED_SIZEOF("OPTIONS"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_OPTIONS;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "GET", .cap = EMBED_SIZEOF("GET"), .ci = EMBED_FALSE))
    {
        return DAV_M_GET;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "HEAD", .cap = EMBED_SIZEOF("HEAD"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_HEAD;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PUT", .cap = EMBED_SIZEOF("PUT"), .ci = EMBED_FALSE))
    {
        return DAV_M_PUT;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "DELETE", .cap = EMBED_SIZEOF("DELETE"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_DELETE;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PROPFIND", .cap = EMBED_SIZEOF("PROPFIND"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_PROPFIND;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "PROPPATCH", .cap = EMBED_SIZEOF("PROPPATCH"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_PROPPATCH;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "MKCOL", .cap = EMBED_SIZEOF("MKCOL"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_MKCOL;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "COPY", .cap = EMBED_SIZEOF("COPY"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_COPY;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "MOVE", .cap = EMBED_SIZEOF("MOVE"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_MOVE;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "LOCK", .cap = EMBED_SIZEOF("LOCK"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_LOCK;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m, .other = "UNLOCK", .cap = EMBED_SIZEOF("UNLOCK"),
                   .ci = EMBED_FALSE))
    {
        return DAV_M_UNLOCK;
    }
    return DAV_M_UNSUPPORTED;
}

int protocore_webdav_depth(const embed_u8 *work, const char *depth_hdr, int dflt)
{
    (void)work;

    if (!depth_hdr || !depth_hdr[0])
    {
        return dflt;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = depth_hdr, .other = "0", .cap = EMBED_SIZEOF("0"),
                   .ci = EMBED_FALSE))
    {
        return 0;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = depth_hdr, .other = "1", .cap = EMBED_SIZEOF("1"),
                   .ci = EMBED_FALSE))
    {
        return 1;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = depth_hdr, .other = "infinity", .cap = EMBED_SIZEOF("infinity"),
                   .ci = EMBED_FALSE))
    {
        return PROTOCORE_DAV_DEPTH_INFINITY;
    }
    return dflt;
}

// A document that grows in the buffer of the caller. The buffer always has a text with its NUL. After the first part
// that does not fit, no other part goes in.
typedef struct
{
    char *buf;
    embed_word cap;
    embed_word len;
    embed_bool fits; ///< each part so far went in
} DavDoc;

static void doc_put(DavDoc *doc, const char *part, embed_word part_len)
{
    if (!doc->fits || doc->len + part_len + 1u > doc->cap)
    {
        doc->fits = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = doc->buf + doc->len, .src = part, .bytes = part_len);
    doc->len += part_len;
    doc->buf[doc->len] = '\0';
}

static void doc_text(DavDoc *doc, const char *part)
{
    doc_put(doc, part, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = part, .cap = doc->cap + 1u));
}

// Append @p value in base ten.
static void doc_number(DavDoc *doc, embed_u32 value)
{
    if (!doc->fits)
    {
        return;
    }
    const embed_word at =
        EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = doc->buf, .cap = doc->cap, .at = doc->len, .val = value);
    doc->fits =
        (embed_bool)(EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = doc->buf, .cap = doc->cap, .at = at) != 0u);
    doc->len = doc->fits ? at : doc->len;
    doc->buf[doc->len] = '\0';
}

// The five characters that XML 1.0 sec 4.6 gives an entity.
#define DAV_XML_MARKS "&<>\"'"

static const char *xml_entity(char mark)
{
    switch (mark)
    {
    case '&':
        return "&amp;";
    case '<':
        return "&lt;";
    case '>':
        return "&gt;";
    case '"':
        return "&quot;";
    default:
        return "&apos;";
    }
}

// Append @p part with an entity in the place of each mark.
static void doc_escaped(DavDoc *doc, const char *part)
{
    embed_word rest = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = part, .cap = doc->cap + 1u);
    while (rest > 0u)
    {
        const embed_word run = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = part, .cap = rest,
                                          .other = DAV_XML_MARKS, .other_cap = EMBED_SIZEOF(DAV_XML_MARKS));
        doc_put(doc, part, run);
        part += run;
        rest -= run;
        if (rest > 0u)
        {
            doc_text(doc, xml_entity(*part));
            part++;
            rest--;
        }
    }
}

embed_word protocore_webdav_xml_escape(const embed_u8 *work, char *dst, embed_word cap, const char *src)
{
    (void)work;
    if (cap == 0u)
    {
        return 0u;
    }
    dst[0] = '\0';
    DavDoc doc = {dst, cap, 0u, EMBED_TRUE};
    doc_escaped(&doc, src);
    return doc.len;
}

// The most characters of a header value that a search reads. The NUL of the value ends each search before that.
#define DAV_VALUE_MAX 0xFFFFu

embed_bool protocore_webdav_dest_path(const embed_u8 *work, const char *destination, char *out, embed_word cap)
{
    if (!destination || !out || cap == 0)
    {
        return EMBED_FALSE;
    }

    // The value is a path, or a URL whose path comes after "scheme://host". The first '/' tells them apart: it starts a
    // path, and in a URL it comes after the ':' of the scheme.
    const char *p =
        EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = destination, .cap = DAV_VALUE_MAX, .byte = (embed_u8)'/');
    if (p == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    if (p != destination)
    {
        if (p[-1] != ':' || p[1] != '/')
        {
            return EMBED_FALSE;
        }
        p = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = p + 2, .cap = DAV_VALUE_MAX, .byte = (embed_u8)'/');
        if (p == EMBED_NULL)
        {
            return EMBED_FALSE; // a host with no path
        }
    }

    HexV.io.text = p;
    // Explicit casts narrow the two lengths, which the two buffers bound
    HexV.io.n = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = p, .cap = DAV_VALUE_MAX);
    HexV.io.out = out;
    HexV.io.cap = (embed_u32)cap;
    Hex.uri_decode(work);
    return (embed_bool)(HexV.i32 >= 0);
}

// The end of each multistatus document. An entry leaves room for it.
#define DAV_MS_END "</D:multistatus>\n"

embed_word protocore_webdav_ms_begin(const embed_u8 *work, char *buf, embed_word cap, embed_word len)
{
    (void)work;
    DavDoc doc = {buf, cap, len, EMBED_TRUE};
    doc_text(&doc, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n");
    return doc.len;
}

// Append the property @p name with the text @p value. A resource with no such value has no such property.
static void doc_property(DavDoc *doc, const char *name, const char *value)
{
    if (value == EMBED_NULL || value[0] == '\0')
    {
        return;
    }
    doc_text(doc, "        <D:");
    doc_text(doc, name);
    doc_text(doc, ">");
    doc_text(doc, value);
    doc_text(doc, "</D:");
    doc_text(doc, name);
    doc_text(doc, ">\n");
}

embed_word protocore_webdav_ms_entry(const embed_u8 *work, char *buf, embed_word cap, embed_word len, const char *href,
                                     embed_bool is_collection, embed_u32 size, const char *rfc1123_mtime,
                                     const char *content_type)
{
    (void)work;
    const embed_word end_len = EMBED_SIZEOF(DAV_MS_END) - 1u;
    DavDoc doc = {buf, cap > end_len ? cap - end_len : 0u, len, EMBED_TRUE};

    doc_text(&doc, "  <D:response>\n    <D:href>");
    doc_escaped(&doc, href);
    doc_text(&doc, "</D:href>\n    <D:propstat>\n      <D:prop>\n        <D:resourcetype>");
    doc_text(&doc, is_collection ? "<D:collection/>" : "");
    doc_text(&doc, "</D:resourcetype>\n");
    if (!is_collection)
    {
        doc_text(&doc, "        <D:getcontentlength>");
        doc_number(&doc, size);
        doc_text(&doc, "</D:getcontentlength>\n");
        doc_property(&doc, "getcontenttype", content_type);
    }
    doc_property(&doc, "getlastmodified", rfc1123_mtime);
    doc_text(&doc, "      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n"
                   "    </D:propstat>\n  </D:response>\n");
    if (doc.fits)
    {
        return doc.len;
    }
    // A part of an entry must not stay. The length does not change, and thus the caller stops the list.
    if (doc.len != len)
    {
        buf[len] = '\0';
    }
    return len;
}

embed_word protocore_webdav_ms_end(const embed_u8 *work, char *buf, embed_word cap, embed_word len)
{
    (void)work;
    DavDoc doc = {buf, cap, len, EMBED_TRUE};
    doc_text(&doc, DAV_MS_END);
    return doc.len;
}

// Echoes one property element that sits inside a <prop>, self-closed, into @p doc. It copies the open-tag content: the
// name, and its own xmlns and attributes. It drops a '/' at the end and the whitespace before it. It refuses a span
// with a '<' in it. Thus a request cannot put an element into the answer. False for a span that names no property.
static embed_bool prop_tag_echo(const char *body, embed_word start, embed_word end, embed_bool self_closed, DavDoc *doc)
{
    const embed_word open_end = self_closed ? end - 1 : end;
    const embed_word trail = EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = &body[start], .cap = open_end - start,
                                        .other = " \t\r\n", .other_cap = EMBED_SIZEOF(" \t\r\n"), .ci = EMBED_FALSE);
    const embed_word tl = open_end - start - trail;
    if (tl == 0 || EMBED_CALL(memor.chr, MemoriaCfg, .src = &body[start], .bytes = tl, .val = '<') != EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    doc_text(doc, "        <");
    doc_put(doc, &body[start], tl);
    doc_text(doc, "/>\n");
    return EMBED_TRUE;
}

// Gives the index after a property element: after its close tag, or after the open tag when the element closes
// itself. The skip expects no element inside the value.
static embed_word prop_value_skip(const char *body, embed_word body_len, embed_word end, embed_bool self_closed)
{
    if (self_closed)
    {
        return end + 1;
    }
    const embed_word from = end + 1;
    const char *close = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = body + from, .cap = body_len - from,
                                   .other = "</", .other_cap = EMBED_SIZEOF("</"), .ci = EMBED_FALSE);
    const char *gt = close ? (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = close,
                                                      .bytes = body_len - (embed_word)(close - body), .val = '>')
                           : EMBED_NULL;
    return gt ? (embed_word)(gt - body) + 1 : body_len;
}

embed_word protocore_webdav_proppatch_ms(const embed_u8 *work, char *buf, embed_word cap, const char *href,
                                         const char *body, embed_word body_len)
{
    (void)work;
    if (cap == 0u)
    {
        return 0u;
    }
    buf[0] = '\0';
    DavDoc doc = {buf, cap, 0u, EMBED_TRUE};
    doc_text(&doc, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n"
                   "  <D:response>\n    <D:href>");
    doc_escaped(&doc, href);
    doc_text(&doc, "</D:href>\n    <D:propstat>\n      <D:prop>\n");

    // Walk the request, and echo each element that is directly in a <prop> as a self-closed element. This covers each
    // <set> and <remove> block. The walk skips the propertyupdate, set, remove and prop elements. The answer below has
    // a 403 for each property.
    int emitted = 0;
    embed_bool in_prop = EMBED_FALSE;
    embed_word i = 0;
    while (i < body_len && emitted < PROTOCORE_WEBDAV_MAX_PROPS)
    {
        const char *open = EMBED_CALL(memor.chr, MemoriaCfg, .src = body + i, .bytes = body_len - i, .val = '<');
        if (open == EMBED_NULL)
        {
            i = body_len; // the rest has no tag
            continue;
        }
        embed_word start = (embed_word)(open - body) + 1u;
        const embed_bool closing = (start < body_len && body[start] == '/');
        if (closing)
        {
            start++;
        }
        const char *gt = EMBED_CALL(memor.chr, MemoriaCfg, .src = body + start, .bytes = body_len - start, .val = '>');
        if (gt == EMBED_NULL)
        {
            break; // a tag with no '>'
        }
        const embed_word end = (embed_word)(gt - body);
        if (!closing && (body[start] == '?' || body[start] == '!'))
        {
            i = end + 1; // a "<?" instruction, a comment or a declaration
            continue;
        }
        const embed_bool self_closed = (end > start && body[end - 1] == '/');
        // The name ends at white space, at the '/' of a tag that closes itself, or at the '>'.
        const embed_word name_end =
            start + EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = body + start, .cap = end - start,
                               .other = " \t\r\n/", .other_cap = EMBED_SIZEOF(" \t\r\n/"));
        // The local name comes after the last ':' of the qualified name.
        const char *colon = EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = body + start, .cap = name_end - start,
                                       .byte = (embed_u8)':');
        const embed_word local = colon ? (embed_word)(colon - body) + 1u : start;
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
            if (prop_tag_echo(body, start, end, self_closed, &doc))
            {
                emitted++;
            }
            i = prop_value_skip(body, body_len, end, self_closed);
            continue;
        }
        i = end + 1;
    }

    doc_text(&doc, "      </D:prop>\n      <D:status>HTTP/1.1 403 Forbidden</D:status>\n"
                   "    </D:propstat>\n  </D:response>\n" DAV_MS_END);
    if (!doc.fits)
    {
        buf[0] = '\0';
        return 0u;
    }
    return doc.len;
}

// ── lock manager (RFC 4918 §6-7) ───────────────────────────────────────────────────────────────

// The length of a path without the '/' at its end. Thus "/a/" and "/a" are one resource. The root keeps its '/'.
static embed_word dav_lock_path_len(const char *path)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    while (n > 1 && path[n - 1] == '/')
    {
        n--;
    }
    return n;
}

// Copy a path into dst without the '/' at its end. false when it does not fit.
static embed_bool dav_lock_norm(char *dst, embed_word cap, const char *path)
{
    const embed_word n = dav_lock_path_len(path);
    if (n + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = path, .bytes = n);
    dst[n] = 0;
    return EMBED_TRUE;
}

// True when the path of @p child_len characters at @p child is the path @p parent, or is under it. A path segment ends
// at a '/'. Thus "/a" does not hold "/ab". Neither path is empty.
static embed_bool dav_path_holds(const char *parent, embed_word parent_len, const char *child, embed_word child_len)
{
    if (parent_len > child_len || EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = parent, .other = child,
                                             .cap = parent_len, .ci = EMBED_FALSE) != parent_len)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(parent_len == child_len || child[parent_len] == '/' || parent[parent_len - 1u] == '/');
}

static embed_word dav_lock_len(const DavLock *l)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = l->path, .cap = EMBED_SIZEOF(l->path));
}

// True when the scope of lock @p l covers the path of @p n characters at @p path. The scope of a lock with Depth
// infinity is its resource and each one under it.
static embed_bool dav_lock_covers(const DavLock *l, const char *path, embed_word n)
{
    const embed_word own = dav_lock_len(l);
    return (embed_bool)(dav_path_holds(l->path, own, path, n) && (own == n || l->depth_infinity));
}

// True when the root of lock @p l is the path of @p n characters at @p path, or is under it.
static embed_bool dav_lock_is_under(const DavLock *l, const char *path, embed_word n)
{
    return (embed_bool)(n != 0u && dav_path_holds(path, n, l->path, dav_lock_len(l)));
}

// True when the If header has the token of lock @p l as a Coded-URL (RFC 4918 sec 10.4.2).
static embed_bool dav_lock_presented(const DavLock *l, const char *if_header)
{
    if (if_header == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = l->token, .cap = EMBED_SIZEOF(l->token));
    const char *const at = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = if_header, .cap = PROTOCORE_WORD_MAX,
                                      .other = l->token, .other_cap = len + 1u, .ci = EMBED_FALSE);
    return (embed_bool)(at != EMBED_NULL && at != if_header && at[-1] == '<' && at[len] == '>');
}

// True when lock @p l is on a resource of the root that the table has now.
static embed_bool dav_lock_here(const DavLockTable *t, const DavLock *l)
{
    return (embed_bool)(l->active && l->root == t->root);
}

// True when no lock covers the path, or the If header has the token of one that does.
static embed_bool dav_lock_lets_write(const DavLockTable *t, const char *path, embed_word n, const char *if_header)
{
    embed_bool covered = EMBED_FALSE;
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *l = &t->locks[i];
        if (!dav_lock_here(t, l) || !dav_lock_covers(l, path, n))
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

void protocore_webdav_lock_init(const embed_u8 *work, DavLockTable *t)
{
    (void)work;

    if (!t)
    {
        return;
    }
    t->root = 0;
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        t->locks[i].active = EMBED_FALSE;
    }
}

const DavLock *protocore_webdav_lock_acquire(const embed_u8 *work, DavLockTable *t, const char *path, const char *token,
                                             embed_bool exclusive, embed_bool depth_infinity, embed_u32 expiry_s)
{
    const DavLock *ptr = 0;
    (void)work;

    if (!t || !path || !token || path[0] == '\0')
    {
        return EMBED_NULL;
    }
    char np[PROTOCORE_DAV_LOCK_PATH_MAX];
    if (!dav_lock_norm(np, EMBED_SIZEOF(np), path))
    {
        return EMBED_NULL;
    }
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = token, .cap = PROTOCORE_DAV_LOCK_TOKEN_MAX) + 1 >
        PROTOCORE_DAV_LOCK_TOKEN_MAX) // token would not fit
    {
        return EMBED_NULL;
    }

    // An exclusive request is in conflict with each lock that has a resource in common with it. A shared request is in
    // conflict only with an exclusive one. Thus two shared locks can be on one resource.
    const embed_word np_len = dav_lock_path_len(np);
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *l = &t->locks[i];
        if (dav_lock_here(t, l) && (exclusive || l->exclusive) &&
            (dav_lock_covers(l, np, np_len) || (depth_infinity && dav_lock_is_under(l, np, np_len))))
        {
            return EMBED_NULL;
        }
    }

    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        DavLock *l = &t->locks[i];
        if (l->active)
        {
            continue;
        }
        // The two tests above hold the path and the token to these sizes.
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = l->path, .src = np, .cap = EMBED_SIZEOF(l->path));
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = l->token, .src = token, .cap = EMBED_SIZEOF(l->token));
        l->exclusive = exclusive;
        l->depth_infinity = depth_infinity;
        l->expiry_s = expiry_s;
        l->root = t->root;
        l->active = EMBED_TRUE;
        return l;
    }
    ptr = EMBED_NULL; // table full
    return ptr;
}

embed_word protocore_webdav_lock_sweep(const embed_u8 *work, DavLockTable *t, embed_u32 now_s)
{
    (void)work;

    if (!t)
    {
        return 0;
    }
    embed_word dropped = 0;
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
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

const DavLock *protocore_webdav_lock_refresh(const embed_u8 *work, DavLockTable *t, const char *token,
                                             embed_u32 new_expiry_s)
{
    (void)work;

    if (!t || !token)
    {
        return EMBED_NULL;
    }
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        DavLock *l = &t->locks[i];
        if (l->active && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = l->token, .other = token,
                                    .cap = EMBED_SIZEOF(l->token), .ci = EMBED_FALSE))
        {
            l->expiry_s = new_expiry_s;
            return l;
        }
    }
    return EMBED_NULL;
}

const DavLock *protocore_webdav_lock_find(const embed_u8 *work, const DavLockTable *t, const char *path)
{
    (void)work;

    if (!t || !path)
    {
        return EMBED_NULL;
    }
    const embed_word n = dav_lock_path_len(path);
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        if (dav_lock_here(t, &t->locks[i]) && dav_lock_covers(&t->locks[i], path, n))
        {
            return &t->locks[i];
        }
    }
    return EMBED_NULL;
}

const DavLock *protocore_webdav_lock_of(const embed_u8 *work, const DavLockTable *t, const char *path,
                                        const char *token)
{
    (void)work;

    if (!t || !path || !token)
    {
        return EMBED_NULL;
    }
    const embed_word n = dav_lock_path_len(path);
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *const l = &t->locks[i];
        if (dav_lock_here(t, l) && dav_lock_covers(l, path, n) &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = l->token, .other = token, .cap = EMBED_SIZEOF(l->token),
                       .ci = EMBED_FALSE))
        {
            return l;
        }
    }
    return EMBED_NULL;
}

void protocore_webdav_lock_drop(const embed_u8 *work, DavLockTable *t, const char *path)
{
    (void)work;

    if (!t || !path)
    {
        return;
    }
    const embed_word n = dav_lock_path_len(path);
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        if (dav_lock_here(t, &t->locks[i]) && dav_lock_is_under(&t->locks[i], path, n))
        {
            t->locks[i].active = EMBED_FALSE;
        }
    }
}

embed_bool protocore_webdav_lock_release(const embed_u8 *work, DavLockTable *t, const char *token)
{
    (void)work;

    if (!t || !token)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        if (t->locks[i].active && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = t->locks[i].token, .other = token,
                                             .cap = EMBED_SIZEOF(t->locks[i].token), .ci = EMBED_FALSE))
        {
            t->locks[i].active = EMBED_FALSE;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_bool protocore_webdav_lock_can_write(const embed_u8 *work, const DavLockTable *t, const char *path,
                                           const char *if_header, embed_bool member)
{
    (void)work;

    if (!t)
    {
        return EMBED_TRUE; // with no table there is no lock
    }
    if (!path)
    {
        return EMBED_FALSE;
    }
    const embed_word n = dav_lock_path_len(path);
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
    const char *const slash =
        EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = path, .cap = n, .byte = (embed_u8)'/');
    const embed_word parent = (slash != EMBED_NULL && slash != path) ? (embed_word)(slash - path) : 1u;
    if (!dav_lock_lets_write(t, path, parent, if_header))
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        const DavLock *const l = &t->locks[i];
        if (dav_lock_here(t, l) && !dav_lock_covers(l, path, n) && dav_lock_is_under(l, path, n) &&
            !dav_lock_presented(l, if_header))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

embed_bool protocore_webdav_if_token(const embed_u8 *work, const char *if_header, char *out, embed_word cap)
{
    (void)work;

    if (!if_header || !out || cap == 0)
    {
        return EMBED_FALSE;
    }
    // The state tokens live inside a condition list "( ... )"; take the first Coded-URL "<...>" within it
    // (which also skips the tagged-list resource URL that precedes the '('). The length of the header bounds each
    // search below.
    const embed_word if_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = if_header, .cap = PROTOCORE_WORD_MAX);
    const char *lp = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = if_header, .cap = if_len, .other = "(",
                                .other_cap = EMBED_SIZEOF("("), .ci = EMBED_FALSE);
    if (!lp)
    {
        return EMBED_FALSE;
    }
    const char *lt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = lp, .cap = if_len - (embed_word)(lp - if_header),
                                .other = "<", .other_cap = EMBED_SIZEOF("<"), .ci = EMBED_FALSE);
    if (!lt)
    {
        return EMBED_FALSE;
    }
    const char *gt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = lt, .cap = if_len - (embed_word)(lt - if_header),
                                .other = ">", .other_cap = EMBED_SIZEOF(">"), .ci = EMBED_FALSE);
    if (!gt)
    {
        return EMBED_FALSE;
    }
    embed_word n = (embed_word)(gt - lt - 1);
    if (n + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = lt + 1, .bytes = n);
    out[n] = 0;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_WEBDAV
