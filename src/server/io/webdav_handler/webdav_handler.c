// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file webdav_handler.c
 * @brief WebDAV (RFC 4918) filesystem-backed request handling.
 *
 * The pure core is in network_drivers/application/webdav/. It has the method classes, the 207 Multi-Status XML builder,
 * and the header parser. This file is the half that needs a real filesystem (PROPFIND/PUT/COPY/MOVE over a mounted
 * subtree). WEBDAV requires FILE_SERVING. Thus the file helpers that it calls are always present.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WEBDAV

#include "cellularum_laboro/cellularum_laboro.h" // cellul.has: the traversal marker in a resolved subpath, tokens in a body
#include "crypto/rng/rng.h"                      // Rng: the lock token's unpredictable half
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/webdav/webdav.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/presentation/http/route/http_route/http_route.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "server/clock/clock.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "server/io/webdav_handler/webdav_handler.h"
#include "shared/hex/hex.h" // Hex.uri_decode, Hex.uri_encode: the names in a URL
#include "shared/mime/mime.h"
#include "verba_scribo/verba_scribo.h"

EMBED_BEGIN_DECLS

// The stream-body sink of the parser is a single global hook (http_parser_set_stream_hooks), and the last registrar
// wins. An OTA or upload service that registers after dav() takes the sink away. A PUT with a body to a DAV route then
// goes into a buffer (with the bound BODY_BUF_SIZE), and does not stream. The buffered-PUT fallback below assumes that
// this cannot occur. Thus the build refuses the combination here.
#if PROTOCORE_ENABLE_OTA || PROTOCORE_ENABLE_UPLOAD
#error                                                                                                                 \
    "PROTOCORE_ENABLE_WEBDAV cannot be combined with PROTOCORE_ENABLE_OTA or PROTOCORE_ENABLE_UPLOAD: the parser's \
streaming-body sink is a single global hook, so whichever registers last silently disables the others."
#endif

// The minimum bytes of one <D:response>. The fixed text of protocore_webdav_ms_entry is 204: 27 href prologue + 66
// prop/resourcetype open + 18 resourcetype close + 93 propstat/response close. The href adds at least one more. Thus
// 192 is less than every real element.
//
// Thus BUF_SIZE / 192 is more than the count of entries that the buffer holds. The assert below still requires that
// value to be under MAX_ENTRIES. Thus the buffer, and not the count, is the bound where the Depth-1 PROPFIND list loop
// stops.
#define PROTOCORE_WEBDAV_MIN_ENTRY_BYTES 192u
static_assert(PROTOCORE_WEBDAV_BUF_SIZE / PROTOCORE_WEBDAV_MIN_ENTRY_BYTES < PROTOCORE_WEBDAV_MAX_ENTRIES,
              "PROTOCORE_WEBDAV_BUF_SIZE is large enough to hold PROTOCORE_WEBDAV_MAX_ENTRIES entries: raise "
              "PROTOCORE_WEBDAV_MAX_ENTRIES or lower PROTOCORE_WEBDAV_BUF_SIZE so the buffer bound stays the "
              "binding one (see the PROPFIND listing loop).");

#if PROTOCORE_ENABLE_STREAM_BODY
// Per-connection streaming-PUT state: each connection streams its body to its own file. Thus concurrent PUTs never
// overwrite one another, and BODY_BUF_SIZE never bounds a transfer. Indexed by the connection of the request (req -
// http_pool).
typedef struct
{
    int fh;             ///< accessor handle for the destination file of this connection; only valid while active.
    embed_bool active;  ///< file opened for the current PUT.
    embed_bool error;   ///< a write (or the open) failed.
    embed_bool existed; ///< target existed before this PUT (204 vs 201).
    embed_bool locked;  ///< a lock blocked this PUT: consume the body but write nothing, then answer 423.
    size_t written;     ///< bytes written so far.
} DavPut;
#endif // PROTOCORE_ENABLE_STREAM_BODY

// All WebDAV state, owned by one instance (internal linkage). It has the accessor root, the 207 Multi-Status build
// buffer, and the name of one directory entry. It also has the per-connection streaming-PUT table, and the lock table.
typedef struct
{
    // The accessor root every operation here resolves against, bound in dav(). It is the whole
    // mount: a DAV route carries its own subtree as a request-path piece (the mount point). Thus
    // the subtree is part of the request and one root serves every mount registered.
    int root;
    embed_bool bound; ///< dav() ran; until it has, the root reports -1

    char buf[PROTOCORE_WEBDAV_BUF_SIZE];

    // The own name of one directory entry, for the Depth-1 PROPFIND list. That list is the only walk here, and it walks
    // exactly one level. The accessor owns the remove and the copy of a tree (protocore_fs_remove, protocore_fs_copy).
    // Thus neither needs a stack here.
    char child[PROTOCORE_FILESYSTEM_PATH_MAX];

#if PROTOCORE_ENABLE_STREAM_BODY
    // One streaming-PUT destination for each connection. Thus concurrent PUTs never overwrite one another. The only
    // file handle that lasts across calls. One callback opens it, another writes it, and the handler closes it.
    DavPut put[MAX_CONNS];
#endif

    // The server-global lock table (RFC 4918 sections 6-7). Zeroed. Thus every entry starts inactive, and no lock
    // exists until a LOCK stores a token.
    DavLockTable table;

    // The token of the LOCK or UNLOCK in progress, and its Coded-URL with the two angle brackets. A response header
    // reads the second one.
    char token[PROTOCORE_DAV_LOCK_TOKEN_MAX];
    char coded[PROTOCORE_DAV_LOCK_TOKEN_MAX + 2u];

    // The path of the request after the mount prefix, without its escapes. No escape is shorter than its octet.
    char plain[MAX_PATH_LEN];
} DavCtx;

// The time of a lock in seconds, which each answer to a LOCK gives (RFC 4918 sec 10.7).
#define DAV_LOCK_SECONDS 3600u

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WEBDAV_HANDLER_OFF_CTX 0u
static_assert(WEBDAV_HANDLER_OFF_CTX + sizeof(DavCtx) <= PROTOCORE_WEBDAV_BORROW,
              "PROTOCORE_WEBDAV_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(
    WEBDAV_HANDLER_OFF_CTX % _Alignof(DavCtx) == 0,
    "WEBDAV_HANDLER_OFF_CTX is not a multiple of alignof(DavCtx) - WEBDAV_HANDLER_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define WEBDAV_HANDLER_CTX(w)                                                                                          \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const DavCtx *)(const void *)((w) + WEBDAV_HANDLER_OFF_CTX),                                 \
        default: (DavCtx *)(void *)((w) + WEBDAV_HANDLER_OFF_CTX))

// The second of now, on the clock that the locks use.
static uint32_t dav_now(void)
{
    return Clock.ms / 1000u;
}

// The accessor root, or -1 for "not bound yet". Stated here and not as an initializer so the
// context carries none and can live in a borrow that arrives zeroed. It takes a flag and not a
// sentinel value because root 0 is a valid root. Thus zero cannot mean unset - a zeroed field would
// otherwise resolve every path against somebody else's storage before dav() ever ran.
static int dav_root(uint8_t *work)
{
    return WEBDAV_HANDLER_CTX(work)->bound ? WEBDAV_HANDLER_CTX(work)->root : -1;
}

// Remove the first octets of each @p run in @p path until only its last octet stays, where @p run is "//" or "/./".
static void dav_path_drop(char *path, const char *run, size_t run_len)
{
    size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    char *at = path;
    while (at != NULL)
    {
        const size_t rest = len - (size_t)(at - path);
        // Explicit cast takes the const from the result. The text is the buffer of the caller.
        at = (char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = at, .cap = rest + 1u, .other = run,
                                        .other_cap = run_len + 1u, .ci = EMBED_FALSE);
        if (at != NULL)
        {
            const size_t drop = run_len - 1u;
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = at, .src = at + drop,
                       .bytes = len + 1u - (size_t)(at - path) - drop);
            len -= drop;
        }
    }
}

// Give the path of a resource one form. A file system takes "/a//b", "/a/./b" and "/a/b/" as "/a/b". Thus a compare
// of two names finds one resource only after this.
static void dav_path_plain(char *path)
{
    dav_path_drop(path, "//", sizeof("//") - 1u);
    dav_path_drop(path, "/./", sizeof("/./") - 1u);
    size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    if (len > 1u && path[len - 1u] == '.' && path[len - 2u] == '/')
    {
        len--;
        path[len] = '\0';
    }
    if (len > 1u && path[len - 1u] == '/')
    {
        path[len - 1u] = '\0';
    }
}

// True when @p child is @p parent, or is under it. A file system such as FAT ignores the case of a letter. Thus the
// compare does too.
static embed_bool dav_path_under(const char *parent, const char *child)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = parent, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = parent, .other = child, .cap = len, .ci = EMBED_TRUE) != len)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(child[len] == '\0' || child[len] == '/' || parent[len - 1u] == '/');
}

// Join an FS root and a subpath into @p out (the separator handling serve_static_request uses).
// Returns false on overflow.
static embed_bool dav_join(const char *root, const char *sub, char *out, size_t cap)
{
    size_t rlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = root, .cap = MAX_PATH_LEN);
    embed_bool root_slash = (rlen > 0 && root[rlen - 1] == '/');
    if (root_slash && sub[0] == '/')
    {
        sub++;
    }
    embed_bool sub_slash = (sub[0] == '/');
    const char *sep = (root_slash || sub_slash) ? "" : "/";
    size_t sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = root);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = sep);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = sub);
    int wn = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
    // wn <= 0 cannot fire. snprintf returns negative only on an encoding error, and "%s%s%s" cannot cause one. Also,
    // sep is "/" when root and sub are both empty. Thus the shortest join is one byte. The tests cover the truncation
    // half (wn >= cap).
    return wn > 0 && wn < (int)cap;
}

// Map a WebDAV request path to its on-disk path under the mount @p r. Strips the mount prefix, reads the escapes,
// rejects traversal, joins onto the FS root, and drops a '/' at the end. Returns 0 on success, else the HTTP error code
// (400 bad escape, 403 traversal, 414 too long). It is the single source of the path check. The request handler and the
// streaming-PUT begin hook share it.
static int dav_resolve_path(const HttpRoute *r, const char *reqpath, char *out, size_t cap)
{
    size_t plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->path, .cap = MAX_PATH_LEN);
    // plen == 0 is unreachable: dav() always stores at least "*" - it appends the wildcard when the
    // prefix lacks one. Thus even dav("") yields a one-character pattern.
    if (plen > 0 && r->path[plen - 1] == '*')
    {
        plen--;
    }
    // Http.path_matches() against this same route, which already required reqpath to carry the mount prefix. Thus the
    // length test always holds. It stays, because a caller that resolves with no match first must still not index past
    // the end of reqpath.
    const char *sub =
        (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = reqpath, .cap = MAX_PATH_LEN) >= plen) ? reqpath + plen : "";
    char *const plain = WEBDAV_HANDLER_CTX(protocore_webdav_handler_span())->plain;
    HexV.io.text = sub;
    // Explicit cast narrows the length, which MAX_PATH_LEN bounds
    HexV.io.n = (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN);
    HexV.io.out = plain;
    HexV.io.cap = MAX_PATH_LEN;
    Hex.uri_decode(protocore_webdav_handler_span());
    if (HexV.i32 < 0)
    {
        return 400;
    }
    if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = plain, .cap = MAX_PATH_LEN, .other = "..",
                   .other_cap = sizeof(".."), .ci = EMBED_FALSE))
    {
        return 403;
    }
    MntV.args.id = r->mnt_id;
    Mnt.root_of(protocore_webdav_handler_span());
    const char *root = MntV.text;
    if (!dav_join(root, plain, out, cap))
    {
        return 414;
    }
    dav_path_plain(out);
    return 0;
}

#if PROTOCORE_ENABLE_STREAM_BODY
// True when a lock stops a change of @p path. The If header then does not have the token (RFC 4918 sec 7). @p member
// says that the request makes, replaces or removes the resource. The locks keep file system paths. Thus two names of
// one file have one lock.
static embed_bool dav_write_blocked(uint8_t *work, HttpReq *req, const char *path, embed_bool member)
{
    const char *const if_hdr = HttpParser.get_header(protocore_http_parser_span(), req, "If");
    return (embed_bool)!Webdav.lock_can_write(work, &WEBDAV_HANDLER_CTX(work)->table, path, if_hdr, member);
}

// True when the lockscope of the lockinfo body names a shared lock (RFC 4918 sec 14.13). The owner in the same body is
// free text, and thus the search stays in the element. A body with no whole element asks for an exclusive lock.
#define DAV_LOCKSCOPE "lockscope"
static embed_bool dav_asks_shared(HttpReq *req)
{
    const char *const body = (const char *)req->body; // Explicit cast reads the body as text
    const size_t cap = req->body_len + 1u;
    const char *const open = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = body, .cap = cap, .other = DAV_LOCKSCOPE,
                                        .other_cap = sizeof(DAV_LOCKSCOPE), .ci = EMBED_FALSE);
    if (open == NULL)
    {
        return EMBED_FALSE;
    }
    const char *const inside = open + sizeof(DAV_LOCKSCOPE) - 1u;
    const char *const close =
        EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = inside, .cap = cap - (size_t)(inside - body),
                   .other = DAV_LOCKSCOPE, .other_cap = sizeof(DAV_LOCKSCOPE), .ci = EMBED_FALSE);
    if (close == NULL)
    {
        return EMBED_FALSE;
    }
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = inside, .cap = (size_t)(close - inside), .other = "shared",
                      .other_cap = sizeof("shared"), .ci = EMBED_FALSE);
}

// Extract the token from a Lock-Token Coded-URL ("<opaquelocktoken:...>") into @p out; false if malformed.
static embed_bool dav_coded_url_token(const char *coded, char *out, size_t cap)
{
    const char *lt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = coded, .cap = MAX_VAL_LEN, .other = "<",
                                .other_cap = sizeof("<"), .ci = EMBED_FALSE);
    if (!lt)
    {
        return EMBED_FALSE;
    }
    const char *gt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = lt, .cap = MAX_VAL_LEN - (size_t)(lt - coded),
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

// Registered with http_parser_set_stream_hooks in dav().
static void dav_put_abort_tramp(HttpReq *req)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    uint8_t *work = protocore_webdav_handler_span();

    // The PUT stopped before the handler ran. Close the half-written file. Thus the handle does not leak. A leak at
    // last fills all the open-file entries of the filesystem.
    uint8_t slot = (uint8_t)(req - http_pool);
    // long. But only the HTTP/1.x byte parser drives the streaming-body hooks, and it never parses for the internal
    // dispatch entries at and above MAX_CONNS. WEBDAV_HANDLER_CTX(work)->put[] is MAX_CONNS long. Thus the code must
    // still test the bound here.
    if (slot < MAX_CONNS && WEBDAV_HANDLER_CTX(work)->put[slot].active)
    {
        Fs.io.handle = WEBDAV_HANDLER_CTX(work)->put[slot].fh;
        Fs.close(protocore_filesystem_span());
        WEBDAV_HANDLER_CTX(work)->put[slot].active = EMBED_FALSE;
    }
}

static embed_bool dav_stream_put_begin(HttpReq *req)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    uint8_t *work = protocore_webdav_handler_span();

    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "PUT", .cap = sizeof("PUT"),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    uint8_t slot = (uint8_t)(req - http_pool);
    uint8_t http_routes_value = HttpRoutes.count(protocore_http_route_span());
    for (uint8_t i = 0; i < http_routes_value; i++)
    {
        HttpRoute *http_routes_ptr = HttpRoutes.at(protocore_http_route_span(), i);
        HttpRoute *r = http_routes_ptr;
        // The !is_active half cannot fire. fill_route_base filled every entry below route_count, and it sets is_active.
        // Nothing ever clears it again.
        if (!r->is_active || r->type != ROUTE_DAV)
        {
            continue;
        }
        HttpV.route_args.route = r->path;
        HttpV.route_args.is_wildcard = r->is_wildcard;
        HttpV.route_args.path = req->path;
        Http.path_matches(protocore_http_span());
        if (!HttpV.ok)
        {
            continue;
        }
        ConnPoolV.slot = slot;
        ConnPool.iface(protocore_conn_pool_span());
        if (r->iface_filter != PROTOCORE_IF_ANY && r->iface_filter != ConnPoolV.if_kind)
        {
            continue;
        }
        char fs_path[256];
        if (dav_resolve_path(r, req->path, fs_path, sizeof(fs_path)) != 0)
        {
            return EMBED_FALSE; // let it buffer; the handler answers 400, 403 or 414
        }
        DavPut *d = &WEBDAV_HANDLER_CTX(work)->put[slot];
        d->active = EMBED_FALSE;
        d->error = EMBED_FALSE;
        d->locked = EMBED_FALSE;
        d->written = 0;
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        d->existed = Fs.ok;
        // The body arrives before the handler runs. Thus the locks whose time is over go here too (RFC 4918 sec 6.6).
        Webdav.lock_sweep(work, &WEBDAV_HANDLER_CTX(work)->table, dav_now());
        if (dav_write_blocked(work, req, fs_path, !d->existed))
        {
            // Another principal holds the lock. Consume the body, but open no file. Thus the resource does not change.
            // The PUT handler answers 423 (RFC 4918 §7).
            d->locked = EMBED_TRUE;
            return EMBED_TRUE;
        }
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.mode = PROTOCORE_MNT_WRITE;
        Fs.open(protocore_filesystem_span());
        d->fh = Fs.i32;
        if (d->fh >= 0)
        {
            d->active = EMBED_TRUE;
        }
        else
        {
            d->error = EMBED_TRUE;
        }
        return EMBED_TRUE; // stream in all cases; thus the parser takes the body, and the handler replies
    }
    return EMBED_FALSE;
}

static void dav_stream_put_data(HttpReq *req, const uint8_t *data, size_t len)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    uint8_t *work = protocore_webdav_handler_span();

    uint8_t slot = (uint8_t)(req - http_pool);
    if (slot >= MAX_CONNS)
    {
        return;
    }
    DavPut *d = &WEBDAV_HANDLER_CTX(work)->put[slot];
    if (d->active && !d->error)
    {
        Fs.io.handle = d->fh;
        Fs.io.wbuf = data;
        Fs.io.n = len;
        Fs.write(protocore_filesystem_span());
        if (Fs.i32 != (int)len)
        {
            d->error = EMBED_TRUE;
        }
        else
        {
            d->written += len;
        }
    }
}
#endif // PROTOCORE_ENABLE_STREAM_BODY

void dav(const char *url_prefix, const protocore_mnt_backend *file_sys, const char *fs_root)
{
    // Public API with a signature that protocore.h sets. Thus the borrow comes from the accessor, and not from a
    // parameter. A callback gets to it in the same way.
    uint8_t *work = protocore_webdav_handler_span();
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == NULL)
    {
        return;
    }

    char pat[MAX_PATH_LEN];
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = url_prefix, .cap = MAX_PATH_LEN);
    if (n > 0 && url_prefix[n - 1] == '*')
    {
        size_t sb_pat = 0;
        sb_pat = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat,
                            .text = url_prefix);
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat) == 0)
        {
            pat[0] = '\0';
        }
    }
    else
    {
        size_t sb_pat2 = 0;
        sb_pat2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat2,
                             .text = url_prefix);
        sb_pat2 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat2, .text = "*");
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat2) == 0)
        {
            pat[0] = '\0';
        }
    }
    fill_route_base(r, pat);
    r->type = ROUTE_DAV;
    r->method = HTTP_GET; // unused: WebDAV dispatch keys off the raw method token
    MntV.args.backend = file_sys;
    MntV.args.root = fs_root;
    Mnt.point_add(protocore_webdav_handler_span()); // a null backend is legal: it uses the current mount
    r->mnt_id = MntV.u8;

    // Bind the root that every operation in this file resolves against. A new bind of a name already bound gives back
    // the same handle. Thus a second mount costs nothing, and both see the same storage.
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    WEBDAV_HANDLER_CTX(work)->root = Fs.i32;
    WEBDAV_HANDLER_CTX(work)->bound = EMBED_TRUE;

#if PROTOCORE_ENABLE_STREAM_BODY
    // Stream PUT bodies straight to the file (one global sink; see PROTOCORE_ENABLE_STREAM_BODY).
    HttpParser.set_stream_hooks(protocore_http_parser_span(), dav_stream_put_begin, dav_stream_put_data,
                                dav_put_abort_tramp);
#endif
}

// A lock is on a file of a mount, and a reset ends the mounts. Thus the locks end with them.
void protocore_dav_reset(uint8_t *work)
{
    Webdav.lock_init(work, &WEBDAV_HANDLER_CTX(work)->table);
}

static void serve_dav_request(uint8_t *work, uint8_t slot_id, HttpReq *req, const HttpRoute *r);

static void dav_send_status(uint8_t slot_id, int code, const char *extra_headers)
{
    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        HttpParser.reset(protocore_http_parser_span(), &http_pool[slot_id]);
        return;
    }
    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);
    char header[RESP_HDR_BUF_SIZE];
    // in this file passes either "" or a string literal. Kept so the parameter stays optional.
    size_t sb_header = 0;
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "HTTP/1.1 ");
    sb_header = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .sval = (int64_t)(code));
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = HttpV.text);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = extra_headers ? extra_headers : "");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "Content-Length: 0\r\n");
    sb_header =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header, .text = cl);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = sizeof(header), .at = sb_header);
    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send(protocore_conn_pool_span());
    protocore_resp_end(slot_id, code, 0, keep, /*pre_flushed=*/EMBED_FALSE);
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_WEBDAV_BORROW persistent bytes
} DavOwnCtx;
static DavOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(webdav_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WEBDAV_BORROW));
LocusCarcerum(webdav_span_site, MMGR_MAXIMUM_SECURITY(webdav_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_webdav_handler_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span =
            (uint8_t *)protocore_secure_persist_from(&webdav_span_site.webdav_span_cells, PROTOCORE_WEBDAV_BORROW);
    }
    return s_own.span;
}

void protocore_dav_try_serve_dav(uint8_t *work)
{
    uint8_t slot_id = DavV.try_serve_dav_args.slot_id;
    HttpReq *req = DavV.try_serve_dav_args.req;

    uint8_t http_routes_value = HttpRoutes.count(protocore_http_route_span());
    for (uint8_t i = 0; i < http_routes_value; i++)
    {
        HttpRoute *http_routes_ptr = HttpRoutes.at(protocore_http_route_span(), i);
        HttpRoute *r = http_routes_ptr;
        // The !is_active half cannot fire. fill_route_base filled every entry below route_count, and it sets is_active.
        // Nothing ever clears it again.
        if (!r->is_active || r->type != ROUTE_DAV)
        {
            continue;
        }
        HttpV.route_args.route = r->path;
        HttpV.route_args.is_wildcard = r->is_wildcard;
        HttpV.route_args.path = req->path;
        Http.path_matches(protocore_http_span());
        if (!HttpV.ok)
        {
            continue;
        }
        ConnPoolV.slot = slot_id;
        ConnPool.iface(protocore_conn_pool_span());
        if (r->iface_filter != PROTOCORE_IF_ANY && r->iface_filter != ConnPoolV.if_kind)
        {
            continue;
        }
        serve_dav_request(work, slot_id, req, r);
        DavV.ok = EMBED_TRUE;
        return;
    }
    DavV.ok = EMBED_FALSE;
}

// Writes one PROPFIND response entry for each child of the open directory d, after the entries at len. The listing
// stops at the end of the directory, at PROTOCORE_WEBDAV_MAX_ENTRIES, or when the buffer is full. Gives the new length.
static size_t dav_list_children(uint8_t *work, int d, size_t cap, size_t len, const char *self_href)
{
    int count = 0;
    embed_bool more = EMBED_TRUE;
    while (more && count < PROTOCORE_WEBDAV_MAX_ENTRIES)
    {
        // One readdir hands back the entry's facts and its own name together. Thus a child
        // costs one call and the name it writes is already the leaf.
        protocore_mnt_stat cst;
        Fs.io.handle = d;
        Fs.io.stat = &cst;
        Fs.io.name_out = WEBDAV_HANDLER_CTX(work)->child;
        Fs.io.name_cap = sizeof(WEBDAV_HANDLER_CTX(work)->child);
        Fs.readdir(protocore_filesystem_span());
        if (!Fs.ok)
        {
            return len;
        }
        // The href of a child is the href of the collection and the name with its escapes (RFC 4918 sec 8.3). The two
        // octets at the end of the buffer are for the '/' of a collection and the NUL.
        char chref[MAX_PATH_LEN + 80];
        size_t at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = chref, .src = self_href, .cap = sizeof(chref));
        const char *const child = WEBDAV_HANDLER_CTX(work)->child;
        HexV.io.text = child;
        // Explicit casts narrow the two lengths, which the two buffers bound
        HexV.io.n =
            (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = child, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
        HexV.io.out = chref + at;
        HexV.io.cap = (uint32_t)(sizeof(chref) - at - 1u);
        Hex.uri_encode(work);
        if (HexV.i32 < 0)
        {
            continue; // a name past the longest URL that a request can have: no client can ask for it
        }
        at += (size_t)HexV.i32; // Explicit cast widens the length, which the test above holds at zero or more
        chref[at] = cst.is_dir ? '/' : '\0';
        chref[at + 1u] = '\0';
        char cmtbuf[40];
        FileServingV.http_rfc1123_args.epoch = (int64_t)cst.mtime;
        FileServingV.http_rfc1123_args.out = cmtbuf;
        FileServingV.http_rfc1123_args.cap = sizeof(cmtbuf);
        FileServing.http_rfc1123(protocore_file_serving_span());
        const size_t before = len;
        len = Webdav.ms_entry(work, WEBDAV_HANDLER_CTX(work)->buf, cap, len, chref, cst.is_dir, (uint32_t)cst.size,
                              cmtbuf, cst.is_dir ? "" : mime_type(WEBDAV_HANDLER_CTX(work)->child));
        more = len != before; // an entry that does not fit stops the listing
        count++;
    }
    return len;
}

// Answer a LOCK with the lock that the request took or refreshed (RFC 4918 sec 9.10.1).
static void dav_lock_answer(uint8_t *work, uint8_t slot_id, const DavLock *lock, int status)
{
    char *const out = WEBDAV_HANDLER_CTX(work)->buf;
    const size_t cap = sizeof(WEBDAV_HANDLER_CTX(work)->buf);
    size_t at = 0;
    at = EMBED_CALL(
        verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
        .text = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:prop "
                "xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:");
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
                    .text = lock->exclusive ? "exclusive" : "shared");
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
                    .text = "/></D:lockscope><D:depth>");
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
                    .text = lock->depth_infinity ? "infinity" : "0");
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
                    .text = "</D:depth><D:timeout>Second-");
    at = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = at, .val = DAV_LOCK_SECONDS);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
                    .text = "</D:timeout><D:locktoken><D:href>");
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = lock->token);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at,
                    .text = "</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>\n");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = at);
    // RFC 4918 §10.5: Lock-Token uses a Coded-URL (angle-bracketed).
    char *const coded = WEBDAV_HANDLER_CTX(work)->coded;
    const size_t coded_cap = sizeof(WEBDAV_HANDLER_CTX(work)->coded);
    size_t n = 0;
    n = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = coded, .cap = coded_cap, .at = n, .text = "<");
    n = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = coded, .cap = coded_cap, .at = n, .text = lock->token);
    n = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = coded, .cap = coded_cap, .at = n, .text = ">");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = coded, .cap = coded_cap, .at = n);
    proto_add_response_header(slot_id, "Lock-Token", coded);
    send_text(slot_id, status, "application/xml; charset=utf-8", out);
}

// Refresh the lock that the If header of a LOCK with no body names (RFC 4918 sec 9.10.2).
static void dav_lock_refresh(uint8_t *work, uint8_t slot_id, HttpReq *req, const char *fs_path)
{
    const char *const if_hdr = HttpParser.get_header(protocore_http_parser_span(), req, "If");
    if (if_hdr == NULL)
    {
        dav_send_status(slot_id, 400, "");
        return;
    }
    DavLockTable *const table = &WEBDAV_HANDLER_CTX(work)->table;
    char *const token = WEBDAV_HANDLER_CTX(work)->token;
    if (!Webdav.if_token(work, if_hdr, token, sizeof(WEBDAV_HANDLER_CTX(work)->token)) ||
        Webdav.lock_of(work, table, fs_path, token) == NULL)
    {
        dav_send_status(slot_id, 412, ""); // sec 9.10.6: the token names no lock of the resource
        return;
    }
    dav_lock_answer(work, slot_id, Webdav.lock_refresh(work, table, token, dav_now() + DAV_LOCK_SECONDS), 200);
}

// Serve a LOCK (RFC 4918 sec 9.10). A body asks for a new lock, and a request with no body refreshes one.
static void dav_lock_request(uint8_t *work, uint8_t slot_id, HttpReq *req, const char *fs_path)
{
    if (req->body_len == 0u)
    {
        dav_lock_refresh(work, slot_id, req, fs_path);
        return;
    }
    // Sec 9.10.3: the Depth is 0 or infinity, and infinity when the header is absent.
    const int depth = Webdav.depth(work, HttpParser.get_header(protocore_http_parser_span(), req, "Depth"),
                                   PROTOCORE_DAV_DEPTH_INFINITY);
    if (depth == 1)
    {
        dav_send_status(slot_id, 400, "");
        return;
    }
    Fs.path.root = dav_root(work);
    Fs.path.dir = fs_path;
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    const embed_bool existed = Fs.ok;
    if (!existed && dav_write_blocked(work, req, fs_path, EMBED_TRUE))
    {
        dav_send_status(slot_id, 423, "");
        return;
    }
    uint32_t drawn = 0;
    RngV.fill_args.out = (uint8_t *)&drawn; // Explicit cast fills the number as octets
    RngV.fill_args.len = sizeof(drawn);
    Rng.fill(protocore_rng_span());
    char *const token = WEBDAV_HANDLER_CTX(work)->token;
    const size_t cap = sizeof(WEBDAV_HANDLER_CTX(work)->token);
    size_t at = 0;
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = token, .cap = cap, .at = at, .text = "opaquelocktoken:");
    at = EMBED_CALL(verba_numerus.hex, VerbaNumerusCfg, .out = token, .cap = cap, .at = at, .val = Clock.ms ^ drawn,
                    .min = 8);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = token, .cap = cap, .at = at, .text = "-pc");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = token, .cap = cap, .at = at);
    DavLockTable *const table = &WEBDAV_HANDLER_CTX(work)->table;
    const DavLock *const lock = Webdav.lock_acquire(work, table, fs_path, token, !dav_asks_shared(req), depth != 0,
                                                    dav_now() + DAV_LOCK_SECONDS);
    if (lock == NULL)
    {
        dav_send_status(slot_id, 423, ""); // a lock in conflict already holds this resource / subtree
        return;
    }
    if (!existed)
    {
        // Sec 9.10.4: a LOCK of a name with no resource makes an empty one.
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.wbuf = req->body;
        Fs.io.n = 0u;
        Fs.write_file(protocore_filesystem_span());
        if (!Fs.ok)
        {
            (void)Webdav.lock_release(work, table, token);
            dav_send_status(slot_id, 409, ""); // the parent does not exist
            return;
        }
    }
    dav_lock_answer(work, slot_id, lock, existed ? 200 : 201);
}

// Serve an UNLOCK (RFC 4918 sec 9.11). The Lock-Token header names the lock, and the lock covers the resource.
static void dav_unlock_request(uint8_t *work, uint8_t slot_id, HttpReq *req, const char *fs_path)
{
    const char *const coded = HttpParser.get_header(protocore_http_parser_span(), req, "Lock-Token");
    char *const token = WEBDAV_HANDLER_CTX(work)->token;
    if (coded == NULL || !dav_coded_url_token(coded, token, sizeof(WEBDAV_HANDLER_CTX(work)->token)))
    {
        dav_send_status(slot_id, 400, "");
        return;
    }
    DavLockTable *const table = &WEBDAV_HANDLER_CTX(work)->table;
    if (Webdav.lock_of(work, table, fs_path, token) == NULL)
    {
        dav_send_status(slot_id, 409, ""); // no such lock to release (RFC 4918 §9.11.1)
        return;
    }
    (void)Webdav.lock_release(work, table, token);
    dav_send_status(slot_id, 204, "");
}

static void serve_dav_request(uint8_t *work, uint8_t slot_id, HttpReq *req, const HttpRoute *r)
{
    char fs_path[256];
    int rc = dav_resolve_path(r, req->path, fs_path, sizeof(fs_path));
    if (rc != 0)
    {
        dav_send_status(slot_id, rc, ""); // 400 bad escape / 403 traversal / 414 too long
        return;
    }

    // Mount-prefix length and FS root, used by COPY/MOVE to resolve the Destination. As in
    // dav_resolve_path, plen == 0 is unreachable: dav() always stores at least "*".
    size_t plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->path, .cap = MAX_PATH_LEN);
    if (plen > 0 && r->path[plen - 1] == '*')
    {
        plen--;
    }
    MntV.args.id = r->mnt_id;
    Mnt.root_of(work);
    const char *root = MntV.text;

    // Expire any timed-out locks (RFC 4918 §6.6) before this request consults the table. Thus a stale lock
    // never gates a write. The clock is protocore_millis() (pluggable); seconds are enough for lock lifetimes.
    Webdav.lock_sweep(work, &WEBDAV_HANDLER_CTX(work)->table, dav_now());

    WebDavMethod webdav_value = Webdav.method(work, req->method);
    switch (webdav_value)
    {
    case DAV_M_OPTIONS:
        proto_add_response_header(slot_id, "DAV", "1, 2");
        proto_add_response_header(
            slot_id, "Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK");
        proto_add_response_header(slot_id, "MS-Author-Via", "DAV");
        send_empty(slot_id, 200);
        return;

    case DAV_M_GET:
    case DAV_M_HEAD: {
        // One stat answers both questions this method asks: does it exist, and is it a collection.
        protocore_mnt_stat gst;
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.stat = &gst;
        Fs.stat(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 404, "");
            return;
        }
        if (gst.is_dir)
        {
            dav_send_status(slot_id, 405, ""); // GET on a collection is not a download
            return;
        }
        MntV.args.id = r->mnt_id;
        Mnt.point_of(work);
        WebDavMethod webdav_value = Webdav.method(work, req->method);
        FileServingV.serve_file_internal_args.slot_id = slot_id;
        FileServingV.serve_file_internal_args.head = webdav_value == DAV_M_HEAD;
        FileServingV.serve_file_internal_args.file_sys = MntV.backend;
        FileServingV.serve_file_internal_args.fs_path = fs_path;
        FileServingV.serve_file_internal_args.content_type = mime_type(fs_path);
        FileServingV.serve_file_internal_args.content_encoding = NULL;
        FileServing.serve_file_internal(protocore_file_serving_span());
        return;
    }

    case DAV_M_PUT: {
#if PROTOCORE_ENABLE_STREAM_BODY
        if (req->body_streaming)
        {
            // The body went to the file of this connection as it arrived (dav_stream_put_*).
            DavPut *d = &WEBDAV_HANDLER_CTX(work)->put[slot_id];
            if (d->locked)
            {
                d->locked = EMBED_FALSE;
                dav_send_status(slot_id, 423, ""); // Locked: the parser took the body, but the code wrote nothing
                return;
            }
            if (d->active)
            {
                Fs.io.handle = d->fh;
                Fs.close(protocore_filesystem_span());
                d->active = EMBED_FALSE; // closed here: the abort hook must not double-close
            }
            else
            {
                dav_send_status(slot_id, 409, ""); // parent absent / not writable
                return;
            }
            if (d->error)
            {
                dav_send_status(slot_id, 507, ""); // a write failed (e.g. disk full)
                return;
            }
            dav_send_status(slot_id, d->existed ? 204 : 201, "");
            return;
        }
#endif
        // Buffered fallback (streaming disabled): body bounded by BODY_BUF_SIZE.
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        embed_bool existed = Fs.ok;
        if (dav_write_blocked(work, req, fs_path, !existed))
        {
            dav_send_status(slot_id, 423, ""); // Locked: no / wrong lock token in the If header
            return;
        }
        // One call creates, writes, and closes. Thus no handle lasts across a statement here.
        //
        // Only an empty CL:0 PUT gets to this buffered path. Thus body_len is normally 0. A PUT with a body to a DAV
        // route always streams, because dav() registers the sink. The #error at the top of this file makes that hold,
        // because no other service can take the single global hook.
        //
        // For a matched DAV route, the only reasons that stream_begin declines also fail the top-level resolve above.
        // The code still writes the body. Thus a caller that arrives buffered stores it, and does not lose it with no
        // error.
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.wbuf = req->body;
        Fs.io.n = req->body_len;
        Fs.write_file(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 409, ""); // parent absent / not writable
            return;
        }
        dav_send_status(slot_id, existed ? 204 : 201, "");
        return;
    }

    case DAV_M_DELETE: {
        if (dav_write_blocked(work, req, fs_path, EMBED_TRUE))
        {
            dav_send_status(slot_id, 423, "");
            return;
        }
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 404, "");
            return;
        }
        // A collection and its members go in one call, because the accessor owns the walk. Thus DELETE does the same
        // here for a file and for a tree.
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.remove(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 403, "");
            return;
        }
        Webdav.lock_drop(work, &WEBDAV_HANDLER_CTX(work)->table, fs_path);
        dav_send_status(slot_id, 204, "");
        return;
    }

    case DAV_M_MKCOL:
        if (dav_write_blocked(work, req, fs_path, EMBED_TRUE))
        {
            dav_send_status(slot_id, 423, "");
            return;
        }
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        if (Fs.ok)
        {
            dav_send_status(slot_id, 405, ""); // already exists
            return;
        }
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.mkdir(protocore_filesystem_span());
        dav_send_status(slot_id, Fs.ok ? 201 : 409, "");
        return;

    case DAV_M_COPY:
    case DAV_M_MOVE: {
        const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Destination");
        const char *dest_hdr = http_parser_text;
        char dest_url[256];
        embed_bool dest_ok = EMBED_FALSE;
        if (dest_hdr)
        {
            embed_bool webdav_ok = Webdav.dest_path(work, dest_hdr, dest_url, sizeof(dest_url));
            dest_ok = webdav_ok;
        }
        if (!dest_ok)
        {
            dav_send_status(slot_id, 400, "");
            return;
        }
        // The destination must live under this same mount.
        if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = dest_url, .other = r->path, .cap = plen,
                       .ci = EMBED_FALSE) != plen)
        {
            dav_send_status(slot_id, 502, "");
            return;
        }
        const char *dest_sub = dest_url + plen;
        if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = dest_sub, .cap = sizeof(dest_url) - plen, .other = "..",
                       .other_cap = sizeof(".."), .ci = EMBED_FALSE))
        {
            dav_send_status(slot_id, 403, "");
            return;
        }
        char dest_fs[256];
        if (!dav_join(root, dest_sub, dest_fs, sizeof(dest_fs)))
        {
            dav_send_status(slot_id, 414, "");
            return;
        }
        dav_path_plain(dest_fs);
        // Both COPY and MOVE write the destination. MOVE also removes the source. Each locked target needs the matching
        // token in the If header (RFC 4918 §7).
        WebDavMethod webdav_value = Webdav.method(work, req->method);
        embed_bool is_move = webdav_value == DAV_M_MOVE;
        if (dav_write_blocked(work, req, dest_fs, EMBED_TRUE) ||
            (is_move && dav_write_blocked(work, req, fs_path, EMBED_TRUE)))
        {
            dav_send_status(slot_id, 423, "");
            return;
        }

        // One stat says whether the source exists, and whether it is a collection. It comes before the overwrite. Thus
        // a request with no source changes nothing.
        protocore_mnt_stat sst;
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.stat = &sst;
        Fs.stat(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 404, "");
            return;
        }

        const char *http_parser_text2 = HttpParser.get_header(protocore_http_parser_span(), req, "Overwrite");
        const char *ow = http_parser_text2;
        embed_bool overwrite = !(ow && (ow[0] == 'F' || ow[0] == 'f'));
        Fs.path.root = dav_root(work);
        Fs.path.dir = dest_fs;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        embed_bool dest_exists = Fs.ok;
        // The overwrite below removes the destination, and thus the source with it when one is in the other. Two names
        // that differ only in case are one file on FAT, and two files on most other systems. A MOVE between them is a
        // change of the name, and it removes nothing first.
        const embed_bool same = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = fs_path, .other = dest_fs,
                                           .cap = sizeof(fs_path), .ci = EMBED_FALSE);
        const embed_bool same_but_case = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = fs_path, .other = dest_fs,
                                                    .cap = sizeof(fs_path), .ci = EMBED_TRUE);
        const embed_bool nested = dav_path_under(fs_path, dest_fs) || dav_path_under(dest_fs, fs_path);
        if (same || (nested && !same_but_case) || (same_but_case && !is_move && dest_exists))
        {
            dav_send_status(slot_id, 403, ""); // RFC 4918 sec 9.8.5 and sec 9.9.4
            return;
        }
        if (dest_exists && !overwrite)
        {
            dav_send_status(slot_id, 412, "");
            return;
        }

        if (is_move)
        {
            if (dest_exists && !same_but_case)
            {
                Fs.path.root = dav_root(work);
                Fs.path.dir = dest_fs;
                Fs.path.name = "";
                Fs.remove(protocore_filesystem_span()); // replace
            }
            Fs.path.root = dav_root(work);
            Fs.path.dir = fs_path;
            Fs.path.name = "";
            Fs.dest.dir = dest_fs;
            Fs.dest.name = "";
            Fs.rename(protocore_filesystem_span());
            if (!Fs.ok)
            {
                dav_send_status(slot_id, 409, "");
                return;
            }
            Webdav.lock_drop(work, &WEBDAV_HANDLER_CTX(work)->table, fs_path); // sec 7.6: a lock does not move
            dav_send_status(slot_id, dest_exists ? 204 : 201, "");
            return;
        }

        // COPY: a file or a whole collection (RFC 4918 9.8). Depth applies to a collection source:
        // "0" copies just the collection itself, "infinity" (the default, also when absent) copies
        // the entire tree.
        const char *http_parser_text3 = HttpParser.get_header(protocore_http_parser_span(), req, "Depth");
        const char *depth_h = http_parser_text3;
        embed_bool shallow = depth_h && depth_h[0] == '0'; // Depth: 0

        if (dest_exists)
        {
            Fs.path.root = dav_root(work);
            Fs.path.dir = dest_fs;
            Fs.path.name = "";
            Fs.remove(protocore_filesystem_span()); // overwrite: clear the target first
        }

        embed_bool ok;
        if (sst.is_dir && shallow)
        {
            Fs.path.root = dav_root(work);
            Fs.path.dir = dest_fs;
            Fs.path.name = "";
            Fs.mkdir(protocore_filesystem_span()); // collection, Depth:0 - no members
            ok = Fs.ok;
        }
        else
        {
            Fs.path.root = dav_root(work);
            Fs.path.dir = fs_path;
            Fs.path.name = "";
            Fs.dest.dir = dest_fs;
            Fs.dest.name = "";
            Fs.copy(protocore_filesystem_span());
            ok = Fs.ok;
        }
        dav_send_status(slot_id, ok ? (dest_exists ? 204 : 201) : 409, "");
        return;
    }

    case DAV_M_LOCK:
        dav_lock_request(work, slot_id, req, fs_path);
        return;

    case DAV_M_UNLOCK:
        dav_unlock_request(work, slot_id, req, fs_path);
        return;

    case DAV_M_PROPFIND: {
        // Every property reported for the target - collection or not, size, mtime - is a field of
        // one directory record. Thus one stat reads all three.
        protocore_mnt_stat fst;
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.stat = &fst;
        Fs.stat(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 404, "");
            return;
        }
        embed_bool isdir = fst.is_dir;
        uint32_t fsize = (uint32_t)fst.size;
        const int64_t mtime = (int64_t)fst.mtime;

        const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Depth");
        int webdav_i32 = Webdav.depth(work, http_parser_text, 1);
        int depth = webdav_i32;

        // RFC 4918 9.1.1: this server lists at most one level. Thus it rejects a Depth: infinity PROPFIND with 403 and
        // the propfind-finite-depth precondition. It does not return a partial (one-level) 207 that the client reads as
        // complete. A client that wants a list uses Depth: 0 or 1.
        if (depth == PROTOCORE_DAV_DEPTH_INFINITY)
        {
            static const char body[] = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
                                       "<D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>\r\n";
            send_text(slot_id, 403, "application/xml", body);
            return;
        }

        // Self href: the request path, with a '/' at the end for a collection.
        char self_href[MAX_PATH_LEN + 2];
        size_t sb_self_href = 0;
        sb_self_href = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = self_href, .cap = sizeof(self_href),
                                  .at = sb_self_href, .text = req->path);
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = self_href, .cap = sizeof(self_href),
                       .at = sb_self_href) == 0)
        {
            self_href[0] = '\0';
        }
        size_t sl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = self_href, .cap = sizeof(self_href));
        // HttpReq::path[MAX_PATH_LEN] and the parser always leaves at least "/" in it. Thus sl is
        // between 1 and MAX_PATH_LEN-1. That makes `sl == 0` impossible, and makes the room test
        // below always true (self_href is MAX_PATH_LEN+2). Both are kept as bounds on an index.
        if (isdir && (sl == 0 || self_href[sl - 1] != '/'))
        {
            if (sl + 1 < sizeof(self_href))
            {
                self_href[sl++] = '/';
                self_href[sl] = '\0';
            }
        }

        size_t cap = sizeof(WEBDAV_HANDLER_CTX(work)->buf);
        size_t len = 0;
        size_t webdav_n = Webdav.ms_begin(work, WEBDAV_HANDLER_CTX(work)->buf, cap, len);
        len = webdav_n;
        char mt[40];
        FileServingV.http_rfc1123_args.epoch = mtime;
        FileServingV.http_rfc1123_args.out = mt;
        FileServingV.http_rfc1123_args.cap = sizeof(mt);
        FileServing.http_rfc1123(protocore_file_serving_span());
        webdav_n = Webdav.ms_entry(work, WEBDAV_HANDLER_CTX(work)->buf, cap, len, self_href, isdir, fsize, mt,
                                   isdir ? "" : mime_type(fs_path));
        len = webdav_n;

        if (isdir && depth >= 1)
        {
            Fs.path.root = dav_root(work);
            Fs.path.dir = fs_path;
            Fs.path.name = "";
            Fs.opendir(protocore_filesystem_span());
            int d = Fs.i32;
            if (d < 0)
            {
                dav_send_status(slot_id, 404, "");
                return;
            }
            len = dav_list_children(work, d, cap, len, self_href);
            Fs.io.handle = d;
            Fs.close(protocore_filesystem_span());
        }
        webdav_n = Webdav.ms_end(work, WEBDAV_HANDLER_CTX(work)->buf, cap, len);
        len = webdav_n;
        send_text(slot_id, 207, "application/xml; charset=utf-8", WEBDAV_HANDLER_CTX(work)->buf);
        return;
    }

    case DAV_M_PROPPATCH: {
        // Read-only properties (no dead-property store). Answer 207, with a 403 refusal for each requested property,
        // and not 405. Explorer/Finder PROPPATCH a timestamp just after a PUT, and this keeps them from an error.
        Fs.path.root = dav_root(work);
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        if (!Fs.ok)
        {
            dav_send_status(slot_id, 404, "");
            return;
        }
        size_t webdav_n =
            Webdav.proppatch_ms(work, WEBDAV_HANDLER_CTX(work)->buf, sizeof(WEBDAV_HANDLER_CTX(work)->buf), req->path,
                                (const char *)req->body, req->body_len);
        size_t n = webdav_n;
        if (!n)
        {
            dav_send_status(slot_id, 507, ""); // Insufficient Storage: response did not fit the buffer
            return;
        }
        send_text(slot_id, 207, "application/xml; charset=utf-8", WEBDAV_HANDLER_CTX(work)->buf);
        return;
    }

    case DAV_M_UNSUPPORTED:
    default:
        dav_send_status(
            slot_id, 405,
            "Allow: OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK\r\n");
        return;
    }
}
/** @brief The operands and the outcome. */
DavVars DavV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEBDAV
