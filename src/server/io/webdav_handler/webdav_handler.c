// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
    embed_word written; ///< bytes written so far.
} DavPut;
#endif // PROTOCORE_ENABLE_STREAM_BODY

// The part of a list that goes out now.
EMBED_ENUM_BYTE(DavPart,
                DAV_PART_NONE = 0, ///< the document is out
                DAV_PART_HEAD,     ///< its head, and the entry of the target
                DAV_PART_MEMBER,   ///< the entry of one member
                DAV_PART_END,      ///< its last line
);

// The list of a PROPFIND that goes out as a stream.
typedef struct
{
    int dir;                 ///< the open directory, or -1
    embed_word sent;         ///< the octets of the part that are out
    const char *mime;        ///< the type of the target
    protocore_mnt_stat stat; ///< of the entry that goes out now
    DavPart part;
    char name[PROTOCORE_FILESYSTEM_PATH_MAX]; ///< of the member that goes out now
    char self[MAX_PATH_LEN + 2u];             ///< the href of the target
} DavList;

// All WebDAV state, owned by one instance (internal linkage). It has the accessor root, the 207 Multi-Status build
// buffer, and the list of each connection. It also has the per-connection streaming-PUT table, and the lock table.
typedef struct
{
    // The accessor root that the operations of the request in progress resolve against. It is the whole store of the
    // route. A DAV route carries its own subtree as a piece of the request path (the mount point). Thus one root serves
    // each mount of one store.
    int root;

    char buf[PROTOCORE_WEBDAV_BUF_SIZE];

    // One Depth-1 PROPFIND list for each connection. That list is the only walk here, and it walks exactly one level.
    // The accessor owns the remove and the copy of a tree (protocore_fs_remove, protocore_fs_copy). Thus neither needs
    // a stack here.
    DavList list[CONN_POOL_SLOTS];

    // The href of one member: the collection, and a name with an escape for each octet.
    char href[MAX_PATH_LEN + 2u + (3u * PROTOCORE_FILESYSTEM_PATH_MAX)];
    char modified[40]; ///< the time of the entry that goes out now, as text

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

// An entry has less than 640 octets of tags, and an '&' in the path of the target takes five. A name has none, because
// its escapes have no such character.
EMBED_STATIC_ASSERT(PROTOCORE_WEBDAV_BUF_SIZE >= 640u + (5u * MAX_PATH_LEN) + (3u * PROTOCORE_FILESYSTEM_PATH_MAX),
                    "PROTOCORE_WEBDAV_BUF_SIZE is too small for the entry of the longest name");

// The time of a lock in seconds, which each answer to a LOCK gives (RFC 4918 sec 10.7).
#define DAV_LOCK_SECONDS 3600u

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WEBDAV_HANDLER_OFF_CTX 0u
EMBED_STATIC_ASSERT(WEBDAV_HANDLER_OFF_CTX + EMBED_SIZEOF(DavCtx) <= PROTOCORE_WEBDAV_BORROW,
                    "PROTOCORE_WEBDAV_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    WEBDAV_HANDLER_OFF_CTX % EMBED_ALIGNOF(DavCtx) == 0,
    "WEBDAV_HANDLER_OFF_CTX is not a multiple of alignof(DavCtx) - WEBDAV_HANDLER_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define WEBDAV_HANDLER_CTX(w)                                                                                          \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const DavCtx *)(const void *)((w) + WEBDAV_HANDLER_OFF_CTX),                                \
        default: (DavCtx *)(void *)((w) + WEBDAV_HANDLER_OFF_CTX))

// The second of now, on the clock that the locks use.
static embed_u32 dav_now(void)
{
    return Clock.ms / 1000u;
}

// Select the root of the store of route @p r for the request in progress. The mounted store has one root also where the
// route names it. A lock is on a resource of one store. Thus the lock table takes the same root.
static void dav_root_select(embed_u8 *work, const HttpRoute *r)
{
    MntV.args.id = r->mnt_id;
    Mnt.point_of(work);
    const protocore_mnt_backend *const backend = MntV.backend;
    Mnt.active(work);
    Fs.mount = "/";
    Fs.backend = backend == MntV.backend ? EMBED_NULL : backend;
    Fs.begin(protocore_filesystem_span());
    WEBDAV_HANDLER_CTX(work)->root = Fs.i32;
    WEBDAV_HANDLER_CTX(work)->table.root = Fs.i32;
}

// The accessor root. Each request to a DAV route selects it first.
static int dav_root(embed_u8 *work)
{
    return WEBDAV_HANDLER_CTX(work)->root;
}

// Remove the first octets of each @p run in @p path until only its last octet stays, where @p run is "//" or "/./".
static void dav_path_drop(char *path, const char *run, embed_word run_len)
{
    embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    char *at = path;
    while (at != EMBED_NULL)
    {
        const embed_word rest = len - (embed_word)(at - path);
        const char *const found = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = at, .cap = rest + 1u, .other = run,
                                             .other_cap = run_len + 1u, .ci = EMBED_FALSE);
        at = (found != EMBED_NULL) ? at + (found - at) : EMBED_NULL;
        if (at != EMBED_NULL)
        {
            const embed_word drop = run_len - 1u;
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = at, .src = at + drop,
                       .bytes = len + 1u - (embed_word)(at - path) - drop);
            len -= drop;
        }
    }
}

// Give the path of a resource one form. A file system takes "/a//b", "/a/./b" and "/a/b/" as "/a/b". Thus a compare
// of two names finds one resource only after this.
static void dav_path_plain(char *path)
{
    dav_path_drop(path, "//", EMBED_SIZEOF("//") - 1u);
    dav_path_drop(path, "/./", EMBED_SIZEOF("/./") - 1u);
    embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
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
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = parent, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = parent, .other = child, .cap = len, .ci = EMBED_TRUE) != len)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(child[len] == '\0' || child[len] == '/' || parent[len - 1u] == '/');
}

// Join an FS root and a subpath into @p out (the separator handling serve_static_request uses).
// Returns false on overflow.
static embed_bool dav_join(const char *root, const char *sub, char *out, embed_word cap)
{
    embed_word rlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = root, .cap = MAX_PATH_LEN);
    embed_bool root_slash = (rlen > 0 && root[rlen - 1] == '/');
    if (root_slash && sub[0] == '/')
    {
        sub++;
    }
    embed_bool sub_slash = (sub[0] == '/');
    const char *sep = (root_slash || sub_slash) ? "" : "/";
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = root);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = sep);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = sub);
    // The separator is "/" when both parts are empty. Thus a join of zero octets is one that did not fit.
    return (embed_bool)(EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out) != 0u);
}

// The octets of the mount prefix of @p r. dav() ends each pattern with a '*', and the prefix is the text before it.
static embed_word dav_prefix_len(const HttpRoute *r)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->path, .cap = MAX_PATH_LEN) - 1u;
}

// Map a WebDAV request path to its on-disk path under the mount @p r. Strips the mount prefix, reads the escapes,
// rejects traversal, joins onto the FS root, and drops a '/' at the end. Returns 0 on success, else the HTTP error code
// (400 bad escape, 403 traversal, 414 too long).
//
// It is the single source of the path check. The request handler and the streaming-PUT begin hook share it. Each of
// them calls it after Http.path_matches(). Thus @p reqpath has the prefix.
static int dav_resolve_path(const HttpRoute *r, const char *reqpath, char *out, embed_word cap)
{
    const char *const sub = reqpath + dav_prefix_len(r);
    char *const plain = WEBDAV_HANDLER_CTX(protocore_webdav_handler_span())->plain;
    HexV.io.text = sub;
    // Explicit cast narrows the length, which MAX_PATH_LEN bounds
    HexV.io.n = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN);
    HexV.io.out = plain;
    HexV.io.cap = MAX_PATH_LEN;
    Hex.uri_decode(protocore_webdav_handler_span());
    if (HexV.i32 < 0)
    {
        return 400;
    }
    if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = plain, .cap = MAX_PATH_LEN, .other = "..",
                   .other_cap = EMBED_SIZEOF(".."), .ci = EMBED_FALSE))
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
static embed_bool dav_write_blocked(embed_u8 *work, HttpReq *req, const char *path, embed_bool member)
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
    const embed_word cap = req->body_len + 1u;
    const char *const open = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = body, .cap = cap, .other = DAV_LOCKSCOPE,
                                        .other_cap = EMBED_SIZEOF(DAV_LOCKSCOPE), .ci = EMBED_FALSE);
    if (open == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const char *const inside = open + EMBED_SIZEOF(DAV_LOCKSCOPE) - 1u;
    const char *const close =
        EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = inside, .cap = cap - (embed_word)(inside - body),
                   .other = DAV_LOCKSCOPE, .other_cap = EMBED_SIZEOF(DAV_LOCKSCOPE), .ci = EMBED_FALSE);
    if (close == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = inside, .cap = (embed_word)(close - inside),
                      .other = "shared", .other_cap = EMBED_SIZEOF("shared"), .ci = EMBED_FALSE);
}

// Extract the token from a Lock-Token Coded-URL ("<opaquelocktoken:...>") into @p out; false if malformed.
static embed_bool dav_coded_url_token(const char *coded, char *out, embed_word cap)
{
    const char *lt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = coded, .cap = MAX_VAL_LEN, .other = "<",
                                .other_cap = EMBED_SIZEOF("<"), .ci = EMBED_FALSE);
    if (!lt)
    {
        return EMBED_FALSE;
    }
    const char *gt = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = lt, .cap = MAX_VAL_LEN - (embed_word)(lt - coded),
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

// The three stream hooks, which dav() gives to the parser. Only the byte parser of HTTP/1 calls them, and it parses for
// a connection of the pool. Thus the index of the request is under MAX_CONNS, the length of the put table.
static void dav_put_abort_tramp(HttpReq *req)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_webdav_handler_span();

    // The PUT stopped before the handler ran. Close the half-written file. Thus the handle does not leak. A leak at
    // last fills all the open-file entries of the filesystem.
    embed_u8 slot = (embed_u8)(req - http_pool);
    if (WEBDAV_HANDLER_CTX(work)->put[slot].active)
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
    embed_u8 *work = protocore_webdav_handler_span();

    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "PUT", .cap = EMBED_SIZEOF("PUT"),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    embed_u8 slot = (embed_u8)(req - http_pool);
    embed_u8 http_routes_value = HttpRoutes.count(protocore_http_route_span());
    for (embed_u8 i = 0; i < http_routes_value; i++)
    {
        HttpRoute *http_routes_ptr = HttpRoutes.at(protocore_http_route_span(), i);
        HttpRoute *r = http_routes_ptr;
        if (r->type != ROUTE_DAV)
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
        if (dav_resolve_path(r, req->path, fs_path, EMBED_SIZEOF(fs_path)) != 0)
        {
            return EMBED_FALSE; // let it buffer; the handler answers 400, 403 or 414
        }
        dav_root_select(work, r);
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

static void dav_stream_put_data(HttpReq *req, const embed_u8 *data, embed_word len)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_webdav_handler_span();

    embed_u8 slot = (embed_u8)(req - http_pool);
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
    embed_u8 *work = protocore_webdav_handler_span();
    // The pattern is the prefix with one '*' at its end. A prefix that does not fit takes no route.
    char pat[MAX_PATH_LEN];
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = url_prefix, .cap = MAX_PATH_LEN);
    const embed_bool has_wildcard = (embed_bool)(n > 0 && url_prefix[n - 1] == '*');
    embed_word at =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = EMBED_SIZEOF(pat), .at = 0, .text = url_prefix);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = EMBED_SIZEOF(pat), .at = at,
                    .text = has_wildcard ? "" : "*");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = pat, .cap = EMBED_SIZEOF(pat), .at = at) == 0)
    {
        return;
    }
    HttpRoute *const r = HttpRoutes.add(protocore_http_route_span());
    if (r == EMBED_NULL)
    {
        return;
    }
    fill_route_base(r, pat);
    r->type = ROUTE_DAV;
    r->method = HTTP_GET; // unused: WebDAV dispatch keys off the raw method token
    MntV.args.backend = file_sys;
    MntV.args.root = fs_root;
    Mnt.point_add(protocore_webdav_handler_span()); // a null backend is legal: it uses the current mount
    r->mnt_id = MntV.u8;

    // Bind the root of the store of this route. A second bind of the same store gives back the same root. Thus a second
    // mount of it costs nothing, and both see the same storage.
    dav_root_select(work, r);

#if PROTOCORE_ENABLE_STREAM_BODY
    // Stream PUT bodies straight to the file (one global sink; see PROTOCORE_ENABLE_STREAM_BODY).
    HttpParser.set_stream_hooks(protocore_http_parser_span(), dav_stream_put_begin, dav_stream_put_data,
                                dav_put_abort_tramp);
#endif
}

// A lock is on a file of a mount, and a reset ends the mounts. Thus the locks end with them.
void protocore_dav_reset(embed_u8 *work)
{
    Webdav.lock_init(work, &WEBDAV_HANDLER_CTX(work)->table);
}

static void serve_dav_request(embed_u8 *work, embed_u8 slot_id, HttpReq *req, const HttpRoute *r);

// Send an answer with no body. @p extra_headers is a text of whole header lines, or "".
static void dav_send_status(embed_u8 slot_id, int code, const char *extra_headers)
{
    if (!protocore_resp_open(slot_id))
    {
        return;
    }
    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);
    char header[RESP_HDR_BUF_SIZE];
    embed_word sb_header = 0;
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "HTTP/1.1 ");
    sb_header = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .sval = (embed_i64)(code));
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = HttpV.text);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = extra_headers);
    sb_header =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header), .at = sb_header,
                   // RFC 9110 sec 8.6: an answer 204 has no Content-Length
                   .text = code == 204 ? "" : "Content-Length: 0\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = cl);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = EMBED_SIZEOF(header), .at = sb_header);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }
    const embed_bool sent = protocore_resp_head(slot_id, header, (embed_word)hlen, EMBED_TRUE);
    protocore_resp_end(slot_id, code, 0, (embed_bool)(keep && sent), /*pre_flushed=*/EMBED_TRUE);
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_WEBDAV_BORROW persistent bytes
} DavOwnCtx;
static DavOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(webdav_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WEBDAV_BORROW));
LocusCarcerum(webdav_span_site, MMGR_MAXIMUM_SECURITY(webdav_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_webdav_handler_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_secure_persist_from(&webdav_span_site.webdav_span_cells, PROTOCORE_WEBDAV_BORROW);
    }
    return s_own.borrow;
}

void protocore_dav_try_serve_dav(embed_u8 *work)
{
    embed_u8 slot_id = DavV.try_serve_dav_args.slot_id;
    HttpReq *req = DavV.try_serve_dav_args.req;

    embed_u8 http_routes_value = HttpRoutes.count(protocore_http_route_span());
    for (embed_u8 i = 0; i < http_routes_value; i++)
    {
        HttpRoute *http_routes_ptr = HttpRoutes.at(protocore_http_route_span(), i);
        HttpRoute *r = http_routes_ptr;
        if (r->type != ROUTE_DAV)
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

// Close the directory of a list, when it is open.
static void dav_list_end(void *ctx)
{
    DavList *const list = (DavList *)ctx;
    if (list->dir >= 0)
    {
        Fs.io.handle = list->dir;
        Fs.close(protocore_filesystem_span());
        list->dir = -1;
    }
}

// Go to the next part of the list: a member, or the end of the document. After the end, the list has no part.
static void dav_list_next(DavList *list)
{
    list->sent = 0u;
    if (list->part == DAV_PART_END)
    {
        list->part = DAV_PART_NONE;
        return;
    }
    list->part = DAV_PART_END;
    if (list->dir >= 0)
    {
        Fs.io.handle = list->dir;
        Fs.io.stat = &list->stat;
        Fs.io.name_out = list->name;
        Fs.io.name_cap = EMBED_SIZEOF(list->name);
        Fs.readdir(protocore_filesystem_span());
        list->part = Fs.ok ? DAV_PART_MEMBER : DAV_PART_END;
    }
}

// Write the part of the list that goes out now into the buffer of the module. The result is its length.
static embed_word dav_list_text(embed_u8 *work, const DavList *list)
{
    DavCtx *const dav = WEBDAV_HANDLER_CTX(work);
    embed_word at = 0u;
    if (list->part == DAV_PART_END)
    {
        return Webdav.ms_end(work, dav->buf, EMBED_SIZEOF(dav->buf), at);
    }
    const char *href = list->self;
    const char *mime = list->mime;
    if (list->part == DAV_PART_HEAD)
    {
        at = Webdav.ms_begin(work, dav->buf, EMBED_SIZEOF(dav->buf), at);
    }
    else
    {
        // The href of a member is the href of the collection and the name with its escapes (RFC 4918 sec 8.3). The
        // buffer has room for a name with an escape for each octet. The two octets at its end are for the '/' of a
        // collection and the NUL.
        embed_word len = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = dav->href, .src = list->self,
                                    .cap = EMBED_SIZEOF(list->self));
        HexV.io.text = list->name;
        // Explicit casts narrow the two lengths, which the two buffers bound
        HexV.io.n =
            (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = list->name, .cap = EMBED_SIZEOF(list->name));
        HexV.io.out = dav->href + len;
        HexV.io.cap = (embed_u32)(EMBED_SIZEOF(dav->href) - len - 1u);
        Hex.uri_encode(work);
        len += (embed_word)HexV.i32; // Explicit cast widens the length, which is zero or more, by the assert of DavCtx
        dav->href[len] = list->stat.is_dir ? '/' : '\0';
        dav->href[len + 1u] = '\0';
        href = dav->href;
        mime = mime_type(list->name);
    }
    FileServingV.http_rfc1123_args.epoch = (embed_i64)list->stat.mtime;
    FileServingV.http_rfc1123_args.out = dav->modified;
    FileServingV.http_rfc1123_args.cap = EMBED_SIZEOF(dav->modified);
    FileServing.http_rfc1123(protocore_file_serving_span());
    // Explicit cast narrows the size of a file, which is below 4 GiB on the stores of a device
    return Webdav.ms_entry(work, dav->buf, EMBED_SIZEOF(dav->buf), at, href, list->stat.is_dir,
                           (embed_u32)list->stat.size, dav->modified, list->stat.is_dir ? "" : mime);
}

// The source of the body: the next octets of the list. A part can go out in more than one call. The code then writes
// that part again, and thus no connection needs a buffer of its own.
static embed_word dav_list_source(embed_u8 *out, embed_word cap, void *ctx)
{
    embed_u8 *const work = protocore_webdav_handler_span();
    DavList *const list = (DavList *)ctx;
    embed_word done = 0u;
    while (done < cap && list->part != DAV_PART_NONE)
    {
        const embed_word len = dav_list_text(work, list);
        const embed_word left = len - list->sent;
        const embed_word part = left < cap - done ? left : cap - done;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + done, .src = WEBDAV_HANDLER_CTX(work)->buf + list->sent,
                   .bytes = part);
        done += part;
        list->sent += part;
        if (list->sent == len)
        {
            dav_list_next(list);
        }
    }
    return done;
}

// Answer a LOCK with the lock that the request took or refreshed (RFC 4918 sec 9.10.1).
static void dav_lock_answer(embed_u8 *work, embed_u8 slot_id, const DavLock *lock, int status)
{
    char *const out = WEBDAV_HANDLER_CTX(work)->buf;
    const embed_word cap = EMBED_SIZEOF(WEBDAV_HANDLER_CTX(work)->buf);
    embed_word at = 0;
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
    const embed_word coded_cap = EMBED_SIZEOF(WEBDAV_HANDLER_CTX(work)->coded);
    embed_word n = 0;
    n = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = coded, .cap = coded_cap, .at = n, .text = "<");
    n = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = coded, .cap = coded_cap, .at = n, .text = lock->token);
    n = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = coded, .cap = coded_cap, .at = n, .text = ">");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = coded, .cap = coded_cap, .at = n);
    proto_add_response_header(slot_id, "Lock-Token", coded);
    send_text(slot_id, status, "application/xml; charset=utf-8", out);
}

// Refresh the lock that the If header of a LOCK with no body names (RFC 4918 sec 9.10.2).
static void dav_lock_refresh(embed_u8 *work, embed_u8 slot_id, HttpReq *req, const char *fs_path)
{
    const char *const if_hdr = HttpParser.get_header(protocore_http_parser_span(), req, "If");
    if (if_hdr == EMBED_NULL)
    {
        dav_send_status(slot_id, 400, "");
        return;
    }
    DavLockTable *const table = &WEBDAV_HANDLER_CTX(work)->table;
    char *const token = WEBDAV_HANDLER_CTX(work)->token;
    if (!Webdav.if_token(work, if_hdr, token, EMBED_SIZEOF(WEBDAV_HANDLER_CTX(work)->token)) ||
        Webdav.lock_of(work, table, fs_path, token) == EMBED_NULL)
    {
        dav_send_status(slot_id, 412, ""); // sec 9.10.6: the token names no lock of the resource
        return;
    }
    dav_lock_answer(work, slot_id, Webdav.lock_refresh(work, table, token, dav_now() + DAV_LOCK_SECONDS), 200);
}

// Serve a LOCK (RFC 4918 sec 9.10). A body asks for a new lock, and a request with no body refreshes one.
static void dav_lock_request(embed_u8 *work, embed_u8 slot_id, HttpReq *req, const char *fs_path)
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
    embed_u32 drawn = 0;
    RngV.fill_args.out = (embed_u8 *)&drawn; // Explicit cast fills the number as octets
    RngV.fill_args.len = EMBED_SIZEOF(drawn);
    Rng.fill(protocore_rng_span());
    char *const token = WEBDAV_HANDLER_CTX(work)->token;
    const embed_word cap = EMBED_SIZEOF(WEBDAV_HANDLER_CTX(work)->token);
    embed_word at = 0;
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = token, .cap = cap, .at = at, .text = "opaquelocktoken:");
    at = EMBED_CALL(verba_numerus.hex, VerbaNumerusCfg, .out = token, .cap = cap, .at = at, .val = Clock.ms ^ drawn,
                    .min = 8);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = token, .cap = cap, .at = at, .text = "-pc");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = token, .cap = cap, .at = at);
    DavLockTable *const table = &WEBDAV_HANDLER_CTX(work)->table;
    const DavLock *const lock = Webdav.lock_acquire(work, table, fs_path, token, !dav_asks_shared(req), depth != 0,
                                                    dav_now() + DAV_LOCK_SECONDS);
    if (lock == EMBED_NULL)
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
static void dav_unlock_request(embed_u8 *work, embed_u8 slot_id, HttpReq *req, const char *fs_path)
{
    const char *const coded = HttpParser.get_header(protocore_http_parser_span(), req, "Lock-Token");
    char *const token = WEBDAV_HANDLER_CTX(work)->token;
    if (coded == EMBED_NULL || !dav_coded_url_token(coded, token, EMBED_SIZEOF(WEBDAV_HANDLER_CTX(work)->token)))
    {
        dav_send_status(slot_id, 400, "");
        return;
    }
    DavLockTable *const table = &WEBDAV_HANDLER_CTX(work)->table;
    if (Webdav.lock_of(work, table, fs_path, token) == EMBED_NULL)
    {
        dav_send_status(slot_id, 409, ""); // no such lock to release (RFC 4918 §9.11.1)
        return;
    }
    (void)Webdav.lock_release(work, table, token);
    dav_send_status(slot_id, 204, "");
}

static void serve_dav_request(embed_u8 *work, embed_u8 slot_id, HttpReq *req, const HttpRoute *r)
{
    char fs_path[256];
    int rc = dav_resolve_path(r, req->path, fs_path, EMBED_SIZEOF(fs_path));
    if (rc != 0)
    {
        dav_send_status(slot_id, rc, ""); // 400 bad escape / 403 traversal / 414 too long
        return;
    }

    dav_root_select(work, r);

    // The mount prefix and the FS root, which COPY and MOVE use to resolve the Destination.
    const embed_word plen = dav_prefix_len(r);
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
        FileServingV.serve_file_internal_args.slot_id = slot_id;
        FileServingV.serve_file_internal_args.head = webdav_value == DAV_M_HEAD;
        FileServingV.serve_file_internal_args.file_sys = MntV.backend;
        FileServingV.serve_file_internal_args.fs_path = fs_path;
        FileServingV.serve_file_internal_args.content_type = mime_type(fs_path);
        FileServingV.serve_file_internal_args.content_encoding = EMBED_NULL;
        FileServingV.serve_file_internal_args.negotiated = EMBED_FALSE;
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
                d->error = (embed_bool)(d->error || !Fs.ok);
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
            embed_bool webdav_ok = Webdav.dest_path(work, dest_hdr, dest_url, EMBED_SIZEOF(dest_url));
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
        if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = dest_sub, .cap = EMBED_SIZEOF(dest_url) - plen,
                       .other = "..", .other_cap = EMBED_SIZEOF(".."), .ci = EMBED_FALSE))
        {
            dav_send_status(slot_id, 403, "");
            return;
        }
        char dest_fs[256];
        if (!dav_join(root, dest_sub, dest_fs, EMBED_SIZEOF(dest_fs)))
        {
            dav_send_status(slot_id, 414, "");
            return;
        }
        dav_path_plain(dest_fs);
        // Both COPY and MOVE write the destination. MOVE also removes the source. Each locked target needs the matching
        // token in the If header (RFC 4918 §7).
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
                                           .cap = EMBED_SIZEOF(fs_path), .ci = EMBED_FALSE);
        const embed_bool same_but_case = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = fs_path, .other = dest_fs,
                                                    .cap = EMBED_SIZEOF(fs_path), .ci = EMBED_TRUE);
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

        DavList *const list = &WEBDAV_HANDLER_CTX(work)->list[slot_id];
        dav_list_end(list); // a list whose stream went to another request
        *list = (DavList){.dir = -1, .part = DAV_PART_HEAD, .stat = fst, .mime = mime_type(fs_path)};
        // The href of the target: the request path, with a '/' at the end for a collection. The request path has 1 to
        // MAX_PATH_LEN - 1 octets. Thus the '/' and the NUL have room behind it.
        const embed_word self_len =
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = list->self, .src = req->path, .cap = MAX_PATH_LEN);
        if (fst.is_dir && list->self[self_len - 1u] != '/')
        {
            list->self[self_len] = '/';
        }
        if (fst.is_dir && depth >= 1)
        {
            Fs.path.root = dav_root(work);
            Fs.path.dir = fs_path;
            Fs.path.name = "";
            Fs.opendir(protocore_filesystem_span());
            list->dir = Fs.i32;
            if (list->dir < 0)
            {
                // The collection is there, and only its list is not. After a 404 a client that syncs deletes its copy.
                dav_send_status(slot_id, 503, "");
                return;
            }
        }
        // RFC 4918 sec 9.1: the document "MUST include a 'response' XML element for each member URL of the collection".
        // Thus it has no limit, and it goes out as a stream.
        send_chunked(slot_id, 207, "application/xml; charset=utf-8", dav_list_source, list);
        if (protocore_resp_holds_slot(slot_id))
        {
            protocore_resp_on_end(slot_id, dav_list_end);
            return;
        }
        dav_list_end(list);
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
        embed_word webdav_n =
            Webdav.proppatch_ms(work, WEBDAV_HANDLER_CTX(work)->buf, EMBED_SIZEOF(WEBDAV_HANDLER_CTX(work)->buf),
                                req->path, (const char *)req->body, req->body_len);
        embed_word n = webdav_n;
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
