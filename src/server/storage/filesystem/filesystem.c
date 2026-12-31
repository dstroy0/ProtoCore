// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file filesystem.c
 * @brief The filesystem accessor: root ownership, path resolution, and dispatch to the mount.
 *
 * Two path buffers. A rename holds a source and a destination at once. Every other operation resolves, dispatches, and
 * finishes with its buffer before it returns.
 */

#include "server/storage/filesystem/filesystem.h"
#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
                                       // strncmp (root-name match), memcpy
#include "server/storage/mnt/mnt.h"    // Mnt.active: the filesystem every call works through

// The root, the dir, and the name. A whole path is these three pieces. Thus it is ONE build. A caller that joined
// dir+name itself would frame the same bytes twice, into two buffers, for the same result. A mount root ends with '/',
// and a dir that carries a name ends with '/'. Thus both separators are already in the strings, and the spec needs no
// literal between the fields.
static const mmgr_field FILESYSTEM_JOIN[] = {MMGR_STR, MMGR_STR, MMGR_STR, MMGR_END};

// The mount root, as a copy. Thus this file owns the '/' at its end, and does not assume it (refer to
// protocore_fs_begin).
static const mmgr_field FILESYSTEM_ROOT[] = {MMGR_STR, MMGR_END};

embed_word protocore_fs_join(const char *root, const char *dir, const char *name, char *out, embed_word cap)
{
    if (dir[0] == '/')
    {
        dir++; // the root carries the separator; a second one would be "//"
    }
    return EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = cap, .spec = FILESYSTEM_JOIN,
                      .vals = (const mmgr_fval[]){MMGR_VSTR(root), MMGR_VSTR(dir), MMGR_VSTR(name)}, .nvals = 3);
}

// True if @p s holds a `..` traversal in its first @p cap octets. The join refuses a longer piece.
static embed_bool fs_has_dotdot(const char *s, embed_word cap)
{
    // The search reads each octet of its cap. Thus the cap is the length of the text, and not the room of the output.
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap);
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = s, .cap = len, .other = "..", .other_cap = EMBED_SIZEOF(".."),
                      .ci = EMBED_FALSE);
}

int protocore_fs_resolve(const char *root, const char *dir, const char *name, char *out, embed_word cap)
{
    // The call checks both pieces from the request; the root is ours.
    if (fs_has_dotdot(dir, cap) || fs_has_dotdot(name, cap))
    {
        return -1; // path traversal - refuse before any access to the filesystem
    }
    embed_word fpl = protocore_fs_join(root, dir, name, out, cap);
    if (fpl == 0)
    {
        return -2;
    }
    if (fpl > 1 && out[fpl - 1] == '/')
    {
        out[fpl - 1] = '\0';
    }
    return 0;
}

// One bound root. The prefix is a copy, and not the pointer of the caller. It always ends with '/'. Thus the join
// concatenates `root` and `dir`, and adds no separator.
typedef struct
{
    char name[PROTOCORE_FS_ROOT_NAME_MAX];    ///< what a service asked for, e.g. "mnt/scp".
    char path[PROTOCORE_FILESYSTEM_PATH_MAX]; ///< the prefix it resolves to; always ends '/'.
    const protocore_mnt_backend *backend;     ///< the store of the root. EMBED_NULL: the mounted store.
} FsRoot;

typedef struct
{
    FsRoot root[PROTOCORE_FS_MAX_ROOTS];
    embed_u8 count;
    char path[2][PROTOCORE_FILESYSTEM_PATH_MAX];

    // The path of the tree walks (protocore_fs_remove / protocore_fs_copy), plus the destination of a copy. One buffer
    // each, and not one per level, because the path is the stack. A step down appends "/child", and a step up truncates
    // at the last separator. The call readdir writes the own name of the entry at the append point.
    char walk[PROTOCORE_FILESYSTEM_PATH_MAX];
    char dwalk[PROTOCORE_FILESYSTEM_PATH_MAX];

    // The resume point of each level. Remove opens again, and takes the first survivor on every pass. Thus its own
    // removals cannot make its cursor invalid. Copy does not consume what it reads. Thus it opens again, and skips to
    // its last place.
    embed_u16 idx[PROTOCORE_FS_MAX_DEPTH + 2];

    // One storage block. The copy transfers whole blocks. Thus the store never read-modify-writes a
    // partial one (see PROTOCORE_FS_BLOCK).
    embed_u8 block[PROTOCORE_FS_BLOCK];

    embed_u32 status; ///< sticky reasons operations failed (see the status block in filesystem.h).
} FilesystemCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define FILESYSTEM_OFF_CTX 0u
EMBED_STATIC_ASSERT(FILESYSTEM_OFF_CTX + EMBED_SIZEOF(FilesystemCtx) <= PROTOCORE_FILESYSTEM_BORROW,
                    "PROTOCORE_FILESYSTEM_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    FILESYSTEM_OFF_CTX % EMBED_ALIGNOF(FilesystemCtx) == 0,
    "FILESYSTEM_OFF_CTX is not a multiple of alignof(FilesystemCtx) - FILESYSTEM_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define FILESYSTEM_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const FilesystemCtx *)(const void *)((w) + FILESYSTEM_OFF_CTX),                             \
        default: (FilesystemCtx *)(void *)((w) + FILESYSTEM_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_FILESYSTEM_BORROW persistent bytes
} FilesystemOwnCtx;
static FilesystemOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(filesystem_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FILESYSTEM_BORROW));
LocusCarcerum(filesystem_span_site, MMGR_MINIMUM_SECURITY(filesystem_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_filesystem_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&filesystem_span_site.filesystem_span_cells,
                                                                PROTOCORE_FILESYSTEM_BORROW);
    }
    return s_own.borrow;
}

// The store of the root @p root, or EMBED_NULL. A root with no store of its own has the mounted one.
static const protocore_mnt_backend *root_store(const embed_u8 *work, int root)
{
    if (root >= 0 && root < (int)FILESYSTEM_CTX(work)->count && FILESYSTEM_CTX(work)->root[root].backend != EMBED_NULL)
    {
        return FILESYSTEM_CTX(work)->root[root].backend;
    }
    Mnt.active(work);
    return MntV.backend;
}

// A handle that this file gives has its root in the high half, and the handle of the store in the low half. Thus a
// read, a write and a close go to the store that opened the file.
#define FS_HANDLE_BITS 16u
#define FS_HANDLE_MASK 0xFFFF
EMBED_STATIC_ASSERT(PROTOCORE_FS_MAX_ROOTS <= 0x7FFF, "the number of a root fits the high half of a handle");

// The handle of this file for the handle @p handle that the store @p b opened under the root @p root. A store handle
// past the low half closes again, and the open fails.
static int handle_of(const protocore_mnt_backend *b, int root, int handle)
{
    if (handle > FS_HANDLE_MASK)
    {
        (void)b->close(handle);
        return -1;
    }
    return handle < 0 ? -1 : (root << FS_HANDLE_BITS) | handle;
}

// The root of a handle. A handle below zero names no file, and has no root.
static int handle_root(int handle)
{
    return handle < 0 ? -1 : handle >> FS_HANDLE_BITS;
}

// The handle of the store inside a handle of this file.
static int handle_file(int handle)
{
    return handle < 0 ? -1 : handle & FS_HANDLE_MASK;
}

// The store of the root @p root, or EMBED_NULL. A filesystem with no store behind it is a legitimate configuration.
// Thus the code records the absence in the status mask, and does not return a bare false.
static const protocore_mnt_backend *store(embed_u8 *work, int root)
{
    const protocore_mnt_backend *b = root_store(work, root);
    if (b == EMBED_NULL)
    {
        FILESYSTEM_CTX(work)->status |= PROTOCORE_FS_STORAGE_EXHAUSTED;
    }
    return b;
}

// Descend @p path (length @p len) into @p child in place: append the separator and the name.
// @return the new length, or 0 if it would not fit - which stops the walk and not truncating a
// name into a different file's.
static embed_word walk_push(char *path, embed_word len, const char *child)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = child, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    // Each path is absolute. Thus a path of one octet is the root, which already IS the separator.
    embed_bool need_sep = len != 1;
    if (len + (need_sep ? 1 : 0) + n + 1 > PROTOCORE_FILESYSTEM_PATH_MAX)
    {
        return 0;
    }
    if (need_sep)
    {
        path[len++] = '/';
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path + len, .src = child, .bytes = n);
    len += n;
    path[len] = '\0';
    return len;
}

// Go up one level in place: cut at the separator of the append of this level. @return the new length.
static embed_word walk_pop(char *path, embed_word len)
{
    while (len > 1 && path[len - 1] != '/')
    {
        len--;
    }
    if (len > 1) // drop the separator itself, unless the rest is the root
    {
        len--;
    }
    path[len] = '\0';
    return len;
}

// Resolve a request against @p root into buffer @p slot. Returns EMBED_NULL on a bad root, traversal, or overflow. Thus
// every operation below is a single null test, and not an error-code ladder.
static const char *resolve_into(embed_u8 *work, int slot, int root, const char *dir, const char *name)
{
    if (root < 0 || root >= (int)FILESYSTEM_CTX(work)->count || dir == EMBED_NULL || name == EMBED_NULL)
    {
        FILESYSTEM_CTX(work)->status |= PROTOCORE_FS_BAD_ROOT;
        return EMBED_NULL;
    }
    // protocore_fs_resolve separates the two causes of a path rejection. The mask keeps them separate for the caller.
    // It does not flatten both into the same EMBED_NULL.
    int rc = protocore_fs_resolve(FILESYSTEM_CTX(work)->root[root].path, dir, name, FILESYSTEM_CTX(work)->path[slot],
                                  PROTOCORE_FILESYSTEM_PATH_MAX);
    if (rc != 0)
    {
        FILESYSTEM_CTX(work)->status |= (rc == -1) ? PROTOCORE_FS_TRAVERSAL : PROTOCORE_FS_TOO_LONG;
        return EMBED_NULL;
    }
    return FILESYSTEM_CTX(work)->path[slot];
}

static void fs_status(embed_u8 *work)
{
    Fs.bits = FILESYSTEM_CTX(work)->status;
}

static void fs_clear(embed_u8 *work)
{
    FILESYSTEM_CTX(work)->status = PROTOCORE_FS_OK;
}

static void fs_present(const embed_u8 *work)
{
    (void)work;

    // The question goes to the mount directly, and not to the mask. The mask says what failed, and this says what is
    // true now. A hotswap can attach a store between the two.
    Mnt.active(work);
    Fs.ok = MntV.backend != EMBED_NULL;
}

// A root names a directory of the store. The bind makes that directory on a store that has a mount. Thus a stat or a
// listing of the root finds it, as a request for a path inside the root does. A store with no tree makes it in one
// step. A store with a tree refuses it while a directory above it does not exist, and the bind then makes each
// directory above it first. A directory that exists already stays as it is.
static void root_directory_make(embed_u8 *work, int id)
{
    // A bind with no store is not a failed request, and records nothing in the mask.
    const protocore_mnt_backend *b = root_store(work, id);
    if (b == EMBED_NULL)
    {
        return;
    }
    // The bind proved that the path of the root fits. Thus this resolve cannot fail.
    (void)resolve_into(work, 0, id, "", "");
    char *const path = FILESYSTEM_CTX(work)->path[0];
    protocore_mnt_stat st = {0};
    if (b->stat(path, &st) || b->mkdir(path))
    {
        return;
    }
    // Each separator past the first octet ends the name of a directory above the root. The walk cuts the path there,
    // makes that directory, and puts the separator back.
    const char *sep = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = path + 1,
                                 .cap = PROTOCORE_FILESYSTEM_PATH_MAX - 1u, .byte = (embed_u8)'/');
    while (sep != EMBED_NULL)
    {
        // The place of the separator in the writable path. chr returns an address inside the src that it received.
        char *const at = path + (sep - path);
        *at = '\0';
        (void)b->mkdir(path);
        *at = '/';
        sep = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = at + 1,
                         .cap = PROTOCORE_FILESYSTEM_PATH_MAX - (embed_word)(at + 1 - path), .byte = (embed_u8)'/');
    }
    (void)b->mkdir(path);
}

static void fs_begin(embed_u8 *work)
{
    const char *name = Fs.mount;
    const protocore_mnt_backend *const backend = Fs.backend;
    Fs.backend = EMBED_NULL;

    const char *want = (name == EMBED_NULL || name[0] == '\0') ? "/" : name;

    // A bind of a name already bound in the same store gives back the same root. Two services can name the same
    // storage, and the application can make that arrangement. It must not cost a second root, or give them two views of
    // one store.
    for (embed_u8 i = 0; i < FILESYSTEM_CTX(work)->count; i++)
    {
        if (FILESYSTEM_CTX(work)->root[i].backend == backend &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = FILESYSTEM_CTX(work)->root[i].name, .other = want,
                       .cap = PROTOCORE_FS_ROOT_NAME_MAX, .ci = EMBED_FALSE))
        {
            // The store can be a new one, or formatted, since the first bind of the name. Thus each bind makes the
            // directory of the root again where it does not exist.
            root_directory_make(work, (int)i);
            Fs.i32 = (int)i;
            return;
        }
    }
    if (FILESYSTEM_CTX(work)->count >= PROTOCORE_FS_MAX_ROOTS)
    {
        Fs.i32 = -1;
        return; // refused, not silently aliased onto someone else's root
    }

    FsRoot *r = &FILESYSTEM_CTX(work)->root[FILESYSTEM_CTX(work)->count];

    // The code keeps one byte of the capacity for the separator below. Thus an append cannot overrun. A root is a
    // directory in the namespace of the store, which is absolute. Thus a name with no leading separator takes one, and
    // "mnt/sftp" is the directory "/mnt/sftp". A store over a VFS refuses a path that is not absolute.
    const char *const lead = want[0] == '/' ? "" : "/";
    embed_word n = EMBED_CALL(numer.build, NumerosCfg, .out = r->path, .cap = PROTOCORE_FILESYSTEM_PATH_MAX - 1,
                              .spec = FILESYSTEM_JOIN,
                              .vals = (const mmgr_fval[]){MMGR_VSTR(lead), MMGR_VSTR(want), MMGR_VSTR("")}, .nvals = 3);
    if (n == 0) // a root that does not fit - refused, not truncated into another directory
    {
        Fs.i32 = -1;
        return;
    }
    if (r->path[n - 1] != '/') // the engine returned the length. Thus the last byte is an index
    {
        r->path[n] = '/';      // the separator the join relies on, added once here and not
        r->path[n + 1] = '\0'; // tested on every resolve
    }
    if (EMBED_CALL(numer.build, NumerosCfg, .out = r->name, .cap = PROTOCORE_FS_ROOT_NAME_MAX, .spec = FILESYSTEM_ROOT,
                   .vals = (const mmgr_fval[]){MMGR_VSTR(want)}, .nvals = 1) == 0)
    {
        Fs.i32 = -1;
        return; // a name too long to record cannot match again
    }

    r->backend = backend;
    int id = (int)FILESYSTEM_CTX(work)->count;
    FILESYSTEM_CTX(work)->count++;
    root_directory_make(work, id);
    Fs.i32 = id;
}

static void fs_resolve(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    Fs.text = resolve_into(work, 0, root, dir, name);
}

static void fs_open(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;
    const protocore_mnt_mode mode = Fs.io.mode;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.i32 = -1;
        return;
    }
    Fs.i32 = handle_of(b, root, b->open(p, (int)(mode))); // cross the int backend ABI
}

static void fs_read(embed_u8 *work)
{
    const int handle = Fs.io.handle;
    void *buf = Fs.io.buf;
    const embed_word n = Fs.io.n;

    const protocore_mnt_backend *b = store(work, handle_root(handle));
    Fs.i32 = (b == EMBED_NULL) ? -1 : b->read(handle_file(handle), buf, n);
}

static void fs_write(embed_u8 *work)
{
    const int handle = Fs.io.handle;
    const void *buf = Fs.io.wbuf;
    const embed_word n = Fs.io.n;

    const protocore_mnt_backend *b = store(work, handle_root(handle));
    Fs.i32 = (b == EMBED_NULL) ? -1 : b->write(handle_file(handle), buf, n);
}

static void fs_close(embed_u8 *work)
{
    const int handle = Fs.io.handle;

    const protocore_mnt_backend *b = store(work, handle_root(handle));
    Fs.ok = (embed_bool)(b != EMBED_NULL && b->close(handle_file(handle)));
}

static void fs_seek(embed_u8 *work)
{
    const int handle = Fs.io.handle;
    const embed_u64 off = Fs.io.off;

    const protocore_mnt_backend *b = store(work, handle_root(handle));
    Fs.ok = (b == EMBED_NULL) ? EMBED_FALSE : b->seek(handle_file(handle), off);
}

static void fs_size(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.len = -1;
        return;
    }
    Fs.len = b->size(p);
}

static void fs_exists(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    Fs.ok = b->exists(p);
}

static void fs_stat(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;
    protocore_mnt_stat *out = Fs.io.stat;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    *out = (protocore_mnt_stat){.size = 0u}; // a backend can leave a member that it does not have
    Fs.ok = b->stat(p, out);
}

static void fs_remove(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }

    // A root is the anchor of this file, and never a resource inside it. Thus the walk must not delete it. This layer
    // can enforce that. mnt does not know the sense of a path, and a caller knows only the path that it asked for. The
    // root table is here.
    //
    // Without this rule, the walk below empties the whole mount. The COPY of WebDAV clears a current destination before
    // the write. A Destination that resolves here (a mount with an empty fs_root, target "/") then means "remove all".
    // The copy then fails, and answers 409 over an empty volume.
    const char *rp = FILESYSTEM_CTX(work)->root[root].path;
    // The root always carries the separator at its end. A resolved path carries it only where the path is "/".
    const embed_word rlen =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = rp, .cap = PROTOCORE_FILESYSTEM_PATH_MAX) - 1u;
    embed_word plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = p, .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
    if (p[plen - 1] == '/')
    {
        plen--;
    }
    // Each resolved path starts with its root. Thus a path of the same length is the root.
    if (plen == rlen)
    {
        FILESYSTEM_CTX(work)->status |= PROTOCORE_FS_BAD_ROOT;
        Fs.ok = EMBED_FALSE;
        return;
    }

    // One stat decides which of the two this is. A plain file is a single call. A directory takes the walk below. Thus
    // "delete this" means the same thing to every caller. No protocol carries its own tree logic.
    protocore_mnt_stat st;
    if (!b->stat(p, &st))
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    if (!st.is_dir)
    {
        Fs.ok = b->remove(p);
        return;
    }

    // The walk. FILESYSTEM_CTX(work)->walk is both the path of the current level and the stack. A step down appends the
    // child, and the end of a level truncates back. Each pass opens the current level again, and takes its first entry
    // that survives. Thus the cursor never lasts across a removal that makes it invalid. The removals of the previous
    // pass are already done when the next open occurs.
    embed_word len =
        EMBED_CALL(numer.build, NumerosCfg, .out = FILESYSTEM_CTX(work)->walk, .cap = PROTOCORE_FILESYSTEM_PATH_MAX,
                   .spec = FILESYSTEM_ROOT, .vals = (const mmgr_fval[]){MMGR_VSTR(p)}, .nvals = 1);

    int lvl = 0;
    for (;;)
    {
        int d = b->opendir(FILESYSTEM_CTX(work)->walk);
        if (d < 0)
        {
            Fs.ok = EMBED_FALSE;
            return;
        }
        // The code reads the name of the entry directly onto the end of the path, one byte after the separator. Thus a
        // matched child is already a full path, and an empty directory costs no assembly. The walk never starts at "/",
        // because the test above refuses each root.
        const embed_word at = len + 1u;
        protocore_mnt_stat cst;
        embed_bool got = (at + 1 < PROTOCORE_FILESYSTEM_PATH_MAX) &&
                         b->readdir(d, &cst, FILESYSTEM_CTX(work)->walk + at, PROTOCORE_FILESYSTEM_PATH_MAX - at);
        b->close(d);

        if (!got) // drained: remove this level and step back out
        {
            FILESYSTEM_CTX(work)->walk[len] = '\0'; // undo the probe, whatever readdir left there
            if (!b->rmdir(FILESYSTEM_CTX(work)->walk))
            {
                Fs.ok = EMBED_FALSE;
                return;
            }
            if (lvl == 0)
            {
                Fs.ok = EMBED_TRUE;
                return;
            }
            len = walk_pop(FILESYSTEM_CTX(work)->walk, len);
            lvl--;
            continue;
        }
        FILESYSTEM_CTX(work)->walk[len] = '/'; // commit the separator before the written name

        if (!cst.is_dir)
        {
            embed_bool ok = b->remove(FILESYSTEM_CTX(work)->walk);
            FILESYSTEM_CTX(work)->walk[len] = '\0'; // back to this level, whatever happened
            if (!ok)
            {
                Fs.ok = EMBED_FALSE;
                return;
            }
            continue; // same level, re-opened next pass
        }
        if (lvl + 1 > PROTOCORE_FS_MAX_DEPTH)
        {
            Fs.ok = EMBED_FALSE;
            return; // refuse a pathologically deep tree and not walk forever
        }
        len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = FILESYSTEM_CTX(work)->walk,
                         .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
        lvl++;
    }
}

static void fs_rename(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *from_dir = Fs.path.dir;
    const char *from_name = Fs.path.name;
    const char *to_dir = Fs.dest.dir;
    const char *to_name = Fs.dest.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *fp = resolve_into(work, 0, root, from_dir, from_name);
    const char *tp = resolve_into(work, 1, root, to_dir, to_name); // the only op that needs both paths live at once
    if (b == EMBED_NULL || fp == EMBED_NULL || tp == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    Fs.ok = b->rename(fp, tp);
}

// Copy one file's bytes through the chunk buffer. The only place in this file that holds two handles
// at once, and the only reader of FILESYSTEM_CTX(work)->block.
static embed_bool copy_one(embed_u8 *work, const protocore_mnt_backend *b, const char *src, const char *dst)
{
    int in = b->open(src, PROTOCORE_MNT_READ);
    if (in < 0)
    {
        return EMBED_FALSE;
    }
    int out = b->open(dst, PROTOCORE_MNT_WRITE);
    if (out < 0)
    {
        (void)b->close(in);
        return EMBED_FALSE;
    }
    embed_bool ok = EMBED_TRUE;
    embed_bool more = EMBED_TRUE;
    while (more && ok)
    {
        const int n = b->read(in, FILESYSTEM_CTX(work)->block, EMBED_SIZEOF(FILESYSTEM_CTX(work)->block));
        more = n > 0;
        if (more)
        {
            // A short write is a full disk or a write fault. The copy reports it, and does not leave it short.
            ok = b->write(out, FILESYSTEM_CTX(work)->block, (embed_word)(n)) == n;
        }
    }
    (void)b->close(in);
    return (embed_bool)(b->close(out) && ok);
}

static void fs_copy(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *from_dir = Fs.path.dir;
    const char *from_name = Fs.path.name;
    const char *to_dir = Fs.dest.dir;
    const char *to_name = Fs.dest.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *sp = resolve_into(work, 0, root, from_dir, from_name);
    const char *dp = resolve_into(work, 1, root, to_dir, to_name); // both paths live at once, as in rename
    if (b == EMBED_NULL || sp == EMBED_NULL || dp == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }

    protocore_mnt_stat st;
    if (!b->stat(sp, &st))
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    if (!st.is_dir)
    {
        Fs.ok = copy_one(work, b, sp, dp);
        return;
    }

    embed_word slen =
        EMBED_CALL(numer.build, NumerosCfg, .out = FILESYSTEM_CTX(work)->walk, .cap = PROTOCORE_FILESYSTEM_PATH_MAX,
                   .spec = FILESYSTEM_ROOT, .vals = (const mmgr_fval[]){MMGR_VSTR(sp)}, .nvals = 1);
    embed_word dlen =
        EMBED_CALL(numer.build, NumerosCfg, .out = FILESYSTEM_CTX(work)->dwalk, .cap = PROTOCORE_FILESYSTEM_PATH_MAX,
                   .spec = FILESYSTEM_ROOT, .vals = (const mmgr_fval[]){MMGR_VSTR(dp)}, .nvals = 1);
    if (!b->mkdir(FILESYSTEM_CTX(work)->dwalk))
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    FILESYSTEM_CTX(work)->idx[0] = 0;

    // The same walk as protocore_fs_remove, on two paths pushed and popped in step, with one difference. A copy does
    // not consume what it reads. Thus a new open and a take of the first entry repeat that entry forever. Each level
    // records its last child, and skips forward to it. That stays correct, also when a store makes an open cursor
    // invalid across the writes of the copy into the destination.
    int lvl = 0;
    for (;;)
    {
        int d = b->opendir(FILESYSTEM_CTX(work)->walk);
        if (d < 0)
        {
            Fs.ok = EMBED_FALSE;
            return;
        }
        // The code reads the name onto the end of the source path. The destination takes the same name through
        // walk_push, after the code knows that the entry exists.
        //
        // A path of one octet is the root, and the root is the separator.
        const embed_bool sep = slen != 1;
        embed_word at = slen + (sep ? 1 : 0);
        protocore_mnt_stat cst;
        // Read past the entries that the walk already did, and stop at the next one. A path with no room reads nothing.
        embed_bool got = at + 1 < PROTOCORE_FILESYSTEM_PATH_MAX;
        embed_u32 entry = 0;
        while (got && entry <= FILESYSTEM_CTX(work)->idx[lvl])
        {
            got = b->readdir(d, &cst, FILESYSTEM_CTX(work)->walk + at, PROTOCORE_FILESYSTEM_PATH_MAX - at);
            entry++;
        }
        b->close(d);

        if (!got) // exhausted: step back out and advance the parent past this level
        {
            FILESYSTEM_CTX(work)->walk[slen] = '\0';
            if (lvl == 0)
            {
                Fs.ok = EMBED_TRUE;
                return;
            }
            slen = walk_pop(FILESYSTEM_CTX(work)->walk, slen);
            dlen = walk_pop(FILESYSTEM_CTX(work)->dwalk, dlen);
            lvl--;
            FILESYSTEM_CTX(work)->idx[lvl]++;
            continue;
        }

        embed_word ndlen = walk_push(FILESYSTEM_CTX(work)->dwalk, dlen, FILESYSTEM_CTX(work)->walk + at);
        if (sep)
        {
            FILESYSTEM_CTX(work)->walk[slen] = '/'; // commit the separator before the written name
        }
        if (ndlen == 0)
        {
            Fs.ok = EMBED_FALSE;
            return;
        }

        if (!cst.is_dir)
        {
            embed_bool ok = copy_one(work, b, FILESYSTEM_CTX(work)->walk, FILESYSTEM_CTX(work)->dwalk);
            FILESYSTEM_CTX(work)->walk[slen] = '\0';
            FILESYSTEM_CTX(work)->dwalk[dlen] = '\0';
            if (!ok)
            {
                Fs.ok = EMBED_FALSE;
                return;
            }
            FILESYSTEM_CTX(work)->idx[lvl]++;
            continue;
        }
        if (lvl + 1 > PROTOCORE_FS_MAX_DEPTH)
        {
            Fs.ok = EMBED_FALSE;
            return;
        }
        if (!b->mkdir(FILESYSTEM_CTX(work)->dwalk))
        {
            Fs.ok = EMBED_FALSE;
            return;
        }
        slen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = FILESYSTEM_CTX(work)->walk,
                          .cap = PROTOCORE_FILESYSTEM_PATH_MAX);
        dlen = ndlen;
        lvl++;
        FILESYSTEM_CTX(work)->idx[lvl] = 0;
    }
}

static void fs_mkdir(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    Fs.ok = b->mkdir(p);
}

static void fs_rmdir(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    Fs.ok = b->rmdir(p);
}

static void fs_opendir(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.i32 = -1;
        return;
    }
    Fs.i32 = handle_of(b, root, b->opendir(p));
}

static void fs_readdir(embed_u8 *work)
{
    const int handle = Fs.io.handle;
    protocore_mnt_stat *out = Fs.io.stat;
    char *name = Fs.io.name_out;
    const embed_word name_cap = Fs.io.name_cap;

    const protocore_mnt_backend *b = store(work, handle_root(handle));
    *out = (protocore_mnt_stat){.size = 0u}; // a backend can leave a member that it does not have
    Fs.ok = (b == EMBED_NULL) ? EMBED_FALSE : b->readdir(handle_file(handle), out, name, name_cap);
}

static void fs_read_file(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;
    void *buf = Fs.io.buf;
    const embed_word cap = Fs.io.n;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name); // resolved once; the loop below works on the handle
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.len = -1;
        return;
    }
    long sz = b->size(p);
    if (sz < 0 || (embed_word)(sz) > cap)
    {
        Fs.len = -1;
        return;
    }
    int h = b->open(p, PROTOCORE_MNT_READ);
    if (h < 0)
    {
        Fs.len = -1;
        return;
    }
    embed_word total = 0;
    embed_u8 *out = (embed_u8 *)(buf);
    while (total < (embed_word)(sz))
    {
        int r = b->read(h, out + total, (embed_word)(sz)-total);
        if (r <= 0)
        {
            break;
        }
        total += (embed_word)(r);
    }
    b->close(h);
    Fs.len = (long)(total);
}

static void fs_write_file(embed_u8 *work)
{
    const int root = Fs.path.root;
    const char *dir = Fs.path.dir;
    const char *name = Fs.path.name;
    const void *buf = Fs.io.wbuf;
    const embed_word n = Fs.io.n;

    const protocore_mnt_backend *b = store(work, root);
    const char *p = resolve_into(work, 0, root, dir, name);
    if (b == EMBED_NULL || p == EMBED_NULL)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    int h = b->open(p, PROTOCORE_MNT_WRITE);
    if (h < 0)
    {
        Fs.ok = EMBED_FALSE;
        return;
    }
    embed_word total = 0;
    const embed_u8 *in = (const embed_u8 *)(buf);
    while (total < n)
    {
        int w = b->write(h, in + total, n - total);
        if (w <= 0)
        {
            break;
        }
        total += (embed_word)(w);
    }
    if (!b->close(h) || total != n)
    {
        // The store took some of it, and stopped. That is the other half of "exhausted". A caller tests the same bit
        // for "there is no place to put this". The cause can be no store, or a store with no free room.
        FILESYSTEM_CTX(work)->status |= PROTOCORE_FS_STORAGE_EXHAUSTED;
        Fs.ok = EMBED_FALSE;
        return;
    }
    Fs.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
FilesystemNs Fs = {.status = fs_status,
                   .clear = fs_clear,
                   .present = fs_present,
                   .begin = fs_begin,
                   .resolve = fs_resolve,
                   .open = fs_open,
                   .read = fs_read,
                   .write = fs_write,
                   .close = fs_close,
                   .seek = fs_seek,
                   .size = fs_size,
                   .exists = fs_exists,
                   .stat = fs_stat,
                   .remove = fs_remove,
                   .rename = fs_rename,
                   .copy = fs_copy,
                   .mkdir = fs_mkdir,
                   .rmdir = fs_rmdir,
                   .opendir = fs_opendir,
                   .readdir = fs_readdir,
                   .read_file = fs_read_file,
                   .write_file = fs_write_file};
