// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file filesystem.h
 * @brief The filesystem accessor: it owns the mount root, it owns the resolved path, and it is the
 *        only way a request reaches storage.
 *
 * A wire protocol (SFTP, SCP, WebDAV) knows a *request* path: the bytes that a client sent. It does not know where the
 * mount lives, and it must not be able to escape it. Thus it never builds a path and never keeps one. It gives the
 * request path to an operation here. This file joins it onto the root, refuses `..`, and dispatches to the mounted
 * backend (mnt.h, beside this file).
 *
 * Thus the operations take a request path, and do not return one. An accessor that returned a resolved string would put
 * a path buffer, its capacity, and its overflow check into every caller. Each wire server would then carry its own path
 * array and its own `..` guard. There is one buffer here, and callers do not size it, see it, or carry it.
 *
 * protocore_fs_path() is the single exception, for the one caller that genuinely needs the text: SFTP
 * REALPATH answers with a path string. It hands back a pointer into this file's storage, or
 * nullptr when it cannot - there is no out/capacity pair to get wrong.
 *
 * The `..` guard is a rejection, not realpath/symlink resolution: the on-flash filesystems
 * (the small embedded ones) have no symlinks. Thus a `..`-free joined path cannot leave the root.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FILESYSTEM_H
#define PROTOCORE_FILESYSTEM_H

#include "numeros_scribo/numeros_scribo.h" // the one frame engine
#include "server/storage/mnt/mnt.h"

#include "protocore_config.h"

EMBED_BEGIN_DECLS

// The root, the dir, and the name. A whole path is these three pieces. Thus it is ONE build. A caller that joined
// dir+name itself would frame the same bytes twice, into two buffers, for the same result. A mount root ends with '/',
// and a dir that carries a name ends with '/'. Thus both separators are already in the strings, and the spec needs no
// literal between the fields.
static const mmgr_field FILESYSTEM_JOIN[] = {MMGR_STR, MMGR_STR, MMGR_STR, MMGR_END};

// The mount root, as a copy. Thus this file owns the '/' at its end, and does not assume it (refer to
// protocore_fs_begin).
static const mmgr_field FILESYSTEM_ROOT[] = {MMGR_STR, MMGR_END};

/**
 * @brief Roots that can be bound at once (see protocore_fs_begin).
 *
 * One for each service that wants its own storage: "mnt/scp", "mnt/sftp", or a local region for temp files. A larger
 * value binds more. Two services that name the same root share it, and cost one entry.
 */
#ifndef PROTOCORE_FS_MAX_ROOTS
#define PROTOCORE_FS_MAX_ROOTS 4
#endif

/** @brief Longest root name (e.g. "mnt/sftp"), with the terminator. */
#ifndef PROTOCORE_FS_ROOT_NAME_MAX
#define PROTOCORE_FS_ROOT_NAME_MAX 24
#endif

/**
 * @brief How deep protocore_fs_remove() / protocore_fs_copy() descend before they refuse a tree.
 *
 * The bound makes a tree walk a fixed cost. There is one level of path storage for each level, all of it in this file's
 * context. There is no call recursion, because the walks are loops over that array. Thus the depth that a request can
 * force is the extent of the array. It is not the count of stack frames that it takes to exhaust RAM.
 */
#ifndef PROTOCORE_FS_MAX_DEPTH
#define PROTOCORE_FS_MAX_DEPTH 8
#endif

/**
 * @brief The storage block this file aligns its transfers to.
 *
 * Block alignment is ours, not the caller's and not the store's. Flash and SD both erase and program in blocks. A
 * transfer that is not a whole block makes the store read the block, merge, and write it back. Thus an unaligned copy
 * costs a read-modify-write per block, and burns an erase cycle to move bytes that were already there.
 *
 * 512 is the SD sector and the common flash program page. Thus one block is one operation on both.
 *
 * Thus protocore_fs_copy() moves a block at a time, and not some convenient buffer size. The number lives here and not
 * at each call site. A caller cannot know the erase unit of the mounted store, and must not have to.
 */
#ifndef PROTOCORE_FS_BLOCK
#define PROTOCORE_FS_BLOCK 512
#endif

/** @brief Join a mount @p root, a request @p dir, and a leaf @p name into @p out.
 *
 * @param root the mount root.
 * @param dir  the directory of the request.
 * @param name the leaf, or "" when @p dir is the whole path. With a @p name, @p dir must end
 *             with '/', because a directory destination requires it. The call site knows it,
 *             and this call does not test it.
 * @param out  the destination buffer.
 * @param cap  the capacity of @p out, in bytes.
 * @return bytes written, or 0 on overflow. The engine already knows the length. Thus it gives the
 *         length back, and the caller does not scan for it again. */

// C only, with protocore_fs_resolve below: the join's values are an array compound literal, which C++
// has no form of, and no C++ file calls either.
#ifndef __cplusplus
EMBED_INLINE size_t protocore_fs_join(const char *root, const char *dir, const char *name, char *out, size_t cap)
{
    if (dir[0] == '/')
    {
        dir++; // the root carries the separator; a second one would be "//"
    }
    return EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = cap, .spec = FILESYSTEM_JOIN,
                      .vals = (const mmgr_fval[]){MMGR_VSTR(root), MMGR_VSTR(dir), MMGR_VSTR(name)}, .nvals = 3);
}

/** @brief True if @p s contains a `..` traversal.
 *
 * ".." is two bytes at one offset, not a pattern to search for: compare the pair and advance. */
EMBED_INLINE embed_bool protocore_fs_has_dotdot(const char *s)
{
    for (const char *p = s; p[0] != '\0' && p[1] != '\0'; p++)
    {
        if (p[0] == '.' && p[1] == '.')
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

/**
 * @brief Resolve a mount @p root + a request @p dir + a leaf @p name to an on-disk path in @p out. Refuse any `..`
 *        traversal, join onto the root, and drop a '/' at the end.
 * @param root the mount root.
 * @param dir  the directory of the request.
 * @param name the leaf, or "" when @p dir is the whole path.
 * @param out  the destination buffer.
 * @param cap  the capacity of @p out, in bytes.
 * @return 0 on success, -1 on a traversal attempt (`..` present), -2 if the joined path would
 *         overflow @p out.
 */
EMBED_INLINE int protocore_fs_resolve(const char *root, const char *dir, const char *name, char *out, size_t cap)
{
    // The call checks both pieces from the request; the root is ours.
    if (protocore_fs_has_dotdot(dir) || protocore_fs_has_dotdot(name))
    {
        return -1; // path traversal - refuse before any access to the filesystem
    }
    size_t fpl = protocore_fs_join(root, dir, name, out, cap);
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
#endif

// --- status ---------------------------------------------------------------------------------
//
// Every operation here fails closed: 0, false, or -1. That is the right answer, but on its own it throws away WHY. The
// two reasons that a caller cares about are not the same. One is a wrong path in the request. The other is no storage
// behind this filesystem. They need different handling.
//
// A null store is a legitimate, intentional configuration, and not an error. The call protocore_fs_begin() binds a
// root, and protocore_fs_path() resolves against it with nothing mounted. Thus an application can keep a filesystem and
// do local-only path work before it attaches a store, or with no store. That state must not look identical to a fault.
//
// Thus the reason is a sticky mask, the same way mmgr_cspan carries a sticky err. Bits accumulate as operations fail,
// and a caller tests once, at the granularity that suits it. It does not branch on every call. Mask it for the bit you
// care about.
//
//     protocore_fs_clear_status();
//     protocore_fs_write_file(root, "/a", "", buf, n);
//     protocore_fs_write_file(root, "/b", "", buf, n);
//     if (protocore_fs_status() & PROTOCORE_FS_STORAGE_EXHAUSTED) { ... }   // no store, or it would not take more

#define PROTOCORE_FS_OK 0u
#define PROTOCORE_FS_STORAGE_EXHAUSTED (1u << 0) ///< nothing mounted, or the store could not take the write.
#define PROTOCORE_FS_BAD_ROOT (1u << 1)          ///< the root handle was never bound (see protocore_fs_begin).
#define PROTOCORE_FS_TRAVERSAL (1u << 2)         ///< the request path contained `..`, and the call refused it.
#define PROTOCORE_FS_TOO_LONG (1u << 3)          ///< the resolved path did not fit.

/** @brief The file one call names: which mount, which directory, which entry. */
typedef struct
{
    int root;         ///< the mount point that the path resolves against
    const char *dir;  ///< the directory within it
    const char *name; ///< the entry within that
} FsPathArgs;

/** @brief The second path a rename or a copy needs. */
typedef struct
{
    const char *dir;  ///< the destination directory
    const char *name; ///< the destination entry
} FsDestArgs;

/** @brief The open file a call acts on, and the bytes it moves. */
typedef struct
{
    int handle;               ///< the open file or directory a call acts on
    protocore_mnt_mode mode;  ///< how an open asks for it
    void *buf;                ///< where a read lands, or what a write sends
    const void *wbuf;         ///< the bytes a write sends, when they are const
    size_t n;                 ///< how many
    uint64_t off;             ///< where a seek moves to
    char *name_out;           ///< where a directory read writes the entry name
    size_t name_cap;          ///< how much room that has
    protocore_mnt_stat *stat; ///< where a stat or a directory read lands its entry
} FsIoArgs;

/**
 * @brief The path-safe filesystem surface over a mount.
 *
 * A caller sets the members a call takes, invokes it through ::Fs, and reads the outcome off the same handle. This file
 * joins and bounds-checks every path before it reaches a backend.
 *
 * @var FilesystemNs::path
 *                              the file one call names
 * @var FilesystemNs::dest
 *                              the second path a rename or a copy needs
 * @var FilesystemNs::io
 *                              the open file a call acts on, and the bytes it moves
 * @var FilesystemNs::mount
 *                              the mount a begin opens, by name
 * @var FilesystemNs::ok
 *                              a call's true/false outcome
 * @var FilesystemNs::i32
 *                              a handle, a byte count, or < 0 on failure
 * @var FilesystemNs::len
 *                              a file length a size or a whole-file read reports
 * @var FilesystemNs::bits
 *                              the sticky fault bits
 * @var FilesystemNs::text
 *                              the joined path a resolve reports, or NULL when it would escape
 * @var FilesystemNs::status
 *                              the sticky fault bits since the last clear
 * @var FilesystemNs::clear
 *                              drop them
 * @var FilesystemNs::present
 *                              a store is in the mount and it answers
 * @var FilesystemNs::begin
 *                              open the named mount
 * @var FilesystemNs::resolve
 *                              join and bounds-check a path, with no access to storage
 * @var FilesystemNs::open
 *                              open a file
 * @var FilesystemNs::read
 *                              read from an open file
 * @var FilesystemNs::write
 *                              write to an open file
 * @var FilesystemNs::close
 *                              close an open file or directory
 * @var FilesystemNs::seek
 *                              move an open file's cursor
 * @var FilesystemNs::size
 *                              a file's length
 * @var FilesystemNs::exists
 *                              a file is there
 * @var FilesystemNs::stat
 *                              a file's metadata
 * @var FilesystemNs::remove
 *                              delete a file
 * @var FilesystemNs::rename
 *                              move one
 * @var FilesystemNs::copy
 *                              duplicate one
 * @var FilesystemNs::mkdir
 *                              create a directory
 * @var FilesystemNs::rmdir
 *                              remove one
 * @var FilesystemNs::opendir
 *                              open a directory for listing
 * @var FilesystemNs::readdir
 *                              take the next entry from it
 * @var FilesystemNs::read_file
 *                               read a whole file into one buffer
 * @var FilesystemNs::write_file
 *                               write one buffer as a whole file
 *
 * The joined path is `..`-free by construction, and the small embedded filesystems have no
 * symlinks. Thus a resolved path cannot leave its root.
 */
typedef struct
{
    FsPathArgs path;
    FsDestArgs dest;
    FsIoArgs io;
    const char *mount;

    embed_bool ok;
    int i32;
    long len;
    uint32_t bits;
    const char *text;

    void (*const status)(uint8_t *work);
    void (*const clear)(uint8_t *work);
    void (*const present)(const uint8_t *work);
    void (*const begin)(uint8_t *work);
    void (*const resolve)(uint8_t *work);
    void (*const open)(uint8_t *work);
    void (*const read)(uint8_t *work);
    void (*const write)(uint8_t *work);
    void (*const close)(uint8_t *work);
    void (*const seek)(uint8_t *work);
    void (*const size)(uint8_t *work);
    void (*const exists)(uint8_t *work);
    void (*const stat)(uint8_t *work);
    void (*const remove)(uint8_t *work);
    void (*const rename)(uint8_t *work);
    void (*const copy)(uint8_t *work);
    void (*const mkdir)(uint8_t *work);
    void (*const rmdir)(uint8_t *work);
    void (*const opendir)(uint8_t *work);
    void (*const readdir)(uint8_t *work);
    void (*const read_file)(uint8_t *work);
    void (*const write_file)(uint8_t *work);
} FilesystemNs;

/** @brief The one symbol this module exports. */
extern FilesystemNs Fs;

/**
 * @brief The PROTOCORE_FILESYSTEM_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
uint8_t *protocore_filesystem_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_FILESYSTEM_H
