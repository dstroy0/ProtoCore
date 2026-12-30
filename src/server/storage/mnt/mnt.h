// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mnt.h
 * @brief The mount: which store is behind the filesystem, and the vtable it answers through.
 *
 * This file answers one question - *what is mounted* - and nothing else. The operations a caller
 * performs live on the filesystem accessor (server/filesystem.h), which resolves a request path
 * against its root and then dispatches here. Splitting it that way means a backend author
 * implements storage and never touches path policy, and the `..` guard cannot be bypassed by
 * reaching a backend directly.
 *
 * Two backends ship, each its own module, because a backend is a footprint and this is a seam:
 *
 *  - **RAM** (server/storage/mnt_ram, PROTOCORE_ENABLE_MNT): a fixed pool of PROTOCORE_MNT_RAM_FILES
 *    files of up to PROTOCORE_MNT_RAM_FILE_SIZE bytes each, all in BSS - deterministic, bounded, and
 *    identical on host and target. It is what lets the SFTP/SCP/WebDAV servers run under a native test.
 *
 *  - **Board filesystem** (board layer): wraps the framework's own file object for persistent
 *    storage. It lives in test/core_setup/ because it speaks a vendor framework, which the core does
 *    not.
 *
 * Handles are small ints the backend assigns, and a directory cursor is one of them - so ::close
 * releases either kind and there is no second lifetime to get wrong. Every entry point fails
 * closed (-1 / false) when nothing is mounted.
 *
 * Single-accessor like the other services: use it from one context (a worker / loop), not
 * concurrently.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_MNT_H
#define PROTOCORE_MNT_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Open modes.
 *
 * PROTOCORE_MNT_RDWR is the only one that admits a seek before a write. Under PROTOCORE_MNT_APPEND a write lands
 * at end-of-file whatever the position says, which is what O_APPEND means on a real filesystem. Thus a
 * caller that overwrites in place has to ask for RDWR and a backend that cannot offer it answers -1.
 */
EMBED_ENUM_BYTE(protocore_mnt_mode,
                PROTOCORE_MNT_READ = 0,   ///< Read existing file (fails if absent).
                PROTOCORE_MNT_WRITE = 1,  ///< Create/truncate for writing.
                PROTOCORE_MNT_APPEND = 2, ///< Create/open for appending at end.
                PROTOCORE_MNT_RDWR = 3,   ///< Open existing for random read+write, no truncation (fails if absent).
);

/**
 * @brief What a stat and a directory entry both answer: the facts about one file, and no name.
 *
 * The name is deliberately absent. A name buffer welded into this struct would set one length for
 * every consumer, and the consumers do not agree: the SFTP codec sizes its entry scratch from what
 * one NAME response must hold, WebDAV from an href, the RAM backend from its own file table. Each
 * translation unit derives the length it needs and passes a buffer. Thus this type stays the four
 * facts and carries no policy.
 *
 * Stat and readdir share it because they answer the same question about the same directory record
 * - asking a backend for a size, then whether it is a directory, then its mtime is three lookups
 * of one record, which on FAT is three seeks to learn what the first read already had.
 */
typedef struct
{
    embed_bool is_dir;
    embed_u64 size;  ///< 0 for a directory
    embed_u32 mtime; ///< unix epoch seconds, 0 if the backend keeps no timestamp
    /**
     * @brief A number that changes with each change of the content, or 0 where the backend has none.
     *
     * The ETag of a file has it. Two versions can have one size, and a device with no clock gives them one time also.
     */
    embed_u32 version;
} protocore_mnt_stat;

/**
 * @brief A storage backend. Each open call returns a small handle (>= 0) or -1.
 *
 * Implement this to add a store; the built-in RAM disk publishes one through
 * @ref MntRamNs::backend (server/storage/mnt_ram).
 *
 * Every call here is one node. mnt is blind - it does not know what a path means. Thus it cannot know
 * what a subtree is, and nothing here takes one. A whole-tree operation is composed from these by
 * the accessor (server/storage/filesystem.h), which is the seam that does know.
 */
typedef struct protocore_mnt_backend
{
    int (*open)(const char *path, int mode);                 ///< -> handle (>=0) or -1.
    int (*read)(int handle, void *buf, embed_word n);        ///< bytes read, or -1.
    int (*write)(int handle, const void *buf, embed_word n); ///< bytes written, or -1.
    /**
     * @brief Release a file or a directory handle, always.
     * @return EMBED_FALSE where a part of what the caller wrote is not in the store. A store can keep written octets in
     *         RAM. Thus a write that gave its whole count can fail here, and a server must not tell that the file is
     * good.
     */
    embed_bool (*close)(int handle);
    embed_bool (*seek)(int handle, embed_u64 off);                 ///< absolute seek; false if unsupported.
    long (*size)(const char *path);                                ///< file size, or -1 if absent.
    embed_bool (*exists)(const char *path);                        ///< true if the path exists.
    embed_bool (*remove)(const char *path);                        ///< delete a file; true on success.
    embed_bool (*rename)(const char *from, const char *to);        ///< rename; true on success.
    embed_bool (*mkdir)(const char *path);                         ///< create a directory; true on success.
    embed_bool (*rmdir)(const char *path);                         ///< remove an empty directory; true on success.
    embed_bool (*stat)(const char *path, protocore_mnt_stat *out); ///< fill @p out for @p path; false if absent.
    int (*opendir)(const char *path);                              ///< -> directory handle (>=0) or -1.
    /** @brief Next entry: facts into @p out, name into @p name (NUL-terminated). False at end. */
    embed_bool (*readdir)(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap);
    /**
     * @brief Push everything written to @p handle past the backend's own buffering, and report
     *        whether it got there. May be EMBED_NULL when the backend cannot promise it.
     *
     * This is the durability barrier, and it is the one call here whose absence is not the same as
     * failure: a log that orders its writes around a barrier is only power-loss-safe if the barrier
     * is real. Thus a backend that cannot make the promise says so with EMBED_NULL and the caller refuses to
     * mount and not running as though it had one. Returning true without doing anything would
     * make an unsafe store indistinguishable from a safe one.
     */
    embed_bool (*sync)(int handle);
} protocore_mnt_backend;

// Everything above and the two calls below are the HAL: the shape of a store, and which one is
// mounted. All declarations plus one pointer. Thus a feature that reads through the seam pays nothing
// and never has to enable a service just to name a type. The seam fails closed when nothing is
// mounted, which is the honest answer and not an error.
/** @brief Mount the active backend (call once at setup; EMBED_NULL unmounts). */
/** @brief The id a route carries when it serves no mount point. */
#define PROTOCORE_MNT_NONE 0xFFu

/** @brief The mount point a call names, and what registering one takes. */
typedef struct
{
    const protocore_mnt_backend *backend; ///< the filesystem behind the point
    const char *root;                     ///< the path prefix it answers for
    embed_u8 id;                          ///< the point a lookup names
} MntArgs;

/**
 * @brief The mount table and the active filesystem.
 *
 * A caller sets the members a call takes, invokes it through ::Mnt, and reads the outcome off the
 * same handle. The table itself is internal.
 *
 * @var MntVars::args
 *                           the mount point a call names, and what registering one takes
 * @var MntVars::u8
 *                           the point an add took
 * @var MntVars::backend
 *                           the filesystem a lookup reports, or EMBED_NULL
 * @var MntVars::text
 *                           the root a lookup reports, or EMBED_NULL
 * @var MntNs::point_add
 *                         register a mount point
 * @var MntNs::point_of
 *                         the filesystem behind a point
 * @var MntNs::root_of
 *                         the path prefix a point answers for
 * @var MntNs::reset
 *                         clear every registered point
 * @var MntNs::mount
 *                         make one filesystem the active one
 * @var MntNs::active
 *                         the active filesystem
 */
typedef struct
{
    MntArgs args;
    embed_u8 u8;
    const protocore_mnt_backend *backend;
    const char *text;
} MntVars;

/** @brief The operands and the outcome. */
extern MntVars MntV;

/** @brief The entries. */
typedef struct
{
    void (*const point_add)(const embed_u8 *work);
    void (*const point_of)(const embed_u8 *work);
    void (*const root_of)(const embed_u8 *work);
    void (*const reset)(const embed_u8 *work);
    void (*const mount)(const embed_u8 *work);
    void (*const active)(const embed_u8 *work);
} MntNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in MntV, or a region of the borrow at a fixed offset.
void protocore_mnt_point_add(const embed_u8 *work);
void protocore_mnt_point_of(const embed_u8 *work);
void protocore_mnt_root_of(const embed_u8 *work);
void protocore_mnt_reset(const embed_u8 *work);
void protocore_mnt_mount(const embed_u8 *work);
void protocore_mnt_active(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Mnt.point_add(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const MntNs Mnt __attribute__((unused)) = {
    .point_add = protocore_mnt_point_add,
    .point_of = protocore_mnt_point_of,
    .root_of = protocore_mnt_root_of,
    .reset = protocore_mnt_reset,
    .mount = protocore_mnt_mount,
    .active = protocore_mnt_active,
};

EMBED_END_DECLS

#endif // PROTOCORE_MNT_H
