// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A protocore_mnt_backend over real littlefs, on a RAM block device.
//
// This is the filesystem of the device. A caller can walk a collection: the PROPFIND of WebDAV, a recursive copy, or
// each call that opens a directory. The same code answers it on the host as on hardware. A tree written by hand agrees
// only with itself. It makes its own order, never runs out of space, and cannot disagree with the device, and a test
// must find that disagreement. Real littlefs gives real directory semantics, real ENOSPC, and real error codes.
//
// The block device is in this tree, and not vendored. littlefs asks for four callbacks (read / prog / erase / sync) and
// a geometry. Over RAM, each one is a memcpy or a memset. The package ships only the portable core, and that is all
// that a filesystem needs from this tree.
//
// The sizes are the smallest that littlefs accepts, and not the real geometry of a device. A test needs a tree, and not
// a flash part. A small volume keeps the BSS small.

#ifndef PROTOCORE_LFS_MOCK_H
#define PROTOCORE_LFS_MOCK_H

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/storage/mnt/mnt.h"
#include <lfs.h>

#define LFSM_READ_SIZE 16
#define LFSM_PROG_SIZE 16
#define LFSM_BLOCK_SIZE 512
#define LFSM_BLOCK_COUNT 256 ///< 128 KB: room for littlefs to still split metadata at exhaustion
#define LFSM_CACHE_SIZE 64
#define LFSM_LOOKAHEAD 16
#define LFSM_HANDLES 8

typedef struct
{
    embed_bool open;
    embed_bool is_dir;
    embed_bool held; ///< reserved by a test, with no littlefs object behind it
    lfs_file_t file;
    lfs_dir_t dir;
} LfsmHandle;

typedef struct
{
    embed_u8 storage[LFSM_BLOCK_SIZE * LFSM_BLOCK_COUNT];
    lfs_t lfs;
    struct lfs_config cfg;
    embed_bool mounted;

    embed_u8 rbuf[LFSM_CACHE_SIZE];
    embed_u8 pbuf[LFSM_CACHE_SIZE];
    embed_u8 lbuf[LFSM_LOOKAHEAD];

    // Medium failure, counted down in prog calls. The littlefs code reads an error from the block device as a bad
    // write, and unwinds through its normal error path. That refuses a caller much more reliably than a full volume
    // does.
    int prog_fail_in; ///< 0 = never; N = the Nth prog from now fails; -1 = every prog fails

    // The same refusal on the read side, counted in bytes and not calls. A file that gives some of its bytes and then
    // reports an error looks like a bad sector or a truncated medium to a reader. A send pump must stop on that case,
    // and must not pad.
    embed_word read_budget; ///< PROTOCORE_WORD_MAX = unlimited; otherwise bytes left before reads fail

    LfsmHandle h[LFSM_HANDLES];
} LfsmCtx;

// One instance for the whole program, as for every other host-driver global. The test writes the tree from its
// translation unit, and the code under test reads it from another. The linker keeps one definition for each name across
// every TU that includes this: selectany on PE/COFF, weak on ELF.
#ifndef PROTOCORE_HOST_SHARED
#if defined(_WIN32)
#define PROTOCORE_HOST_SHARED __declspec(selectany)
#else
#define PROTOCORE_HOST_SHARED __attribute__((weak))
#endif
#endif

PROTOCORE_HOST_SHARED LfsmCtx g_lfsm;

// --- the block device: RAM. Thus each call is the obvious move ------------------

static inline int lfsm_bd_read(const struct lfs_config *c, lfs_block_t block, lfs_off_t off, void *buf, lfs_size_t size)
{
    (void)c;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (g_lfsm.storage + (embed_word)block * LFSM_BLOCK_SIZE + off),
               .bytes = (size));
    return 0;
}

static inline int lfsm_bd_prog(const struct lfs_config *c, lfs_block_t block, lfs_off_t off, const void *buf,
                               lfs_size_t size)
{
    (void)c;
    if (g_lfsm.prog_fail_in < 0 || (g_lfsm.prog_fail_in > 0 && --g_lfsm.prog_fail_in == 0))
    {
        return LFS_ERR_IO; // the medium refused this write
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_lfsm.storage + (embed_word)block * LFSM_BLOCK_SIZE + off), .src = (buf),
               .bytes = (size));
    return 0;
}

static inline int lfsm_bd_erase(const struct lfs_config *c, lfs_block_t block)
{
    (void)c;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_lfsm.storage + (embed_word)block * LFSM_BLOCK_SIZE),
               .val = (embed_u8)(0xFF), .bytes = (LFSM_BLOCK_SIZE));
    return 0;
}

static inline int lfsm_bd_sync(const struct lfs_config *c)
{
    (void)c; // RAM is already where the bytes live
    return 0;
}

/** @brief Format and mount an empty volume. Call it in setUp(); it does the full reset. */
static inline void lfsm_format(void)
{
    // Close the open files BEFORE the unmount. littlefs asserts if a file lives longer than its filesystem. A test that
    // ends in the middle of a request leaves the handle of the handler open. A clear of the local flags does not close
    // it. The object belongs to littlefs, and littlefs must get the close.
    if (g_lfsm.mounted)
    {
        for (int i = 0; i < LFSM_HANDLES; i++)
        {
            if (!g_lfsm.h[i].open || g_lfsm.h[i].held)
            {
                continue;
            }
            if (g_lfsm.h[i].is_dir)
            {
                lfs_dir_close(&g_lfsm.lfs, &g_lfsm.h[i].dir);
            }
            else
            {
                lfs_file_close(&g_lfsm.lfs, &g_lfsm.h[i].file);
            }
        }
        lfs_unmount(&g_lfsm.lfs);
        g_lfsm.mounted = EMBED_FALSE;
    }
    for (int i = 0; i < LFSM_HANDLES; i++)
    {
        g_lfsm.h[i].open = EMBED_FALSE;
        g_lfsm.h[i].held = EMBED_FALSE;
    }
    g_lfsm.prog_fail_in = 0;
    g_lfsm.read_budget = (embed_word)-1;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_lfsm.cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_lfsm.cfg)));
    g_lfsm.cfg.read = lfsm_bd_read;
    g_lfsm.cfg.prog = lfsm_bd_prog;
    g_lfsm.cfg.erase = lfsm_bd_erase;
    g_lfsm.cfg.sync = lfsm_bd_sync;
    g_lfsm.cfg.read_size = LFSM_READ_SIZE;
    g_lfsm.cfg.prog_size = LFSM_PROG_SIZE;
    g_lfsm.cfg.block_size = LFSM_BLOCK_SIZE;
    g_lfsm.cfg.block_count = LFSM_BLOCK_COUNT;
    g_lfsm.cfg.block_cycles = 500;
    g_lfsm.cfg.cache_size = LFSM_CACHE_SIZE;
    g_lfsm.cfg.lookahead_size = LFSM_LOOKAHEAD;
    g_lfsm.cfg.read_buffer = g_lfsm.rbuf;
    g_lfsm.cfg.prog_buffer = g_lfsm.pbuf;
    g_lfsm.cfg.lookahead_buffer = g_lfsm.lbuf;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_lfsm.storage), .val = (embed_u8)(0xFF),
               .bytes = (EMBED_SIZEOF(g_lfsm.storage)));
    if (lfs_format(&g_lfsm.lfs, &g_lfsm.cfg) == 0 && lfs_mount(&g_lfsm.lfs, &g_lfsm.cfg) == 0)
    {
        g_lfsm.mounted = EMBED_TRUE;
    }
}

/**
 * @brief Create every directory above @p path, the way `mkdir -p` would.
 *
 * A real filesystem refuses to create a file under a directory that does not exist. A test that says "there is a file
 * at /dav/sub/x.txt" also means the collection. Thus the fixture makes it.
 */
static inline void lfsm_mkdir_parents(const char *path)
{
    char buf[LFS_NAME_MAX * 2];
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX);
    if (n >= EMBED_SIZEOF(buf))
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (path), .bytes = (n + 1));
    for (embed_word i = 1; i < n; i++)
    {
        if (buf[i] != '/')
        {
            continue;
        }
        buf[i] = '\0';
        lfs_mkdir(&g_lfsm.lfs, buf); // already-there is not an error worth reporting here
        buf[i] = '/';
    }
}

/** @brief Write a whole file. First create the collections above it. */
static inline embed_bool lfsm_write_file(const char *path, const void *data, embed_word len)
{
    lfsm_mkdir_parents(path);
    lfs_file_t f;
    if (lfs_file_open(&g_lfsm.lfs, &f, path, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC) < 0)
    {
        return EMBED_FALSE;
    }
    lfs_ssize_t n = lfs_file_write(&g_lfsm.lfs, &f, data, (lfs_size_t)len);
    lfs_file_close(&g_lfsm.lfs, &f);
    return (n == (lfs_ssize_t)len) ? EMBED_TRUE : EMBED_FALSE;
}

static inline embed_bool lfsm_write_text(const char *path, const char *text)
{
    return lfsm_write_file(path, text, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX));
}

// littlefs keeps no clock. Thus a timestamp is an attribute that the app writes beside the record, and reads back
// through stat. That is the own arrangement of the device, and not a fixture. The firmware calls setattr after a write,
// and a test calls the same setattr to date a file.
#define LFSM_ATTR_MTIME 'm'

/** @brief Set a file's modification time. */
static inline embed_bool lfsm_set_mtime(const char *path, embed_u32 secs)
{
    return lfs_setattr(&g_lfsm.lfs, path, LFSM_ATTR_MTIME, &secs, EMBED_SIZEOF(secs)) == 0 ? EMBED_TRUE : EMBED_FALSE;
}

/** @brief Write a whole file and date it in one call. */
static inline embed_bool lfsm_write_text_at(const char *path, const char *text, embed_u32 secs)
{
    return lfsm_write_text(path, text) && lfsm_set_mtime(path, secs);
}

static inline embed_bool lfsm_mkdir(const char *path)
{
    lfsm_mkdir_parents(path);
    int rc = lfs_mkdir(&g_lfsm.lfs, path);
    return (rc == 0 || rc == LFS_ERR_EXIST) ? EMBED_TRUE : EMBED_FALSE;
}

// --- force a failure: cause it, and do not flag it -------------------------
//
// A real store has no hook, such as a path whose open "fails" or a table that reports itself full. It does not need
// one, because the conditions are reachable. When the test holds every handle, the next open fails as it does on a
// device with no free descriptors. A full volume makes the next write return ENOSPC. The code under test then takes the
// same branch for the same cause as in the field.

/** @brief Make the Nth program from now fail, the way a worn or full medium does. */
static inline void lfsm_fail_prog_after(int n)
{
    g_lfsm.prog_fail_in = n;
}

/** @brief Refuse every write from now, as a medium that became read-only does. */
static inline void lfsm_fail_prog_always(void)
{
    g_lfsm.prog_fail_in = -1;
}

/** @brief Yield @p bytes more and then refuse every read, the way a truncated medium does. */
static inline void lfsm_read_budget(embed_word bytes)
{
    g_lfsm.read_budget = bytes;
}

/** @brief Stop the read failures. */
static inline void lfsm_no_read_failure(void)
{
    g_lfsm.read_budget = (embed_word)-1;
}

/** @brief Stop the program failures. */
static inline void lfsm_no_prog_failure(void)
{
    g_lfsm.prog_fail_in = 0;
}

/** @brief Occupy every free handle. Thus the next open() has nowhere to go. */
static inline void lfsm_hold_all_handles(void)
{
    for (int i = 0; i < LFSM_HANDLES; i++)
    {
        if (!g_lfsm.h[i].open)
        {
            g_lfsm.h[i].open = EMBED_TRUE;
            g_lfsm.h[i].is_dir = EMBED_FALSE;
            g_lfsm.h[i].held = EMBED_TRUE;
        }
    }
}

/** @brief Give them back. The volume does not change in either case. */
static inline void lfsm_release_handles(void)
{
    for (int i = 0; i < LFSM_HANDLES; i++)
    {
        g_lfsm.h[i].open = EMBED_FALSE;
    }
}

/**
 * @brief Fill the volume, and stop @p spare blocks short.
 *
 * spare == 0 leaves it completely full, and then the create of a file also fails. That is an open failure, and not a
 * write failure. A caller that wants the write to fail leaves a block or two. Thus the metadata of the new file still
 * fits, and only its body does not.
 */
static inline void lfsm_fill_volume_leaving(int spare)
{
    static embed_u8 chunk[LFSM_BLOCK_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (chunk), .val = (embed_u8)('F'), .bytes = (EMBED_SIZEOF(chunk)));
    lfs_file_t f;
    if (lfs_file_open(&g_lfsm.lfs, &f, "/.fill", LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC) < 0)
    {
        return;
    }
    lfs_ssize_t written = 0;
    while (lfs_file_write(&g_lfsm.lfs, &f, chunk, EMBED_SIZEOF(chunk)) == (lfs_ssize_t)EMBED_SIZEOF(chunk))
    {
        written++;
        if (lfs_file_sync(&g_lfsm.lfs, &f) < 0)
        {
            break; // littlefs buffers. Thus a write can succeed and the commit still not fit
        }
    }
    lfs_file_close(&g_lfsm.lfs, &f);

    // The create of a file takes metadata blocks that a data write does not. Thus "the body stopped" is not the same as
    // "the store accepts no more files". Make entries until the store refuses one.
    if (spare == 0)
    {
        char probe[32];
        for (int i = 0; i < LFSM_BLOCK_COUNT * 4; i++)
        {
            int n = 0;
            for (int v = i; v > 0; v /= 10)
            {
                n++;
            }
            (void)n;
            probe[0] = '/';
            probe[1] = '.';
            probe[2] = 'p';
            int len = 3;
            int val = i;
            char digits[8];
            int d = 0;
            do
            {
                digits[d++] = (char)('0' + (val % 10));
                val /= 10;
            } while (val > 0 && d < (int)EMBED_SIZEOF(digits));
            while (d > 0)
            {
                probe[len++] = digits[--d];
            }
            probe[len] = '\0';
            lfs_file_t pf;
            if (lfs_file_open(&g_lfsm.lfs, &pf, probe, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC) < 0)
            {
                return; // The store now refuses each create, and that is the necessary condition.
            }
            lfs_file_close(&g_lfsm.lfs, &pf);
        }
    }

    // Give the spare back: truncate the filler. That is the only way to free blocks here.
    if (spare > 0 && lfs_file_open(&g_lfsm.lfs, &f, "/.fill", LFS_O_WRONLY) >= 0)
    {
        lfs_soff_t keep = (lfs_soff_t)((written > spare ? written - spare : 0) * LFSM_BLOCK_SIZE);
        lfs_file_truncate(&g_lfsm.lfs, &f, (lfs_off_t)keep);
        lfs_file_close(&g_lfsm.lfs, &f);
    }
}

/** @brief Write until the volume refuses. Thus the next write is a real ENOSPC. */
static inline void lfsm_fill_volume(void)
{
    lfsm_fill_volume_leaving(0);
}

// --- the backend --------------------------------------------------------------

static inline int lfsm_slot(void)
{
    for (int i = 0; i < LFSM_HANDLES; i++)
    {
        if (!g_lfsm.h[i].open)
        {
            return i;
        }
    }
    return -1;
}

static inline int lfsm_open(const char *path, int mode)
{
    int i = lfsm_slot();
    if (i < 0 || !g_lfsm.mounted)
    {
        return -1;
    }
    int flags = LFS_O_RDONLY;
    if (mode == (int)PROTOCORE_MNT_WRITE)
    {
        flags = LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC;
    }
    else if (mode == (int)PROTOCORE_MNT_APPEND)
    {
        flags = LFS_O_WRONLY | LFS_O_CREAT | LFS_O_APPEND;
    }
    if (lfs_file_open(&g_lfsm.lfs, &g_lfsm.h[i].file, path, flags) < 0)
    {
        return -1;
    }
    g_lfsm.h[i].open = EMBED_TRUE;
    g_lfsm.h[i].is_dir = EMBED_FALSE;
    return i;
}

static inline int lfsm_read(int handle, void *buf, embed_word n)
{
    if (handle < 0 || handle >= LFSM_HANDLES || !g_lfsm.h[handle].open || g_lfsm.h[handle].is_dir ||
        g_lfsm.h[handle].held)
    {
        return -1;
    }
    if (g_lfsm.read_budget == 0)
    {
        return 0; // the medium has no more to give, with bytes still left in the file
    }
    if (n > g_lfsm.read_budget)
    {
        n = g_lfsm.read_budget;
    }
    int got = (int)lfs_file_read(&g_lfsm.lfs, &g_lfsm.h[handle].file, buf, (lfs_size_t)n);
    if (got > 0 && g_lfsm.read_budget != (embed_word)-1)
    {
        g_lfsm.read_budget -= (embed_word)got;
    }
    return got;
}

static inline int lfsm_write(int handle, const void *buf, embed_word n)
{
    if (handle < 0 || handle >= LFSM_HANDLES || !g_lfsm.h[handle].open || g_lfsm.h[handle].is_dir ||
        g_lfsm.h[handle].held)
    {
        return -1;
    }
    return (int)lfs_file_write(&g_lfsm.lfs, &g_lfsm.h[handle].file, buf, (lfs_size_t)n);
}

static inline void lfsm_close(int handle)
{
    if (handle < 0 || handle >= LFSM_HANDLES || !g_lfsm.h[handle].open)
    {
        return;
    }
    if (g_lfsm.h[handle].held)
    {
        g_lfsm.h[handle].held = EMBED_FALSE; // reserved by a test; littlefs never saw it
    }
    else if (g_lfsm.h[handle].is_dir)
    {
        lfs_dir_close(&g_lfsm.lfs, &g_lfsm.h[handle].dir);
    }
    else
    {
        lfs_file_close(&g_lfsm.lfs, &g_lfsm.h[handle].file);
    }
    g_lfsm.h[handle].open = EMBED_FALSE;
}

static inline embed_bool lfsm_seek(int handle, embed_u64 off)
{
    if (handle < 0 || handle >= LFSM_HANDLES || !g_lfsm.h[handle].open || g_lfsm.h[handle].is_dir ||
        g_lfsm.h[handle].held)
    {
        return EMBED_FALSE;
    }
    return lfs_file_seek(&g_lfsm.lfs, &g_lfsm.h[handle].file, (lfs_soff_t)off, LFS_SEEK_SET) >= 0 ? EMBED_TRUE
                                                                                                  : EMBED_FALSE;
}

static inline embed_bool lfsm_stat(const char *path, protocore_mnt_stat *out)
{
    struct lfs_info info;
    if (!g_lfsm.mounted || lfs_stat(&g_lfsm.lfs, path, &info) < 0)
    {
        return EMBED_FALSE;
    }
    out->is_dir = (info.type == LFS_TYPE_DIR) ? EMBED_TRUE : EMBED_FALSE;
    out->size = (info.type == LFS_TYPE_DIR) ? 0u : info.size;
    embed_u32 secs = 0; // absent attribute reads back as no clock, which is 0
    out->mtime =
        (lfs_getattr(&g_lfsm.lfs, path, LFSM_ATTR_MTIME, &secs, EMBED_SIZEOF(secs)) == (lfs_ssize_t)EMBED_SIZEOF(secs))
            ? secs
            : 0;
    return EMBED_TRUE;
}

static inline long lfsm_size(const char *path)
{
    protocore_mnt_stat st;
    return lfsm_stat(path, &st) ? (long)st.size : -1;
}

static inline embed_bool lfsm_exists(const char *path)
{
    protocore_mnt_stat st;
    return lfsm_stat(path, &st);
}

static inline embed_bool lfsm_remove(const char *path)
{
    return lfs_remove(&g_lfsm.lfs, path) == 0 ? EMBED_TRUE : EMBED_FALSE;
}

static inline embed_bool lfsm_rename(const char *from, const char *to)
{
    return lfs_rename(&g_lfsm.lfs, from, to) == 0 ? EMBED_TRUE : EMBED_FALSE;
}

static inline embed_bool lfsm_mkdir_op(const char *path)
{
    return lfs_mkdir(&g_lfsm.lfs, path) == 0 ? EMBED_TRUE : EMBED_FALSE;
}

static inline embed_bool lfsm_rmdir(const char *path)
{
    return lfs_remove(&g_lfsm.lfs, path) == 0 ? EMBED_TRUE : EMBED_FALSE; // littlefs removes either kind
}

static inline int lfsm_opendir(const char *path)
{
    int i = lfsm_slot();
    if (i < 0 || !g_lfsm.mounted || lfs_dir_open(&g_lfsm.lfs, &g_lfsm.h[i].dir, path) < 0)
    {
        return -1;
    }
    g_lfsm.h[i].open = EMBED_TRUE;
    g_lfsm.h[i].is_dir = EMBED_TRUE;
    return i;
}

static inline embed_bool lfsm_readdir(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    if (handle < 0 || handle >= LFSM_HANDLES || !g_lfsm.h[handle].open || !g_lfsm.h[handle].is_dir)
    {
        return EMBED_FALSE;
    }
    struct lfs_info info;
    for (;;)
    {
        int rc = lfs_dir_read(&g_lfsm.lfs, &g_lfsm.h[handle].dir, &info);
        if (rc <= 0)
        {
            return EMBED_FALSE;
        }
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (info.name), .other = ("."), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0 ||
            (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (info.name), .other = (".."), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0)
        {
            continue; // the seam lists children, not the walk's own anchors
        }
        embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (info.name), .cap = MMGR_CARCER_MAX);
        if (n >= name_cap)
        {
            continue; // the caller's buffer cannot hold it - skip and not truncate a name
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (name), .src = (info.name), .bytes = (n + 1));
        out->is_dir = (info.type == LFS_TYPE_DIR) ? EMBED_TRUE : EMBED_FALSE;
        out->size = (info.type == LFS_TYPE_DIR) ? 0u : info.size;
        out->mtime = 0;
        return EMBED_TRUE;
    }
}

PROTOCORE_HOST_SHARED const protocore_mnt_backend g_lfsm_backend = {
    lfsm_open,   lfsm_read,   lfsm_write,    lfsm_close, lfsm_seek, lfsm_size,    lfsm_exists,
    lfsm_remove, lfsm_rename, lfsm_mkdir_op, lfsm_rmdir, lfsm_stat, lfsm_opendir, lfsm_readdir};

/** @brief The backend to hand protocore_mnt_mount(). */
static inline const protocore_mnt_backend *lfsm(void)
{
    return &g_lfsm_backend;
}

#endif // PROTOCORE_LFS_MOCK_H
