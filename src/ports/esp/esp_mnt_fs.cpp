// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_mnt_fs.cpp
 * @brief Mount backend over an Arduino `fs::FS`. See esp_mnt_fs.h.
 *
 * Maps the mount vtable onto a real filesystem, with a fixed pool of fs::File objects standing in
 * for the small-int handles the vtable hands out. A directory cursor is one of those same handles -
 * the framework's directory reader is an fs::File too - so open and opendir draw from one pool and
 * close releases either.
 */

#include "ports/esp/esp_mnt_fs.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own

#if PROTOCORE_ENABLE_MNT && defined(ARDUINO)

#include <FS.h>

#include "proximus_operor/proximus_operor.h" // proxim.read

// The bound filesystem plus the open-handle pool, owned by one instance (internal linkage). The FS
// ops are fixed-signature vtable entries. Thus they reach this single owner directly.
typedef struct
{
    fs::FS *fs = EMBED_NULL;
    fs::File file[PROTOCORE_MNT_MAX_OPEN];
    embed_bool used[PROTOCORE_MNT_MAX_OPEN];
} EspMntFsCtx;
static EspMntFsCtx s_mnt_fs;

static int slot_alloc(void)
{
    for (int h = 0; h < PROTOCORE_MNT_MAX_OPEN; h++)
    {
        if (!s_mnt_fs.used[h])
        {
            return h;
        }
    }
    return -1;
}

static embed_bool slot_ok(int h)
{
    return h >= 0 && h < PROTOCORE_MNT_MAX_OPEN && s_mnt_fs.used[h];
}

// The framework reports an entry's whole path; a directory listing wants the entry's own name.
static const char *base_name(const char *path)
{
    const char *slash = ((char *)(embed_address)EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = (path),
                                                           .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('/')));
    return (slash != EMBED_NULL) ? slash + 1 : path;
}

static void fill_stat(fs::File &f, protocore_mnt_stat *out)
{
    out->is_dir = f.isDirectory();
    out->size = out->is_dir ? 0 : (embed_u64)(f.size());
    out->mtime = (embed_u32)(f.getLastWrite());
    out->version = 0u; // the framework has none
}

static int fs_open(const char *path, int mode)
{
    if (s_mnt_fs.fs == EMBED_NULL || path == EMBED_NULL)
    {
        return -1;
    }
    const protocore_mnt_mode md = (protocore_mnt_mode)(mode); // ABI int -> enum
    // C11 sec 7.21.5.3: "r+" opens a file that exists for the two directions, and keeps its octets.
    const char *m = (md == PROTOCORE_MNT_WRITE)    ? FILE_WRITE
                    : (md == PROTOCORE_MNT_APPEND) ? FILE_APPEND
                    : (md == PROTOCORE_MNT_RDWR)   ? "r+"
                                                   : FILE_READ;
    int h = slot_alloc();
    if (h < 0)
    {
        return -1;
    }
    s_mnt_fs.file[h] = s_mnt_fs.fs->open(path, m);
    if (!s_mnt_fs.file[h])
    {
        return -1;
    }
    if (s_mnt_fs.file[h].isDirectory())
    {
        s_mnt_fs.file[h].close(); // a directory is opened with opendir
        return -1;
    }
    s_mnt_fs.used[h] = EMBED_TRUE;
    return h;
}

static int fs_read(int h, void *buf, embed_word n)
{
    if (!slot_ok(h))
    {
        return -1;
    }
    return (int)(s_mnt_fs.file[h].read((embed_u8 *)(buf), n));
}

static int fs_write(int h, const void *buf, embed_word n)
{
    if (!slot_ok(h))
    {
        return -1;
    }
    return (int)(s_mnt_fs.file[h].write((const embed_u8 *)(buf), n));
}

static embed_bool fs_close(int h)
{
    if (!slot_ok(h))
    {
        return EMBED_FALSE;
    }
    if (!s_mnt_fs.file[h].isDirectory())
    {
        s_mnt_fs.file[h].flush();
    }
    const embed_bool good = s_mnt_fs.file[h].getWriteError() == 0;
    s_mnt_fs.file[h].close();
    s_mnt_fs.file[h] = fs::File();
    s_mnt_fs.used[h] = EMBED_FALSE;
    return good;
}

static embed_bool fs_seek(int h, embed_u64 off)
{
    if (!slot_ok(h))
    {
        return EMBED_FALSE;
    }
    return s_mnt_fs.file[h].seek((embed_u32)(off));
}

static long fs_size(const char *path)
{
    if (s_mnt_fs.fs == EMBED_NULL)
    {
        return -1;
    }
    fs::File f = s_mnt_fs.fs->open(path, FILE_READ);
    if (!f)
    {
        return -1;
    }
    long sz = (long)(f.size());
    f.close();
    return sz;
}

static embed_bool fs_exists(const char *path)
{
    return s_mnt_fs.fs != EMBED_NULL && s_mnt_fs.fs->exists(path);
}

static embed_bool fs_remove(const char *path)
{
    return s_mnt_fs.fs != EMBED_NULL && s_mnt_fs.fs->remove(path);
}

static embed_bool fs_rename(const char *from, const char *to)
{
    return s_mnt_fs.fs != EMBED_NULL && s_mnt_fs.fs->rename(from, to);
}

static embed_bool fs_mkdir(const char *path)
{
    return s_mnt_fs.fs != EMBED_NULL && s_mnt_fs.fs->mkdir(path);
}

static embed_bool fs_rmdir(const char *path)
{
    return s_mnt_fs.fs != EMBED_NULL && s_mnt_fs.fs->rmdir(path);
}

static embed_bool fs_stat(const char *path, protocore_mnt_stat *out)
{
    if (s_mnt_fs.fs == EMBED_NULL || out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    fs::File f = s_mnt_fs.fs->open(path, FILE_READ);
    if (!f)
    {
        return EMBED_FALSE;
    }
    fill_stat(f, out);
    f.close();
    return EMBED_TRUE;
}

static int fs_opendir(const char *path)
{
    if (s_mnt_fs.fs == EMBED_NULL || path == EMBED_NULL)
    {
        return -1;
    }
    int h = slot_alloc();
    if (h < 0)
    {
        return -1;
    }
    s_mnt_fs.file[h] = s_mnt_fs.fs->open(path, FILE_READ);
    if (!s_mnt_fs.file[h] || !s_mnt_fs.file[h].isDirectory())
    {
        if (s_mnt_fs.file[h])
        {
            s_mnt_fs.file[h].close();
        }
        return -1;
    }
    s_mnt_fs.used[h] = EMBED_TRUE;
    return h;
}

static embed_bool fs_readdir(int h, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    if (!slot_ok(h) || out == EMBED_NULL || name == EMBED_NULL || name_cap == 0)
    {
        return EMBED_FALSE;
    }
    fs::File c = s_mnt_fs.file[h].openNextFile();
    if (!c)
    {
        return EMBED_FALSE; // end of directory
    }
    const char *base = base_name(c.name());
    embed_word bl = 0u;
    while (bl < name_cap && base[bl] != '\0')
    {
        bl++;
    }
    if (bl >= name_cap)
    {
        c.close();
        return EMBED_FALSE; // the caller's buffer cannot hold this name
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = (embed_u8 *)name, .at = (const embed_u8 *)base, .size = bl);
    name[bl] = '\0';
    fill_stat(c, out);
    c.close();
    return EMBED_TRUE;
}

static const protocore_mnt_backend s_fs_backend = {fs_open,  fs_read,   fs_write,   fs_close,  fs_seek,
                                                   fs_size,  fs_exists, fs_remove,  fs_rename, fs_mkdir,
                                                   fs_rmdir, fs_stat,   fs_opendir, fs_readdir};

const protocore_mnt_backend *protocore_mnt_fs(fs::FS *filesystem)
{
    s_mnt_fs.fs = filesystem;
    for (int h = 0; h < PROTOCORE_MNT_MAX_OPEN; h++)
    {
        s_mnt_fs.used[h] = EMBED_FALSE;
    }
    return &s_fs_backend;
}

#endif // PROTOCORE_ENABLE_MNT && ARDUINO
