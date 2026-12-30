// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mnt_ram.c
 * @brief The built-in RAM filesystem backend. See mnt_ram.h.
 *
 * Every function here has internal linkage except the two the table binds. Thus nothing in this
 * file can collide with a name anywhere else. The vtable entries are fixed-signature and reach
 * the pool directly.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_MNT

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/mnt_ram/mnt_ram.h"
#include "shared/octets/octets.h"

typedef struct
{
    embed_bool is_dir;
    char name[PROTOCORE_MNT_NAME_MAX];
    embed_word len;
    embed_u32 version; ///< of the content, for protocore_mnt_stat
    embed_u8 data[PROTOCORE_MNT_RAM_FILE_SIZE];
} RamFile;

typedef struct
{
    embed_bool open;
    embed_bool is_dir;
    int file;       ///< index into rf[]; for a directory cursor, -1 means the root
    embed_word pos; ///< file: byte offset. directory: the next rf[] index to examine.
    protocore_mnt_mode mode;
} RamHandle;

// All RAM-disk state in one owner with internal linkage: the file pool and the handle table. The RAM
// ops are fixed-signature vtable entries. Thus they reach it directly.
typedef struct
{
    // Which pool entries hold a file, one bit each. Thus the whole pool's answer fits in a register
    // and a free entry is one bit scan.
    embed_u32 used;
    embed_u32 version; ///< the last version that a file took
    RamFile rf[PROTOCORE_MNT_RAM_FILES];
    RamHandle rh[PROTOCORE_MNT_MAX_OPEN];
    // The new name of an entry that a directory rename moves. The rename builds it here, and then copies it.
    char moved[PROTOCORE_MNT_NAME_MAX];
} RamCtx;
static RamCtx s_mnt;

EMBED_STATIC_ASSERT(PROTOCORE_MNT_RAM_FILES > 0 && PROTOCORE_MNT_RAM_FILES <= 32,
                    "the RAM pool's occupancy is one 32-bit word, one bit per file");
#define PROTOCORE_MNT_RAM_BITS ((embed_u32)(((embed_u64)1 << PROTOCORE_MNT_RAM_FILES) - 1u))

static embed_bool ram_used(int i)
{
    return (s_mnt.used & (1u << i)) != 0;
}

static int ram_find(const char *name)
{
    for (int i = 0; i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        if (ram_used(i) && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = s_mnt.rf[i].name, .other = name,
                                      .cap = PROTOCORE_MNT_NAME_MAX, .ci = EMBED_FALSE))
        {
            return i;
        }
    }
    return -1;
}

// The length of the directory part of @p name: the octets before its last separator. A name in the root gives 0.
static embed_word ram_parent_len(const char *name)
{
    const char *const slash =
        EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = name, .cap = PROTOCORE_MNT_NAME_MAX, .byte = (embed_u8)'/');
    return (slash == EMBED_NULL) ? 0u : (embed_word)(slash - name);
}

// True when the directory of @p name exists. The root always exists. Any other directory is an entry with the flag.
// A filesystem makes a file or a directory only in a directory that exists, as POSIX does.
static embed_bool ram_parent_exists(const char *name)
{
    const embed_word plen = ram_parent_len(name);
    if (plen == 0)
    {
        return EMBED_TRUE;
    }
    for (int i = 0; i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        if (ram_used(i) && s_mnt.rf[i].is_dir &&
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_mnt.rf[i].name, .cap = PROTOCORE_MNT_NAME_MAX) == plen &&
            protocore_octets_eq(s_mnt.rf[i].name, name, plen))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// True when the entry @p name lies below the directory @p dir of length @p dlen, at any depth.
static embed_bool ram_below(const char *name, const char *dir, embed_word dlen)
{
    return EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = name, .other = dir, .cap = dlen, .ci = EMBED_FALSE) &&
           name[dlen] == '/';
}

static int ram_create(const char *name, embed_bool is_dir)
{
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = PROTOCORE_MNT_NAME_MAX + 1) >=
            PROTOCORE_MNT_NAME_MAX ||
        !ram_parent_exists(name))
    {
        return -1;
    }
    embed_u32 free_bits = ~s_mnt.used & PROTOCORE_MNT_RAM_BITS;
    if (free_bits == 0)
    {
        return -1;
    }
    int i = __builtin_ctz(free_bits);
    s_mnt.used |= (1u << i);
    s_mnt.rf[i].is_dir = is_dir;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_mnt.rf[i].name, .src = name,
               .cap = EMBED_SIZEOF(s_mnt.rf[i].name));
    s_mnt.rf[i].name[PROTOCORE_MNT_NAME_MAX - 1] = '\0';
    s_mnt.rf[i].len = 0;
    s_mnt.rf[i].version = 0u;
    return i;
}

static int ram_alloc_handle(void)
{
    for (int h = 0; h < PROTOCORE_MNT_MAX_OPEN; h++)
    {
        if (!s_mnt.rh[h].open)
        {
            return h;
        }
    }
    return -1;
}

static embed_bool ram_handle_ok(int h)
{
    return h >= 0 && h < PROTOCORE_MNT_MAX_OPEN && s_mnt.rh[h].open;
}

// The directory of a cursor, as a name prefix. The root is not a table entry. It always exists and holds each
// path. Thus it answers "/" without an entry.
static const char *ram_dirpath(const RamHandle *h)
{
    return (h->file < 0) ? "/" : s_mnt.rf[h->file].name;
}

// True if @p name lies directly in @p prefix (one level down, not deeper); @p rest gets the entry's
// own name. The root prefix is "/" and carries its own separator; any other prefix needs one.
static embed_bool ram_child_of(const char *name, const char *prefix, const char **rest)
{
    embed_word plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = prefix, .cap = PROTOCORE_MNT_NAME_MAX);
    if (!EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = name, .other = prefix, .cap = plen, .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    const char *tail = name + plen;
    if (plen > 1) // a non-root prefix does not include the separator
    {
        if (tail[0] != '/')
        {
            return EMBED_FALSE;
        }
        tail++;
    }
    if (tail[0] == '\0' ||
        EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tail, .cap = PROTOCORE_MNT_NAME_MAX - (embed_word)(tail - name),
                   .other = "/", .other_cap = EMBED_SIZEOF("/"), .ci = EMBED_FALSE) != EMBED_NULL)
    {
        return EMBED_FALSE; // the prefix itself, or something deeper than one level
    }
    *rest = tail;
    return EMBED_TRUE;
}

// The content of @p f changed.
static void ram_changed(RamFile *f)
{
    s_mnt.version++;
    f->version = s_mnt.version;
}

static int ram_open(const char *path, int mode)
{
    if (path == EMBED_NULL)
    {
        return -1;
    }
    const protocore_mnt_mode m = (protocore_mnt_mode)(mode); // the backend ABI carries mode as int
    int f = ram_find(path);
    if (f >= 0 && s_mnt.rf[f].is_dir)
    {
        return -1; // opendir opens a directory
    }
    if (m == PROTOCORE_MNT_READ || m == PROTOCORE_MNT_RDWR)
    {
        if (f < 0)
        {
            return -1; // both open a file that exists, and neither makes one
        }
    }
    else
    {
        if (f < 0)
        {
            f = ram_create(path, EMBED_FALSE);
        }
        if (f < 0)
        {
            return -1;
        }
        if (m == PROTOCORE_MNT_WRITE)
        {
            s_mnt.rf[f].len = 0;
            ram_changed(&s_mnt.rf[f]);
        }
    }
    int h = ram_alloc_handle();
    if (h < 0)
    {
        return -1; // handle pool exhausted
    }
    s_mnt.rh[h].open = EMBED_TRUE;
    s_mnt.rh[h].is_dir = EMBED_FALSE;
    s_mnt.rh[h].file = f;
    s_mnt.rh[h].mode = m;
    s_mnt.rh[h].pos = (m == PROTOCORE_MNT_APPEND) ? s_mnt.rf[f].len : 0;
    return h;
}

static int ram_read(int h, void *buf, embed_word n)
{
    if (!ram_handle_ok(h) || s_mnt.rh[h].is_dir)
    {
        return -1;
    }
    const RamFile *f = &s_mnt.rf[s_mnt.rh[h].file];
    embed_word avail = (s_mnt.rh[h].pos < f->len) ? (f->len - s_mnt.rh[h].pos) : 0;
    embed_word k = n < avail ? n : avail;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = f->data + s_mnt.rh[h].pos, .bytes = k);
    s_mnt.rh[h].pos += k;
    return (int)(k);
}

static int ram_write(int h, const void *buf, embed_word n)
{
    if (!ram_handle_ok(h) || s_mnt.rh[h].is_dir || s_mnt.rh[h].mode == PROTOCORE_MNT_READ)
    {
        return -1;
    }
    RamFile *f = &s_mnt.rf[s_mnt.rh[h].file];
    if (s_mnt.rh[h].mode == PROTOCORE_MNT_APPEND)
    {
        s_mnt.rh[h].pos = f->len; // each write of this mode goes to the end, whatever a seek did
    }
    embed_word cap =
        (s_mnt.rh[h].pos < PROTOCORE_MNT_RAM_FILE_SIZE) ? (PROTOCORE_MNT_RAM_FILE_SIZE - s_mnt.rh[h].pos) : 0;
    embed_word k = n < cap ? n : cap;
    if (k > 0u && s_mnt.rh[h].pos > f->len)
    {
        // A write behind the end leaves a gap. It reads as zero, and never as the octets of an earlier file.
        EMBED_CALL(memor.set, MemoriaCfg, .dst = f->data + f->len, .val = 0u, .bytes = s_mnt.rh[h].pos - f->len);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = f->data + s_mnt.rh[h].pos, .src = buf, .bytes = k);
    s_mnt.rh[h].pos += k;
    if (k > 0u)
    {
        ram_changed(f);
        f->len = s_mnt.rh[h].pos > f->len ? s_mnt.rh[h].pos : f->len;
    }
    return (int)(k);
}

static embed_bool ram_close(int h)
{
    if (!ram_handle_ok(h))
    {
        return EMBED_FALSE;
    }
    s_mnt.rh[h].open = EMBED_FALSE;
    return EMBED_TRUE; // a write puts its octets into the pool at once
}

static embed_bool ram_seek(int h, embed_u64 off)
{
    if (!ram_handle_ok(h) || s_mnt.rh[h].is_dir || off > PROTOCORE_MNT_RAM_FILE_SIZE)
    {
        return EMBED_FALSE;
    }
    s_mnt.rh[h].pos = (embed_word)(off);
    return EMBED_TRUE;
}

static long ram_size(const char *path)
{
    int f = ram_find(path);
    return (f < 0 || s_mnt.rf[f].is_dir) ? -1 : (long)(s_mnt.rf[f].len);
}

static embed_bool ram_exists(const char *path)
{
    return ram_find(path) >= 0;
}

// Delete one file. The accessor removes a directory and its members (protocore_fs_remove). It calls this for each
// file, and rmdir for each directory.
static embed_bool ram_remove(const char *path)
{
    int f = ram_find(path);
    if (f < 0 || s_mnt.rf[f].is_dir)
    {
        return EMBED_FALSE;
    }
    s_mnt.used &= ~(1u << f);
    return EMBED_TRUE;
}

static embed_bool ram_rename(const char *from, const char *to)
{
    if (from == EMBED_NULL || to == EMBED_NULL ||
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = to, .cap = PROTOCORE_MNT_NAME_MAX + 1) >= PROTOCORE_MNT_NAME_MAX)
    {
        return EMBED_FALSE;
    }
    const int f = ram_find(from);
    if (f < 0 || !ram_parent_exists(to))
    {
        return EMBED_FALSE;
    }
    const int dst = ram_find(to);
    if (dst == f)
    {
        return EMBED_TRUE; // the same entry: nothing moves
    }
    const embed_bool is_dir = s_mnt.rf[f].is_dir;
    const embed_word flen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = from, .cap = PROTOCORE_MNT_NAME_MAX);
    const embed_word tlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = to, .cap = PROTOCORE_MNT_NAME_MAX);
    if (is_dir && ram_below(to, from, flen))
    {
        return EMBED_FALSE; // a directory cannot move inside itself
    }
    if (dst >= 0)
    {
        // Only an entry of the same kind replaces a destination that exists, and a directory only while it is
        // empty. Otherwise the entries below it lose their directory.
        if (s_mnt.rf[dst].is_dir != is_dir)
        {
            return EMBED_FALSE;
        }
        for (int i = 0; is_dir && i < PROTOCORE_MNT_RAM_FILES; i++)
        {
            if (ram_used(i) && ram_below(s_mnt.rf[i].name, to, tlen))
            {
                return EMBED_FALSE;
            }
        }
    }
    // The entries below a directory move with it. Each new name must fit before any name changes. Thus a refusal
    // leaves the store as it was.
    for (int i = 0; is_dir && i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        if (ram_used(i) && ram_below(s_mnt.rf[i].name, from, flen) &&
            tlen + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_mnt.rf[i].name, .cap = PROTOCORE_MNT_NAME_MAX) -
                    flen >=
                PROTOCORE_MNT_NAME_MAX)
        {
            return EMBED_FALSE;
        }
    }
    if (dst >= 0)
    {
        s_mnt.used &= ~(1u << dst); // replace the destination
    }
    for (int i = 0; is_dir && i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        if (ram_used(i) && ram_below(s_mnt.rf[i].name, from, flen))
        {
            const embed_word rest =
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_mnt.rf[i].name + flen, .cap = PROTOCORE_MNT_NAME_MAX);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_mnt.moved, .src = to, .bytes = tlen);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_mnt.moved + tlen, .src = s_mnt.rf[i].name + flen, .bytes = rest);
            s_mnt.moved[tlen + rest] = '\0';
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_mnt.rf[i].name, .src = s_mnt.moved,
                       .cap = EMBED_SIZEOF(s_mnt.rf[i].name));
        }
    }
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_mnt.rf[f].name, .src = to, .cap = EMBED_SIZEOF(s_mnt.rf[f].name));
    s_mnt.rf[f].name[PROTOCORE_MNT_NAME_MAX - 1] = '\0';
    return EMBED_TRUE;
}

static embed_bool ram_mkdir(const char *path)
{
    if (path == EMBED_NULL || ram_find(path) >= 0)
    {
        return EMBED_FALSE; // already exists
    }
    return ram_create(path, EMBED_TRUE) >= 0;
}

static embed_bool ram_rmdir(const char *path)
{
    int d = ram_find(path);
    if (d < 0 || !s_mnt.rf[d].is_dir)
    {
        return EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        const char *rest = EMBED_NULL;
        if (i != d && ram_used(i) && ram_child_of(s_mnt.rf[i].name, s_mnt.rf[d].name, &rest))
        {
            return EMBED_FALSE; // not empty
        }
    }
    s_mnt.used &= ~(1u << d);
    return EMBED_TRUE;
}

// The RAM pool keeps no clock. Thus mtime is 0 - which protocore_mnt_stat states as the contract. A listing
// then formats a stable epoch and not an invented time.
static void ram_fill_stat(const RamFile *f, protocore_mnt_stat *out)
{
    out->is_dir = f->is_dir;
    out->size = f->is_dir ? 0 : (embed_u64)(f->len);
    out->mtime = 0;
    out->version = f->version;
}

static embed_bool ram_stat(const char *path, protocore_mnt_stat *out)
{
    if (path == EMBED_NULL || out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    if (path[0] == '/' && path[1] == '\0') // the root always exists and is a directory
    {
        out->is_dir = EMBED_TRUE;
        out->size = 0;
        out->mtime = 0;
        out->version = 0u;
        return EMBED_TRUE;
    }
    int f = ram_find(path);
    if (f < 0)
    {
        return EMBED_FALSE;
    }
    ram_fill_stat(&s_mnt.rf[f], out);
    return EMBED_TRUE;
}

static int ram_opendir(const char *path)
{
    if (path == EMBED_NULL)
    {
        return -1;
    }
    int d = -1; // the root
    if (!(path[0] == '/' && path[1] == '\0'))
    {
        d = ram_find(path);
        if (d < 0 || !s_mnt.rf[d].is_dir)
        {
            return -1;
        }
    }
    int h = ram_alloc_handle();
    if (h < 0)
    {
        return -1;
    }
    s_mnt.rh[h].open = EMBED_TRUE;
    s_mnt.rh[h].is_dir = EMBED_TRUE;
    s_mnt.rh[h].file = d;
    s_mnt.rh[h].pos = 0;
    return h;
}

static embed_bool ram_readdir(int h, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    if (!ram_handle_ok(h) || !s_mnt.rh[h].is_dir || out == EMBED_NULL || name == EMBED_NULL || name_cap == 0)
    {
        return EMBED_FALSE;
    }
    const char *prefix = ram_dirpath(&s_mnt.rh[h]);
    for (embed_word i = s_mnt.rh[h].pos; i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        const char *rest = EMBED_NULL;
        if (!ram_used((int)i) || !ram_child_of(s_mnt.rf[i].name, prefix, &rest))
        {
            continue;
        }
        embed_word rl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = rest, .cap = name_cap);
        if (rl >= name_cap)
        {
            continue; // the caller's buffer cannot hold this name - skip it and not truncate
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = rest, .bytes = rl);
        name[rl] = '\0';
        ram_fill_stat(&s_mnt.rf[i], out);
        s_mnt.rh[h].pos = i + 1;
        return EMBED_TRUE;
    }
    s_mnt.rh[h].pos = PROTOCORE_MNT_RAM_FILES;
    return EMBED_FALSE;
}

// sync is EMBED_NULL: the RAM disk has no medium to push bytes to. Thus it cannot promise durability and
// says so and not reporting a barrier it did not perform.
static const protocore_mnt_backend s_ram_backend = {ram_open,  ram_read,   ram_write,   ram_close,   ram_seek,
                                                    ram_size,  ram_exists, ram_remove,  ram_rename,  ram_mkdir,
                                                    ram_rmdir, ram_stat,   ram_opendir, ram_readdir, EMBED_NULL};

const protocore_mnt_backend *protocore_mnt_ram_backend(const embed_u8 *work)
{
    (void)work;
    return &s_ram_backend;
}

void protocore_mnt_ram_format(const embed_u8 *work)
{
    (void)work;

    s_mnt.used = 0; // the whole pool, one store and not a loop
    for (int h = 0; h < PROTOCORE_MNT_MAX_OPEN; h++)
    {
        s_mnt.rh[h].open = EMBED_FALSE;
    }
}

#endif // PROTOCORE_ENABLE_MNT
