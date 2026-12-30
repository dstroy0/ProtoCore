// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// In-memory protocore_mnt_backend for the host tests.
//
// The file-serving code takes a protocore_mnt_backend, as every other store does. This fixture is a small
// registry of path, data and mtime entries behind that seam. A test points each entry at its own string
// literals. Thus the bytes are not copied, and a test can assert on the exact buffer that it supplied.
//
// It is NOT the RAM disk (server/storage/mnt_ram): that one keeps no clock and documents mtime as
// always 0, and the conditional-GET tests (Last-Modified / If-Modified-Since) need a real
// timestamp per file.
//
// Two knobs model the failures a real store has and memory does not: a short-read cap. Thus the
// paging loop is driven across several reads, and a path whose open is forced to fail.
//
// Reads come from the registry; writes land in one capture buffer a test reads back, because what
// an upload asserts is the bytes that reached the store, not where they were filed.

#ifndef PROTOCORE_MNT_MOCK_H
#define PROTOCORE_MNT_MOCK_H

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/storage/mnt/mnt.h"

#define MOCK_MNT_FILES 16
#define MOCK_MNT_HANDLES 8
#define MOCK_MNT_WRITE_CAP 8192

typedef struct
{
    const char *path;
    const embed_u8 *data;
    embed_word size;
    embed_u32 mtime;
} MockMntEntry;

typedef struct
{
    embed_bool open;
    int entry; ///< index into files[], or -1 for the legacy single file
    embed_word pos;
} MockMntHandle;

typedef struct
{
    MockMntEntry files[MOCK_MNT_FILES];
    int count;

    // Legacy single-file mode: when no path entry is registered, every open succeeds and yields
    // these bytes. Several tests only care about the body, not about which name produced it.
    const embed_u8 *one_data;
    embed_word one_size;
    embed_bool one_valid;

    embed_word read_limit;      ///< cap on one read(). Thus a caller has to loop
    const char *open_fail_path; ///< opening exactly this path returns -1

    // What a writer sent, kept whole so a test can compare the bytes it streamed. The store is the
    // resource here. Thus the fixture records the write and not the caller reporting it.
    embed_u8 wbuf[MOCK_MNT_WRITE_CAP];
    embed_word wlen;

    MockMntHandle h[MOCK_MNT_HANDLES];
} MockMntCtx;

// One instance for the whole program: the test registers files from its own translation unit and
// the code under test reads them from another. See the note on linkage in protocore_net_host.h.
// One definition per name across every TU that includes this, kept by the linker: selectany on
// PE/COFF, weak on ELF.
#ifndef PROTOCORE_HOST_SHARED
#if defined(_WIN32)
#define PROTOCORE_HOST_SHARED __declspec(selectany)
#else
#define PROTOCORE_HOST_SHARED __attribute__((weak))
#endif
#endif

PROTOCORE_HOST_SHARED MockMntCtx g_mock_mnt;

static inline int mock_mnt_find(const char *path)
{
    for (int i = 0; i < g_mock_mnt.count; i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (g_mock_mnt.files[i].path), .other = (path),
                         .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
        {
            return i;
        }
    }
    return -1;
}

static inline void mock_mnt_add(const char *path, const embed_u8 *data, embed_word size, embed_u32 mtime)
{
    if (g_mock_mnt.count < MOCK_MNT_FILES)
    {
        g_mock_mnt.files[g_mock_mnt.count].path = path;
        g_mock_mnt.files[g_mock_mnt.count].data = data;
        g_mock_mnt.files[g_mock_mnt.count].size = size;
        g_mock_mnt.files[g_mock_mnt.count].mtime = mtime;
        g_mock_mnt.count++;
    }
}

static inline void mock_mnt_add_text(const char *path, const char *text, embed_u32 mtime)
{
    mock_mnt_add(path, (const embed_u8 *)text,
                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX), mtime);
}

static inline void mock_mnt_set(const embed_u8 *data, embed_word size)
{
    g_mock_mnt.one_data = data;
    g_mock_mnt.one_size = size;
    g_mock_mnt.one_valid = EMBED_TRUE;
}

static inline void mock_mnt_set_text(const char *text)
{
    mock_mnt_set((const embed_u8 *)text,
                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX));
}

static inline void mock_mnt_clear(void)
{
    g_mock_mnt.one_data = EMBED_NULL;
    g_mock_mnt.one_size = 0;
    g_mock_mnt.one_valid = EMBED_FALSE;
}

static inline void mock_mnt_reset(void)
{
    g_mock_mnt.count = 0;
    mock_mnt_clear();
    g_mock_mnt.read_limit = (embed_word)-1;
    g_mock_mnt.open_fail_path = "";
    g_mock_mnt.wlen = 0;
    for (int i = 0; i < MOCK_MNT_HANDLES; i++)
    {
        g_mock_mnt.h[i].open = EMBED_FALSE;
    }
}

static inline void mock_mnt_read_limit(embed_word n)
{
    g_mock_mnt.read_limit = n;
}

static inline void mock_mnt_fail_open(const char *path)
{
    g_mock_mnt.open_fail_path = path;
}

// --- the backend ------------------------------------------------------------

static inline int mock_mnt_open(const char *path, int mode)
{
    if (g_mock_mnt.open_fail_path && g_mock_mnt.open_fail_path[0] &&
        (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .other = (g_mock_mnt.open_fail_path),
                     .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
    {
        return -1;
    }
    int e = mock_mnt_find(path);
    if (e < 0 && mode != (int)PROTOCORE_MNT_READ)
    {
        e = -1; // a write creates: the bytes land in the write capture, not in the registry
    }
    else if (e < 0 && (g_mock_mnt.count > 0 || !g_mock_mnt.one_valid))
    {
        return -1; // path-aware once anything is registered; otherwise the legacy single file
    }
    for (int i = 0; i < MOCK_MNT_HANDLES; i++)
    {
        if (!g_mock_mnt.h[i].open)
        {
            g_mock_mnt.h[i].open = EMBED_TRUE;
            g_mock_mnt.h[i].entry = e;
            g_mock_mnt.h[i].pos = 0;
            return i;
        }
    }
    return -1;
}

static inline const embed_u8 *mock_mnt_bytes(int entry, embed_word *size)
{
    if (entry >= 0)
    {
        *size = g_mock_mnt.files[entry].size;
        return g_mock_mnt.files[entry].data;
    }
    *size = g_mock_mnt.one_size;
    return g_mock_mnt.one_data;
}

static inline int mock_mnt_read(int handle, void *buf, embed_word n)
{
    if (handle < 0 || handle >= MOCK_MNT_HANDLES || !g_mock_mnt.h[handle].open)
    {
        return -1;
    }
    embed_word size = 0;
    const embed_u8 *src = mock_mnt_bytes(g_mock_mnt.h[handle].entry, &size);
    embed_word pos = g_mock_mnt.h[handle].pos;
    embed_word left = (pos < size) ? size - pos : 0;
    if (n > left)
    {
        n = left;
    }
    if (n > g_mock_mnt.read_limit)
    {
        n = g_mock_mnt.read_limit;
    }
    if (n > 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (src + pos), .bytes = (n));
        g_mock_mnt.h[handle].pos = pos + n;
    }
    return (int)n;
}

static inline int mock_mnt_write(int handle, const void *buf, embed_word n)
{
    if (handle < 0 || handle >= MOCK_MNT_HANDLES || !g_mock_mnt.h[handle].open)
    {
        return -1;
    }
    embed_word room = EMBED_SIZEOF(g_mock_mnt.wbuf) - g_mock_mnt.wlen;
    if (n > room)
    {
        n = room; // a full store short-writes; the caller sees the count it actually placed
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_mock_mnt.wbuf + g_mock_mnt.wlen), .src = (buf), .bytes = (n));
    g_mock_mnt.wlen += n;
    return (int)n;
}

/** @brief Bytes a writer sent since the last reset. */
static inline embed_word mock_mnt_written(void)
{
    return g_mock_mnt.wlen;
}

/** @brief Those bytes. */
static inline const embed_u8 *mock_mnt_wdata(void)
{
    return g_mock_mnt.wbuf;
}

static inline void mock_mnt_write_reset(void)
{
    g_mock_mnt.wlen = 0;
}

/** @brief Pre-fill the capture so only (cap - n) bytes of room are left, to drive a short write. */
static inline void mock_mnt_write_fill(embed_word n)
{
    g_mock_mnt.wlen = (n < EMBED_SIZEOF(g_mock_mnt.wbuf)) ? n : EMBED_SIZEOF(g_mock_mnt.wbuf);
}

static inline embed_bool mock_mnt_close(int handle)
{
    if (handle >= 0 && handle < MOCK_MNT_HANDLES)
    {
        g_mock_mnt.h[handle].open = EMBED_FALSE;
    }
    return EMBED_TRUE;
}

static inline embed_bool mock_mnt_seek(int handle, embed_u64 off)
{
    if (handle < 0 || handle >= MOCK_MNT_HANDLES || !g_mock_mnt.h[handle].open)
    {
        return EMBED_FALSE;
    }
    g_mock_mnt.h[handle].pos = (embed_word)off;
    return EMBED_TRUE;
}

static inline long mock_mnt_size(const char *path)
{
    int e = mock_mnt_find(path);
    if (e >= 0)
    {
        return (long)g_mock_mnt.files[e].size;
    }
    if (g_mock_mnt.count == 0 && g_mock_mnt.one_valid)
    {
        return (long)g_mock_mnt.one_size;
    }
    return -1;
}

static inline embed_bool mock_mnt_exists(const char *path)
{
    return mock_mnt_size(path) >= 0 ? EMBED_TRUE : EMBED_FALSE;
}

static inline embed_bool mock_mnt_stat(const char *path, protocore_mnt_stat *out)
{
    int e = mock_mnt_find(path);
    if (e >= 0)
    {
        out->is_dir = EMBED_FALSE;
        out->size = g_mock_mnt.files[e].size;
        out->mtime = g_mock_mnt.files[e].mtime;
        return EMBED_TRUE;
    }
    if (g_mock_mnt.count == 0 && g_mock_mnt.one_valid)
    {
        out->is_dir = EMBED_FALSE;
        out->size = g_mock_mnt.one_size;
        out->mtime = 0;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

static inline embed_bool mock_mnt_no_path(const char *path)
{
    (void)path;
    return EMBED_FALSE;
}

static inline embed_bool mock_mnt_no_rename(const char *from, const char *to)
{
    (void)from;
    (void)to;
    return EMBED_FALSE;
}

static inline int mock_mnt_opendir(const char *path)
{
    (void)path;
    return -1;
}

static inline embed_bool mock_mnt_readdir(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    (void)handle;
    (void)out;
    (void)name;
    (void)name_cap;
    return EMBED_FALSE;
}

PROTOCORE_HOST_SHARED const protocore_mnt_backend g_mock_mnt_backend = {
    mock_mnt_open,    mock_mnt_read,   mock_mnt_write,   mock_mnt_close,     mock_mnt_seek,
    mock_mnt_size,    mock_mnt_exists, mock_mnt_no_path, mock_mnt_no_rename, mock_mnt_no_path,
    mock_mnt_no_path, mock_mnt_stat,   mock_mnt_opendir, mock_mnt_readdir};

static inline const protocore_mnt_backend *mock_mnt(void)
{
    return &g_mock_mnt_backend;
}

#endif // PROTOCORE_MNT_MOCK_H
