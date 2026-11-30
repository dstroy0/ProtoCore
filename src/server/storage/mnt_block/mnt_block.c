// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file mnt_block.c
 * @brief The RAM block buffer of the mount. See mnt_block.h.
 *
 * Every function here has internal linkage except the two that the header names. The vtable entries are
 * fixed-signature, and they reach the state through the span of the module.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_MNT

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h"             // The persistent end that holds the state of this module.
#include "server/storage/filesystem/filesystem.h" // PROTOCORE_FS_BLOCK: the block of the store
#include "server/storage/mnt_block/mnt_block.h"

static_assert(PROTOCORE_FS_BLOCK > 0 && (PROTOCORE_FS_BLOCK & (PROTOCORE_FS_BLOCK - 1)) == 0,
              "PROTOCORE_FS_BLOCK is a power of two. Thus a block boundary of the file is a mask");

// The state of one handle of the store. A handle that is not a file of this layer goes to the store as it is.
typedef struct
{
    embed_bool open;      ///< a file handle that this layer buffers
    embed_bool dirty;     ///< the block holds bytes that are not in the store
    embed_bool failed;    ///< the store refused a write; the next call on the handle reports it
    uint32_t fill;        ///< the bytes of the block that are valid
    uint64_t start;       ///< the offset in the file of the first byte of the block
    uint64_t pos;         ///< the position that the caller sees
    uint64_t store_pos;   ///< the position of the store
} MntBlockFile;

// The store below, the state of each handle, and one block for each handle.
typedef struct
{
    const protocore_mnt_backend *store;
    protocore_mnt_backend vt; ///< the vtable of the pair; its sync is NULL where the store has none
    MntBlockFile file[PROTOCORE_MNT_MAX_OPEN];
    uint8_t block[PROTOCORE_MNT_MAX_OPEN][PROTOCORE_FS_BLOCK];
} MntBlockCtx;

#define MNT_BLOCK_OFF_CTX 0u
static_assert(MNT_BLOCK_OFF_CTX + sizeof(MntBlockCtx) <= PROTOCORE_MNT_BLOCK_BORROW,
              "PROTOCORE_MNT_BLOCK_BORROW is short of the module context - raise it in buffer_sizing.h");
static_assert(MNT_BLOCK_OFF_CTX % _Alignof(MntBlockCtx) == 0,
              "MNT_BLOCK_OFF_CTX is not a multiple of alignof(MntBlockCtx) - MNT_BLOCK_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define MNT_BLOCK_CTX(w) ((MntBlockCtx *)(void *)((w) + MNT_BLOCK_OFF_CTX))

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_MNT_BLOCK_BORROW persistent bytes
} MntBlockOwnCtx;
static MntBlockOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
ParsMemoriaeInternae(mnt_block_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MNT_BLOCK_BORROW));
LocusCarcerum(mnt_block_span_site, MMGR_MINIMUM_SECURITY(mnt_block_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_mnt_block_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&mnt_block_span_site.mnt_block_span_cells,
                                                             PROTOCORE_MNT_BLOCK_BORROW);
    }
    return s_own.span;
}

static MntBlockCtx *block_ctx(void)
{
    return MNT_BLOCK_CTX(protocore_mnt_block_span());
}

// True where @p h is a file handle that this layer buffers.
static embed_bool block_file(int h)
{
    return h >= 0 && h < PROTOCORE_MNT_MAX_OPEN && block_ctx()->file[h].open;
}

// Put the store at @p off. The store moves only where its position is not @p off already.
static embed_bool store_seek(int h, uint64_t off)
{
    MntBlockCtx *const ctx = block_ctx();
    MntBlockFile *const f = &ctx->file[h];
    if (f->store_pos == off)
    {
        return EMBED_TRUE;
    }
    if (!ctx->store->seek(h, off))
    {
        return EMBED_FALSE;
    }
    f->store_pos = off;
    return EMBED_TRUE;
}

// Write the block of @p h to the store where it holds bytes that are not there. @return false where the store
// refused them, now or before.
static embed_bool block_flush(int h)
{
    MntBlockCtx *const ctx = block_ctx();
    MntBlockFile *const f = &ctx->file[h];
    if (!f->dirty)
    {
        return !f->failed;
    }
    f->dirty = EMBED_FALSE;
    const uint32_t n = f->fill;
    f->fill = 0u;
    if (!store_seek(h, f->start))
    {
        f->failed = EMBED_TRUE;
        return EMBED_FALSE;
    }
    const int wrote = ctx->store->write(h, ctx->block[h], n);
    if (wrote > 0)
    {
        // Explicit cast widens the count, which the test above holds above 0
        f->store_pos += (uint64_t)wrote;
    }
    if (wrote != (int)n)
    {
        f->failed = EMBED_TRUE;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Write every block that holds bytes that are not in the store. A call that names a path, or reads, comes after this.
static void block_flush_all(void)
{
    for (int h = 0; h < PROTOCORE_MNT_MAX_OPEN; h++)
    {
        if (block_file(h))
        {
            (void)block_flush(h);
        }
    }
}

static int block_open(const char *path, int mode)
{
    MntBlockCtx *const ctx = block_ctx();
    block_flush_all();
    const int h = ctx->store->open(path, mode);
    if (h < 0 || h >= PROTOCORE_MNT_MAX_OPEN)
    {
        return h; // a handle past the table goes to the store as it is
    }
    MntBlockFile *const f = &ctx->file[h];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = f, .val = 0, .bytes = sizeof(*f));
    f->open = EMBED_TRUE;
    if ((protocore_mnt_mode)mode == PROTOCORE_MNT_APPEND)
    {
        // An append writes at the end of the file. Thus the positions start there.
        const long size = ctx->store->size(path);
        // Explicit cast widens the size, which the test holds at 0 or above
        f->pos = size > 0 ? (uint64_t)size : 0u;
        f->store_pos = f->pos;
    }
    return h;
}

static int block_read(int h, void *buf, size_t n)
{
    MntBlockCtx *const ctx = block_ctx();
    if (!block_file(h))
    {
        return ctx->store->read(h, buf, n);
    }
    block_flush_all();
    MntBlockFile *const f = &ctx->file[h];
    if (f->failed)
    {
        return -1;
    }
    uint8_t *const out = (uint8_t *)buf;
    size_t done = 0u;
    while (done < n)
    {
        // Bytes that the block holds already.
        if (f->fill != 0u && f->pos >= f->start && f->pos < f->start + f->fill)
        {
            // Explicit cast narrows the run, which the test above holds below the fill of one block
            const size_t have = (size_t)(f->start + f->fill - f->pos);
            const size_t take = have < n - done ? have : n - done;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + done, .src = ctx->block[h] + (f->pos - f->start),
                       .bytes = take);
            f->pos += take;
            done += take;
            continue;
        }
        // Whole aligned blocks go from the store to the caller directly.
        if ((f->pos & (PROTOCORE_FS_BLOCK - 1u)) == 0u && n - done >= PROTOCORE_FS_BLOCK)
        {
            const size_t want = (n - done) & ~(size_t)(PROTOCORE_FS_BLOCK - 1u);
            if (!store_seek(h, f->pos))
            {
                return done != 0u ? (int)done : -1;
            }
            const int got = ctx->store->read(h, out + done, want);
            if (got <= 0)
            {
                return done != 0u ? (int)done : got;
            }
            // Explicit casts widen the count of the read, which the test above holds above 0
            f->pos += (uint64_t)got;
            f->store_pos += (uint64_t)got;
            done += (size_t)got;
            if ((size_t)got < want)
            {
                break; // the end of the file
            }
            continue;
        }
        // The block that holds the position comes from the store once.
        const uint64_t first = f->pos & ~(uint64_t)(PROTOCORE_FS_BLOCK - 1u);
        f->fill = 0u;
        if (!store_seek(h, first))
        {
            return done != 0u ? (int)done : -1;
        }
        const int got = ctx->store->read(h, ctx->block[h], PROTOCORE_FS_BLOCK);
        if (got <= 0)
        {
            return done != 0u ? (int)done : got;
        }
        f->start = first;
        // Explicit casts widen the count of the read, which the test above holds above 0
        f->fill = (uint32_t)got;
        f->store_pos += (uint64_t)got;
        if (f->pos >= f->start + f->fill)
        {
            break; // the position is past the end of the file
        }
    }
    return (int)done;
}

static int block_write(int h, const void *buf, size_t n)
{
    MntBlockCtx *const ctx = block_ctx();
    if (!block_file(h))
    {
        return ctx->store->write(h, buf, n);
    }
    MntBlockFile *const f = &ctx->file[h];
    if (f->failed)
    {
        return -1;
    }
    if (!f->dirty)
    {
        f->fill = 0u; // a block of read bytes; the write starts a new one
    }
    else if (f->pos != f->start + f->fill && !block_flush(h))
    {
        return -1; // the write does not follow the block
    }
    const uint8_t *const in = (const uint8_t *)buf;
    size_t done = 0u;
    while (done < n)
    {
        if (!f->dirty)
        {
            f->start = f->pos;
            f->fill = 0u;
            // Whole aligned blocks go from the caller to the store directly.
            if ((f->pos & (PROTOCORE_FS_BLOCK - 1u)) == 0u && n - done >= PROTOCORE_FS_BLOCK)
            {
                const size_t want = (n - done) & ~(size_t)(PROTOCORE_FS_BLOCK - 1u);
                if (!store_seek(h, f->pos))
                {
                    f->failed = EMBED_TRUE;
                    return -1;
                }
                const int wrote = ctx->store->write(h, in + done, want);
                if (wrote > 0)
                {
                    // Explicit casts widen the count of the write, which the test above holds above 0
                    f->pos += (uint64_t)wrote;
                    f->store_pos += (uint64_t)wrote;
                }
                if (wrote != (int)want)
                {
                    f->failed = EMBED_TRUE;
                    return -1;
                }
                done += want;
                continue;
            }
        }
        // The block ends on a block boundary of the file.
        // Explicit cast narrows the offset in the block, which the mask holds below PROTOCORE_FS_BLOCK
        const uint32_t cap = PROTOCORE_FS_BLOCK - (uint32_t)(f->start & (PROTOCORE_FS_BLOCK - 1u));
        const size_t room = (size_t)(cap - f->fill);
        const size_t take = room < n - done ? room : n - done;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->block[h] + f->fill, .src = in + done, .bytes = take);
        // Explicit cast narrows the run, which the room of one block holds within 32 bits
        f->fill += (uint32_t)take;
        f->dirty = EMBED_TRUE;
        f->pos += take;
        done += take;
        if (f->fill == cap && !block_flush(h))
        {
            return -1;
        }
    }
    return (int)n;
}

static void block_close(int h)
{
    MntBlockCtx *const ctx = block_ctx();
    if (block_file(h))
    {
        (void)block_flush(h);
        ctx->file[h].open = EMBED_FALSE;
    }
    ctx->store->close(h);
}

// A seek to the position that the caller sees already keeps the block. Thus a run of writes that seeks before each one
// still gathers.
static embed_bool block_seek(int h, uint64_t off)
{
    MntBlockCtx *const ctx = block_ctx();
    if (!block_file(h))
    {
        return ctx->store->seek(h, off);
    }
    MntBlockFile *const f = &ctx->file[h];
    if (off == f->pos)
    {
        return !f->failed;
    }
    if (!block_flush(h) || !store_seek(h, off))
    {
        return EMBED_FALSE;
    }
    f->pos = off;
    return EMBED_TRUE;
}

static long block_size(const char *path)
{
    block_flush_all();
    return block_ctx()->store->size(path);
}

static embed_bool block_exists(const char *path)
{
    block_flush_all();
    return block_ctx()->store->exists(path);
}

static embed_bool block_remove(const char *path)
{
    block_flush_all();
    return block_ctx()->store->remove(path);
}

static embed_bool block_rename(const char *from, const char *to)
{
    block_flush_all();
    return block_ctx()->store->rename(from, to);
}

static embed_bool block_mkdir(const char *path)
{
    block_flush_all();
    return block_ctx()->store->mkdir(path);
}

static embed_bool block_rmdir(const char *path)
{
    block_flush_all();
    return block_ctx()->store->rmdir(path);
}

static embed_bool block_stat(const char *path, protocore_mnt_stat *out)
{
    block_flush_all();
    return block_ctx()->store->stat(path, out);
}

static int block_opendir(const char *path)
{
    block_flush_all();
    return block_ctx()->store->opendir(path);
}

static embed_bool block_readdir(int h, protocore_mnt_stat *out, char *name, size_t name_cap)
{
    return block_ctx()->store->readdir(h, out, name, name_cap);
}

// The block goes to the store, and then the store makes its own promise.
static embed_bool block_sync(int h)
{
    MntBlockCtx *const ctx = block_ctx();
    const embed_bool flushed = !block_file(h) || block_flush(h);
    return ctx->store->sync(h) && flushed;
}

const protocore_mnt_backend *protocore_mnt_block_over(const uint8_t *work)
{
    (void)work;
    const protocore_mnt_backend *const store = MntV.args.backend;
    uint8_t *const span = protocore_mnt_block_span();
    if (store == NULL || span == NULL)
    {
        return NULL;
    }
    MntBlockCtx *const ctx = MNT_BLOCK_CTX(span);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->file, .val = 0, .bytes = sizeof(ctx->file));
    ctx->store = store;
    const protocore_mnt_backend vt = {block_open,  block_read,   block_write,  block_close,  block_seek,
                                      block_size,  block_exists, block_remove, block_rename, block_mkdir,
                                      block_rmdir, block_stat,   block_opendir, block_readdir,
                                      store->sync != NULL ? block_sync : NULL};
    ctx->vt = vt;
    return &ctx->vt;
}

#endif // PROTOCORE_ENABLE_MNT
