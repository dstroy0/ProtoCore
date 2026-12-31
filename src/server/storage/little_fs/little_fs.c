// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs.c
 * @brief A LittleFS partition as a mount backend. See little_fs.h.
 */

#include "server/storage/little_fs/little_fs.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "ports/board_profiles/dram2_pools.h" // protocore_dram2_start: the zero of the state
#include "ports/little_fs_flash.h"
#include "server/core/worker/worker.h" // the borrow of the draft
#include "server/storage/little_fs/little_fs_file/little_fs_file.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"

EMBED_BEGIN_DECLS

EMBED_ENUM_BYTE(FsHandleKind, FS_FREE = 0, FS_FILE, FS_DIR);

typedef struct
{
    FsHandleKind kind;
    embed_bool gone;  ///< the name of the file went to another file, or away
    embed_bool begun; ///< a list gave an entry
    protocore_mnt_mode mode;
    char path[PROTOCORE_LITTLE_FS_PATH + EMBED_SIZEOF(embed_word)];
    LittleFsFile file; ///< of a list: its buffer has the last name, and @c fill the octets of it
} FsHandle;

// The open files of the one filesystem, and its flash
typedef struct
{
    FsHandle handle[PROTOCORE_MNT_MAX_OPEN];
    LittleFsDevice flash; ///< of protocore_little_fs_begin
} FsCtx;
static FsCtx s_fs PROTOCORE_POOL_PLACEMENT;

// The state of the filesystem, and the block in work with room for a change behind it.
typedef struct
{
    LittleFsStore store;
    embed_u8 cell[PROTOCORE_LITTLE_FS_CELL(PROTOCORE_LITTLE_FS_BLOCK)];
} FsCellsCtx;
PROTOCORE_PLACEMENT_LARGE(little_fs) static FsCellsCtx s_cells;

EMBED_STATIC_ASSERT(PROTOCORE_LITTLE_FS_BUFFER > PROTOCORE_LITTLE_FS_NAME_MAX,
                    "the buffer of a handle has the last name of a list");

EMBED_STATIC_ASSERT(PROTOCORE_LITTLE_FS_DRAFT(PROTOCORE_LITTLE_FS_BLOCK) + PROTOCORE_CELL_COST <=
                        PROTOCORE_PLAIN_WORK_LITTLE_FS,
                    "PROTOCORE_PLAIN_WORK_LITTLE_FS must cover the draft of a change");

// Borrow the second block that a change needs. A call that takes it gives it back before its return.
static embed_bool draft_take(void)
{
    s_cells.store.commit.draft = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(
        PROTOCORE_LITTLE_FS_DRAFT(PROTOCORE_LITTLE_FS_BLOCK), protocore_plain_owner());
    return (embed_bool)(s_cells.store.commit.draft != EMBED_NULL);
}

// Give the second block back. The result is @p good, which the call in the argument made with that block.
static embed_bool draft_give(embed_bool good)
{
    protocore_plain_guard()->buf_release(s_cells.store.commit.draft, protocore_plain_owner());
    s_cells.store.commit.draft = EMBED_NULL;
    return good;
}

static FsHandle *handle_of(int number, FsHandleKind kind)
{
    const embed_bool good = (embed_bool)(LittleFsV.backend != EMBED_NULL && number >= 0 &&
                                         number < PROTOCORE_MNT_MAX_OPEN && s_fs.handle[number].kind == kind);
    return good ? &s_fs.handle[number] : EMBED_NULL;
}

static int handle_take(void)
{
    for (int number = 0; LittleFsV.backend != EMBED_NULL && number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        if (s_fs.handle[number].kind == FS_FREE)
        {
            return number;
        }
    }
    return -1;
}

static embed_word path_bytes(const char *path)
{
    return path == EMBED_NULL ? PROTOCORE_LITTLE_FS_PATH
                              : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_LITTLE_FS_PATH);
}

static embed_bool entry_find(const char *path, LittleFsEntry *entry)
{
    return (embed_bool)(LittleFsV.backend != EMBED_NULL && path_bytes(path) < PROTOCORE_LITTLE_FS_PATH &&
                        EMBED_CALL(LittleFsTrees.find, LittleFsTreeCfg, .tree = &s_cells.store.tree, .path = path,
                                   .entry = entry));
}

static embed_u32 time_now(void)
{
    return LittleFsV.args.unix_time != EMBED_NULL ? LittleFsV.args.unix_time() : 0u;
}

// Fill the facts of an entry. The cell has its pair.
static void stat_fill(const LittleFsEntry *entry, protocore_mnt_stat *out)
{
    *out = (protocore_mnt_stat){.is_dir = entry->is_dir, .size = entry->size};
    if (entry->id == PROTOCORE_LITTLE_FS_NO_ID)
    {
        return;
    }
    out->mtime = protocore_little_fs_tree_number(&s_cells.store.tree, entry, PROTOCORE_LITTLE_FS_TIME);
    const embed_u32 version = protocore_little_fs_tree_number(&s_cells.store.tree, entry, PROTOCORE_LITTLE_FS_VERSION);
    // Another writer changes no version. The place and the size of its large file change.
    const embed_u32 other = entry->head[0] ^ (entry->size << 12) ^ out->mtime;
    const embed_u32 both = version ^ other;
    out->version = entry->is_dir ? 0u : (both != 0u ? both : 1u);
}

static embed_bool file_sync(FsHandle *handle)
{
    return (embed_bool)(!handle->file.is_dirty ||
                        (!handle->gone && draft_take() &&
                         draft_give(EMBED_CALL(LittleFsFiles.sync, LittleFsFileCfg, .file = &handle->file,
                                               .path = handle->path, .time = time_now()))));
}

// Tell if an open file with this path can write. Two writers of one file would lose the data of the first.
static embed_bool has_writer(const char *path, embed_word bytes)
{
    for (embed_u32 number = 0u; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        const FsHandle *const handle = &s_fs.handle[number];
        if (handle->kind == FS_FILE && handle->file.can_write && !handle->gone && handle->path[bytes] == '\0' &&
            EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = handle->path, .other = path, .cap = bytes) == bytes)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static int fs_open(const char *path, int mode)
{
    const int number = handle_take();
    const embed_word bytes = path_bytes(path);
    if (number < 0 || bytes >= PROTOCORE_LITTLE_FS_PATH || (mode != PROTOCORE_MNT_READ && has_writer(path, bytes)))
    {
        return -1;
    }
    FsHandle *const handle = &s_fs.handle[number];
    LittleFsHeld *const held = &s_cells.store.held[number];
    const embed_bool makes = (embed_bool)(mode == PROTOCORE_MNT_WRITE || mode == PROTOCORE_MNT_APPEND);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = handle->path, .src = path, .cap = PROTOCORE_LITTLE_FS_PATH);
    handle->gone = EMBED_FALSE;
    handle->mode = (protocore_mnt_mode)mode; // the backend takes a mode as an int
    // An open that can make the file changes its directory
    const embed_bool writes = (embed_bool)(mode != PROTOCORE_MNT_READ);
    if (writes && !draft_take())
    {
        return -1;
    }
    const embed_bool good = EMBED_CALL(LittleFsFiles.open, LittleFsFileCfg, .file = &handle->file,
                                       .store = &s_cells.store, .held = held, .path = path, .writes = writes,
                                       .makes = makes, .empties = (embed_bool)(mode == PROTOCORE_MNT_WRITE));
    if (writes)
    {
        (void)draft_give(good);
    }
    if (!good)
    {
        return -1;
    }
    held->is_open = EMBED_TRUE;
    handle->kind = FS_FILE;
    return number;
}

static int fs_read(int number, void *buf, embed_word n)
{
    FsHandle *const handle = handle_of(number, FS_FILE);
    if (handle == EMBED_NULL || buf == EMBED_NULL)
    {
        return -1;
    }
    LittleFsFile *const file = &handle->file;
    const embed_u32 size = protocore_little_fs_file_size(file);
    const embed_u32 left = file->place < size ? size - file->place : 0u;
    // Explicit cast: a file has 2^31 - 1 octets at most
    const embed_u32 take = n < left ? (embed_u32)n : left;
    if (take == 0u)
    {
        return 0;
    }
    // The read of a handle with new content puts the rest of it on the flash first
    const embed_bool ends = file->is_new;
    if (ends && !draft_take())
    {
        return -1;
    }
    const embed_bool good = EMBED_CALL(LittleFsFiles.read, LittleFsFileCfg, .file = file, .path = handle->path,
                                       .dst = (embed_u8 *)buf, .bytes = take);
    if (ends)
    {
        (void)draft_give(good);
    }
    return good ? (int)take : -1; // explicit cast: see above
}

static int fs_write(int number, const void *buf, embed_word n)
{
    FsHandle *const handle = handle_of(number, FS_FILE);
    if (handle == EMBED_NULL || buf == EMBED_NULL || n > 0x7FFFFFFFu)
    {
        return -1;
    }
    if (handle->mode == PROTOCORE_MNT_APPEND)
    {
        handle->file.place = protocore_little_fs_file_size(&handle->file);
    }
    if (!draft_take())
    {
        handle->file.is_bad =
            EMBED_TRUE; // a file with a write that is not there must not take the place of the old one
        return -1;
    }
    // Explicit casts: the count is below 2^31
    return draft_give(EMBED_CALL(LittleFsFiles.write, LittleFsFileCfg, .file = &handle->file, .path = handle->path,
                                 .src = (const embed_u8 *)buf, .bytes = (embed_u32)n))
               ? (int)n
               : -1;
}

static embed_bool fs_sync(int number)
{
    FsHandle *const handle = handle_of(number, FS_FILE);
    return (embed_bool)(handle != EMBED_NULL && !handle->file.is_bad && file_sync(handle));
}

static embed_bool fs_close(int number)
{
    FsHandle *const handle = handle_of(number, FS_FILE);
    if (handle == EMBED_NULL)
    {
        FsHandle *const list = handle_of(number, FS_DIR);
        if (list != EMBED_NULL)
        {
            list->kind = FS_FREE;
        }
        return (embed_bool)(list != EMBED_NULL);
    }
    const embed_bool good = (embed_bool)(!handle->file.is_bad && file_sync(handle));
    handle->kind = FS_FREE;
    s_cells.store.held[number].is_open = EMBED_FALSE;
    return good;
}

static embed_bool fs_seek(int number, embed_u64 off)
{
    FsHandle *const handle = handle_of(number, FS_FILE);
    if (handle == EMBED_NULL || off > 0x7FFFFFFFu)
    {
        return EMBED_FALSE;
    }
    handle->file.place = (embed_u32)off; // explicit cast: the test above bounds it
    return EMBED_TRUE;
}

static embed_bool fs_stat(const char *path, protocore_mnt_stat *out)
{
    LittleFsEntry entry = {0};
    if (out == EMBED_NULL || !entry_find(path, &entry))
    {
        return EMBED_FALSE;
    }
    stat_fill(&entry, out);
    return EMBED_TRUE;
}

static long fs_size(const char *path)
{
    LittleFsEntry entry = {0};
    return entry_find(path, &entry) && !entry.is_dir ? (long)entry.size : -1; // explicit cast: 2^31 - 1 at most
}

static embed_bool fs_exists(const char *path)
{
    LittleFsEntry entry = {0};
    return entry_find(path, &entry);
}

// The octets of @p path at the start of the path of a handle, or 0 where the handle is not at @p path and not under it.
static embed_word path_covers(const char *path, const FsHandle *handle)
{
    const embed_word bytes = path_bytes(path);
    const embed_word same = EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = handle->path, .other = path, .cap = bytes);
    return same == bytes && (handle->path[bytes] == '\0' || handle->path[bytes] == '/') ? bytes : 0u;
}

// Tell the open files that the name @p path goes away.
static void handles_lose(const char *path)
{
    for (embed_u32 number = 0u; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        FsHandle *const handle = &s_fs.handle[number];
        if (handle->kind == FS_FILE && path_covers(path, handle) != 0u)
        {
            handle->gone = EMBED_TRUE;
        }
    }
}

// Give the open files under @p from their new path. A path that gets too long loses its file.
static void handles_move(const char *from, const char *to)
{
    const embed_word added = path_bytes(to);
    for (embed_u32 number = 0u; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        FsHandle *const handle = &s_fs.handle[number];
        const embed_word taken = handle->kind != FS_FREE && !handle->gone ? path_covers(from, handle) : 0u;
        if (taken == 0u)
        {
            continue;
        }
        const embed_word rest = path_bytes(handle->path) - taken + 1u; // with its NUL
        if (added + rest > PROTOCORE_LITTLE_FS_PATH)
        {
            handle->gone = EMBED_TRUE;
            continue;
        }
        if (added > taken)
        {
            EMBED_CALL(memor.move_up, MemoriaCfg, .dst = handle->path + added, .src = handle->path + taken,
                       .bytes = rest);
        }
        else
        {
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = handle->path + added, .src = handle->path + taken,
                       .bytes = rest);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = handle->path, .src = to, .bytes = added);
    }
}

static embed_bool entry_remove(const char *path, embed_bool is_dir)
{
    LittleFsEntry entry = {0};
    if (!entry_find(path, &entry) || entry.is_dir != is_dir || !draft_take() ||
        !draft_give(EMBED_CALL(LittleFsStores.remove, LittleFsStoreCfg, .store = &s_cells.store, .path = path)))
    {
        return EMBED_FALSE;
    }
    handles_lose(path);
    return EMBED_TRUE;
}

static embed_bool fs_remove(const char *path)
{
    return entry_remove(path, EMBED_FALSE);
}

static embed_bool fs_rmdir(const char *path)
{
    return entry_remove(path, EMBED_TRUE);
}

static embed_bool fs_mkdir(const char *path)
{
    return (embed_bool)(LittleFsV.backend != EMBED_NULL && path_bytes(path) < PROTOCORE_LITTLE_FS_PATH &&
                        draft_take() &&
                        draft_give(
                            EMBED_CALL(LittleFsStores.mkdir, LittleFsStoreCfg, .store = &s_cells.store, .path = path)));
}

static embed_bool fs_rename(const char *from, const char *to)
{
    LittleFsEntry entry = {0};
    LittleFsEntry target = {0};
    if (path_bytes(to) >= PROTOCORE_LITTLE_FS_PATH || !entry_find(from, &entry))
    {
        return EMBED_FALSE;
    }
    const embed_bool there = entry_find(to, &target);
    const embed_bool is_same = (embed_bool)(there && entry.id == target.id && entry.block[0] == target.block[0]);
    if (!draft_take() || !draft_give(EMBED_CALL(LittleFsStores.rename, LittleFsStoreCfg, .store = &s_cells.store,
                                                .path = from, .to = to)))
    {
        return EMBED_FALSE;
    }
    if (!is_same)
    {
        handles_lose(to);
        handles_move(from, to);
    }
    return EMBED_TRUE;
}

static int fs_opendir(const char *path)
{
    LittleFsEntry entry = {0};
    const int number = handle_take();
    if (number < 0 || !entry_find(path, &entry) || !entry.is_dir)
    {
        return -1;
    }
    FsHandle *const handle = &s_fs.handle[number];
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = handle->path, .src = path, .cap = PROTOCORE_LITTLE_FS_PATH);
    handle->kind = FS_DIR;
    handle->gone = EMBED_FALSE;
    handle->begun = EMBED_FALSE;
    handle->file.fill = 0u;
    return number;
}

// A list goes on behind the last name that it gave. Thus a change of the directory between two calls hides no entry.
static embed_bool fs_readdir(int number, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    FsHandle *const handle = handle_of(number, FS_DIR);
    LittleFsEntry dir = {0};
    LittleFsEntry entry = {0};
    if (handle == EMBED_NULL || out == EMBED_NULL || name == EMBED_NULL || !entry_find(handle->path, &dir) ||
        !dir.is_dir)
    {
        return EMBED_FALSE;
    }
    LittleFsFile *const last = &handle->file;
    if (!protocore_little_fs_tree_after(&s_cells.store.tree, &dir, (const char *)last->buffer,
                                        handle->begun ? last->fill : 0u, &entry) ||
        entry.name_length >= name_cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = s_cells.cell + entry.name_at, .bytes = entry.name_length);
    name[entry.name_length] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = last->buffer, .src = name, .bytes = entry.name_length);
    last->fill = entry.name_length;
    handle->begun = EMBED_TRUE;
    stat_fill(&entry, out);
    return EMBED_TRUE;
}

static const protocore_mnt_backend s_backend = {
    .open = fs_open,
    .read = fs_read,
    .write = fs_write,
    .close = fs_close,
    .seek = fs_seek,
    .size = fs_size,
    .exists = fs_exists,
    .remove = fs_remove,
    .rename = fs_rename,
    .mkdir = fs_mkdir,
    .rmdir = fs_rmdir,
    .stat = fs_stat,
    .opendir = fs_opendir,
    .readdir = fs_readdir,
    .sync = fs_sync,
};

// --- the entries
// ----------------------------------------------------------------------------------------------------------

static embed_bool state_begin(void)
{
    const LittleFsDevice *const device = LittleFsV.args.device;
    protocore_dram2_start(); // the zero of the state, on a die that has it there
    LittleFsV.ok = EMBED_FALSE;
    LittleFsV.blank = EMBED_FALSE;
    LittleFsV.backend = EMBED_NULL;
    for (embed_u32 number = 0u; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        s_fs.handle[number].kind = FS_FREE;
        s_cells.store.held[number].is_open = EMBED_FALSE;
    }
    s_cells.store.tree.device = device;
    s_cells.store.tree.cell = s_cells.cell;
    s_cells.store.commit.draft = EMBED_NULL;
    return (embed_bool)(device != EMBED_NULL && device->block_size <= PROTOCORE_LITTLE_FS_BLOCK &&
                        device->block_size >= PROTOCORE_LITTLE_FS_BLOCK_MIN && device->block_count >= 4u &&
                        device->program_size != 0u && device->block_size % device->program_size == 0u);
}

// Tell if the block @p block has one value in each octet, as an erase leaves it.
static embed_bool block_is_erased(embed_u32 block)
{
    const LittleFsDevice *const device = LittleFsV.args.device;
    if (!device->read(device->ctx, block, 0u, s_cells.cell, device->block_size))
    {
        return EMBED_FALSE;
    }
    const embed_u8 first = s_cells.cell[0];
    return (embed_bool)((first == 0xFFu || first == 0u) &&
                        EMBED_CALL(memor.run, MemoriaCfg, .src = s_cells.cell, .val = first,
                                   .bytes = device->block_size) == device->block_size);
}

void protocore_little_fs_mount(const embed_u8 *work)
{
    (void)work;
    if (!state_begin())
    {
        return;
    }
    if (!draft_take())
    {
        return; // a mount that did not run says nothing about the flash, and thus it is not blank
    }
    LittleFsV.ok = draft_give(EMBED_CALL(LittleFsStores.mount, LittleFsStoreCfg, .store = &s_cells.store));
    LittleFsV.blank = (embed_bool)(!LittleFsV.ok && block_is_erased(0u) && block_is_erased(1u));
    LittleFsV.backend = LittleFsV.ok ? &s_backend : EMBED_NULL;
}

void protocore_little_fs_format(const embed_u8 *work)
{
    (void)work;
    if (!state_begin())
    {
        return;
    }
    LittleFsV.ok = (embed_bool)(draft_take() && draft_give(EMBED_CALL(LittleFsStores.format, LittleFsStoreCfg,
                                                                      .store = &s_cells.store)));
    LittleFsV.backend = LittleFsV.ok ? &s_backend : EMBED_NULL;
}

void protocore_little_fs_unmount(const embed_u8 *work)
{
    (void)work;
    LittleFsV.ok = EMBED_TRUE;
    for (int number = 0; LittleFsV.backend != EMBED_NULL && number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        const embed_bool good = (embed_bool)(s_fs.handle[number].kind == FS_FREE || fs_close(number));
        LittleFsV.ok = (embed_bool)(LittleFsV.ok && good);
    }
    LittleFsV.backend = EMBED_NULL;
}

void protocore_little_fs_usage(const embed_u8 *work)
{
    (void)work;
    embed_u32 block = 0u;
    embed_u32 count = 0u;
    LittleFsV.blocks = 0u;
    LittleFsV.used = 0u;
    LittleFsV.ok = EMBED_FALSE;
    if (LittleFsV.backend == EMBED_NULL || !draft_take())
    {
        return;
    }
    LittleFsV.ok = EMBED_CALL(LittleFsStores.begin, LittleFsStoreCfg, .store = &s_cells.store);
    if (!LittleFsV.ok)
    {
        (void)draft_give(EMBED_FALSE);
        return;
    }
    LittleFsV.blocks = s_cells.store.tree.device->block_count;
    while (EMBED_CALL(LittleFsStores.allocate, LittleFsStoreCfg, .store = &s_cells.store, .block = &block))
    {
        count++; // a free block that no change takes stays free
    }
    (void)draft_give(EMBED_TRUE);
    LittleFsV.used = LittleFsV.blocks - count;
}

const protocore_mnt_backend *protocore_little_fs_begin(const char *where, embed_bool format)
{
    if (where == EMBED_NULL || !protocore_little_fs_flash(where, &s_fs.flash))
    {
        return EMBED_NULL;
    }
    LittleFsV.args.device = &s_fs.flash;
    LittleFs.mount(EMBED_NULL);
    if (!LittleFsV.ok && (format || LittleFsV.blank))
    {
        LittleFs.format(EMBED_NULL);
    }
    return LittleFsV.backend;
}

/** @brief The operands and the outcome. */
LittleFsVars LittleFsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
