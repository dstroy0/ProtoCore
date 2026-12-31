// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_file.c
 * @brief An open file of a LittleFS filesystem. See little_fs_file.h.
 *
 * A write into a large file makes a new list of blocks. The new list starts with the old blocks in front of the first
 * changed one. A block names the ones in front of it alone. The changed block and each block behind it are new.
 */

#include "server/storage/little_fs/little_fs_file/little_fs_file.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "clz/clz.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"

#define POINTER_BYTES 4u
#define FILE_MAX 0x7FFFFFFFu
#define SMALL_MAX 1022u
#define PART_BYTES 1024u // the octets of a copy at a time, behind the block in the cell

EMBED_STATIC_ASSERT(PART_BYTES <= PROTOCORE_LITTLE_FS_CHANGE && SMALL_MAX <= PROTOCORE_LITTLE_FS_CHANGE,
                    "the room behind the block takes a part of a copy, and a small file");

// The longest file that goes into its directory. The format wants one eighth of a block at most.
static embed_u32 small_max(const LittleFsFile *file)
{
    const embed_u32 eighth = file->store->tree.device->block_size / 8u;
    const embed_u32 most = PROTOCORE_LITTLE_FS_BUFFER < SMALL_MAX ? PROTOCORE_LITTLE_FS_BUFFER : SMALL_MAX;
    return eighth < most ? eighth : most;
}

// Tell the search for free blocks which blocks are in work. The new list goes up to the block in front of the one in
// work. The pointers of that one can still be in the buffer.
static void held_set(LittleFsFile *file)
{
    LittleFsHeld *const held = file->held;
    held->old_head = file->is_small || file->is_apart || file->size == 0u ? PROTOCORE_LITTLE_FS_NO_BLOCK : file->head;
    held->old_number =
        file->size == 0u ? 0u : protocore_little_fs_list_number(file->store->tree.device->block_size, file->size - 1u);
    held->block = file->is_new ? file->block : PROTOCORE_LITTLE_FS_NO_BLOCK;
    held->new_head = file->is_new && file->number != 0u ? file->before : PROTOCORE_LITTLE_FS_NO_BLOCK;
    held->new_number = file->number != 0u ? file->number - 1u : 0u;
}

// Take a free block, and erase it.
static embed_bool block_new(LittleFsFile *file, embed_u32 *block)
{
    const LittleFsDevice *const device = file->store->tree.device;
    while (EMBED_CALL(LittleFsStores.allocate, LittleFsStoreCfg, .store = file->store, .block = block))
    {
        if (device->erase(device->ctx, *block))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Program @p bytes octets and read them back. The draft is free, because no change of a directory is in work.
static embed_bool program_checked(LittleFsFile *file, embed_u32 block, embed_u32 at, const embed_u8 *src,
                                  embed_u32 bytes)
{
    const LittleFsDevice *const device = file->store->tree.device;
    embed_u8 *const back = file->store->commit.draft;
    return (embed_bool)(device->program(device->ctx, block, at, src, bytes) &&
                        device->read(device->ctx, block, at, back, bytes) &&
                        EMBED_CALL(memor.cmp, MemoriaCfg, .src = back, .other = src, .bytes = bytes) == 0);
}

// Copy the first @p bytes octets of the block in work to another block. The cell has them on the way.
static embed_bool block_copy(LittleFsFile *file, embed_u32 to, embed_u32 bytes)
{
    const LittleFsDevice *const device = file->store->tree.device;
    embed_u8 *const cell = file->store->tree.cell;
    file->store->tree.pair.end = 0u; // the cell has no pair now
    return (embed_bool)(bytes == 0u || (device->read(device->ctx, file->block, 0u, cell, bytes) &&
                                        program_checked(file, to, 0u, cell, bytes)));
}

// Write the buffer into the block in work. A block that does not take it is bad, and its data goes to another one.
static embed_bool buffer_out(LittleFsFile *file)
{
    const embed_u32 unit = file->store->tree.device->program_size;
    const embed_u32 bytes = ((file->fill + unit - 1u) / unit) * unit;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = file->buffer + file->fill, .bytes = bytes - file->fill, .val = 0xFFu);
    while (!program_checked(file, file->block, file->at, file->buffer, bytes))
    {
        embed_u32 next = PROTOCORE_LITTLE_FS_NO_BLOCK;
        do
        {
            if (!block_new(file, &next))
            {
                return EMBED_FALSE;
            }
        } while (!block_copy(file, next, file->at));
        file->block = next;
        held_set(file);
    }
    file->at += file->fill;
    file->fill = 0u;
    return EMBED_TRUE;
}

// Put octets into the block in work. The caller has the room for them in the block.
static embed_bool octets_put(LittleFsFile *file, const embed_u8 *src, embed_u32 bytes)
{
    embed_u32 done = 0u;
    while (done < bytes)
    {
        const embed_u32 room = PROTOCORE_LITTLE_FS_BUFFER - file->fill;
        const embed_u32 left = bytes - done;
        const embed_u32 take = left < room ? left : room;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = file->buffer + file->fill, .src = src + done, .bytes = take);
        file->fill += take;
        done += take;
        const embed_bool is_end = (embed_bool)(file->at + file->fill == file->store->tree.device->block_size);
        if ((file->fill == PROTOCORE_LITTLE_FS_BUFFER || is_end) && !buffer_out(file))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Start the block @p number of the new list behind @p before. Its first pointer goes to that block. The pointer x goes
// where the pointer x - 1 of the block of the pointer x - 1 goes.
static embed_bool block_start(LittleFsFile *file, embed_u32 number, embed_u32 before)
{
    const LittleFsDevice *const device = file->store->tree.device;
    if (!block_new(file, &file->block))
    {
        return EMBED_FALSE;
    }
    file->number = number;
    file->before = before;
    file->at = 0u;
    file->fill = 0u;
    file->is_new = EMBED_TRUE;
    held_set(file);
    if (number == 0u)
    {
        return EMBED_TRUE;
    }
    // Explicit cast: a count of zeros is 0 to 31 here
    const embed_u32 pointers = (embed_u32)EMBED_CALL(clz.trail, ClzCfg, .val = number) + 1u;
    embed_u32 to = before;
    for (embed_u32 one = 0u; one < pointers; one++)
    {
        if (one != 0u)
        {
            if (to >= device->block_count ||
                !device->read(device->ctx, to, POINTER_BYTES * (one - 1u), file->store->number, POINTER_BYTES))
            {
                return EMBED_FALSE;
            }
            to = little_fs_number_read(file->store->number, 0u);
        }
        little_fs_number_write(file->store->number, 0u, to);
        if (!octets_put(file, file->store->number, POINTER_BYTES))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Put octets behind the last new one, and start each block that they need.
static embed_bool list_put(LittleFsFile *file, const embed_u8 *src, embed_u32 bytes)
{
    const embed_u32 size = file->store->tree.device->block_size;
    embed_u32 done = 0u;
    while (done < bytes)
    {
        if (file->at + file->fill == size && !block_start(file, file->number + 1u, file->block))
        {
            return EMBED_FALSE;
        }
        const embed_u32 room = size - file->at - file->fill;
        const embed_u32 left = bytes - done;
        const embed_u32 take = left < room ? left : room;
        if (!octets_put(file, src + done, take))
        {
            return EMBED_FALSE;
        }
        done += take;
        file->end += take;
    }
    return EMBED_TRUE;
}

// Copy a part of the old content behind the last new octet. The end of the cell has it on the way, because a copy of a
// bad block takes the start.
static embed_bool list_copy(LittleFsFile *file, embed_u32 to)
{
    embed_u8 *const part = file->store->tree.cell + file->store->tree.device->block_size;
    while (file->end < to)
    {
        const embed_u32 left = to - file->end;
        const embed_u32 take = left < PART_BYTES ? left : PART_BYTES;
        file->store->tree.pair.end = 0u; // the cell has no pair now
        if (!EMBED_CALL(protocore_little_fs_list_read, LittleFsListCfg, .device = file->store->tree.device,
                        .cursor = &file->cursor, .head = file->head, .size = file->size, .place = file->end,
                        .dst = part, .bytes = take) ||
            !list_put(file, part, take))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Start a new list that has the old content in front of the octet @p place.
static embed_bool list_start(LittleFsFile *file, embed_u32 place)
{
    embed_u32 before = PROTOCORE_LITTLE_FS_NO_BLOCK;
    const embed_u32 number = protocore_little_fs_list_number(file->store->tree.device->block_size, place);
    const embed_u32 first = protocore_little_fs_list_first(file->store->tree.device->block_size, number);
    if (number != 0u)
    {
        // The last old block that stays: the one with the octet in front of the new block
        embed_u8 octet = 0u;
        if (!EMBED_CALL(protocore_little_fs_list_read, LittleFsListCfg, .device = file->store->tree.device,
                        .cursor = &file->cursor, .head = file->head, .size = file->size, .place = first - 1u,
                        .dst = &octet, .bytes = 1u))
        {
            return EMBED_FALSE;
        }
        before = file->cursor.block;
    }
    if (!block_start(file, number, before))
    {
        return EMBED_FALSE;
    }
    file->end = first;
    return list_copy(file, place);
}

// End the new list: the old content behind it, and the last buffer. It is the content of the file from then on.
static embed_bool list_end(LittleFsFile *file)
{
    if (!file->is_new)
    {
        return EMBED_TRUE;
    }
    if (!list_copy(file, file->size) || (file->fill != 0u && !buffer_out(file)))
    {
        return EMBED_FALSE;
    }
    file->head = file->block;
    file->size = file->end;
    file->cursor.block = PROTOCORE_LITTLE_FS_NO_BLOCK;
    file->is_new = EMBED_FALSE;
    file->fill = 0u;
    file->is_dirty = EMBED_TRUE;
    held_set(file);
    return EMBED_TRUE;
}

// End the new list for a call. A failure leaves a part of it, and the handle gives no more content.
static embed_bool list_ends(LittleFsFile *file)
{
    file->is_bad = (embed_bool)!list_end(file);
    return (embed_bool)!file->is_bad;
}

// A small file that grows goes into blocks. Its octets are in the buffer, and they are the start of the first block.
static embed_bool small_ends(LittleFsFile *file)
{
    const embed_u32 bytes = file->size;
    if (!block_new(file, &file->block))
    {
        return EMBED_FALSE;
    }
    file->is_small = EMBED_FALSE;
    file->is_new = EMBED_TRUE;
    file->number = 0u;
    file->before = PROTOCORE_LITTLE_FS_NO_BLOCK;
    file->at = 0u;
    file->fill = bytes;
    file->end = bytes;
    file->size = 0u; // no old content is on the flash
    held_set(file);
    return EMBED_TRUE;
}

// Find the octets of a file that is apart, in the cell. A change of the file by another handle, or a new file with its
// name, has another CRC. Thus a reader never mixes two versions.
static const embed_u8 *apart_find(LittleFsFile *file, const char *path)
{
    LittleFsEntry entry = {0};
    LittleFsTree *const tree = &file->store->tree;
    const embed_bool there =
        EMBED_CALL(LittleFsTrees.find, LittleFsTreeCfg, .tree = tree, .path = path, .entry = &entry);
    return there && entry.is_small && entry.size == file->size &&
                   little_fs_crc(tree->cell + entry.at, entry.size) == file->crc
               ? tree->cell + entry.at
               : EMBED_NULL;
}

// A write takes a file that is apart into blocks. The room behind the block has its octets on the way.
static embed_bool apart_ends(LittleFsFile *file, const char *path)
{
    const embed_u32 bytes = file->size;
    const embed_u8 *const octets = apart_find(file, path);
    embed_u8 *const part = file->store->tree.cell + file->store->tree.device->block_size;
    if (octets == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = part, .src = octets, .bytes = bytes);
    file->is_apart = EMBED_FALSE;
    file->size = 0u; // no old block is on the flash
    file->end = 0u;
    return (embed_bool)(block_start(file, 0u, PROTOCORE_LITTLE_FS_NO_BLOCK) && list_put(file, part, bytes));
}

embed_bool protocore_little_fs_file_open(const LittleFsFileCfg *args)
{
    LittleFsFile *const file = args->file;
    LittleFsEntry entry = {0};
    file->store = args->store;
    file->held = args->held;
    file->cursor.block = PROTOCORE_LITTLE_FS_NO_BLOCK;
    file->head = PROTOCORE_LITTLE_FS_NO_BLOCK;
    file->block = PROTOCORE_LITTLE_FS_NO_BLOCK;
    file->size = 0u;
    file->place = 0u;
    file->fill = 0u;
    file->number = 0u;
    file->is_small = EMBED_TRUE;
    file->is_new = EMBED_FALSE;
    file->is_dirty = EMBED_FALSE;
    file->is_bad = EMBED_FALSE;
    file->is_apart = EMBED_FALSE;
    file->can_write = args->writes;
    if (args->writes && PROTOCORE_LITTLE_FS_BUFFER % args->store->tree.device->program_size != 0u)
    {
        return EMBED_FALSE;
    }
    const embed_bool there = EMBED_CALL(LittleFsTrees.find, LittleFsTreeCfg, .tree = &args->store->tree,
                                        .path = args->path, .entry = &entry);
    if ((there && entry.is_dir) || (!there && !(args->makes && entry.is_absent)))
    {
        return EMBED_FALSE;
    }
    // A new file is in the directory from its open on. An old one has its content until the first sync.
    if (!there && !EMBED_CALL(LittleFsStores.put, LittleFsStoreCfg, .store = args->store, .path = args->path,
                              .type = PROTOCORE_LITTLE_FS_INLINE, .version = EMBED_TRUE))
    {
        return EMBED_FALSE;
    }
    if (!there || args->empties)
    {
        file->is_dirty = EMBED_TRUE;
        held_set(file);
        return EMBED_TRUE;
    }
    file->is_apart = (embed_bool)(entry.is_small && entry.size > PROTOCORE_LITTLE_FS_BUFFER);
    file->is_small = (embed_bool)(entry.is_small && !file->is_apart);
    file->size = entry.size;
    file->head = entry.head[0];
    file->crc = file->is_apart ? little_fs_crc(args->store->tree.cell + entry.at, entry.size) : 0u;
    held_set(file);
    return (embed_bool)(!file->is_small || EMBED_CALL(LittleFsTrees.read, LittleFsTreeCfg, .tree = &args->store->tree,
                                                      .entry = &entry, .dst = file->buffer, .bytes = entry.size));
}

embed_u32 protocore_little_fs_file_size(const LittleFsFile *file)
{
    return file->is_new && file->end > file->size ? file->end : file->size;
}

embed_bool protocore_little_fs_file_read(const LittleFsFileCfg *args)
{
    LittleFsFile *const file = args->file;
    // A read sees each octet that a write gave. Thus the new list ends first.
    if (file->is_bad || !list_ends(file) || file->place > file->size || args->bytes > file->size - file->place)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const octets = file->is_apart ? apart_find(file, args->path) : file->buffer;
    if (octets == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    if (file->is_small || file->is_apart)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = args->dst, .src = octets + file->place, .bytes = args->bytes);
    }
    else if (!EMBED_CALL(protocore_little_fs_list_read, LittleFsListCfg, .device = file->store->tree.device,
                         .cursor = &file->cursor, .head = file->head, .size = file->size, .place = file->place,
                         .dst = args->dst, .bytes = args->bytes))
    {
        return EMBED_FALSE;
    }
    else
    {
        // The octets are in the buffer of the caller
    }
    file->place += args->bytes;
    return EMBED_TRUE;
}

// Write into a small file that stays small.
static void small_write(LittleFsFile *file, const embed_u8 *src, embed_u32 bytes)
{
    if (file->place > file->size)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = file->buffer + file->size, .bytes = file->place - file->size,
                   .val = 0u);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = file->buffer + file->place, .src = src, .bytes = bytes);
    file->place += bytes;
    file->size = file->place > file->size ? file->place : file->size;
    file->is_dirty = EMBED_TRUE;
}

// Get the new list to the place of the handle: a list in work that ends there goes on, and each other one ends first.
static embed_bool list_at_place(LittleFsFile *file)
{
    if (file->is_new && file->end == file->place)
    {
        return EMBED_TRUE;
    }
    if (!list_end(file))
    {
        return EMBED_FALSE;
    }
    const embed_u32 start = file->place < file->size ? file->place : file->size;
    if (!list_start(file, start))
    {
        return EMBED_FALSE;
    }
    // The gap between the end of the file and the place
    embed_u8 *const zeros = file->store->tree.cell + file->store->tree.device->block_size;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = zeros, .bytes = PART_BYTES, .val = 0u);
    while (file->end < file->place)
    {
        const embed_u32 left = file->place - file->end;
        if (!list_put(file, zeros, left < PART_BYTES ? left : PART_BYTES))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

embed_bool protocore_little_fs_file_write(const LittleFsFileCfg *args)
{
    LittleFsFile *const file = args->file;
    if (file->is_bad || !file->can_write || file->place > FILE_MAX || args->bytes > FILE_MAX - file->place)
    {
        return EMBED_FALSE;
    }
    if (args->bytes == 0u)
    {
        return EMBED_TRUE;
    }
    if (file->is_small && file->place + args->bytes <= small_max(file))
    {
        small_write(file, args->src, args->bytes);
        return EMBED_TRUE;
    }
    // A write that fails leaves the old content on the flash. Thus no sync of this handle can follow it
    file->is_dirty = EMBED_TRUE;
    if (!EMBED_CALL(LittleFsStores.begin, LittleFsStoreCfg, .store = file->store) ||
        (file->is_small && !small_ends(file)) || (file->is_apart && !apart_ends(file, args->path)) ||
        !list_at_place(file) || !list_put(file, args->src, args->bytes))
    {
        file->is_bad = EMBED_TRUE;
        return EMBED_FALSE;
    }
    file->place += args->bytes;
    return EMBED_TRUE;
}

embed_bool protocore_little_fs_file_sync(const LittleFsFileCfg *args)
{
    LittleFsFile *const file = args->file;
    LittleFsStore *const store = file->store;
    if (!file->is_dirty)
    {
        return EMBED_TRUE;
    }
    if (file->is_bad || !EMBED_CALL(LittleFsStores.begin, LittleFsStoreCfg, .store = store) || !list_ends(file))
    {
        return EMBED_FALSE;
    }
    little_fs_number_write(store->time, 0u, args->time);
    little_fs_number_write(store->list, 0u, file->head);
    little_fs_number_write(store->list, 4u, file->size);
    // Explicit cast: a small file has 1022 octets at most
    const embed_u16 length = file->is_small ? (embed_u16)file->size : (embed_u16)PROTOCORE_LITTLE_FS_PAIR_BYTES;
    if (!EMBED_CALL(LittleFsStores.put, LittleFsStoreCfg, .store = store, .path = args->path,
                    .type = file->is_small ? PROTOCORE_LITTLE_FS_INLINE : PROTOCORE_LITTLE_FS_CTZ, .length = length,
                    .data = file->is_small ? file->buffer : store->list,
                    .attribute = args->time != 0u ? PROTOCORE_LITTLE_FS_TIME : 0u, .attribute_length = 4u,
                    .attribute_data = store->time, .version = EMBED_TRUE))
    {
        return EMBED_FALSE;
    }
    file->is_dirty = EMBED_FALSE;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_LITTLE_FS
