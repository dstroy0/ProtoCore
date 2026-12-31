// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_tree.c
 * @brief The directories of the LittleFS format, version 2. See little_fs_tree.h.
 */

#include "server/storage/little_fs/little_fs_tree/little_fs_tree.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"

// The superblock: the magic is its name, and six numbers are its data.
#define SUPER_MAGIC "littlefs"
#define SUPER_MAGIC_BYTES 8u
#define SUPER_BYTES 24u
#define VERSION_MAJOR 2u
#define VERSION_MINOR 1u
#define FILE_MAX 0x7FFFFFFFu
#define ATTR_MAX 1022u

static embed_bool same_pair(const embed_u32 *one, const embed_u32 *other)
{
    return (embed_bool)((one[0] == other[0] && one[1] == other[1]) || (one[0] == other[1] && one[1] == other[0]));
}

// Get the pair @p block into the cell. A pair that is there already needs no read.
static embed_bool pair_get(LittleFsTree *tree, const embed_u32 *block)
{
    if (tree->pair.end != 0u && same_pair(tree->pair.block, block))
    {
        return EMBED_TRUE;
    }
    const embed_bool there = EMBED_CALL(LittleFsPairs.fetch, LittleFsPairCfg, .device = tree->device,
                                        .cell = tree->cell, .pair = &tree->pair, .first = block[0], .second = block[1]);
    if (!there)
    {
        tree->pair.end = 0u;
    }
    return there;
}

static embed_bool tag_get(LittleFsTree *tree, embed_u16 type_mask, embed_u16 type, embed_u16 id, LittleFsTag *tag)
{
    return EMBED_CALL(LittleFsPairs.newest, LittleFsPairCfg, .cell = tree->cell, .pair = &tree->pair, .mask = type_mask,
                      .type = type, .id = id, .found = tag);
}

// A rename that lost its power between its two commits leaves the file at two places. The old one does not count.
static embed_bool moved_away(const LittleFsTree *tree, embed_u32 id)
{
    return (embed_bool)(((tree->state >> 20) & PROTOCORE_LITTLE_FS_GROUP) != 0u &&
                        ((tree->state >> 10) & PROTOCORE_LITTLE_FS_NO_ID) == id &&
                        same_pair(tree->pair.block, tree->moved));
}

// Fill @p entry for the file @p id of the pair in the cell. @p name is its name tag.
static embed_bool entry_fill(LittleFsTree *tree, const LittleFsTag *name, LittleFsEntry *entry)
{
    LittleFsTag tag = {0};
    if (!tag_get(tree, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_STRUCT, name->id, &tag))
    {
        return EMBED_FALSE;
    }
    *entry = (LittleFsEntry){.block = {tree->pair.block[0], tree->pair.block[1]},
                             .size = tag.length,
                             .at = tag.at,
                             .name_at = name->at,
                             .name_length = name->length,
                             .id = name->id,
                             .is_dir = (embed_bool)(name->type == PROTOCORE_LITTLE_FS_DIR),
                             .is_small = (embed_bool)(tag.type == PROTOCORE_LITTLE_FS_INLINE)};
    if (entry->is_small)
    {
        return (embed_bool)!entry->is_dir;
    }
    if (tag.length != PROTOCORE_LITTLE_FS_PAIR_BYTES ||
        entry->is_dir != (embed_bool)(tag.type == PROTOCORE_LITTLE_FS_STRUCT))
    {
        return EMBED_FALSE;
    }
    entry->head[0] = little_fs_number_read(tree->cell, tag.at);
    entry->head[1] = little_fs_number_read(tree->cell, tag.at + 4u);
    entry->size = entry->is_dir ? 0u : entry->head[1];
    return EMBED_TRUE;
}

// Read the superblock of the pair in the cell, if it has one. EMBED_FALSE for one that this code cannot use.
static embed_bool super_read(LittleFsTree *tree, embed_bool *found)
{
    LittleFsTag tag = {0};
    if (!tag_get(tree, PROTOCORE_LITTLE_FS_WHOLE, PROTOCORE_LITTLE_FS_SUPER, 0u, &tag))
    {
        return EMBED_TRUE;
    }
    if (tag.length != SUPER_MAGIC_BYTES || EMBED_CALL(memor.cmp, MemoriaCfg, .src = tree->cell + tag.at,
                                                      .other = SUPER_MAGIC, .bytes = SUPER_MAGIC_BYTES) != 0)
    {
        return EMBED_FALSE;
    }
    if (!tag_get(tree, PROTOCORE_LITTLE_FS_WHOLE, PROTOCORE_LITTLE_FS_INLINE, 0u, &tag) || tag.length < SUPER_BYTES)
    {
        return EMBED_FALSE;
    }
    tree->root[0] = tree->pair.block[0];
    tree->root[1] = tree->pair.block[1];
    tree->version = little_fs_number_read(tree->cell, tag.at);
    tree->name_max = little_fs_number_read(tree->cell, tag.at + 12u);
    tree->file_max = little_fs_number_read(tree->cell, tag.at + 16u);
    tree->attr_max = little_fs_number_read(tree->cell, tag.at + 20u);
    *found = EMBED_TRUE;
    return (embed_bool)((tree->version >> 16) == VERSION_MAJOR && (tree->version & 0xFFFFu) <= VERSION_MINOR &&
                        little_fs_number_read(tree->cell, tag.at + 4u) == tree->device->block_size &&
                        little_fs_number_read(tree->cell, tag.at + 8u) == tree->device->block_count &&
                        tree->name_max <= PROTOCORE_LITTLE_FS_NAME_MAX && tree->file_max <= FILE_MAX &&
                        tree->attr_max <= ATTR_MAX);
}

embed_bool protocore_little_fs_tree_mount(const LittleFsTreeCfg *args)
{
    LittleFsTree *const tree = args->tree;
    LittleFsPlace at = {.block = {0u, 1u}};
    embed_bool found = EMBED_FALSE;
    tree->pair.end = 0u;
    tree->state = 0u;
    tree->seed = 0u;
    tree->moved[0] = 0u;
    tree->moved[1] = 0u;
    // A block is in one pair. Thus a chain with more pairs than this goes in a circle.
    for (embed_u32 left = tree->device->block_count / 2u; at.block[0] != PROTOCORE_LITTLE_FS_NO_BLOCK; left--)
    {
        LittleFsTag tag = {0};
        if (left == 0u || !pair_get(tree, at.block) || !super_read(tree, &found))
        {
            return EMBED_FALSE;
        }
        if (tag_get(tree, PROTOCORE_LITTLE_FS_WHOLE, PROTOCORE_LITTLE_FS_MOVE, PROTOCORE_LITTLE_FS_NO_ID, &tag) &&
            tag.length == PROTOCORE_LITTLE_FS_STATE_BYTES)
        {
            tree->state ^= little_fs_number_read(tree->cell, tag.at);
            tree->moved[0] ^= little_fs_number_read(tree->cell, tag.at + 4u);
            tree->moved[1] ^= little_fs_number_read(tree->cell, tag.at + 8u);
        }
        tree->seed ^= (tree->pair.revision * 0x9E3779B1u) + tree->pair.end;
        at.block[0] = tree->pair.tail[0];
        at.block[1] = tree->pair.tail[1];
    }
    return found;
}

// Find the name of @p length octets in tree->name, in the directory with the first pair @p block. The names are in
// order from pair to pair. Thus the search ends at the first pair with a name behind the wanted one.
static embed_bool name_find(LittleFsTree *tree, const embed_u32 *block, embed_word length, LittleFsEntry *entry)
{
    LittleFsTag tag = {0};
    LittleFsPlace at = {.block = {block[0], block[1]}};
    for (embed_u32 left = tree->device->block_count / 2u; left != 0u && pair_get(tree, at.block); left--)
    {
        if (EMBED_CALL(LittleFsPairs.named, LittleFsPairCfg, .cell = tree->cell, .pair = &tree->pair,
                       .name = tree->name, .name_len = length, .found = &tag))
        {
            return (embed_bool)(!moved_away(tree, tag.id) && entry_fill(tree, &tag, entry));
        }
        if (tag.id < tree->pair.count || !tree->pair.split)
        {
            // Explicit cast: a name has 255 octets at most
            *entry = (LittleFsEntry){.block = {tree->pair.block[0], tree->pair.block[1]},
                                     .name_length = (embed_u16)length,
                                     .id = tag.id,
                                     .is_absent = EMBED_TRUE};
            return EMBED_FALSE;
        }
        at.block[0] = tree->pair.tail[0];
        at.block[1] = tree->pair.tail[1];
    }
    return EMBED_FALSE;
}

embed_bool protocore_little_fs_tree_find(const LittleFsTreeCfg *args)
{
    LittleFsTree *const tree = args->tree;
    const char *part = args->path;
    embed_word left = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = part, .cap = PROTOCORE_LITTLE_FS_PATH);
    *args->entry =
        (LittleFsEntry){.head = {tree->root[0], tree->root[1]}, .id = PROTOCORE_LITTLE_FS_NO_ID, .is_dir = EMBED_TRUE};
    if (left == PROTOCORE_LITTLE_FS_PATH)
    {
        return EMBED_FALSE; // no NUL in the bound of a path
    }
    for (;;)
    {
        const embed_word gap = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = part, .cap = left, .other = "/");
        part += gap;
        left -= gap;
        if (left == 0u)
        {
            return EMBED_TRUE;
        }
        const embed_word length = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = part, .cap = left, .other = "/");
        if (!args->entry->is_dir || length > tree->name_max)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tree->name, .src = part, .bytes = length);
        const LittleFsPlace dir = {.block = {args->entry->head[0], args->entry->head[1]}};
        if (args->outside != EMBED_NULL && same_pair(dir.block, args->outside))
        {
            return EMBED_FALSE;
        }
        const embed_bool there = name_find(tree, dir.block, length, args->entry);
        part += length;
        left -= length;
        if (!there)
        {
            const embed_word end = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = part, .cap = left, .other = "/");
            args->entry->is_absent = (embed_bool)(args->entry->is_absent && left == end);
            args->entry->wants_dir = (embed_bool)(end != 0u);
            return EMBED_FALSE;
        }
    }
}

embed_u32 protocore_little_fs_tree_number(LittleFsTree *tree, const LittleFsEntry *entry, embed_u16 type)
{
    LittleFsTag tag = {0};
    return pair_get(tree, entry->block) && tag_get(tree, PROTOCORE_LITTLE_FS_WHOLE, type, entry->id, &tag) &&
                   tag.length == 4u
               ? little_fs_number_read(tree->cell, tag.at)
               : 0u;
}

// The names are in order from pair to pair. Thus each pair has a place for the name, and the entries from there on
// count.
embed_bool protocore_little_fs_tree_after(LittleFsTree *tree, const LittleFsEntry *dir, const char *name,
                                          embed_u32 bytes, LittleFsEntry *entry)
{
    LittleFsPlace at = {.block = {dir->head[0], dir->head[1]}};
    for (embed_u32 left = tree->device->block_count / 2u; left != 0u && pair_get(tree, at.block); left--)
    {
        LittleFsTag found = {0};
        const embed_bool there =
            (embed_bool)(bytes != 0u &&
                         EMBED_CALL(LittleFsPairs.named, LittleFsPairCfg, .cell = tree->cell, .pair = &tree->pair,
                                    .name = name, .name_len = bytes, .found = &found));
        for (embed_u16 id = (embed_u16)(found.id + (there ? 1u : 0u)); id < tree->pair.count;
             id++) // explicit cast: an id has 10 bits
        {
            LittleFsTag tag = {0};
            if (tag_get(tree, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_NAME, id, &tag) &&
                tag.type != PROTOCORE_LITTLE_FS_SUPER && !moved_away(tree, id))
            {
                return entry_fill(tree, &tag, entry);
            }
        }
        if (!tree->pair.split)
        {
            return EMBED_FALSE;
        }
        at.block[0] = tree->pair.tail[0];
        at.block[1] = tree->pair.tail[1];
    }
    return EMBED_FALSE;
}

embed_bool protocore_little_fs_tree_read(const LittleFsTreeCfg *args)
{
    LittleFsTree *const tree = args->tree;
    const LittleFsEntry *const entry = args->entry;
    if (!entry->is_small || args->from > entry->size || args->bytes > entry->size - args->from ||
        !pair_get(tree, entry->block))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = args->dst, .src = tree->cell + entry->at + args->from,
               .bytes = args->bytes);
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_LITTLE_FS
