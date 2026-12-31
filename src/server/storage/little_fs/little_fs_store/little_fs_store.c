// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_store.c
 * @brief The changes of a LittleFS filesystem. See little_fs_store.h.
 *
 * The cell has the pair in work with its changes. The draft has each other pair that a search reads, and the new block
 * of a rewrite. No search runs between a gather and its replay.
 */

#include "server/storage/little_fs/little_fs_store/little_fs_store.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "clz/clz.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"

#define STATE_ORPHAN 0x80000000u // a pair is in the chain and in no directory, or a directory names an old pair
#define STATE_MOVE 0x7FFFFC00u   // the type and the id of a move
#define SUPER_BYTES 24u
#define VERSION 0x00020001u
#define FILE_MAX 0x7FFFFFFFu
#define ATTR_MAX 1022u
#define MAP_BITS (32u * PROTOCORE_LITTLE_FS_MAP_WORDS)
#define PAIR_ROOM 40u // the octets of a pair beside its files: tail, state, one delete and a CRC
#define PAIR_FILES 0xFFu

// What a search finds. A flash that does not read is not the same as a thing that is not there.
EMBED_ENUM_BYTE(StoreFound, STORE_NONE, STORE_FOUND, STORE_BAD);

static embed_bool shares_block(const embed_u32 *one, const embed_u32 *other)
{
    return (embed_bool)(one[0] == other[0] || one[0] == other[1] || one[1] == other[0] || one[1] == other[1]);
}

static embed_bool equal_pair(const embed_u32 *one, const embed_u32 *other)
{
    return (embed_bool)((one[0] == other[0] && one[1] == other[1]) || (one[0] == other[1] && one[1] == other[0]));
}

static LittleFsPlace place_of(const embed_u32 *block, embed_u32 id)
{
    // Explicit cast: an id has 10 bits
    return (LittleFsPlace){.block = {block[0], block[1]}, .id = (embed_u16)id};
}

// Read a pair into the draft. The pair in the cell stays.
static embed_bool draft_read(LittleFsStore *store, const embed_u32 *block, LittleFsPair *pair)
{
    return EMBED_CALL(LittleFsPairs.fetch, LittleFsPairCfg, .device = store->tree.device, .cell = store->commit.draft,
                      .pair = pair, .first = block[0], .second = block[1]);
}

static embed_bool draft_newest(LittleFsStore *store, LittleFsPair *pair, embed_u16 type_mask, embed_u16 type,
                               embed_u16 id, LittleFsTag *tag)
{
    return EMBED_CALL(LittleFsPairs.newest, LittleFsPairCfg, .cell = store->commit.draft, .pair = pair,
                      .mask = type_mask, .type = type, .id = id, .found = tag);
}

// --- the map of free blocks
// ---------------------------------------------------------------------------------------------

// Mark a block that is in use. A block that is not in the map has no mark.
static void map_mark(LittleFsStore *store, embed_u32 block)
{
    const embed_u32 count = store->tree.device->block_count;
    const embed_u32 bit = block >= store->map_start ? block - store->map_start : block + (count - store->map_start);
    if (block < count && bit < store->map_size)
    {
        store->map[bit / 32u] |= (embed_u32)1u << (bit % 32u);
    }
}

// Mark each block of a list from the block @p head with the number @p last on. The block n has a pointer to the block
// n - 1, and an even one has a second pointer to the block n - 2. Thus each read gives two blocks.
static embed_bool map_list(LittleFsStore *store, embed_u32 head, embed_u32 last)
{
    const LittleFsDevice *const device = store->tree.device;
    embed_u32 number = last;
    embed_u32 block = head;
    map_mark(store, block);
    while (number != 0u)
    {
        const embed_u32 step = (number & 1u) != 0u ? 1u : 2u;
        if (block >= device->block_count || !device->read(device->ctx, block, 0u, store->number, 4u * step))
        {
            return EMBED_FALSE;
        }
        map_mark(store, little_fs_number_read(store->number, 0u));
        block = little_fs_number_read(store->number, 4u * (step - 1u));
        map_mark(store, block);
        number -= step;
    }
    return EMBED_TRUE;
}

static embed_bool map_file(LittleFsStore *store, embed_u32 head, embed_u32 size)
{
    return map_list(store, head,
                    size == 0u ? 0u : protocore_little_fs_list_number(store->tree.device->block_size, size - 1u));
}

// Mark the blocks of the open files. A directory can name another content of the file, or none.
static embed_bool map_held(LittleFsStore *store)
{
    for (embed_u32 one = 0u; one < PROTOCORE_LITTLE_FS_OPEN; one++)
    {
        const LittleFsHeld *const held = &store->held[one];
        if (!held->is_open)
        {
            continue;
        }
        if ((held->old_head != PROTOCORE_LITTLE_FS_NO_BLOCK && !map_list(store, held->old_head, held->old_number)) ||
            (held->new_head != PROTOCORE_LITTLE_FS_NO_BLOCK && !map_list(store, held->new_head, held->new_number)))
        {
            return EMBED_FALSE;
        }
        map_mark(store, held->block);
    }
    return EMBED_TRUE;
}

// Mark each block that the pair in the draft names: the first pair of a directory, and the blocks of a large file.
static embed_bool map_pair(LittleFsStore *store, LittleFsPair *pair)
{
    for (embed_u16 id = 0u; id < pair->count; id++)
    {
        LittleFsTag tag = {0};
        if (!draft_newest(store, pair, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_STRUCT, id, &tag) ||
            tag.type == PROTOCORE_LITTLE_FS_INLINE || tag.length != PROTOCORE_LITTLE_FS_PAIR_BYTES)
        {
            continue;
        }
        const embed_u32 first = little_fs_number_read(store->commit.draft, tag.at);
        const embed_u32 second = little_fs_number_read(store->commit.draft, tag.at + 4u);
        if (tag.type == PROTOCORE_LITTLE_FS_STRUCT)
        {
            map_mark(store, first);
            map_mark(store, second);
        }
        else if (!map_file(store, first, second))
        {
            return EMBED_FALSE;
        }
        else
        {
            // The marks of the file are in the map
        }
    }
    return EMBED_TRUE;
}

// Mark what the directory at @p block has, in each of its pairs. The pair behind the last one can be new too.
static embed_bool map_dir(LittleFsStore *store, const embed_u32 *block)
{
    LittleFsPair pair = {.tail = {block[0], block[1]}, .split = EMBED_TRUE};
    for (embed_u32 left = store->tree.device->block_count / 2u; pair.split; left--)
    {
        const LittleFsPlace at = place_of(pair.tail, 0u);
        if (left == 0u || !draft_read(store, at.block, &pair) || !map_pair(store, &pair))
        {
            return EMBED_FALSE;
        }
        map_mark(store, pair.tail[0]);
        map_mark(store, pair.tail[1]);
    }
    return EMBED_TRUE;
}

// Mark what each directory has, by its name. After a loss of power the chain can have the old address of a pair that
// moved. The new pair can name blocks that no pair of the chain names.
static embed_bool map_dirs(LittleFsStore *store)
{
    LittleFsPlace at = {.block = {0u, 1u}};
    LittleFsPair pair = {0};
    embed_u32 left = store->tree.device->block_count / 2u;
    while (left != 0u && draft_read(store, at.block, &pair))
    {
        LittleFsTag tag = {0};
        while (at.id < pair.count &&
               !(draft_newest(store, &pair, PROTOCORE_LITTLE_FS_WHOLE, PROTOCORE_LITTLE_FS_STRUCT, at.id, &tag) &&
                 tag.length == PROTOCORE_LITTLE_FS_PAIR_BYTES))
        {
            at.id++;
        }
        if (at.id < pair.count)
        {
            const LittleFsPlace dir = {.block = {little_fs_number_read(store->commit.draft, tag.at),
                                                 little_fs_number_read(store->commit.draft, tag.at + 4u)}};
            if (!map_dir(store, dir.block))
            {
                return EMBED_FALSE;
            }
            at.id++;
            continue;
        }
        if (pair.tail[0] == PROTOCORE_LITTLE_FS_NO_BLOCK)
        {
            return EMBED_TRUE;
        }
        at = place_of(pair.tail, 0u);
        left--;
    }
    return EMBED_FALSE;
}

// Fill the map from its start on: each pair of the chain with what it names.
static embed_bool map_fill(LittleFsStore *store)
{
    LittleFsPair pair = {.tail = {0u, 1u}};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = store->map, .bytes = EMBED_SIZEOF(store->map), .val = 0u);
    for (embed_u32 left = store->tree.device->block_count / 2u; pair.tail[0] != PROTOCORE_LITTLE_FS_NO_BLOCK; left--)
    {
        const LittleFsPlace at = place_of(pair.tail, 0u);
        if (left == 0u || !draft_read(store, at.block, &pair) || !map_pair(store, &pair))
        {
            return EMBED_FALSE;
        }
        map_mark(store, at.block[0]);
        map_mark(store, at.block[1]);
    }
    return (embed_bool)(map_held(store) &&
                        (((store->want | store->tree.state) & STATE_ORPHAN) == 0u || map_dirs(store)));
}

// Find a free block. A call looks at each block one time at most. Thus a block that it took does not come again.
static embed_bool block_take(LittleFsStore *store, embed_u32 *block)
{
    const embed_u32 count = store->tree.device->block_count;
    for (;;)
    {
        while (store->map_next < store->map_size)
        {
            const embed_u32 word = ~store->map[store->map_next / 32u] >> (store->map_next % 32u);
            // Explicit cast: a count of zeros is 0 to 31, because the word is not 0
            const embed_u32 used =
                word == 0u ? 32u - (store->map_next % 32u) : (embed_u32)EMBED_CALL(clz.trail, ClzCfg, .val = word);
            const embed_u32 left = store->map_size - store->map_next;
            const embed_u32 step = used < left ? used : left;
            store->map_next += step;
            store->map_left -= step;
            if (word != 0u && step == used && store->map_next < store->map_size)
            {
                *block = (store->map_start + store->map_next) % count;
                store->map_next++;
                store->map_left--;
                return EMBED_TRUE;
            }
        }
        if (store->map_left == 0u)
        {
            return EMBED_FALSE;
        }
        store->map_start = (store->map_start + store->map_next) % count;
        store->map_next = 0u;
        store->map_size = store->map_left < MAP_BITS ? store->map_left : MAP_BITS;
        if (!map_fill(store))
        {
            store->map_size = 0u;
            return EMBED_FALSE;
        }
    }
}

// --- one pair
// -------------------------------------------------------------------------------------------------------------

// Start a change of the pair @p block.
static embed_bool change_begin(LittleFsStore *store, const embed_u32 *block)
{
    LittleFsTree *const tree = &store->tree;
    LittleFsTag tag = {0};
    // A change that failed can be in the cell. Thus the pair comes from the flash again.
    if (!EMBED_CALL(LittleFsPairs.fetch, LittleFsPairCfg, .device = tree->device, .cell = tree->cell,
                    .pair = &tree->pair, .first = block[0], .second = block[1]))
    {
        tree->pair.end = 0u;
        return EMBED_FALSE;
    }
    store->commit.good_end = tree->pair.end;
    store->deletes = EMBED_FALSE;
    store->pair_state = 0u;
    store->pair_moved = (LittleFsPlace){0};
    if (EMBED_CALL(LittleFsPairs.newest, LittleFsPairCfg, .cell = tree->cell, .pair = &tree->pair,
                   .mask = PROTOCORE_LITTLE_FS_WHOLE, .type = PROTOCORE_LITTLE_FS_MOVE, .id = PROTOCORE_LITTLE_FS_NO_ID,
                   .found = &tag))
    {
        store->pair_state = little_fs_number_read(tree->cell, tag.at);
        store->pair_moved.block[0] = little_fs_number_read(tree->cell, tag.at + 4u);
        store->pair_moved.block[1] = little_fs_number_read(tree->cell, tag.at + 8u);
    }
    return EMBED_TRUE;
}

static embed_bool change_add(LittleFsStore *store, embed_u32 type, embed_u32 id, embed_u32 length, const void *data)
{
    store->deletes = (embed_bool)(store->deletes || type == PROTOCORE_LITTLE_FS_DELETE);
    // Explicit casts: a type has 11 bits, and an id and a length have 10
    return EMBED_CALL(LittleFsCommits.add, LittleFsCommitCfg, .commit = &store->commit, .type = (embed_u16)type,
                      .id = (embed_u16)id, .length = (embed_u16)length, .data = data);
}

// Add a tag whose data is a pair: a tail, or the first pair of a directory.
static embed_bool change_add_pair(LittleFsStore *store, embed_u32 type, embed_u32 id, const embed_u32 *block)
{
    little_fs_number_write(store->number, 0u, block[0]);
    little_fs_number_write(store->number, 4u, block[1]);
    return change_add(store, type, id, PROTOCORE_LITTLE_FS_PAIR_BYTES, store->number);
}

// Take the move out of the pair in the cell, if it is there. An address of this pair that changes makes the move wrong.
// @p id is an id that the caller needs, and it moves with the delete.
static embed_bool change_ends_move(LittleFsStore *store, embed_u32 *id)
{
    const embed_u32 moved = little_fs_tag_id(store->want);
    if ((store->want & STATE_MOVE) == 0u || !equal_pair(store->tree.pair.block, store->want_moved.block))
    {
        return EMBED_TRUE;
    }
    store->want &= STATE_ORPHAN;
    store->want_moved = (LittleFsPlace){0};
    *id -= moved < *id ? 1u : 0u;
    return change_add(store, PROTOCORE_LITTLE_FS_DELETE, moved, 0u, EMBED_NULL);
}

// Put the global state into the change. The state of the filesystem is the XOR over all pairs. Thus this pair gets the
// difference between the state on the flash and the wanted one. A pair with no @p difference has its own part alone.
static embed_bool change_add_state(LittleFsStore *store, embed_bool difference)
{
    const LittleFsTree *const tree = &store->tree;
    const embed_u32 turn = difference ? tree->state ^ store->want : 0u;
    const embed_u32 first = difference ? tree->moved[0] ^ store->want_moved.block[0] : 0u;
    const embed_u32 second = difference ? tree->moved[1] ^ store->want_moved.block[1] : 0u;
    little_fs_number_write(store->number, 0u, store->pair_state ^ store->stolen ^ turn);
    little_fs_number_write(store->number, 4u, store->pair_moved.block[0] ^ store->stolen_moved.block[0] ^ first);
    little_fs_number_write(store->number, 8u, store->pair_moved.block[1] ^ store->stolen_moved.block[1] ^ second);
    return change_add(store, PROTOCORE_LITTLE_FS_MOVE, PROTOCORE_LITTLE_FS_NO_ID, PROTOCORE_LITTLE_FS_STATE_BYTES,
                      store->number);
}

static embed_bool state_differs(const LittleFsStore *store)
{
    return (embed_bool)(store->tree.state != store->want || store->tree.moved[0] != store->want_moved.block[0] ||
                        store->tree.moved[1] != store->want_moved.block[1] || store->stolen != 0u ||
                        store->stolen_moved.block[0] != 0u || store->stolen_moved.block[1] != 0u);
}

static void state_is_written(LittleFsStore *store, embed_bool difference)
{
    if (difference)
    {
        store->tree.state = store->want;
        store->tree.moved[0] = store->want_moved.block[0];
        store->tree.moved[1] = store->want_moved.block[1];
    }
    store->stolen = 0u;
    store->stolen_moved = (LittleFsPlace){0};
}

// The octets of the files from @p from to @p to in a block of their own.
static embed_u32 files_measure(LittleFsStore *store, embed_u32 from, embed_u32 to)
{
    embed_u32 bytes = 0u;
    // Explicit casts: an id has 10 bits
    EMBED_CALL(LittleFsCommits.measure, LittleFsCommitCfg, .commit = &store->commit, .from = (embed_u16)from,
               .to = (embed_u16)to, .bytes = &bytes);
    return bytes;
}

static embed_bool files_write(LittleFsStore *store, embed_u32 block, embed_u32 revision, embed_u32 from, embed_u32 to,
                              embed_bool with_state)
{
    // Explicit casts: an id has 10 bits
    return EMBED_CALL(LittleFsCommits.rewrite, LittleFsCommitCfg, .commit = &store->commit, .block = block,
                      .revision = revision, .from = (embed_u16)from, .to = (embed_u16)to, .with_state = with_state);
}

// Write the files from @p from to @p to into a new pair, and put its two blocks into @p made. The other block of the
// pair can have an old log. Thus the new revision comes after the one there.
static embed_bool pair_make(LittleFsStore *store, embed_u32 from, embed_u32 to, LittleFsPlace *made)
{
    const LittleFsDevice *const device = store->tree.device;
    if (!block_take(store, &made->block[1]) || !block_take(store, &made->block[0]) ||
        !device->read(device->ctx, made->block[1], 0u, store->number, PROTOCORE_LITTLE_FS_REVISION))
    {
        return EMBED_FALSE;
    }
    const embed_u32 old = little_fs_number_read(store->number, 0u);
    const embed_u32 revision =
        (old + 1u) % PROTOCORE_LITTLE_FS_CYCLES == 0u ? old + 2u : old + 1u; // a new pair does not move at once
    while (!files_write(store, made->block[0], revision, from, to, EMBED_FALSE))
    {
        if (!block_take(store, &made->block[0])) // the block is bad
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Give the second half of the files in the cell to new pairs until the rest fits. @p end gets the files that stay.
static embed_bool pair_split(LittleFsStore *store, embed_u32 *end)
{
    const embed_u32 size = store->tree.device->block_size;
    const embed_u32 unit = store->tree.device->program_size;
    const embed_u32 half = (((size / 2u) + unit - 1u) / unit) * unit;
    const embed_u32 most = half < size - PAIR_ROOM ? half : size - PAIR_ROOM;
    for (;;)
    {
        embed_u32 from = 0u;
        while (*end - from > 1u && (*end - from >= PAIR_FILES || files_measure(store, from, *end) > most))
        {
            from += (*end - from) / 2u;
        }
        LittleFsPlace made = {0};
        // With no free block, the pair goes on with more than one half of its block
        if (from == 0u || !pair_make(store, from, *end, &made))
        {
            return (embed_bool)(*end < PROTOCORE_LITTLE_FS_NO_ID && files_measure(store, 0u, *end) + PAIR_ROOM <= size);
        }
        store->tree.pair.tail[0] = made.block[0];
        store->tree.pair.tail[1] = made.block[1];
        store->tree.pair.split = EMBED_TRUE;
        *end = from;
    }
}

// The blocks 0 and 1 cannot move. When they have many rewrites, the root goes to a pair of its own. The superblock
// stays at 0 and 1 and has few changes from then on. @p end gets the files that stay.
static void root_leaves(LittleFsStore *store, embed_u32 *end)
{
    const embed_u32 count = store->tree.device->block_count;
    embed_u32 used = 0u;
    embed_u32 block = 0u;
    // One eighth of the flash must be free, because the filesystem never gives this pair back. The search goes on from
    // the blocks that this call took.
    while (used <= count / 8u && block_take(store, &block))
    {
        used++;
    }
    LittleFsPlace made = {0};
    if (used <= count / 8u || !pair_make(store, 0u, *end, &made))
    {
        return;
    }
    store->tree.pair.tail[0] = made.block[0];
    store->tree.pair.tail[1] = made.block[1];
    store->tree.pair.split = EMBED_TRUE;
    store->tree.root[0] = made.block[0];
    store->tree.root[1] = made.block[1];
    *end = 1u;
}

// Write the newest state of the pair in the cell into a clean block.
//
// The pair after it goes to @p to. The flag @p moved tells if one of its blocks is new.
static embed_bool pair_rewrite(LittleFsStore *store, LittleFsPlace *to, embed_bool *moved)
{
    const LittleFsPair *const pair = &store->tree.pair;
    const embed_bool is_super = (embed_bool)(pair->block[0] < 2u);
    const embed_u32 revision = pair->revision + 1u;
    embed_bool tired = (embed_bool)(!store->follows && revision % PROTOCORE_LITTLE_FS_CYCLES == 0u);
    embed_u32 end = pair->count;
    embed_u32 target = pair->block[1];
    // A repair and an address take no new block, if the files fit into the block that is there
    const embed_bool stays = (embed_bool)(store->follows && end < PROTOCORE_LITTLE_FS_NO_ID &&
                                          files_measure(store, 0u, end) + PAIR_ROOM <= store->tree.device->block_size);
    if (!stays && !pair_split(store, &end))
    {
        return EMBED_FALSE;
    }
    if (is_super && tired && equal_pair(pair->block, store->tree.root))
    {
        root_leaves(store, &end);
    }
    tired = (embed_bool)(tired && !is_super);
    *moved = EMBED_FALSE;
    embed_bool failed = EMBED_FALSE;
    for (;;)
    {
        if ((tired || failed) && block_take(store, &target))
        {
            // The directory names the old pair until its next commit. Thus this pair cannot take the new state yet.
            if (!*moved && !change_add_state(store, EMBED_FALSE))
            {
                return EMBED_FALSE;
            }
            *moved = EMBED_TRUE;
        }
        else if (failed)
        {
            return EMBED_FALSE; // the block is bad, and no other one is free
        }
        else
        {
            // The other block of the pair takes the state
        }
        if (files_write(store, target, revision, 0u, end, EMBED_TRUE))
        {
            break;
        }
        if (is_super)
        {
            return EMBED_FALSE;
        }
        failed = EMBED_TRUE;
    }
    *to = (LittleFsPlace){.block = {target, pair->block[0]}};
    return EMBED_TRUE;
}

// --- the chain
// ------------------------------------------------------------------------------------------------------------

// Find the pair in front of @p child in the chain. The draft and @p pair have it then.
static StoreFound pair_before(LittleFsStore *store, const embed_u32 *child, LittleFsPair *pair)
{
    *pair = (LittleFsPair){.tail = {0u, 1u}};
    for (embed_u32 left = store->tree.device->block_count / 2u; left != 0u; left--)
    {
        const LittleFsPlace at = place_of(pair->tail, 0u);
        if (!draft_read(store, at.block, pair))
        {
            return STORE_BAD;
        }
        if (pair->tail[0] == PROTOCORE_LITTLE_FS_NO_BLOCK)
        {
            return STORE_NONE;
        }
        if (shares_block(pair->tail, child))
        {
            return STORE_FOUND;
        }
    }
    return STORE_BAD;
}

// Find the entry of the directory whose first pair is @p child. @p parent gets its place, and @p named the pair that
// the entry names. That pair can have one old block.
static StoreFound pair_above(LittleFsStore *store, const embed_u32 *child, LittleFsPlace *parent, LittleFsPlace *named)
{
    LittleFsPair pair = {.tail = {0u, 1u}};
    for (embed_u32 left = store->tree.device->block_count / 2u; left != 0u; left--)
    {
        const LittleFsPlace at = place_of(pair.tail, 0u);
        if (!draft_read(store, at.block, &pair))
        {
            return STORE_BAD;
        }
        for (embed_u16 id = 0u; id < pair.count; id++)
        {
            LittleFsTag tag = {0};
            const embed_bool moved =
                (embed_bool)((store->tree.state & STATE_MOVE) != 0u && little_fs_tag_id(store->tree.state) == id &&
                             equal_pair(pair.block, store->tree.moved));
            if (moved || !draft_newest(store, &pair, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_STRUCT, id, &tag) ||
                tag.type != PROTOCORE_LITTLE_FS_STRUCT || tag.length != PROTOCORE_LITTLE_FS_PAIR_BYTES)
            {
                continue;
            }
            named->block[0] = little_fs_number_read(store->commit.draft, tag.at);
            named->block[1] = little_fs_number_read(store->commit.draft, tag.at + 4u);
            if (shares_block(named->block, child))
            {
                *parent = place_of(pair.block, id);
                return STORE_FOUND;
            }
        }
        // Behind the last pair. On a full flash, each block is in the chain, and this is the last turn.
        if (pair.tail[0] == PROTOCORE_LITTLE_FS_NO_BLOCK)
        {
            return STORE_NONE;
        }
    }
    return STORE_BAD;
}

// Take the state of the pair @p gone, and start a change that takes it out of the chain. With @p newest, its tail comes
// from there: a change that is not on the flash can have a new one.
static embed_bool change_begin_drop(LittleFsStore *store, const embed_u32 *gone, const LittleFsPair *newest)
{
    LittleFsPair pair = {0};
    LittleFsPair front = {0};
    LittleFsTag tag = {0};
    embed_u32 none = 0u;
    const LittleFsPair *const last = newest != EMBED_NULL ? newest : &pair;
    if (!draft_read(store, gone, &pair))
    {
        return EMBED_FALSE;
    }
    if (draft_newest(store, &pair, PROTOCORE_LITTLE_FS_WHOLE, PROTOCORE_LITTLE_FS_MOVE, PROTOCORE_LITTLE_FS_NO_ID,
                     &tag))
    {
        store->stolen ^= little_fs_number_read(store->commit.draft, tag.at);
        store->stolen_moved.block[0] ^= little_fs_number_read(store->commit.draft, tag.at + 4u);
        store->stolen_moved.block[1] ^= little_fs_number_read(store->commit.draft, tag.at + 8u);
    }
    return (embed_bool)(pair_before(store, gone, &front) == STORE_FOUND && change_begin(store, front.block) &&
                        change_ends_move(store, &none) &&
                        change_add_pair(store, PROTOCORE_LITTLE_FS_TAIL + (last->split ? 1u : 0u),
                                        PROTOCORE_LITTLE_FS_NO_ID, last->tail));
}

// Write the change in the cell. @p moved tells if the pair has another block now: @p from is its old address, and @p to
// the new one.
static embed_bool change_write(LittleFsStore *store, LittleFsPlace *from, LittleFsPlace *to, embed_bool *moved)
{
    LittleFsPair *const pair = &store->tree.pair;
    *moved = EMBED_FALSE;
    // A directory gives a pair with no more files back, if another pair of it is in front
    if (store->deletes && pair->count == 0u)
    {
        const LittleFsPair empty = *pair;
        LittleFsPair front = {0};
        const StoreFound found = pair_before(store, empty.block, &front);
        if (found == STORE_BAD ||
            (found == STORE_FOUND && front.split && !change_begin_drop(store, empty.block, &empty)))
        {
            return EMBED_FALSE;
        }
    }
    *from = place_of(pair->block, 0u);
    if (state_differs(store) && !change_add_state(store, EMBED_TRUE))
    {
        return EMBED_FALSE;
    }
    if (pair->count < PAIR_FILES && EMBED_CALL(LittleFsCommits.append, LittleFsCommitCfg, .commit = &store->commit))
    {
        state_is_written(store, EMBED_TRUE);
        return EMBED_TRUE;
    }
    const embed_bool written = pair_rewrite(store, to, moved);
    pair->end = 0u; // the cell has the old log
    if (written)
    {
        state_is_written(store, (embed_bool) !*moved);
    }
    return written;
}

// Read the root and the state of the filesystem from the flash. After a change that failed, the memory can have a root
// that no pair names. Where the flash does not read, the memory keeps what it has, and the next call reads again.
static embed_bool state_again(LittleFsStore *store)
{
    LittleFsTree *const tree = &store->tree;
    const LittleFsPlace root = place_of(tree->root, 0u);
    const LittleFsPlace moved = place_of(tree->moved, 0u);
    const embed_u32 state = tree->state;
    const embed_bool there = EMBED_CALL(LittleFsTrees.mount, LittleFsTreeCfg, .tree = tree);
    if (!there)
    {
        tree->root[0] = root.block[0];
        tree->root[1] = root.block[1];
        tree->moved[0] = moved.block[0];
        tree->moved[1] = moved.block[1];
        tree->state = state;
    }
    tree->pair.end = 0u;
    store->stolen = 0u;
    store->stolen_moved = (LittleFsPlace){0};
    store->want = tree->state;
    store->want_moved = place_of(tree->moved, 0u);
    return there;
}

// Write the change in the cell. When its pair moves, the directory above and the pair in front get the new address.
// Each of these is a change of its own, and its pair can move too.
static embed_bool change_end(LittleFsStore *store)
{
    LittleFsPlace from = {0};
    LittleFsPlace to = {0};
    embed_bool moved = EMBED_FALSE;
    embed_bool half = EMBED_FALSE; // a pair in front still has an old address
    const embed_bool followed = store->follows;
    embed_bool ok = change_write(store, &from, &to, &moved);
    store->follows = EMBED_TRUE;
    for (embed_u32 left = store->tree.device->block_count; left != 0u; left--)
    {
        if (!ok || !moved)
        {
            break;
        }
        LittleFsPlace parent = {0};
        LittleFsPlace named = {0};
        LittleFsPlace after = {0};
        LittleFsPair front = {0};
        if (equal_pair(from.block, store->tree.root))
        {
            store->tree.root[0] = to.block[0];
            store->tree.root[1] = to.block[1];
        }
        if (equal_pair(from.block, store->watched.block))
        {
            store->watched = to;
        }
        const LittleFsPlace old = from;
        const StoreFound above = pair_above(store, old.block, &parent, &named);
        ok = (embed_bool)(above != STORE_BAD);
        moved = EMBED_FALSE;
        if (above == STORE_FOUND)
        {
            embed_u32 id = parent.id;
            store->want |= STATE_ORPHAN;
            ok = (embed_bool)(change_begin(store, parent.block) && change_ends_move(store, &id) &&
                              change_add_pair(store, PROTOCORE_LITTLE_FS_STRUCT, id, to.block) &&
                              change_write(store, &from, &after, &moved));
        }
        if (ok && moved)
        {
            half = EMBED_TRUE;
            to = after;
            continue;
        }
        const StoreFound before = ok ? pair_before(store, old.block, &front) : STORE_BAD;
        ok = (embed_bool)(before != STORE_BAD);
        if (before == STORE_FOUND)
        {
            embed_u32 none = 0u;
            store->want &= half ? 0xFFFFFFFFu : ~STATE_ORPHAN | store->open;
            ok = (embed_bool)(change_begin(store, front.block) && change_ends_move(store, &none) &&
                              change_add_pair(store, PROTOCORE_LITTLE_FS_TAIL + (store->tree.pair.split ? 1u : 0u),
                                              PROTOCORE_LITTLE_FS_NO_ID, to.block) &&
                              change_write(store, &from, &after, &moved));
            to = after;
        }
    }
    store->follows = followed;
    store->sound = (embed_bool)(ok && !half);
    if (!ok)
    {
        (void)state_again(store); // a flash that does not read now gives the state to the next call
    }
    return ok;
}

// --- the repair
// -----------------------------------------------------------------------------------------------------------

// A filesystem of version 2.0 gets the version 2.1 before the first commit, because a commit has an FCRC.
static embed_bool repair_version(LittleFsStore *store)
{
    LittleFsTag tag = {0};
    if (store->tree.version == VERSION)
    {
        return EMBED_TRUE;
    }
    if (!change_begin(store, store->tree.root) ||
        !EMBED_CALL(LittleFsPairs.newest, LittleFsPairCfg, .cell = store->tree.cell, .pair = &store->tree.pair,
                    .mask = PROTOCORE_LITTLE_FS_WHOLE, .type = PROTOCORE_LITTLE_FS_INLINE, .id = 0u, .found = &tag) ||
        tag.length != SUPER_BYTES)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = store->number, .src = store->tree.cell + tag.at, .bytes = SUPER_BYTES);
    little_fs_number_write(store->number, 0u, VERSION);
    if (!change_add(store, PROTOCORE_LITTLE_FS_INLINE, 0u, SUPER_BYTES, store->number) || !change_end(store))
    {
        return EMBED_FALSE;
    }
    store->tree.version = VERSION;
    return EMBED_TRUE;
}

// A rename from one pair to another lost its power behind the first commit. The second one takes the old name away.
static embed_bool repair_move(LittleFsStore *store)
{
    embed_u32 none = 0u;
    if ((store->want & STATE_MOVE) == 0u)
    {
        return EMBED_TRUE;
    }
    const LittleFsPlace at = store->want_moved;
    return (embed_bool)(change_begin(store, at.block) && equal_pair(store->tree.pair.block, store->want_moved.block) &&
                        change_ends_move(store, &none) && change_end(store));
}

// Look at the first pair of each directory in the chain. @p wrong is EMBED_TRUE after one change, and the look starts
// again then. A pair with another address in its directory gets that address in the chain. With @p alone, a pair
// with no directory goes out of the chain.
static embed_bool repair_chain(LittleFsStore *store, embed_bool alone, embed_bool *wrong)
{
    LittleFsPair pair = {.tail = {0u, 1u}};
    *wrong = EMBED_FALSE;
    for (embed_u32 left = store->tree.device->block_count / 2u; left != 0u; left--)
    {
        const LittleFsPlace at = place_of(pair.tail, 0u);
        LittleFsPlace parent = {0};
        LittleFsPlace named = {0};
        embed_u32 none = 0u;
        if (!draft_read(store, at.block, &pair))
        {
            return EMBED_FALSE;
        }
        if (pair.tail[0] == PROTOCORE_LITTLE_FS_NO_BLOCK)
        {
            return EMBED_TRUE;
        }
        if (pair.split)
        {
            continue;
        }
        const StoreFound above = pair_above(store, pair.tail, &parent, &named);
        if (above == STORE_BAD)
        {
            return EMBED_FALSE;
        }
        if (above == STORE_FOUND && !equal_pair(named.block, pair.tail))
        {
            *wrong = EMBED_TRUE;
            return (
                embed_bool)(change_begin(store, pair.block) && change_ends_move(store, &none) &&
                            change_add_pair(store, PROTOCORE_LITTLE_FS_TAIL, PROTOCORE_LITTLE_FS_NO_ID, named.block) &&
                            change_end(store));
        }
        if (above == STORE_NONE && alone)
        {
            const LittleFsPlace gone = place_of(pair.tail, 0u);
            *wrong = EMBED_TRUE;
            return (embed_bool)(change_begin_drop(store, gone.block, EMBED_NULL) && change_end(store));
        }
    }
    return EMBED_FALSE;
}

// Start a call: each block is free to look at, and no repair is open.
//
// The addresses come first. A pair with an old address can hide a pair that has no directory.
static embed_bool call_begin(LittleFsStore *store)
{
    store->open = 0u;
    store->map_left = store->tree.device->block_count;
    store->map_size = store->map_size < store->map_left ? store->map_size : store->map_left;
    store->watched = (LittleFsPlace){.block = {PROTOCORE_LITTLE_FS_NO_BLOCK, PROTOCORE_LITTLE_FS_NO_BLOCK}};
    store->follows = EMBED_FALSE;
    if (store->sound && (store->want & STATE_ORPHAN) == 0u)
    {
        return EMBED_TRUE;
    }
    // A map from before the loss of power, or from before a change of another writer, does not count
    store->map_size = 0u;
    store->map_next = 0u;
    store->follows = EMBED_TRUE;
    if (!state_again(store))
    {
        return EMBED_FALSE;
    }
    store->open = store->want & STATE_ORPHAN; // a pair that moves in the repair must not end the mark
    if (!repair_version(store) || !repair_move(store))
    {
        return EMBED_FALSE;
    }
    embed_bool alone = EMBED_FALSE;
    embed_bool done = (embed_bool)((store->want & STATE_ORPHAN) == 0u);
    for (embed_u32 left = store->tree.device->block_count; left != 0u; left--)
    {
        if (done)
        {
            break;
        }
        embed_bool wrong = EMBED_FALSE;
        if (!repair_chain(store, alone, &wrong))
        {
            return EMBED_FALSE;
        }
        done = (embed_bool)(alone && !wrong);
        alone = (embed_bool)!wrong;
    }
    store->open = 0u;
    store->follows = EMBED_FALSE;
    store->want &= ~STATE_ORPHAN;
    store->sound = done;
    return done;
}

// --- the calls
// ------------------------------------------------------------------------------------------------------------

static embed_bool entry_find(LittleFsStore *store, const char *path, LittleFsEntry *entry)
{
    return EMBED_CALL(LittleFsTrees.find, LittleFsTreeCfg, .tree = &store->tree, .path = path, .entry = entry);
}

embed_bool protocore_little_fs_store_begin(const LittleFsStoreCfg *args)
{
    return call_begin(args->store);
}

embed_bool protocore_little_fs_store_allocate(const LittleFsStoreCfg *args)
{
    return block_take(args->store, args->block);
}

embed_bool protocore_little_fs_store_mount(const LittleFsStoreCfg *args)
{
    LittleFsStore *const store = args->store;
    store->commit.device = store->tree.device;
    store->commit.cell = store->tree.cell;
    store->commit.pair = &store->tree.pair;
    store->map_size = 0u;
    store->map_next = 0u;
    store->stolen = 0u;
    store->stolen_moved = (LittleFsPlace){0};
    store->sound = EMBED_FALSE;
    if (!EMBED_CALL(LittleFsTrees.mount, LittleFsTreeCfg, .tree = &store->tree))
    {
        return EMBED_FALSE;
    }
    // The count of the orphans has no place on the flash. Its bits are 0 there.
    store->want = store->tree.state;
    store->want_moved = place_of(store->tree.moved, 0u);
    // The search for free blocks starts at another block after each start, and thus the erases spread
    store->map_start = store->tree.seed % store->tree.device->block_count;
    return EMBED_TRUE;
}

embed_bool protocore_little_fs_store_format(const LittleFsStoreCfg *args)
{
    LittleFsStore *const store = args->store;
    LittleFsPair *const pair = &store->tree.pair;
    const LittleFsDevice *const device = store->tree.device;
    store->commit.device = device;
    store->commit.cell = store->tree.cell;
    store->commit.pair = pair;
    *pair = (LittleFsPair){.block = {0u, 1u},
                           .end = PROTOCORE_LITTLE_FS_REVISION,
                           .last_tag = PROTOCORE_LITTLE_FS_START,
                           .tail = {PROTOCORE_LITTLE_FS_NO_BLOCK, PROTOCORE_LITTLE_FS_NO_BLOCK}};
    little_fs_number_write(store->number, 0u, VERSION);
    little_fs_number_write(store->number, 4u, device->block_size);
    little_fs_number_write(store->number, 8u, device->block_count);
    little_fs_number_write(store->number, 12u, PROTOCORE_LITTLE_FS_NAME_MAX);
    little_fs_number_write(store->number, 16u, FILE_MAX);
    little_fs_number_write(store->number, 20u, ATTR_MAX);
    // Both blocks get the new state. Thus no log of an older filesystem is there.
    const embed_bool ok = (embed_bool)(change_add(store, PROTOCORE_LITTLE_FS_CREATE, 0u, 0u, EMBED_NULL) &&
                                       change_add(store, PROTOCORE_LITTLE_FS_SUPER, 0u, 8u, "littlefs") &&
                                       change_add(store, PROTOCORE_LITTLE_FS_INLINE, 0u, SUPER_BYTES, store->number) &&
                                       files_write(store, 1u, 1u, 0u, 1u, EMBED_FALSE) &&
                                       files_write(store, 0u, 2u, 0u, 1u, EMBED_FALSE));
    pair->end = 0u;
    return (embed_bool)(ok && protocore_little_fs_store_mount(args));
}

embed_bool protocore_little_fs_store_put(const LittleFsStoreCfg *args)
{
    LittleFsStore *const store = args->store;
    LittleFsEntry entry = {0};
    if (!call_begin(store))
    {
        return EMBED_FALSE;
    }
    const embed_bool there = entry_find(store, args->path, &entry);
    // A new file takes a number that the file before it with this name did not have. No version is 0.
    const embed_u32 before =
        there ? protocore_little_fs_tree_number(&store->tree, &entry, PROTOCORE_LITTLE_FS_VERSION) : store->tree.seed;
    const embed_u32 version = before + 1u != 0u ? before + 1u : 1u;
    store->tree.seed += 0x9E3779B1u;
    if ((there && entry.is_dir) || (!there && (!entry.is_absent || entry.wants_dir)) ||
        !change_begin(store, entry.block))
    {
        return EMBED_FALSE;
    }
    if (!there && !(change_add(store, PROTOCORE_LITTLE_FS_CREATE, entry.id, 0u, EMBED_NULL) &&
                    change_add(store, PROTOCORE_LITTLE_FS_FILE, entry.id, entry.name_length, store->tree.name)))
    {
        store->tree.pair.end = 0u;
        return EMBED_FALSE;
    }
    if (!change_add(store, args->type, entry.id, args->length, args->data) ||
        (args->attribute != 0u &&
         !change_add(store, args->attribute, entry.id, args->attribute_length, args->attribute_data)))
    {
        store->tree.pair.end = 0u;
        return EMBED_FALSE;
    }
    little_fs_number_write(store->number, 0u, version);
    if (args->version && !change_add(store, PROTOCORE_LITTLE_FS_VERSION, entry.id, 4u, store->number))
    {
        store->tree.pair.end = 0u;
        return EMBED_FALSE;
    }
    return change_end(store);
}

embed_bool protocore_little_fs_store_mkdir(const LittleFsStoreCfg *args)
{
    LittleFsStore *const store = args->store;
    LittleFsEntry entry = {0};
    LittleFsPlace made = {0};
    if (!call_begin(store) || entry_find(store, args->path, &entry) || !entry.is_absent)
    {
        return EMBED_FALSE;
    }
    // The new pair goes into the chain behind the last pair of the directory that gets it
    store->watched = place_of(entry.block, 0u);
    LittleFsPlace last = store->watched;
    for (embed_u32 left = store->tree.device->block_count / 2u;; left--)
    {
        if (left == 0u || !change_begin(store, last.block))
        {
            return EMBED_FALSE;
        }
        if (!store->tree.pair.split)
        {
            break;
        }
        last = place_of(store->tree.pair.tail, 0u);
    }
    const embed_bool apart = (embed_bool)!equal_pair(last.block, entry.block);
    if (!pair_make(store, 0u, 0u, &made))
    {
        return EMBED_FALSE;
    }
    if (apart)
    {
        store->open = STATE_ORPHAN;
        store->want |= STATE_ORPHAN;
        if (!change_add_pair(store, PROTOCORE_LITTLE_FS_TAIL, PROTOCORE_LITTLE_FS_NO_ID, made.block) ||
            !change_end(store) || !change_begin(store, store->watched.block))
        {
            return EMBED_FALSE;
        }
    }
    store->open = 0u;
    store->want &= store->sound ? ~STATE_ORPHAN : 0xFFFFFFFFu;
    return (embed_bool)(change_add(store, PROTOCORE_LITTLE_FS_CREATE, entry.id, 0u, EMBED_NULL) &&
                        change_add(store, PROTOCORE_LITTLE_FS_DIR, entry.id, entry.name_length, store->tree.name) &&
                        change_add_pair(store, PROTOCORE_LITTLE_FS_STRUCT, entry.id, made.block) &&
                        (apart ||
                         change_add_pair(store, PROTOCORE_LITTLE_FS_TAIL, PROTOCORE_LITTLE_FS_NO_ID, made.block)) &&
                        change_end(store));
}

// Tell if a directory has no entry.
static embed_bool dir_is_empty(LittleFsStore *store, const LittleFsEntry *entry)
{
    LittleFsPair pair = {0};
    return (embed_bool)(draft_read(store, entry->head, &pair) && pair.count == 0u && !pair.split);
}

// Take the pair of a directory that has no name any more out of the chain. The name went away in each case. A change
// that fails here stays for the next repair.
static void dir_drop(LittleFsStore *store)
{
    const LittleFsPlace gone = store->watched;
    store->open = 0u;
    if (!store->sound)
    {
        return;
    }
    store->want &= ~STATE_ORPHAN;
    if (!change_begin_drop(store, gone.block, EMBED_NULL) || !change_end(store))
    {
        store->want = store->tree.state;
        store->stolen = 0u;
        store->stolen_moved = (LittleFsPlace){0};
        store->tree.pair.end = 0u;
        store->sound = EMBED_FALSE;
    }
}

embed_bool protocore_little_fs_store_remove(const LittleFsStoreCfg *args)
{
    LittleFsStore *const store = args->store;
    LittleFsEntry entry = {0};
    if (!call_begin(store) || !entry_find(store, args->path, &entry) || entry.id == PROTOCORE_LITTLE_FS_NO_ID ||
        (entry.is_dir && !dir_is_empty(store, &entry)) || !change_begin(store, entry.block))
    {
        return EMBED_FALSE;
    }
    if (entry.is_dir)
    {
        store->open = STATE_ORPHAN;
        store->want |= STATE_ORPHAN;
        store->watched = place_of(entry.head, 0u);
    }
    if (!change_add(store, PROTOCORE_LITTLE_FS_DELETE, entry.id, 0u, EMBED_NULL) || !change_end(store))
    {
        return EMBED_FALSE;
    }
    if (entry.is_dir)
    {
        dir_drop(store);
    }
    return EMBED_TRUE;
}

// Tell if @p entry can have the name of @p target. A name with no file is free. A name with a file is free for a file,
// and the name of an empty directory is free for a directory.
static embed_bool name_is_free(LittleFsStore *store, const LittleFsEntry *entry, const LittleFsEntry *target,
                               embed_bool there)
{
    if (!there)
    {
        return (embed_bool)(target->is_absent && (!target->wants_dir || entry->is_dir));
    }
    if (target->id == PROTOCORE_LITTLE_FS_NO_ID || target->is_dir != entry->is_dir)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(!target->is_dir || dir_is_empty(store, target));
}

embed_bool protocore_little_fs_store_rename(const LittleFsStoreCfg *args)
{
    LittleFsStore *const store = args->store;
    LittleFsEntry entry = {0};
    LittleFsEntry target = {0};
    embed_u32 bytes = 0u;
    if (!call_begin(store) || !entry_find(store, args->path, &entry) || entry.id == PROTOCORE_LITTLE_FS_NO_ID)
    {
        return EMBED_FALSE;
    }
    // A directory cannot go into itself: no path would lead to it any more
    const LittleFsPlace own = place_of(entry.head, 0u);
    const embed_bool there = EMBED_CALL(LittleFsTrees.find, LittleFsTreeCfg, .tree = &store->tree, .path = args->to,
                                        .entry = &target, .outside = entry.is_dir ? own.block : EMBED_NULL);
    const embed_bool one_pair = equal_pair(entry.block, target.block);
    if (there && one_pair && target.id == entry.id)
    {
        return EMBED_TRUE;
    }
    if (!name_is_free(store, &entry, &target, there) || !change_begin(store, entry.block) ||
        !EMBED_CALL(LittleFsCommits.gather, LittleFsCommitCfg, .commit = &store->commit, .id = entry.id,
                    .bytes = &bytes) ||
        !change_begin(store, target.block))
    {
        return EMBED_FALSE;
    }
    const embed_bool drops = (embed_bool)(there && target.is_dir);
    if (drops)
    {
        store->open = STATE_ORPHAN;
        store->want |= STATE_ORPHAN;
        store->watched = place_of(target.head, 0u);
    }
    if (!one_pair)
    {
        store->want |= little_fs_tag(PROTOCORE_LITTLE_FS_DELETE, entry.id, 0u);
        store->want_moved = place_of(entry.block, 0u);
    }
    // A new name in front of the old one moves the old one
    const embed_u32 old = entry.id + (!there && target.id <= entry.id ? 1u : 0u);
    if ((there && !change_add(store, PROTOCORE_LITTLE_FS_DELETE, target.id, 0u, EMBED_NULL)) ||
        !change_add(store, PROTOCORE_LITTLE_FS_CREATE, target.id, 0u, EMBED_NULL) ||
        !change_add(store, entry.is_dir ? PROTOCORE_LITTLE_FS_DIR : PROTOCORE_LITTLE_FS_FILE, target.id,
                    target.name_length, store->tree.name) ||
        !EMBED_CALL(LittleFsCommits.replay, LittleFsCommitCfg, .commit = &store->commit, .id = target.id,
                    .bytes = &bytes) ||
        (one_pair && !change_add(store, PROTOCORE_LITTLE_FS_DELETE, old, 0u, EMBED_NULL)) || !change_end(store))
    {
        store->want = store->tree.state;
        store->want_moved = place_of(store->tree.moved, 0u);
        store->tree.pair.end = 0u;
        return EMBED_FALSE;
    }
    // The file has its new name. A failure from here on stays for the next repair.
    if (!repair_move(store))
    {
        store->sound = EMBED_FALSE;
    }
    if (drops)
    {
        dir_drop(store);
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_LITTLE_FS
