// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_pair.c
 * @brief The metadata pair of the LittleFS format, version 2. See little_fs_pair.h.
 */

#include "server/storage/little_fs/little_fs_pair/little_fs_pair.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"

#define CRC_GROUP 0x780u    // the bits of a type that make it a CRC
#define NAME_NO_FILE 0x080u // a name type with this bit is no file and no directory

// Put the effect of one tag into @p pair. The result is EMBED_FALSE for a tag that no writer of the format makes.
embed_bool protocore_little_fs_tag_apply(const embed_u8 *cell, embed_u32 tag, embed_u32 data, LittleFsPair *pair)
{
    const embed_u32 type = little_fs_tag_type(tag);
    if ((type & PROTOCORE_LITTLE_FS_GROUP) == PROTOCORE_LITTLE_FS_TAIL)
    {
        pair->split = (embed_bool)(type & 1u);
        pair->tail[0] = little_fs_number_read(cell, data);
        pair->tail[1] = little_fs_number_read(cell, data + 4u);
        return (embed_bool)(little_fs_tag_length(tag) == PROTOCORE_LITTLE_FS_PAIR_BYTES);
    }
    if (type == PROTOCORE_LITTLE_FS_DELETE)
    {
        const embed_bool there = (embed_bool)(little_fs_tag_id(tag) < pair->count);
        pair->count = (embed_u16)(pair->count - (embed_u32)there); // explicit casts: 0 or 1, and a count has 10 bits
        return there;
    }
    if (type == PROTOCORE_LITTLE_FS_CREATE)
    {
        const embed_bool in_order = (embed_bool)(little_fs_tag_id(tag) <= pair->count);
        pair->count = (embed_u16)(pair->count + (embed_u32)in_order); // explicit casts: 0 or 1, and a count has 10 bits
        return in_order;
    }
    if ((type & PROTOCORE_LITTLE_FS_GROUP) == PROTOCORE_LITTLE_FS_NAME && little_fs_tag_id(tag) >= pair->count)
    {
        pair->count = (embed_u16)(little_fs_tag_id(tag) + 1u); // explicit cast: an id has 10 bits
    }
    return EMBED_TRUE;
}

// Walk the log in the cell. The pair gets the state after the last commit with a good CRC, and its end stays 0 where
// there is none.
static void log_walk(const LittleFsPairCfg *args)
{
    const embed_u8 *const cell = args->cell;
    const embed_u32 size = args->device->block_size;
    // The commit in work: the state with its tags, its start, and the place of its FCRC or 0.
    LittleFsPair next = *args->pair;
    embed_u32 start = 0u;
    embed_u32 forward = 0u;
    embed_u32 forward_good = 0u; // the FCRC of the last good commit
    embed_u32 before = PROTOCORE_LITTLE_FS_START;
    embed_u32 at = PROTOCORE_LITTLE_FS_REVISION;
    embed_bool sound = EMBED_TRUE; // each tag of that commit is one that a writer makes
    // The smallest commit is one CRC. The cell has a word behind the block, and thus a short tail reads inside the
    // cell.
    while (at + PROTOCORE_LITTLE_FS_TAG + PROTOCORE_LITTLE_FS_CRC_BYTES <= size)
    {
        const embed_u32 tag = little_fs_tag_read(cell, at, before);
        const embed_u32 data = at + PROTOCORE_LITTLE_FS_TAG;
        const embed_u32 type = little_fs_tag_type(tag);
        const embed_bool is_crc = (embed_bool)((type & CRC_GROUP) == PROTOCORE_LITTLE_FS_CRC);
        // The log ends at a tag that no writer made, and at a commit with no good CRC
        if ((tag & PROTOCORE_LITTLE_FS_INVALID) != 0u || data + little_fs_tag_length(tag) > size ||
            (is_crc && (little_fs_tag_length(tag) < PROTOCORE_LITTLE_FS_CRC_BYTES ||
                        little_fs_crc(cell + start, data - start) != little_fs_number_read(cell, data))))
        {
            break;
        }
        before = tag;
        at = data + little_fs_tag_length(tag);
        if (is_crc)
        {
            // A commit that lost its power has no good CRC, and its octets mean nothing. This one is whole, and it is
            // bad.
            if (!sound)
            {
                args->pair->end = 0u;
                return;
            }
            before = tag ^ ((type & 1u) << 31); // the next commit turns its invalid bit with this one
            next.last_tag = before;
            next.end = at;
            *args->pair = next;
            forward_good = forward;
            forward = 0u;
            start = at;
        }
        else if (type == PROTOCORE_LITTLE_FS_FCRC)
        {
            forward = data;
        }
        else
        {
            sound = (embed_bool)(protocore_little_fs_tag_apply(cell, tag, data, &next) && sound);
        }
    }
    // The last commit has the CRC of the erased octets behind it. Where they changed, a program lost its power there.
    const embed_u32 end = args->pair->end;
    if (forward_good != 0u && at == end && end % args->device->program_size == 0u)
    {
        const embed_u32 bytes = little_fs_number_read(cell, forward_good);
        args->pair->erased = (embed_bool)(bytes <= size - end && little_fs_crc(cell + end, bytes) ==
                                                                     little_fs_number_read(cell, forward_good + 4u));
    }
}

// Read the first @p bytes octets of @p block into the cell.
static embed_bool block_read(const LittleFsPairCfg *args, embed_u32 block, embed_u32 bytes)
{
    return (embed_bool)(block < args->device->block_count &&
                        args->device->read(args->device->ctx, block, 0u, args->cell, bytes));
}

embed_bool protocore_little_fs_pair_fetch(const LittleFsPairCfg *args)
{
    if (!block_read(args, args->first, PROTOCORE_LITTLE_FS_REVISION))
    {
        return EMBED_FALSE;
    }
    const embed_u32 revision = little_fs_number_read(args->cell, 0u);
    if (!block_read(args, args->second, PROTOCORE_LITTLE_FS_REVISION))
    {
        return EMBED_FALSE;
    }
    // Explicit cast: the sign of the difference tells the newer one, and a wrap of the count is safe
    const embed_bool newer = (embed_bool)((embed_i32)(little_fs_number_read(args->cell, 0u) - revision) > 0);
    for (embed_u32 turn = 0u; turn < 2u; turn++)
    {
        const embed_bool second = turn == 0u ? newer : (embed_bool)!newer;
        *args->pair = (LittleFsPair){
            .block = {second ? args->second : args->first, second ? args->first : args->second},
            .tail = {PROTOCORE_LITTLE_FS_NO_BLOCK, PROTOCORE_LITTLE_FS_NO_BLOCK},
        };
        // A read that fails is not a bad log. The older block has old data, and it must not count for that.
        if (!block_read(args, args->pair->block[0], args->device->block_size))
        {
            return EMBED_FALSE;
        }
        args->pair->revision = little_fs_number_read(args->cell, 0u);
        log_walk(args);
        if (args->pair->end != 0u)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The walk goes from the newest tag to the oldest. A create or a delete moves the ids of the tags in front of it.
embed_bool protocore_little_fs_pair_newest(const LittleFsPairCfg *args)
{
    embed_u32 id = args->id;
    embed_u32 tag = args->pair->last_tag & ~PROTOCORE_LITTLE_FS_INVALID;
    embed_u32 end = args->pair->end;
    while (end > PROTOCORE_LITTLE_FS_REVISION)
    {
        const embed_u32 at = end - little_fs_tag_length(tag) - PROTOCORE_LITTLE_FS_TAG;
        const embed_u32 type = little_fs_tag_type(tag);
        if (((type ^ args->type) & args->mask) == 0u && little_fs_tag_id(tag) == id)
        {
            // Explicit casts: a type has 11 bits, and an id and a length have 10
            *args->found = (LittleFsTag){.type = (embed_u16)type,
                                         .id = args->id,
                                         .length = (embed_u16)little_fs_tag_length(tag),
                                         .at = at + PROTOCORE_LITTLE_FS_TAG};
            return (embed_bool)((tag & PROTOCORE_LITTLE_FS_FIELD) != PROTOCORE_LITTLE_FS_NO_DATA);
        }
        if (args->id != PROTOCORE_LITTLE_FS_NO_ID && little_fs_tag_id(tag) <= id)
        {
            if (type == PROTOCORE_LITTLE_FS_CREATE && little_fs_tag_id(tag) == id)
            {
                return EMBED_FALSE; // the file starts here
            }
            id -= type == PROTOCORE_LITTLE_FS_CREATE ? 1u : 0u;
            id += type == PROTOCORE_LITTLE_FS_DELETE ? 1u : 0u;
        }
        tag = little_fs_tag_read(args->cell, at, tag) & ~PROTOCORE_LITTLE_FS_INVALID;
        end = at;
    }
    return EMBED_FALSE;
}

// Below 0 where the name in the cell comes first, 0 where the two are equal, and above 0 where it comes last. The first
// octet that differs decides. A name comes behind each longer name that starts with it: "f10" is in front of "f1".
static embed_iword name_order(const LittleFsPairCfg *args, embed_u32 at, embed_word length)
{
    const embed_word shorter = length < args->name_len ? length : args->name_len;
    const embed_iword order =
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = args->cell + at, .other = args->name, .bytes = shorter);
    // Explicit casts: a length has 10 bits, and the difference has a sign
    return order != 0 ? order : (embed_iword)args->name_len - (embed_iword)length;
}

// The names of a pair are in order. The walk looks for the first name that does not come before the wanted one. Each
// create and each delete in front of that name moves its id.
embed_bool protocore_little_fs_pair_named(const LittleFsPairCfg *args)
{
    embed_u32 before = PROTOCORE_LITTLE_FS_START;
    embed_u32 place = PROTOCORE_LITTLE_FS_NO_ID;
    embed_bool equal = EMBED_FALSE;
    embed_u32 at = PROTOCORE_LITTLE_FS_REVISION;
    while (at < args->pair->end)
    {
        const embed_u32 tag = little_fs_tag_read(args->cell, at, before) & ~PROTOCORE_LITTLE_FS_INVALID;
        const embed_u32 data = at + PROTOCORE_LITTLE_FS_TAG;
        const embed_u32 type = little_fs_tag_type(tag);
        const embed_u32 id = little_fs_tag_id(tag);
        before = tag;
        at = data + little_fs_tag_length(tag);
        if (type == PROTOCORE_LITTLE_FS_CREATE)
        {
            place += place != PROTOCORE_LITTLE_FS_NO_ID && id <= place ? 1u : 0u;
        }
        else if (type == PROTOCORE_LITTLE_FS_DELETE)
        {
            equal = (embed_bool)(equal && id != place);
            place -= place != PROTOCORE_LITTLE_FS_NO_ID && id < place ? 1u : 0u;
        }
        else if ((type & (PROTOCORE_LITTLE_FS_GROUP | NAME_NO_FILE)) == PROTOCORE_LITTLE_FS_NAME && id <= place)
        {
            const embed_iword order = name_order(args, data, little_fs_tag_length(tag));
            if (order >= 0)
            {
                place = id;
                equal = (embed_bool)(order == 0);
                // Explicit casts: a type has 11 bits, and a length has 10
                args->found->type = (embed_u16)type;
                args->found->length = (embed_u16)little_fs_tag_length(tag);
                args->found->at = data;
            }
        }
        else
        {
            // The tag has no name and moves no id
        }
    }
    // A delete can leave the place behind the last id. Explicit cast: an id has 10 bits.
    args->found->id = (embed_u16)(place < args->pair->count ? place : args->pair->count);
    return equal;
}

#endif // PROTOCORE_ENABLE_LITTLE_FS
