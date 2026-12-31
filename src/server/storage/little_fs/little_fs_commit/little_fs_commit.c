// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_commit.c
 * @brief The writer of a metadata pair in the LittleFS format, version 2.1. See little_fs_commit.h.
 */

#include "server/storage/little_fs/little_fs_commit/little_fs_commit.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"

// The octets of a CRC tag with its data, those of an FCRC and a CRC, and the longest data of a CRC tag.
#define CRC_WHOLE 8u
#define CLOSE_BYTES 20u
#define CRC_LENGTH 0x3FEu
#define SEEN_WORDS_MASK 31u // the bits of one word of the seen attributes

// The place where the next tag of a log goes. With no cell, it counts alone.
typedef struct
{
    embed_u8 *cell;
    embed_u32 at;
    embed_u32 before; // the last tag
    embed_u32 limit;  // the octets of the cell
} LogEnd;

static void tag_write(const LogEnd *end, embed_u32 tag)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = end->cell + end->at, .val = tag ^ end->before,
               .width = MMGR_ENDIAN_32);
}

static void tag_put(LogEnd *end, embed_u32 tag, const embed_u8 *data)
{
    const embed_u32 bytes = little_fs_tag_length(tag);
    if (end->cell != EMBED_NULL && end->at + PROTOCORE_LITTLE_FS_TAG + bytes <= end->limit)
    {
        tag_write(end, tag);
        if (bytes != 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = end->cell + end->at + PROTOCORE_LITTLE_FS_TAG, .src = data,
                       .bytes = bytes);
        }
    }
    end->at += PROTOCORE_LITTLE_FS_TAG + bytes;
    end->before = tag;
}

// Close the commit that starts at @p start: its CRC, and the octets up to the next program. The octets behind the log
// in the cell are those of the flash. The caller has the room for one CRC. The result tells if a next commit can
// follow.
//
// The FCRC is the CRC of the erased octets of the next program. A CRC tag has at most CRC_LENGTH octets, and thus a
// large program has more than one.
static embed_bool log_close(LogEnd *end, embed_u32 start, const LittleFsDevice *device)
{
    const embed_u32 unit = device->program_size;
    const embed_u32 size = device->block_size;
    const embed_u32 wanted = end->at + CLOSE_BYTES < size ? end->at + CLOSE_BYTES : size;
    const embed_u32 stop = ((wanted + unit - 1u) / unit) * unit;
    const embed_bool more = (embed_bool)(stop + unit <= size);
    embed_u32 from = start;
    while (end->at < stop)
    {
        const embed_u32 room = stop - (end->at + PROTOCORE_LITTLE_FS_TAG);
        embed_u32 next = room <= CRC_LENGTH ? stop : end->at + PROTOCORE_LITTLE_FS_TAG + CRC_LENGTH;
        if (next < stop && next > stop - CLOSE_BYTES)
        {
            next = stop - CLOSE_BYTES;
        }
        embed_u32 turn = 0u; // the invalid bit of the next commit. It differs from the bit that is there now
        if (next == stop && more)
        {
            const embed_u32 crc = little_fs_crc(end->cell + stop, unit);
            const embed_u32 forward = little_fs_tag(PROTOCORE_LITTLE_FS_FCRC, PROTOCORE_LITTLE_FS_NO_ID, 8u);
            tag_write(end, forward);
            little_fs_number_write(end->cell, end->at + PROTOCORE_LITTLE_FS_TAG, unit);
            little_fs_number_write(end->cell, end->at + PROTOCORE_LITTLE_FS_TAG + 4u, crc);
            end->before = forward;
            end->at += PROTOCORE_LITTLE_FS_TAG + 8u;
            turn = end->cell[stop] < 0x80u ? 1u : 0u;
        }
        const embed_u32 data = end->at + PROTOCORE_LITTLE_FS_TAG;
        const embed_u32 tag = little_fs_tag(PROTOCORE_LITTLE_FS_CRC + turn, PROTOCORE_LITTLE_FS_NO_ID, next - data);
        tag_write(end, tag);
        little_fs_number_write(end->cell, data, little_fs_crc(end->cell + from, data - from));
        end->before = tag ^ (turn << 31);
        end->at = next;
        from = next;
    }
    return more;
}

embed_bool protocore_little_fs_commit_add(const LittleFsCommitCfg *args)
{
    LittleFsCommit *const commit = args->commit;
    LittleFsPair *const pair = commit->pair;
    const embed_u32 tag = little_fs_tag(args->type, args->id, args->length);
    LogEnd end = {.cell = commit->cell,
                  .at = pair->end,
                  .before = pair->last_tag,
                  .limit = commit->device->block_size + PROTOCORE_LITTLE_FS_CHANGE};
    tag_put(&end, tag, args->data);
    if (end.at > end.limit)
    {
        return EMBED_FALSE;
    }
    const embed_u32 data = pair->end + PROTOCORE_LITTLE_FS_TAG;
    pair->end = end.at;
    pair->last_tag = end.before;
    return protocore_little_fs_tag_apply(commit->cell, tag, data, pair);
}

embed_bool protocore_little_fs_commit_append(const LittleFsCommitCfg *args)
{
    LittleFsCommit *const commit = args->commit;
    const LittleFsDevice *const device = commit->device;
    LittleFsPair *const pair = commit->pair;
    const embed_bool fits = (embed_bool)(pair->erased && pair->end + CRC_WHOLE <= device->block_size);
    pair->erased = EMBED_FALSE;
    if (!fits)
    {
        return EMBED_FALSE;
    }
    LogEnd end = {.cell = commit->cell, .at = pair->end, .before = pair->last_tag, .limit = device->block_size};
    const embed_bool more = log_close(&end, commit->good_end, device);
    const embed_u32 bytes = end.at - commit->good_end;
    // The flash reads back what it took. A block that lost an octet gets no more commits.
    if (!device->program(device->ctx, pair->block[0], commit->good_end, commit->cell + commit->good_end, bytes) ||
        !device->read(device->ctx, pair->block[0], commit->good_end, commit->draft, bytes) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = commit->draft, .other = commit->cell + commit->good_end,
                   .bytes = bytes) != 0)
    {
        return EMBED_FALSE;
    }
    pair->end = end.at;
    pair->last_tag = end.before;
    pair->erased = more;
    commit->good_end = end.at;
    return EMBED_TRUE;
}

// Put the newest attributes of the file @p id behind @p end, one for each type. The walk goes from the newest tag to
// the one that creates the file.
static void attributes_put(LittleFsCommit *commit, embed_u32 file, embed_u32 as, LogEnd *end)
{
    embed_u32 id = file;
    embed_u32 tag = commit->pair->last_tag & ~PROTOCORE_LITTLE_FS_INVALID;
    embed_u32 behind = commit->pair->end;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = commit->seen, .bytes = EMBED_SIZEOF(commit->seen), .val = 0u);
    while (behind > PROTOCORE_LITTLE_FS_REVISION)
    {
        const embed_u32 at = behind - little_fs_tag_length(tag) - PROTOCORE_LITTLE_FS_TAG;
        const embed_u32 type = little_fs_tag_type(tag);
        if (type == PROTOCORE_LITTLE_FS_CREATE && little_fs_tag_id(tag) == id)
        {
            return;
        }
        if ((type & PROTOCORE_LITTLE_FS_GROUP) == PROTOCORE_LITTLE_FS_ATTR && little_fs_tag_id(tag) == id)
        {
            embed_u32 *const word = &commit->seen[(type & 0xFFu) / 32u];
            const embed_u32 bit = (embed_u32)1u << (type & SEEN_WORDS_MASK);
            if ((*word & bit) == 0u && (tag & PROTOCORE_LITTLE_FS_FIELD) != PROTOCORE_LITTLE_FS_NO_DATA)
            {
                tag_put(end, little_fs_tag(type, as, little_fs_tag_length(tag)),
                        commit->cell + at + PROTOCORE_LITTLE_FS_TAG);
            }
            *word |= bit;
        }
        id -= type == PROTOCORE_LITTLE_FS_CREATE && little_fs_tag_id(tag) < id ? 1u : 0u;
        id += type == PROTOCORE_LITTLE_FS_DELETE && little_fs_tag_id(tag) <= id ? 1u : 0u;
        tag = little_fs_tag_read(commit->cell, at, tag) & ~PROTOCORE_LITTLE_FS_INVALID;
        behind = at;
    }
}

// Put the newest tag of one group behind @p end, if there is one.
static void newest_put(LittleFsCommit *commit, embed_u16 type_mask, embed_u16 type, embed_u16 id, embed_u32 as,
                       LogEnd *end)
{
    LittleFsTag found = {0};
    if (EMBED_CALL(LittleFsPairs.newest, LittleFsPairCfg, .cell = commit->cell, .pair = commit->pair, .mask = type_mask,
                   .type = type, .id = id, .found = &found))
    {
        tag_put(end, little_fs_tag(found.type, as, found.length), commit->cell + found.at);
    }
}

// Put the newest state of the ids from @p args->from to @p args->to behind @p end. The first one gets the id 0.
static void files_put(const LittleFsCommitCfg *args, LogEnd *end)
{
    for (embed_u16 id = args->from; id < args->to; id++)
    {
        const embed_u32 as = (embed_u32)id - args->from;
        newest_put(args->commit, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_NAME, id, as, end);
        newest_put(args->commit, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_STRUCT, id, as, end);
        attributes_put(args->commit, id, as, end);
    }
}

void protocore_little_fs_commit_measure(const LittleFsCommitCfg *args)
{
    LogEnd end = {.at = 0u};
    files_put(args, &end);
    *args->bytes = end.at;
}

embed_bool protocore_little_fs_commit_rewrite(const LittleFsCommitCfg *args)
{
    LittleFsCommit *const commit = args->commit;
    const LittleFsDevice *const device = commit->device;
    // The octets of an erased block are not the same on each flash. The draft starts with them.
    if (!device->erase(device->ctx, args->block) ||
        !device->read(device->ctx, args->block, 0u, commit->draft, device->block_size))
    {
        return EMBED_FALSE;
    }
    LogEnd end = {.cell = commit->draft,
                  .at = PROTOCORE_LITTLE_FS_REVISION,
                  .before = PROTOCORE_LITTLE_FS_START,
                  .limit = device->block_size};
    little_fs_number_write(commit->draft, 0u, args->revision);
    files_put(args, &end);
    if (commit->pair->tail[0] != PROTOCORE_LITTLE_FS_NO_BLOCK)
    {
        const embed_u32 tag = little_fs_tag(PROTOCORE_LITTLE_FS_TAIL + (commit->pair->split ? 1u : 0u),
                                            PROTOCORE_LITTLE_FS_NO_ID, PROTOCORE_LITTLE_FS_PAIR_BYTES);
        const embed_u32 data = end.at + PROTOCORE_LITTLE_FS_TAG;
        if (data + PROTOCORE_LITTLE_FS_PAIR_BYTES > end.limit)
        {
            return EMBED_FALSE;
        }
        tag_put(&end, tag, commit->cell); // the numbers go over these octets
        little_fs_number_write(commit->draft, data, commit->pair->tail[0]);
        little_fs_number_write(commit->draft, data + 4u, commit->pair->tail[1]);
    }
    if (args->with_state)
    {
        newest_put(commit, PROTOCORE_LITTLE_FS_WHOLE, PROTOCORE_LITTLE_FS_MOVE, PROTOCORE_LITTLE_FS_NO_ID,
                   PROTOCORE_LITTLE_FS_NO_ID, &end);
    }
    if (end.at + CRC_WHOLE > device->block_size)
    {
        return EMBED_FALSE;
    }
    (void)log_close(&end, 0u, device);
    const embed_u32 crc = little_fs_crc(commit->draft, end.at);
    return (embed_bool)(device->program(device->ctx, args->block, 0u, commit->draft, end.at) &&
                        device->read(device->ctx, args->block, 0u, commit->draft, end.at) &&
                        little_fs_crc(commit->draft, end.at) == crc);
}

embed_bool protocore_little_fs_commit_gather(const LittleFsCommitCfg *args)
{
    LittleFsCommit *const commit = args->commit;
    LogEnd end = {.cell = commit->draft, .before = PROTOCORE_LITTLE_FS_START, .limit = commit->device->block_size};
    newest_put(commit, PROTOCORE_LITTLE_FS_GROUP, PROTOCORE_LITTLE_FS_STRUCT, args->id, 0u, &end);
    attributes_put(commit, args->id, 0u, &end);
    *args->bytes = end.at;
    return (embed_bool)(end.at <= end.limit);
}

embed_bool protocore_little_fs_commit_replay(const LittleFsCommitCfg *args)
{
    LittleFsCommit *const commit = args->commit;
    embed_u32 before = PROTOCORE_LITTLE_FS_START;
    embed_u32 at = 0u;
    while (at < *args->bytes)
    {
        const embed_u32 tag = little_fs_tag_read(commit->draft, at, before);
        const embed_u32 length = little_fs_tag_length(tag);
        // Explicit casts: a type has 11 bits, and a length has 10
        if (!EMBED_CALL(protocore_little_fs_commit_add, LittleFsCommitCfg, .commit = commit,
                        .type = (embed_u16)little_fs_tag_type(tag), .id = args->id, .length = (embed_u16)length,
                        .data = commit->draft + at + PROTOCORE_LITTLE_FS_TAG))
        {
            return EMBED_FALSE;
        }
        before = tag;
        at += PROTOCORE_LITTLE_FS_TAG + length;
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_LITTLE_FS
