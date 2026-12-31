// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_pair.h
 * @brief The metadata pair of the LittleFS format, version 2 (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * A pair is two blocks with one log. The log has the names, the sizes and the places of the files. Each commit in it
 * ends with a CRC. The block with the newer revision counts, if it has a good commit.
 *
 * ::LittleFsPairNs::fetch reads the whole block into the cell of the caller, one time. Each other call reads the cell
 * and never the flash.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_PAIR_H
#define PROTOCORE_LITTLE_FS_PAIR_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

EMBED_BEGIN_DECLS

/** @brief A block number that names no block. */
#define PROTOCORE_LITTLE_FS_NO_BLOCK 0xFFFFFFFFu
/** @brief The id of a tag that belongs to no file. */
#define PROTOCORE_LITTLE_FS_NO_ID 0x3FFu
/**
 * @brief The octets of one change that has no commit yet. They go behind the log in the cell.
 *
 * The longest change is a rename: a name of 255 octets, a small file of 1022, two attributes, and the global state.
 */
#define PROTOCORE_LITTLE_FS_CHANGE 1360u
/** @brief The octets of a cell for a block of @p block_size_ octets. MMgr reads whole words, and the last one can end
 * behind the change. */
#define PROTOCORE_LITTLE_FS_CELL(block_size_) ((block_size_) + PROTOCORE_LITTLE_FS_CHANGE + EMBED_SIZEOF(embed_word))
/** @brief The octets of a cell that takes no change. */
#define PROTOCORE_LITTLE_FS_DRAFT(block_size_) ((block_size_) + EMBED_SIZEOF(embed_word))

/** @brief The flash behind the filesystem. Each call gives EMBED_FALSE where the flash does not do it. */
typedef struct
{
    embed_bool (*read)(void *ctx, embed_u32 block, embed_u32 at, void *dst, embed_word bytes);
    embed_bool (*program)(void *ctx, embed_u32 block, embed_u32 at, const void *src, embed_word bytes);
    embed_bool (*erase)(void *ctx, embed_u32 block);
    void *ctx;
    embed_u32 block_size;   ///< the octets of one erase
    embed_u32 block_count;  ///< the blocks of the flash
    embed_u32 program_size; ///< the smallest program
} LittleFsDevice;

/** @brief The state of a pair after its last good commit. */
typedef struct
{
    embed_u32 block[2]; ///< the block in the cell, and then the other one
    embed_u32 revision; ///< of the block in the cell
    embed_u32 end;      ///< the end of the last good commit
    embed_u32 last_tag; ///< the next tag goes to the flash as its XOR with this one
    embed_u32 tail[2];  ///< the next pair of the filesystem, or PROTOCORE_LITTLE_FS_NO_BLOCK
    embed_u16 count;    ///< the ids in the pair
    embed_bool split;   ///< the directory goes on in the next pair
    embed_bool erased;  ///< the next commit can go behind the last one
} LittleFsPair;

/** @brief One tag and the place of its data in the cell. */
typedef struct
{
    embed_u16 type;
    embed_u16 id;
    embed_u16 length; ///< the octets of the data
    embed_u32 at;     ///< the first octet of the data
} LittleFsTag;

/** @brief What the calls take. Each call reads the members that its own text names. */
typedef struct
{
    const LittleFsDevice *const device;
    embed_u8 *const cell; ///< PROTOCORE_LITTLE_FS_CELL octets [BORROWS]
    LittleFsPair *const pair;
    const embed_u32 first;  ///< one block of the pair to fetch
    const embed_u32 second; ///< the other one
    const embed_u16 type;   ///< the type that a search wants
    // C keeps the names of members apart from the globals
    const embed_u16 mask;   // NOSONAR(c:S1117)
                            ///< the bits of the type that count
    const embed_u16 id;     ///< the file, or PROTOCORE_LITTLE_FS_NO_ID
    const char *const name; ///< a name, readable up to a whole word [BORROWS]
    const embed_word name_len;
    LittleFsTag *const found;
} LittleFsPairCfg;

/**
 * @brief The calls.
 *
 * @var LittleFsPairNs::fetch
 *                             read the pair @c first, @c second into @c cell and @c pair. EMBED_FALSE where the flash
 *                             does not read, or no block has a good commit
 * @var LittleFsPairNs::newest
 *                              put the newest tag of @c type and @c id into @c found. EMBED_FALSE where there is none
 * @var LittleFsPairNs::named
 *                             put the name tag of the file @c name into @c found. EMBED_FALSE where the pair has no
 *                             such file. The id in @c found is then the place that the name must have
 */
typedef struct
{
    embed_bool (*fetch)(const LittleFsPairCfg *args);
    embed_bool (*newest)(const LittleFsPairCfg *args);
    embed_bool (*named)(const LittleFsPairCfg *args);
} LittleFsPairNs;

embed_bool protocore_little_fs_pair_fetch(const LittleFsPairCfg *args);
embed_bool protocore_little_fs_pair_newest(const LittleFsPairCfg *args);
embed_bool protocore_little_fs_pair_named(const LittleFsPairCfg *args);

static const LittleFsPairNs LittleFsPairs EMBED_UNUSED = {
    .fetch = protocore_little_fs_pair_fetch,
    .newest = protocore_little_fs_pair_newest,
    .named = protocore_little_fs_pair_named,
};

/** @brief Put the effect of one tag into @p pair. EMBED_FALSE for a tag that no writer of the format makes. */
embed_bool protocore_little_fs_tag_apply(const embed_u8 *cell, embed_u32 tag, embed_u32 data, LittleFsPair *pair);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_PAIR_H
