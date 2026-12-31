// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_store.h
 * @brief The changes of a LittleFS filesystem: files, directories and free blocks (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * Each call is whole or it did not occur, also when the power goes off in it. The next change repairs what a loss of
 * power left between two commits.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_STORE_H
#define PROTOCORE_LITTLE_FS_STORE_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_commit/little_fs_commit.h"
#include "server/storage/little_fs/little_fs_tree/little_fs_tree.h"
#include "server/storage/mnt/mnt.h"

EMBED_BEGIN_DECLS

/** @brief The words of the map of free blocks. One bit is one block, and a larger flash takes more than one map. */
#define PROTOCORE_LITTLE_FS_MAP_WORDS 32u
/** @brief The rewrites of a block before its data goes to another one. */
#ifndef PROTOCORE_LITTLE_FS_CYCLES
#define PROTOCORE_LITTLE_FS_CYCLES 513u
#endif

/** @brief The files that can be open at the same time. */
#define PROTOCORE_LITTLE_FS_OPEN PROTOCORE_MNT_MAX_OPEN

/** @brief The blocks of one open file that no directory can name yet, or no longer. */
typedef struct
{
    embed_u32 old_head;   ///< the last block of the content that the file has, or PROTOCORE_LITTLE_FS_NO_BLOCK
    embed_u32 old_number; ///< its number
    embed_u32 new_head;   ///< the last whole block of the new list, or PROTOCORE_LITTLE_FS_NO_BLOCK
    embed_u32 new_number; ///< its number
    embed_u32 block;      ///< the block in work, or PROTOCORE_LITTLE_FS_NO_BLOCK
    embed_bool is_open;
} LittleFsHeld;

/** @brief A mounted filesystem that takes changes. The caller sets the device and the two cells, and a mount the rest.
 */
typedef struct
{
    LittleFsTree tree;
    LittleFsCommit commit;
    LittleFsPlace want_moved;                     ///< the pair of the move that the next commit writes
    LittleFsPlace stolen_moved;                   ///< the pair in the state of a pair that left the chain
    LittleFsPlace pair_moved;                     ///< the pair in the state of the pair in the cell
    LittleFsPlace watched;                        ///< a pair that a call follows while other pairs move
    embed_u32 want;                               ///< the global state that the next commit writes
    embed_u32 open;                               ///< the mark of an orphan that the call in work has open
    embed_u32 stolen;                             ///< the state of a pair that left the chain
    embed_u32 pair_state;                         ///< the state of the pair in the cell
    embed_u32 map[PROTOCORE_LITTLE_FS_MAP_WORDS]; ///< a set bit is a block in use
    embed_u32 map_start;                          ///< the block of the first bit
    embed_u32 map_size;                           ///< the blocks in the map
    embed_u32 map_next;                           ///< the next bit to look at
    embed_u32 map_left;                           ///< the blocks that the call can still look at
    embed_bool deletes;                           ///< the change in the cell takes a file away
    embed_bool sound;                             ///< no repair is necessary
    embed_bool follows;  ///< the change in work repairs, or it writes the new address of a pair that moved
    embed_u8 number[24]; ///< the numbers of a tag in work
    embed_u8 list[8];    ///< the last block and the size of a large file, for a sync
    embed_u8 time[4];    ///< the time of a change, for a sync
    LittleFsHeld held[PROTOCORE_LITTLE_FS_OPEN];
} LittleFsStore;

/** @brief What the calls take. Each call reads the members that its own text names. */
typedef struct
{
    LittleFsStore *const store;
    const char *const path;
    const char *const to;
    const embed_u16 type;       ///< PROTOCORE_LITTLE_FS_INLINE or PROTOCORE_LITTLE_FS_CTZ
    const embed_u16 length;     ///< the octets of @c data
    const embed_u8 *const data; ///< the octets of a small file, or the last block and the size of a large one
    const embed_u16 attribute;  ///< the type of an attribute that goes with it, or 0
    const embed_u16 attribute_length;
    const embed_u8 *const attribute_data;
    const embed_bool version; ///< the file gets the next number of its content too
    embed_u32 *const block;
} LittleFsStoreCfg;

/**
 * @brief The calls. Each one gives EMBED_FALSE where it changed nothing.
 *
 * @var LittleFsStoreNs::format
 *                               make an empty filesystem. Each file on the flash goes
 * @var LittleFsStoreNs::mount
 *                              read the filesystem. It writes nothing
 * @var LittleFsStoreNs::put
 *                            give the file @c path new content, and make the file where there is none
 * @var LittleFsStoreNs::mkdir
 *                              make the directory @c path
 * @var LittleFsStoreNs::remove
 *                               take the file or the empty directory @c path away
 * @var LittleFsStoreNs::rename
 *                               give @c path the name @c to. A file or an empty directory with that name goes
 * @var LittleFsStoreNs::begin
 *                              start a change that takes blocks: repair, and look at each block one time
 * @var LittleFsStoreNs::allocate
 *                                 find a free block and put its number into @c block
 */
typedef struct
{
    embed_bool (*format)(const LittleFsStoreCfg *args);
    embed_bool (*mount)(const LittleFsStoreCfg *args);
    embed_bool (*put)(const LittleFsStoreCfg *args);
    embed_bool (*mkdir)(const LittleFsStoreCfg *args);
    embed_bool (*remove)(const LittleFsStoreCfg *args);
    embed_bool (*rename)(const LittleFsStoreCfg *args);
    embed_bool (*begin)(const LittleFsStoreCfg *args);
    embed_bool (*allocate)(const LittleFsStoreCfg *args);
} LittleFsStoreNs;

embed_bool protocore_little_fs_store_format(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_mount(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_put(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_mkdir(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_remove(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_rename(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_begin(const LittleFsStoreCfg *args);
embed_bool protocore_little_fs_store_allocate(const LittleFsStoreCfg *args);

static const LittleFsStoreNs LittleFsStores EMBED_UNUSED = {
    .format = protocore_little_fs_store_format,
    .mount = protocore_little_fs_store_mount,
    .put = protocore_little_fs_store_put,
    .mkdir = protocore_little_fs_store_mkdir,
    .remove = protocore_little_fs_store_remove,
    .rename = protocore_little_fs_store_rename,
    .begin = protocore_little_fs_store_begin,
    .allocate = protocore_little_fs_store_allocate,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_STORE_H
