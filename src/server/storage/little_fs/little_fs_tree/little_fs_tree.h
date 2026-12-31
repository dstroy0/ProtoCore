// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_tree.h
 * @brief The directories of the LittleFS format, version 2: mount, path and list (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * All pairs of the filesystem are one chain that starts at the blocks 0 and 1. A directory is one or more pairs that
 * follow each other in it. A mount reads the whole chain one time.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_TREE_H
#define PROTOCORE_LITTLE_FS_TREE_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_list/little_fs_list.h"
#include "server/storage/little_fs/little_fs_pair/little_fs_pair.h"

EMBED_BEGIN_DECLS

/** @brief The longest name of the format, and a mount of a flash with a larger limit fails. */
#define PROTOCORE_LITTLE_FS_NAME_MAX 255u

/** @brief A mounted filesystem. The caller sets @c device and @c cell, and a mount sets the rest. */
typedef struct
{
    const LittleFsDevice *device;
    embed_u8 *cell;    ///< PROTOCORE_LITTLE_FS_CELL octets [BORROWS]
    LittleFsPair pair; ///< the pair in the cell. Its end is 0 where the cell has none
    embed_u32 root[2];
    embed_u32 name_max;
    embed_u32 file_max;
    embed_u32 attr_max;
    embed_u32 version;
    embed_u32 seed;     ///< a number that is not the same after a change
    embed_u32 state;    ///< the XOR of the global states: the move of a rename, and the count of the orphans
    embed_u32 moved[2]; ///< the pair of that move
    char name[PROTOCORE_LITTLE_FS_NAME_MAX + 1u + EMBED_SIZEOF(embed_word)]; ///< the part of the path in work
} LittleFsTree;

/** @brief A file or a directory. */
typedef struct
{
    embed_u32 block[2]; ///< its pair
    embed_u32 head[2];  ///< of a directory: its first pair. Of a large file: its last block
    embed_u32 size;     ///< the octets of a file
    embed_u32 at;       ///< of a small file: the place of its octets in the cell
    embed_u32 name_at;  ///< the place of its name in the cell
    embed_u16 name_length;
    embed_u16 id; ///< its id in the pair, or PROTOCORE_LITTLE_FS_NO_ID for the root
    embed_bool is_dir;
    embed_bool is_small;  ///< its octets are in the pair
    embed_bool is_absent; ///< a find failed for the last name of the path alone. The pair, the id and the length of
                          ///< the name tell where it must go
    embed_bool wants_dir; ///< a separator is behind the absent name. Thus no file can have it
} LittleFsEntry;

/** @brief A place in a directory. */
typedef struct
{
    embed_u32 block[2]; ///< the pair of the next entry, or PROTOCORE_LITTLE_FS_NO_BLOCK behind the last one
    embed_u16 id;
} LittleFsPlace;

/** @brief What the calls take. Each call reads the members that its own text names. */
typedef struct
{
    LittleFsTree *const tree;
    const char *const path; ///< it ends with a NUL. Each "/" goes one directory down
    LittleFsEntry *const entry;
    const embed_u32 *const outside; ///< a find does not go into the directory with this first pair, or EMBED_NULL
    const embed_u32 from;           ///< the first octet of a file to read
    embed_u8 *const dst;
    const embed_u32 bytes;
} LittleFsTreeCfg;

/**
 * @brief The calls. The places in a @ref LittleFsEntry are good until the next call.
 *
 * @var LittleFsTreeNs::mount
 *                             read the chain. EMBED_FALSE where the flash has no filesystem of this format
 * @var LittleFsTreeNs::find
 *                            put the entry of @c path into @c entry. EMBED_FALSE where there is none
 * @var LittleFsTreeNs::read
 *                            read @c bytes octets of the small file @c entry from the octet @c from into @c dst
 */
typedef struct
{
    embed_bool (*mount)(const LittleFsTreeCfg *args);
    embed_bool (*find)(const LittleFsTreeCfg *args);
    embed_bool (*read)(const LittleFsTreeCfg *args);
} LittleFsTreeNs;

embed_bool protocore_little_fs_tree_mount(const LittleFsTreeCfg *args);
embed_bool protocore_little_fs_tree_find(const LittleFsTreeCfg *args);
embed_bool protocore_little_fs_tree_read(const LittleFsTreeCfg *args);

/** @brief The attributes of ProtoCore: the time of the change, as other writers have it, and a version of the content.
 */
#define PROTOCORE_LITTLE_FS_TIME 0x374u
#define PROTOCORE_LITTLE_FS_VERSION 0x376u

/** @brief The number in the attribute @p type of @p entry, or 0 where the file has none. */
embed_u32 protocore_little_fs_tree_number(LittleFsTree *tree, const LittleFsEntry *entry, embed_u16 type);

/**
 * @brief Put the entry of the directory @p dir behind the name @p name into @p entry.
 *
 * The name does not have to be there. With no octets in it, the first entry comes.
 */
embed_bool protocore_little_fs_tree_after(LittleFsTree *tree, const LittleFsEntry *dir, const char *name,
                                          embed_u32 bytes, LittleFsEntry *entry);

static const LittleFsTreeNs LittleFsTrees EMBED_UNUSED = {
    .mount = protocore_little_fs_tree_mount,
    .find = protocore_little_fs_tree_find,
    .read = protocore_little_fs_tree_read,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_TREE_H
