// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_list.h
 * @brief The block list of a large file in the LittleFS format, version 2 (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * The blocks of a file have the numbers 0, 1, 2 and so on. The directory names the last one. The block n starts with
 * one pointer for each power of two that divides n, and the pointer x goes to the block n - 2^x. The data is behind
 * them.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_LIST_H
#define PROTOCORE_LITTLE_FS_LIST_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_pair/little_fs_pair.h"

EMBED_BEGIN_DECLS

/** @brief The block that a file read last. A read that goes on in it has no search. */
typedef struct
{
    embed_u32 number;
    embed_u32 block; ///< its place in the flash, or PROTOCORE_LITTLE_FS_NO_BLOCK
} LittleFsCursor;

/** @brief What a read takes. */
typedef struct
{
    const LittleFsDevice *const device;
    LittleFsCursor *const cursor;
    const embed_u32 head;  ///< the last block of the file
    const embed_u32 size;  ///< the octets of the file
    const embed_u32 place; ///< the first octet to read
    embed_u8 *const dst;
    const embed_u32 bytes; ///< the octets to read, all inside the file
} LittleFsListCfg;

/**
 * @brief Read a part of a file.
 * @return EMBED_FALSE where the flash does not read, the part is not inside the file, or a pointer leaves the flash
 */
embed_bool protocore_little_fs_list_read(const LittleFsListCfg *args);

/** @brief The number of the block with the octet @p place of a file. */
embed_u32 protocore_little_fs_list_number(embed_u32 block_size, embed_u32 place);

/** @brief The place in the file of the first octet of the block @p number. */
embed_u32 protocore_little_fs_list_first(embed_u32 block_size, embed_u32 number);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_LIST_H
