// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_file.h
 * @brief An open file of a LittleFS filesystem (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * New data goes into free blocks. The directory names them at a sync. Thus a loss of power leaves the file as the last
 * sync left it. A small file has all of its octets in the directory on the flash. The buffer of the handle has them
 * too, if they fit.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_FILE_H
#define PROTOCORE_LITTLE_FS_FILE_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_store/little_fs_store.h"

EMBED_BEGIN_DECLS

/** @brief An open file. */
typedef struct
{
    LittleFsStore *store;
    LittleFsHeld *held;    ///< the blocks that the search for free blocks must not take
    LittleFsCursor cursor; ///< of the content that is there
    embed_u32 head;        ///< the last block of the content that is there, for a large file
    embed_u32 size;        ///< the octets of the content that is there
    embed_u32 place;       ///< the next octet to read or to write
    embed_u32 block;       ///< the new block in work, or PROTOCORE_LITTLE_FS_NO_BLOCK
    embed_u32 before;      ///< the block in front of it
    embed_u32 number;      ///< the number of the block in work
    embed_u32 at;          ///< the place in the block of the first octet of the buffer
    embed_u32 fill;        ///< the octets in the buffer
    embed_u32 end;         ///< the octet of the file behind the last new one
    embed_u32 crc;         ///< of a file that is apart, from its open
    embed_bool is_small;   ///< the buffer has the whole file
    embed_bool is_apart;   ///< the directory has the whole file, and it is longer than the buffer
    embed_bool is_new;     ///< new blocks are in work
    embed_bool is_dirty;   ///< the directory does not have this content yet
    embed_bool can_write;
    embed_bool is_bad; ///< a write failed. The flash has the content of the last sync
    embed_u8 buffer[PROTOCORE_LITTLE_FS_BUFFER + EMBED_SIZEOF(embed_word)];
} LittleFsFile;

/** @brief What the calls take. Each call reads the members that its own text names. */
typedef struct
{
    LittleFsFile *const file;
    LittleFsStore *const store;
    LittleFsHeld *const held;
    const char *const path;
    embed_u8 *const dst;
    const embed_u8 *const src;
    const embed_u32 bytes;
    const embed_u32 time;     ///< the time of the change for the attribute, or 0
    const embed_bool writes;  ///< the handle can write
    const embed_bool empties; ///< an open takes the old content away
    const embed_bool makes;   ///< an open makes a file where there is none
} LittleFsFileCfg;

/**
 * @brief The calls.
 *
 * @var LittleFsFileNs::open
 *                            open the file @c path of @c store. @c held must stay until the close
 * @var LittleFsFileNs::read
 *                            read @c bytes octets at the place of the handle. The part must be in the file
 * @var LittleFsFileNs::write
 *                             write @c bytes octets at the place of the handle. A gap behind the end gets zeros
 * @var LittleFsFileNs::sync
 *                            give the content to the directory. EMBED_FALSE where the flash does not have it
 */
typedef struct
{
    embed_bool (*open)(const LittleFsFileCfg *args);
    embed_bool (*read)(const LittleFsFileCfg *args);
    embed_bool (*write)(const LittleFsFileCfg *args);
    embed_bool (*sync)(const LittleFsFileCfg *args);
} LittleFsFileNs;

embed_bool protocore_little_fs_file_open(const LittleFsFileCfg *args);
embed_bool protocore_little_fs_file_read(const LittleFsFileCfg *args);
embed_bool protocore_little_fs_file_write(const LittleFsFileCfg *args);
embed_bool protocore_little_fs_file_sync(const LittleFsFileCfg *args);

/** @brief The octets of the file with each write of the handle. */
embed_u32 protocore_little_fs_file_size(const LittleFsFile *file);

static const LittleFsFileNs LittleFsFiles EMBED_UNUSED = {
    .open = protocore_little_fs_file_open,
    .read = protocore_little_fs_file_read,
    .write = protocore_little_fs_file_write,
    .sync = protocore_little_fs_file_sync,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_FILE_H
