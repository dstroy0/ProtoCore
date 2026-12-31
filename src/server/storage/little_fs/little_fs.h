// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs.h
 * @brief A LittleFS partition as a mount backend (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * It reads and writes partitions of the LittleFS format, version 2. docs/LITTLE_FS.md has the format, the limits and
 * what a loss of power leaves.
 *
 * @code{.c}
 *   MntV.args.backend = protocore_little_fs_begin("spiffs", EMBED_FALSE);
 *   Mnt.mount(work);
 * @endcode
 *
 * ::protocore_little_fs_begin takes the flash from the port of the board. On an ESP32, it wants the label of a
 * partition. On a host, it wants the path of an image file. For each other flash, set a device in LittleFsV and call
 * ::LittleFsNs::mount.
 *
 * One context uses it at a time, as mnt.h tells.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_H
#define PROTOCORE_LITTLE_FS_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_pair/little_fs_pair.h"
#include "server/storage/mnt/mnt.h"

EMBED_BEGIN_DECLS

/** @brief What a mount and a format take. */
typedef struct
{
    const LittleFsDevice *device; ///< the flash. It must stay until the unmount [BORROWS]
    /**
     * @brief The time for a changed file, in seconds since 1970, or 0 where the clock has no time yet.
     *
     * EMBED_NULL is a device with no clock. A changed file then keeps the time that it has.
     */
    embed_u32 (*unix_time)(void);
} LittleFsArgs;

/**
 * @brief The operands and the outcome.
 *
 * @var LittleFsVars::args
 *                          the flash, and the clock
 * @var LittleFsVars::ok
 *                        the outcome of a call
 * @var LittleFsVars::blank
 *                           a mount failed, because the first two blocks have no data. A format then loses nothing
 * @var LittleFsVars::backend
 *                             the mount backend, or EMBED_NULL before a mount
 * @var LittleFsVars::blocks
 *                            the blocks of the flash, from usage
 * @var LittleFsVars::used
 *                          the blocks with data, from usage
 */
typedef struct
{
    LittleFsArgs args;
    embed_bool ok;
    embed_bool blank;
    const protocore_mnt_backend *backend;
    embed_u32 blocks;
    embed_u32 used;
} LittleFsVars;

/** @brief The operands and the outcome. */
extern LittleFsVars LittleFsV;

/**
 * @brief The entries.
 *
 * @var LittleFsNs::mount
 *                         read the filesystem of @c args.device. It writes nothing
 * @var LittleFsNs::format
 *                          make an empty filesystem on @c args.device, and mount it. Each file on it goes
 * @var LittleFsNs::unmount
 *                           close each handle and leave the device. @c ok tells if each file is on the flash
 * @var LittleFsNs::usage
 *                         count the blocks
 */
typedef struct
{
    void (*const mount)(const embed_u8 *work);
    void (*const format)(const embed_u8 *work);
    void (*const unmount)(const embed_u8 *work);
    void (*const usage)(const embed_u8 *work);
} LittleFsNs;

void protocore_little_fs_mount(const embed_u8 *work);
void protocore_little_fs_format(const embed_u8 *work);
void protocore_little_fs_unmount(const embed_u8 *work);
void protocore_little_fs_usage(const embed_u8 *work);

static const LittleFsNs LittleFs EMBED_UNUSED = {
    .mount = protocore_little_fs_mount,
    .format = protocore_little_fs_format,
    .unmount = protocore_little_fs_unmount,
    .usage = protocore_little_fs_usage,
};

/**
 * @brief Mount the flash @p where of this board.
 *
 * An erased flash gets a new filesystem. A flash with other data stays as it is, and the result is EMBED_NULL.
 *
 * @param where  the label of a partition on an ESP32, or the path of an image file on a host
 * @param format EMBED_TRUE makes a new filesystem where the flash has other data. That data goes
 * @return the mount backend, or EMBED_NULL
 */
const protocore_mnt_backend *protocore_little_fs_begin(const char *where, embed_bool format);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_H
