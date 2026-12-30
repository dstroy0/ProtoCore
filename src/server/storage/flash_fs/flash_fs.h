// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file flash_fs.h
 * @brief A filesystem for NOR flash, as a mount backend (PROTOCORE_ENABLE_FLASH_FS).
 *
 * It has files, directories, rename, append and random writes. A loss of power leaves each file as its last
 * ::protocore_mnt_backend::sync or close left it.
 *
 * **The log.** The first sectors are two banks of a log. The rest has the data of the files. A change of a name, of a
 * size or of the sectors of a file is one record with a CRC-32. The head of a record goes to the flash last. Thus a
 * record is whole, or it does not count.
 *
 * When the bank is full, the filesystem writes its state into the other bank. The head of that bank goes to the flash
 * last. Until then the old bank counts.
 *
 * **The data.** A file has its data in whole sectors. A write puts changed data into a free sector. The old sector
 * stays until the record of the file is in the log. An append goes into the last sector of the file, behind its data.
 * The search for a free sector goes round the data area, and thus the erases spread.
 *
 * **The memory.** A table of the sectors, a table of the names, and three pages of 256 octets. All of it is static, and
 * its size comes from PROTOCORE_FLASH_FS_SECTORS and PROTOCORE_FLASH_FS_FILES. A change of
 * PROTOCORE_FLASH_FS_LOG_SECTORS moves the data. Such a build cannot mount the flash of the other one.
 *
 * **The device.** Three calls: read, program and erase. The filesystem reads back what it programs. A sector that does
 * not keep its data goes out of use, and the data goes to another one.
 *
 * @code{.c}
 *   FlashFsV.args.device = &device;
 *   FlashFs.mount(work);
 *   if (!FlashFsV.ok && FlashFsV.blank)
 *   {
 *       FlashFs.format(work); // the flash has no data to lose
 *   }
 *   MntV.args.backend = FlashFsV.backend;
 *   Mnt.mount(work);
 * @endcode
 *
 * One context uses it at a time, as mnt.h tells.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FLASH_FS_H
#define PROTOCORE_FLASH_FS_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_FLASH_FS

#include "server/storage/mnt/mnt.h"

EMBED_BEGIN_DECLS

/** @brief The octets of one sector: the smallest erase of a NOR flash. */
#define PROTOCORE_FLASH_FS_SECTOR 4096u

/** @brief The flash behind the filesystem. Each call gives EMBED_FALSE where the flash does not do it. */
typedef struct
{
    embed_bool (*read)(void *ctx, embed_u32 at, void *dst, embed_word bytes);
    embed_bool (*program)(void *ctx, embed_u32 at, const void *src, embed_word bytes); ///< into erased octets alone
    embed_bool (*erase)(void *ctx, embed_u32 at); ///< one sector, whose first octet is at @c at
    void *ctx;
    embed_u32 sectors; ///< the count of the sectors
    embed_u32 unit;    ///< the octets that one program must have: 1, or 16 for a flash with encryption
} FlashFsDevice;

/** @brief The state of the filesystem that ::FlashFsNs::usage reports. */
typedef struct
{
    embed_u32 sectors; ///< the sectors for data
    embed_u32 used;    ///< the ones with data
    embed_u32 files;   ///< the names in use, directories included
    embed_u32 commits; ///< the times that a bank of the log took the state since the format
} FlashFsUsage;

/** @brief What a mount and a format take. */
typedef struct
{
    const FlashFsDevice *device;
    /**
     * @brief The time for a changed file, in seconds since 1970, or 0 where the clock has no time yet.
     *
     * EMBED_NULL is a device with no clock. Each file then has the time 0, and no server gives a date for it.
     */
    embed_u32 (*unix_time)(void);
} FlashFsArgs;

/**
 * @brief The operands and the outcome.
 *
 * @var FlashFsVars::args
 *                         the flash, and the clock
 * @var FlashFsVars::ok
 *                       the outcome of a call
 * @var FlashFsVars::blank
 *                          a mount failed, because the flash has no data. A format then loses nothing
 * @var FlashFsVars::backend
 *                            the mount backend, or EMBED_NULL before a mount
 * @var FlashFsVars::usage
 *                          what usage reports
 */
typedef struct
{
    FlashFsArgs args;
    embed_bool ok;
    embed_bool blank;
    const protocore_mnt_backend *backend;
    FlashFsUsage usage;
} FlashFsVars;

/** @brief The operands and the outcome. */
extern FlashFsVars FlashFsV;

/**
 * @brief The entries.
 *
 * @var FlashFsNs::mount
 *                        read the log of @c args.device. It changes no octet of a flash that has another content
 * @var FlashFsNs::format
 *                         make an empty filesystem on @c args.device, and mount it. Each file on it goes
 * @var FlashFsNs::unmount
 *                          close each file and leave the device. @c ok tells if each file is on the flash
 * @var FlashFsNs::usage
 *                        report the state
 */
typedef struct
{
    void (*const mount)(const embed_u8 *work);
    void (*const format)(const embed_u8 *work);
    void (*const unmount)(const embed_u8 *work);
    void (*const usage)(const embed_u8 *work);
} FlashFsNs;

void protocore_flash_fs_mount(const embed_u8 *work);
void protocore_flash_fs_format(const embed_u8 *work);
void protocore_flash_fs_unmount(const embed_u8 *work);
void protocore_flash_fs_usage(const embed_u8 *work);

// The table is `static const`, and its initializer is here. Thus a call through it is a direct call.
static const FlashFsNs FlashFs __attribute__((unused)) = {
    .mount = protocore_flash_fs_mount,
    .format = protocore_flash_fs_format,
    .unmount = protocore_flash_fs_unmount,
    .usage = protocore_flash_fs_usage,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FLASH_FS

#endif // PROTOCORE_FLASH_FS_H
