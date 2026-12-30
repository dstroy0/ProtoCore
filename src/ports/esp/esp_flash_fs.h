// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_flash_fs.h
 * @brief The filesystem of server/storage/flash_fs on a data partition of an ESP32.
 *
 * @code{.c}
 *   const protocore_mnt_backend *const store = protocore_esp_flash_fs_begin("spiffs", EMBED_TRUE);
 *   if (store != EMBED_NULL)
 *   {
 *       MntV.args.backend = store;
 *       Mnt.mount(work);
 *   }
 * @endcode
 *
 * The partition table of the Arduino core gives the name "spiffs" to its partition for files. The name in the call is
 * that name, and this library makes the filesystem on the partition.
 *
 * For the time of a file, set FlashFsV.args.unix_time before the call. The call keeps it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_ESP_FLASH_FS_H
#define PROTOCORE_ESP_FLASH_FS_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_FLASH_FS && PROTOCORE_VENDOR_ESP

#include "server/storage/mnt/mnt.h"

EMBED_BEGIN_DECLS

/**
 * @brief Mount the data partition @p label.
 *
 * @param label  The name of the partition in the partition table.
 * @param format EMBED_TRUE makes a new filesystem where the partition has none. Each octet that is on it then goes.
 *               A partition with no data gets a new filesystem with EMBED_FALSE also.
 *
 * @return The mount backend, or EMBED_NULL where there is no such partition or no filesystem on it.
 */
const protocore_mnt_backend *protocore_esp_flash_fs_begin(const char *label, embed_bool format);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FLASH_FS && PROTOCORE_VENDOR_ESP
#endif // PROTOCORE_ESP_FLASH_FS_H
