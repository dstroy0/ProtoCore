// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_flash.h
 * @brief The flash for a LittleFS filesystem, from the port of the board.
 *
 * - src/ports/esp/esp_little_fs.c: a data partition.
 * - src/ports/host/host_little_fs.c: an image file.
 * - src/ports/portable/portable_little_fs.c: no flash. Such a board gives its own device to LittleFs.mount.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_FLASH_H
#define PROTOCORE_LITTLE_FS_FLASH_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_pair/little_fs_pair.h"

EMBED_BEGIN_DECLS

/**
 * @brief Find the flash @p where, and fill @p device for it.
 * @return EMBED_FALSE where the board has no such flash
 */
embed_bool protocore_little_fs_flash(const char *where, LittleFsDevice *device);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_FLASH_H
