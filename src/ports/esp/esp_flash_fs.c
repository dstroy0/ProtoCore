// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_flash_fs.c
 * @brief The three calls of the flash filesystem over esp_partition. See esp_flash_fs.h.
 */

#include "ports/esp/esp_flash_fs.h"

#if PROTOCORE_ENABLE_FLASH_FS && PROTOCORE_VENDOR_ESP

#include "config/platform/platform.h"
#include "esp_partition.h"
#include "server/storage/flash_fs/flash_fs.h"

#define PARTITION_UNIT_ENCRYPTED 16u // the flash encryption works on blocks of 16 octets

static embed_bool partition_read(void *ctx, embed_u32 at, void *dst, embed_word bytes)
{
    return (embed_bool)(esp_partition_read((const esp_partition_t *)ctx, at, dst, bytes) == ESP_OK);
}

static embed_bool partition_program(void *ctx, embed_u32 at, const void *src, embed_word bytes)
{
    return (embed_bool)(esp_partition_write((const esp_partition_t *)ctx, at, src, bytes) == ESP_OK);
}

static embed_bool partition_erase(void *ctx, embed_u32 at)
{
    const esp_partition_t *const partition = (const esp_partition_t *)ctx;
    return (embed_bool)(esp_partition_erase_range(partition, at, PROTOCORE_FLASH_FS_SECTOR) == ESP_OK);
}

static FlashFsDevice s_partition;

const protocore_mnt_backend *protocore_esp_flash_fs_begin(const char *label, embed_bool format)
{
    const esp_partition_t *const partition =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, label);
    if (label == EMBED_NULL || partition == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    s_partition = (FlashFsDevice){.read = partition_read,
                                  .program = partition_program,
                                  .erase = partition_erase,
                                  // Explicit cast drops the const: the three calls above only read the partition
                                  .ctx = (void *)(embed_address)partition,
                                  .sectors = partition->size / PROTOCORE_FLASH_FS_SECTOR,
                                  .unit = partition->encrypted ? PARTITION_UNIT_ENCRYPTED : 1u};
    FlashFsV.args.device = &s_partition;
    FlashFs.mount(EMBED_NULL);
    if (!FlashFsV.ok && (format || FlashFsV.blank))
    {
        FlashFs.format(EMBED_NULL);
    }
    return FlashFsV.backend;
}

#endif // PROTOCORE_ENABLE_FLASH_FS && PROTOCORE_VENDOR_ESP
