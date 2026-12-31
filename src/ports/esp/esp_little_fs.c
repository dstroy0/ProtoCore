// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_little_fs.c
 * @brief A data partition of an ESP32 as the flash of a LittleFS filesystem. See ports/little_fs_flash.h.
 */

#include "ports/little_fs_flash.h"

#if PROTOCORE_ENABLE_LITTLE_FS && PROTOCORE_VENDOR_ESP

#include "esp_partition.h"

#define PARTITION_BLOCK 4096u  // the smallest erase of the flash
#define PARTITION_PROGRAM 128u // the program of the partitions that the Arduino core makes. An encrypted flash takes 16

EMBED_BEGIN_DECLS

static embed_bool partition_read(void *ctx, embed_u32 block, embed_u32 at, void *dst, embed_word bytes)
{
    return (embed_bool)(esp_partition_read((const esp_partition_t *)ctx, (block * PARTITION_BLOCK) + at, dst, bytes) ==
                        ESP_OK);
}

static embed_bool partition_program(void *ctx, embed_u32 block, embed_u32 at, const void *src, embed_word bytes)
{
    return (embed_bool)(esp_partition_write((const esp_partition_t *)ctx, (block * PARTITION_BLOCK) + at, src, bytes) ==
                        ESP_OK);
}

static embed_bool partition_erase(void *ctx, embed_u32 block)
{
    return (embed_bool)(esp_partition_erase_range((const esp_partition_t *)ctx, block * PARTITION_BLOCK,
                                                  PARTITION_BLOCK) == ESP_OK);
}

embed_bool protocore_little_fs_flash(const char *where, LittleFsDevice *device)
{
    const esp_partition_t *const partition =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, where);
    if (partition == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    *device = (LittleFsDevice){.read = partition_read,
                               .program = partition_program,
                               .erase = partition_erase,
                               // Explicit cast drops the const: the three calls above only read the partition
                               .ctx = (void *)(embed_address)partition,
                               .block_size = PARTITION_BLOCK,
                               .block_count = partition->size / PARTITION_BLOCK,
                               .program_size = PARTITION_PROGRAM};
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS && PROTOCORE_VENDOR_ESP
