// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_dump_hash.c
 * @brief The hash of a core dump on the ESP32, for ESP-IDF 6.
 *
 * The panic handler of the vendor writes a core dump with a SHA-256 behind it. On the ESP32, the vendor takes that hash
 * from mbedTLS. This file defines the six hash functions of that code over idemIP. Thus mbedTLS stays out of the
 * image. The other dies take the hash from their ROM.
 *
 * The code runs after a crash, and no lock is safe there. On this die the SHA-256 of idemIP is software, and it takes
 * none.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "esp_idf_version.h" // ESP_IDF_VERSION
#include "sdkconfig.h"       // CONFIG_IDF_TARGET_ESP32, CONFIG_IDF_FIRMWARE_CHIP_ID

/** @brief 1 where the vendor code of the dump calls mbedTLS. */
#ifndef PROTOCORE_ESP_DUMP_HASH
#if defined(CONFIG_IDF_TARGET_ESP32) && ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0)
#define PROTOCORE_ESP_DUMP_HASH 1
#else
#define PROTOCORE_ESP_DUMP_HASH 0
#endif
#endif

#if PROTOCORE_ESP_DUMP_HASH

#include "esp_rom_sys.h"                   // esp_rom_printf, which works after a crash
#include "memoria_operor/memoria_operor.h" // The copy of the digest (memor.cpy).
#include "ports/esp/esp_vendor_name.h"     // PROTOCORE_ESP_VENDOR_NAME
#include "src/sha256.h"                    // The hash.

EMBED_STATIC_ASSERT(IDEMIP_SHA_ENGINE == 0, "the hash of a core dump must take no lock");

/** @brief COREDUMP_VERSION_ELF_SHA256 of the vendor: the die, and version 1.4 of the format. */
#define ESP_DUMP_VERSION (((embed_u32)(CONFIG_IDF_FIRMWARE_CHIP_ID) << 16) | 0x0104u)

// The state of the hash. The vendor makes one hash at a time: that of the write, and then that of a check.
static EMBED_ALIGN(8) embed_u8 s_dump_hash[IDEMIP_SHA256_STREAM_BYTES];

/** @brief esp_core_dump_elf_version: the version for a dump that ends with a SHA-256. */
embed_u32 protocore_esp_dump_version(void) PROTOCORE_ESP_VENDOR_NAME("esp_core_dump_elf_version");
embed_u32 protocore_esp_dump_version(void)
{
    return ESP_DUMP_VERSION;
}

/** @brief esp_core_dump_checksum_size: the octets of the hash. */
embed_u32 protocore_esp_dump_hash_size(void) PROTOCORE_ESP_VENDOR_NAME("esp_core_dump_checksum_size");
embed_u32 protocore_esp_dump_hash_size(void)
{
    return IDEMIP_SHA256_LEN;
}

/** @brief esp_core_dump_checksum_init: starts the hash. @p context is the storage of the vendor for one hash. */
void protocore_esp_dump_hash_begin(void *context) PROTOCORE_ESP_VENDOR_NAME("esp_core_dump_checksum_init");
void protocore_esp_dump_hash_begin(void *context)
{
    if (context != EMBED_NULL)
    {
        sha256.begin(s_dump_hash);
    }
}

/** @brief esp_core_dump_checksum_update: takes the next part of the dump. */
void protocore_esp_dump_hash_take(void *context, const void *part, embed_size size)
    PROTOCORE_ESP_VENDOR_NAME("esp_core_dump_checksum_update");
void protocore_esp_dump_hash_take(void *context, const void *part, embed_size size)
{
    if (context != EMBED_NULL && part != EMBED_NULL)
    {
        // Explicit cast reads the part as octets
        sha256.take(s_dump_hash, (const embed_u8 *)part, size);
    }
}

/**
 * @brief esp_core_dump_checksum_finish: puts the digest in @p context, and its address in @p digest.
 *
 * The storage of the vendor has more than the 32 octets of a digest.
 */
embed_u32 protocore_esp_dump_hash_finish(void *context, embed_u8 **digest)
    PROTOCORE_ESP_VENDOR_NAME("esp_core_dump_checksum_finish");
embed_u32 protocore_esp_dump_hash_finish(void *context, embed_u8 **digest)
{
    if (context != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = context, .src = sha256.finish(s_dump_hash),
                   .bytes = IDEMIP_SHA256_LEN);
        if (digest != EMBED_NULL)
        {
            // Explicit cast gives the digest as octets
            *digest = (embed_u8 *)context;
        }
    }
    return IDEMIP_SHA256_LEN;
}

/** @brief esp_core_dump_print_checksum: writes @p title and the digest to the console of the ROM. */
void protocore_esp_dump_hash_print(const char *title, const embed_u8 *digest)
    PROTOCORE_ESP_VENDOR_NAME("esp_core_dump_print_checksum");
void protocore_esp_dump_hash_print(const char *title, const embed_u8 *digest)
{
    if (title != EMBED_NULL)
    {
        esp_rom_printf("%s=", title);
    }
    esp_rom_printf("'");
    for (embed_word at = 0u; at < IDEMIP_SHA256_LEN; at++)
    {
        esp_rom_printf("%02x", digest[at]);
    }
    esp_rom_printf("'\r\n");
}

#endif // PROTOCORE_ESP_DUMP_HASH

#endif // PROTOCORE_VENDOR_ESP
