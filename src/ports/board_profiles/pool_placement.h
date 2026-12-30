// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pool_placement.h
 * @brief The memory that the pools of ProtoCore sit in: external PSRAM where the board has it, internal RAM
 *        otherwise.
 *
 * MMgr reads this header through mmgr_settings.h, before its first tunable. Thus MMgr and ProtoCore get the same
 * placement. The rest of the board profile reaches the vendor headers, and MMgr does not read it.
 *
 * A pool goes to PSRAM where three facts hold. The die has PSRAM support. The vendor core lets .bss sit in
 * external memory. The board states that it has PSRAM. That is, the board definition gives BOARD_HAS_PSRAM, or the
 * ESP-IDF configuration starts PSRAM at boot and stops the boot where PSRAM is absent.
 *
 * The file src/ports/esp/esp_platform.c zeroes the external .bss after the core starts PSRAM. It stops the boot where
 * PSRAM did not start.
 *
 * A frame pool that a driver reads by DMA, and a pool that an interrupt reads, use ParsMemoriaeInternae. Each
 * other pool uses PROTOCORE_POOL_STORAGE, or PROTOCORE_POOL_PLACEMENT on a static array. A pool with a flag of its
 * own uses PROTOCORE_POOL_STORAGE_AT, or PROTOCORE_POOL_PLACEMENT_AT on a static array.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_POOL_PLACEMENT_H
#define PROTOCORE_POOL_PLACEMENT_H

#if defined(__has_include)
#if __has_include("sdkconfig.h")
#include "sdkconfig.h" // CONFIG_SPIRAM_*: the PSRAM support of the vendor core
#endif
#endif

#ifndef PROTOCORE_POOLS_IN_PSRAM
#if defined(CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY) &&                                                            \
    (defined(BOARD_HAS_PSRAM) || (defined(CONFIG_SPIRAM_BOOT_INIT) && !defined(CONFIG_SPIRAM_IGNORE_NOTFOUND)))
#define PROTOCORE_POOLS_IN_PSRAM 1
#else
#define PROTOCORE_POOLS_IN_PSRAM 0
#endif
#endif

// True where a pool goes to PSRAM: each pool, or one that a build flag names. A die with no vendor configuration has
// one memory. There, a flag changes nothing.
#if defined(CONFIG_IDF_TARGET) &&                                                                                      \
    (PROTOCORE_POOLS_IN_PSRAM || (defined(PROTOCORE_TLS_ARENA_IN_PSRAM) && PROTOCORE_TLS_ARENA_IN_PSRAM) ||            \
     (defined(PROTOCORE_H2_POOL_IN_PSRAM) && PROTOCORE_H2_POOL_IN_PSRAM) ||                                            \
     (defined(PROTOCORE_TCP_CLIENT_IN_PSRAM) && PROTOCORE_TCP_CLIENT_IN_PSRAM) ||                                      \
     (defined(PROTOCORE_SSH_ZLIB_IN_PSRAM) && PROTOCORE_SSH_ZLIB_IN_PSRAM) ||                                          \
     (defined(PROTOCORE_QUIC_SERVER_IN_PSRAM) && PROTOCORE_QUIC_SERVER_IN_PSRAM))
#define PROTOCORE_HAS_PSRAM_POOL 1
#else
#define PROTOCORE_HAS_PSRAM_POOL 0
#endif

#if PROTOCORE_HAS_PSRAM_POOL
#if !defined(CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY)
#error                                                                                                                 \
    "ProtoCore: a pool in PSRAM needs a framework built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y. Without it, EXT_RAM_BSS_ATTR does nothing, and the pool stays in internal DRAM. Rebuild the core (tools/psram/README.md), or set each PROTOCORE_*_IN_PSRAM flag to 0."
#endif
#include "esp_attr.h" // EXT_RAM_BSS_ATTR: the section of the external .bss
#ifndef MMGR_ENABLE_EXTRAM
#define MMGR_ENABLE_EXTRAM 1
#endif
#ifndef MMGR_EXTRAM_ATTR
#define MMGR_EXTRAM_ATTR EXT_RAM_BSS_ATTR
#endif
#endif

// The declarator and the attribute for each value of a flag. Where a vendor configuration exists and no flag of the
// build asks for PSRAM, the names for 1 do not exist. Thus a flag that a source file sets later stops the compiler, and
// no pool stays in internal DRAM in silence.
#define PROTOCORE_POOL_IN_0(name_, bytes_) ParsMemoriaeInternae(name_, bytes_)
#define PROTOCORE_PLACE_IN_0
#if PROTOCORE_HAS_PSRAM_POOL
#define PROTOCORE_POOL_IN_1(name_, bytes_) ParsMemoriaeExternum(name_, bytes_)
#define PROTOCORE_PLACE_IN_1 EXT_RAM_BSS_ATTR
#elif !defined(CONFIG_IDF_TARGET)
#define PROTOCORE_POOL_IN_1(name_, bytes_) ParsMemoriaeInternae(name_, bytes_)
#define PROTOCORE_PLACE_IN_1
#endif
#define PROTOCORE_POOL_IN(flag_, name_, bytes_) PROTOCORE_POOL_IN_##flag_(name_, bytes_)
#define PROTOCORE_PLACE_IN(flag_) PROTOCORE_PLACE_IN_##flag_

/**
 * @brief Declares a pool in PSRAM where its flag is 1, and in internal RAM where its flag is 0.
 *
 * @param[in] flag_  The PROTOCORE_*_IN_PSRAM flag of the pool.
 * @param[in] name_  Name of the pool, which is also the array.
 * @param[in] bytes_ Bytes in it.
 */
#define PROTOCORE_POOL_STORAGE_AT(flag_, name_, bytes_) PROTOCORE_POOL_IN(flag_, name_, bytes_)
/** @brief The same choice as PROTOCORE_POOL_STORAGE_AT, as the attribute of a static array. */
#define PROTOCORE_POOL_PLACEMENT_AT(flag_) PROTOCORE_PLACE_IN(flag_)

/** @brief Declares a pool that has no flag of its own. PROTOCORE_POOLS_IN_PSRAM places it. */
#define PROTOCORE_POOL_STORAGE(name_, bytes_) PROTOCORE_POOL_STORAGE_AT(PROTOCORE_POOLS_IN_PSRAM, name_, bytes_)
/** @brief The attribute of a static array that has no flag of its own. */
#define PROTOCORE_POOL_PLACEMENT PROTOCORE_POOL_PLACEMENT_AT(PROTOCORE_POOLS_IN_PSRAM)

// The second segment of internal DRAM on each Xtensa variant. The data and the stacks of the ROM sit between
// the static segment and this RAM. The linker file src/<die>/protocore_names.ld has a memory region and a section for
// it. Thus the linker gives each pool there its address, and a pool that does not fit stops the link.
//
// Classic ESP32: SRAM1 from 0x3FFE8000 to its top. The ROM data and the ROM stacks of the two CPUs stay below
// 0x3FFE8000. Trace memory and IRAM in SRAM1 each take the top of SRAM1, and so each of them removes the segment.
//
// ESP32-S3: two segments. The first starts at the end of the static segment of the linker script, 0x3FCDB700, and
// stops at the ROM stack. The boot loader uses it during the boot only. The second is the half of SRAM2 that a data
// cache of 16 KB or 32 KB leaves free, above the data of the ROM.
#if defined(CONFIG_IDF_TARGET_ESP32) &&                                                                                \
    (!defined(CONFIG_ESP32_TRACEMEM_RESERVE_DRAM) || (CONFIG_ESP32_TRACEMEM_RESERVE_DRAM == 0)) &&                     \
    !defined(CONFIG_ESP_SYSTEM_ESP32_SRAM1_REGION_AS_IRAM)
#define PROTOCORE_HAS_DRAM2 1
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
#define PROTOCORE_HAS_DRAM2 1
#else
#define PROTOCORE_HAS_DRAM2 0
#endif

#if defined(CONFIG_IDF_TARGET_ESP32S3) &&                                                                              \
    (defined(CONFIG_ESP32S3_DATA_CACHE_16KB) || defined(CONFIG_ESP32S3_DATA_CACHE_32KB))
#define PROTOCORE_HAS_DRAM3 1
#else
#define PROTOCORE_HAS_DRAM3 0
#endif

#if PROTOCORE_HAS_DRAM2
// MMgr reads this header before it defines MMGR_PARS_DECLARED_ONCE, MMGR_PARS_TOKEN and MMGR_ALIGN_BYTES. Thus the
// declarator below names them, and the file that declares a pool includes mmgr.h first.

/**
 * @brief Declares a pool of bytes in a section of a second segment of internal DRAM.
 *
 * @param[in] segment_ dram2 or dram3: the section of src/<die>/protocore_names.ld.
 * @param[in] name_    Name of the pool, which is also the array.
 * @param[in] bytes_   Bytes in it.
 * @note The same declaration as ParsMemoriaeExternum, with a section of its own.
 * @warning The start code of the vendor does not zero the pool. Its owner calls protocore_dram2_start before its
 *          first take (dram2_pools.h).
 */
#define PROTOCORE_POOL_IN_SEGMENT(segment_, name_, bytes_)                                                             \
    MMGR_PARS_DECLARED_ONCE(name_);                                                                                    \
    MMGR_PARS_TOKEN(name_);                                                                                            \
    enum                                                                                                               \
    {                                                                                                                  \
        name_##_bytes = (bytes_)                                                                                       \
    };                                                                                                                 \
    EMBED_ALIGN(MMGR_ALIGN_BYTES)                                                                                      \
    static embed_u8 mmgr_pars_storage_##name_[bytes_] __attribute__((section(".protocore_" #segment_ "." #name_)));    \
    static const embed_u8 *const name_ EMBED_UNUSED = mmgr_pars_storage_##name_;                                       \
    EMBED_STATIC_ASSERT(EMBED_SIZEOF(mmgr_pars_storage_##name_) == name_##_bytes,                                      \
                        #name_ " is not the size it was declared")
#endif

/**
 * @brief Declares a large pool of a feature: in SRAM1 on the classic ESP32, and where each other pool sits elsewhere.
 *
 * The pools of the stack fill the two segments of an ESP32-S3.
 */
#if PROTOCORE_HAS_DRAM2 && !PROTOCORE_HAS_DRAM3
#define PROTOCORE_POOL_STORAGE_LARGE(name_, bytes_) PROTOCORE_POOL_IN_SEGMENT(dram2, name_, bytes_)
/**
 * @brief The same choice, as the attribute of a static object with a type of its own.
 * @warning The start code of the vendor does not zero the object there. Its owner calls protocore_dram2_start before
 * its first use (dram2_pools.h).
 */
#define PROTOCORE_PLACEMENT_LARGE(name_) __attribute__((section(".protocore_dram2." #name_)))
#else
#define PROTOCORE_POOL_STORAGE_LARGE(name_, bytes_) PROTOCORE_POOL_STORAGE(name_, bytes_)
#define PROTOCORE_PLACEMENT_LARGE(name_) PROTOCORE_POOL_PLACEMENT
#endif

#endif // PROTOCORE_POOL_PLACEMENT_H
