// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

// The second segment of internal DRAM on each Xtensa variant. The ROM keeps its data and its stacks at addresses
// between the static segment and this RAM. Thus the linker places no static data here, and the heap gets it. A pool
// at a fixed address in a segment adds that segment to the static budget, with no linker script.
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
#define PROTOCORE_DRAM2_BASE 0x3FFE8000u
#define PROTOCORE_DRAM2_END 0x40000000u
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
#include "soc/soc.h" // SOC_ROM_STACK_START, SOC_ROM_STACK_SIZE: the ROM stack, which ends the first segment
#define PROTOCORE_HAS_DRAM2 1
#define PROTOCORE_DRAM2_BASE 0x3FCDB700u
#define PROTOCORE_DRAM2_END ((uint32_t)(SOC_ROM_STACK_START - SOC_ROM_STACK_SIZE))
#else
#define PROTOCORE_HAS_DRAM2 0
#endif

#if defined(CONFIG_IDF_TARGET_ESP32S3) &&                                                                              \
    (defined(CONFIG_ESP32S3_DATA_CACHE_16KB) || defined(CONFIG_ESP32S3_DATA_CACHE_32KB))
#define PROTOCORE_HAS_DRAM3 1
#define PROTOCORE_DRAM3_BASE 0x3FCF0000u
#define PROTOCORE_DRAM3_END 0x3FCF8000u
#else
#define PROTOCORE_HAS_DRAM3 0
#endif

#if PROTOCORE_HAS_DRAM2
#include "embed_types.h"        // uint8_t, intptr_t, uintptr_t: the bytes of a pool and the addresses of the segments
#include "heap_memory_layout.h" // SOC_RESERVE_MEMORY_REGION: the range that the heap does not take

// MMgr reads this header before it defines MMGR_PARS_DECLARED_ONCE, MMGR_PARS_TOKEN and MMGR_ALIGN_BYTES. Thus the
// declarator below names them, and the file that declares a pool includes mmgr.h first.

// The end of the static data in the static segment, from the linker script of the vendor.
extern int _heap_start;

/**
 * @brief Declares a pool of bytes at a fixed address in a second segment of internal DRAM.
 *
 * @param[in] name_    Name of the pool, which is also the array.
 * @param[in] bytes_   Bytes in it.
 * @param[in] address_ The first byte of the pool.
 * @param[in] end_     One past the last byte of its segment.
 * @note The same declaration as ParsMemoriaeExternum, with a fixed address in place of an attribute. The array is
 *       a symbol that the assembler sets to the address. Thus a cellblock site reads its size and its address as it
 *       reads those of each other pool.
 * @note The heap does not take the bytes of the pool. The vendor reads each SOC_RESERVE_MEMORY_REGION at the start.
 * @warning The start does not zero the pool. Its owner zeroes it before its first take, after the scheduler starts,
 *          because the start code keeps stacks in these segments until then.
 */
#define PROTOCORE_POOL_PLACED(name_, bytes_, address_, end_)                                                           \
    MMGR_PARS_DECLARED_ONCE(name_);                                                                                    \
    MMGR_PARS_TOKEN(name_);                                                                                            \
    enum                                                                                                               \
    {                                                                                                                  \
        name_##_bytes = (bytes_)                                                                                       \
    };                                                                                                                 \
    extern EMBED_ALIGN(MMGR_ALIGN_BYTES) uint8_t mmgr_pars_storage_##name_[bytes_];                                    \
    __attribute__((used)) static void name_##_placed(void)                                                             \
    {                                                                                                                  \
        __asm__(".globl mmgr_pars_storage_" #name_ "\n\t.set mmgr_pars_storage_" #name_                                \
                ", %0\n\t.type mmgr_pars_storage_" #name_ ", @object\n\t.size mmgr_pars_storage_" #name_ ", %1"        \
                :                                                                                                      \
                : "i"(address_), "i"(bytes_));                                                                         \
    }                                                                                                                  \
    /* Explicit casts carry each bound as the signed word of the vendor table. Each address is below 0x40000000. */    \
    SOC_RESERVE_MEMORY_REGION((intptr_t)(address_), (intptr_t)((address_) + (bytes_)), name_)                          \
    static const uint8_t *const name_ EMBED_UNUSED = mmgr_pars_storage_##name_;                                        \
    EMBED_STATIC_ASSERT(((address_) % MMGR_ALIGN_BYTES) == 0u, #name_ " does not start on MMGR_ALIGN_BYTES");          \
    EMBED_STATIC_ASSERT(((address_) + (bytes_)) <= (end_), #name_ " does not fit in its segment of DRAM")

/**
 * @brief True where the static data of the build ends below the first segment.
 *
 * @note The linker script of the vendor sets the end of the static segment. A vendor core with a longer static
 *       segment puts static data at the addresses of the pools. The owner of a pool refuses its start then.
 */
#define PROTOCORE_DRAM2_FREE() ((uintptr_t)&_heap_start <= (uintptr_t)PROTOCORE_DRAM2_BASE)
#endif

#endif // PROTOCORE_POOL_PLACEMENT_H
