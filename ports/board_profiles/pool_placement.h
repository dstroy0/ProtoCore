// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
 * The file ports/esp/esp_platform.c zeroes the external .bss after the core starts PSRAM. It stops the boot where PSRAM
 * did not start.
 *
 * A frame pool that a driver reads by DMA, and a pool that an interrupt reads, use ParsMemoriaeInternae. Each
 * other pool uses PROTOCORE_POOL_STORAGE, or PROTOCORE_POOL_PLACEMENT on a static array.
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

#if PROTOCORE_POOLS_IN_PSRAM
#include "esp_attr.h" // EXT_RAM_BSS_ATTR: the section of the external .bss
#ifndef MMGR_ENABLE_EXTRAM
#define MMGR_ENABLE_EXTRAM 1
#endif
#ifndef MMGR_EXTRAM_ATTR
#define MMGR_EXTRAM_ATTR EXT_RAM_BSS_ATTR
#endif
#define PROTOCORE_POOL_PLACEMENT EXT_RAM_BSS_ATTR
#define PROTOCORE_POOL_STORAGE(name_, bytes_) ParsMemoriaeExternum(name_, bytes_)
#else
#define PROTOCORE_POOL_PLACEMENT
#define PROTOCORE_POOL_STORAGE(name_, bytes_) ParsMemoriaeInternae(name_, bytes_)
#endif

#endif // PROTOCORE_POOL_PLACEMENT_H
