// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_heap_info.c
 * @brief The free memory of a host: the answer of the host port to protocore_platform_heap_free().
 *
 * The figure comes from the OS at each call. Linux gives the free RAM of sysinfo(2), and Windows gives the available
 * physical memory of GlobalMemoryStatusEx. The seam gives an embed_word. Where the word cannot hold the count of the
 * OS, the seam gives the largest value of the word.
 *
 * The test environments state their heap facts through test/core_setup/hal/host/host_platform.c, and do not link
 * this file.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "config/platform/platform.h"

#if !PROTOCORE_VENDOR_SILICON && PROTOCORE_HAS_VENDOR_HEAP_INFO && (defined(__linux__) || defined(_WIN32))

#include "config/hardware_capabilities/hw_caps_prototypes.h" // The declaration of protocore_platform_heap_free.
#include "ports/host/host_os.h"                              // windows.h, with the window and drawing parts left out.

#if defined(__linux__)
#include <linux/sysinfo.h> // struct sysinfo: the free RAM of the kernel, in units of mem_unit.
#endif

/** @brief The largest value of the word. */
#define HOST_HEAP_INFO_WORD_MAX ((embed_word) ~(embed_word)0u)

embed_word protocore_platform_heap_free(void)
{
#if defined(_WIN32)
    MEMORYSTATUSEX status = {.dwLength = EMBED_SIZEOF(status)};
    if (!GlobalMemoryStatusEx(&status))
    {
        return 0u;
    }
    // Explicit cast keeps the count, which the test before it holds within the word
    return status.ullAvailPhys > (DWORDLONG)HOST_HEAP_INFO_WORD_MAX ? HOST_HEAP_INFO_WORD_MAX
                                                                    : (embed_word)status.ullAvailPhys;
#else
    struct sysinfo status = {0};
    // Explicit cast gives the address the width of a register
    if (protocore_linux_call(__NR_sysinfo, (long)&status, 0, 0, 0) != 0)
    {
        return 0u;
    }
    // The kernel counts the free RAM in units of mem_unit bytes. A unit of 0 counts as 1, so that the division below
    // has a divisor. Explicit cast widens the unit, which is an unsigned int, to the word
    const embed_word unit = status.mem_unit != 0u ? (embed_word)status.mem_unit : 1u;
    // Explicit cast keeps the count: on Linux, unsigned long and the word both have the width of a pointer
    const embed_word units = (embed_word)status.freeram;
    // The test divides, and so the product below it cannot wrap
    return units > HOST_HEAP_INFO_WORD_MAX / unit ? HOST_HEAP_INFO_WORD_MAX : units * unit;
#endif
}

#endif // !PROTOCORE_VENDOR_SILICON && PROTOCORE_HAS_VENDOR_HEAP_INFO && (__linux__ || _WIN32)
