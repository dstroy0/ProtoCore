// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
#include <sys/sysinfo.h> // sysinfo: the free RAM of the kernel, in units of mem_unit.
#endif

/** @brief The largest value of the word. */
#define HOST_HEAP_INFO_WORD_MAX ((embed_word) ~(embed_word)0u)

// Gives @p bytes, or the largest value of the word when the word cannot hold @p bytes.
static embed_word host_heap_info_word(embed_u64 bytes)
{
    // Explicit cast keeps the count, which the test above holds within the word
    return bytes > (embed_u64)HOST_HEAP_INFO_WORD_MAX ? HOST_HEAP_INFO_WORD_MAX : (embed_word)bytes;
}

embed_word protocore_platform_heap_free(void)
{
#if defined(_WIN32)
    MEMORYSTATUSEX status = {.dwLength = sizeof status};
    return GlobalMemoryStatusEx(&status) ? host_heap_info_word(status.ullAvailPhys) : 0u;
#else
    struct sysinfo status = {0};
    // Explicit casts widen both counts to 64 bits before the product, which then cannot wrap
    return sysinfo(&status) == 0 ? host_heap_info_word((embed_u64)status.freeram * (embed_u64)status.mem_unit) : 0u;
#endif
}

#endif // !PROTOCORE_VENDOR_SILICON && PROTOCORE_HAS_VENDOR_HEAP_INFO && (__linux__ || _WIN32)
