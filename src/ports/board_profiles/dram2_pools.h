// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dram2_pools.h
 * @brief The start of the pools in the second segment of DRAM of each Xtensa die.
 *
 * The linker file src/<die>/protocore_names.ld has the region and the section of each segment. The linker gives each
 * pool its address, and it stops a build whose pools do not fit. pool_placement.h has the declarators.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DRAM2_POOLS_H
#define PROTOCORE_DRAM2_POOLS_H

#include "protocore_config.h" // pool_placement.h, through the settings of MMgr

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_DRAM2
/**
 * @brief Zeroes the pools of the second segment, once.
 *
 * The start code of the vendor zeroes only its own .bss, and the ROM keeps stacks in this memory until the scheduler
 * starts. Thus each owner of a pool calls this before its first take. A second call does nothing.
 */
void protocore_dram2_start(void);
#else
static inline void protocore_dram2_start(void)
{
    // This die has no second segment
}
#endif

EMBED_END_DECLS

#endif // PROTOCORE_DRAM2_POOLS_H
