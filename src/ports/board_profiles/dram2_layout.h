// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dram2_layout.h
 * @brief The pools at the top of the second segment of DRAM on the classic ESP32, each at a fixed address.
 *
 * The stack of idemIP fills the segment from its base up (src/ports/idemip/idemip_net.c). The pools of this header fill
 * it from its end down. Each pool here has a size that the configuration gives. Thus each file that holds one of the
 * pools reads its address here. The stack reads the lowest address as the end of its own run of pools.
 *
 * The EdgeCache proxy takes the top. The cellblocks of the SSH connections come below it, connection 0 first. A pool
 * of a feature that the build turns off takes 0 bytes.
 *
 * Each module zeroes its pools at the first call that takes from them. Each such call runs after the scheduler
 * starts (pool_placement.h).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DRAM2_LAYOUT_H
#define PROTOCORE_DRAM2_LAYOUT_H

#include "protocore_config.h" // the features, and the borrows that size each pool

// The pools of this header go to the second segment where it is the only segment past the ROM. The ESP32-S3 has a
// third segment, and the stack fills both.
#if PROTOCORE_HAS_DRAM2 && !PROTOCORE_HAS_DRAM3
#define PROTOCORE_DRAM2_TOP_POOLS 1

#if PROTOCORE_ENABLE_EDGE_CACHE
#define PROTOCORE_DRAM2_EDGE_PROXY_BYTES PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_EDGE_PROXY_BORROW)
#else
#define PROTOCORE_DRAM2_EDGE_PROXY_BYTES 0u
#endif

#if PROTOCORE_ENABLE_SSH
#define PROTOCORE_DRAM2_SSH_CONN_BYTES PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_SLOT_BYTES)
#define PROTOCORE_DRAM2_SSH_CONNS MAX_SSH_CONNS
#else
#define PROTOCORE_DRAM2_SSH_CONN_BYTES 0u
#define PROTOCORE_DRAM2_SSH_CONNS 0u
#endif

/** @brief The first byte of the cellblock of the EdgeCache proxy. */
#define PROTOCORE_DRAM2_EDGE_PROXY_AT (PROTOCORE_DRAM2_END - PROTOCORE_DRAM2_EDGE_PROXY_BYTES)

/** @brief The first byte of the cellblock of SSH connection @p index_. */
#define PROTOCORE_DRAM2_SSH_CONN_AT(index_)                                                                            \
    (PROTOCORE_DRAM2_EDGE_PROXY_AT - (((index_) + 1u) * PROTOCORE_DRAM2_SSH_CONN_BYTES))

/** @brief The lowest byte of the pools of this header: the end of the run of pools of the stack. */
#define PROTOCORE_DRAM2_TOP                                                                                            \
    (PROTOCORE_DRAM2_EDGE_PROXY_AT - (PROTOCORE_DRAM2_SSH_CONNS * PROTOCORE_DRAM2_SSH_CONN_BYTES))
#else
#define PROTOCORE_DRAM2_TOP_POOLS 0
#endif

#endif // PROTOCORE_DRAM2_LAYOUT_H
