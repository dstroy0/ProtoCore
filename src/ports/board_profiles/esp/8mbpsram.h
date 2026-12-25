// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file 8mbpsram.h
 * @brief 8 MB PSRAM profile - scale the RAM-backed pools up past the chip's internal SRAM.
 *
 * The build includes this file before the chip profile. Thus these sizes win. The edge cache is in the internal DRAM.
 * Thus its number of entries here stays small. Each define has an `#ifndef` guard. Thus a -D flag of a build wins over
 * it.
 */

#ifndef PROTOCORE_8MBPSRAM_H
#define PROTOCORE_8MBPSRAM_H

// More connections and streams, where the vendor core lets the pools sit in PSRAM.
#if PROTOCORE_POOLS_IN_PSRAM
#ifndef MAX_TLS_CONNS
#define MAX_TLS_CONNS 6
#endif
#ifndef PROTOCORE_H3_MAX_STREAMS
#define PROTOCORE_H3_MAX_STREAMS 16
#endif
#endif
#ifndef PROTOCORE_EDGE_CACHE_SLOTS
#define PROTOCORE_EDGE_CACHE_SLOTS 16
#endif
#ifndef PROTOCORE_EDGE_BODY_MAX
#define PROTOCORE_EDGE_BODY_MAX 8192
#endif

#endif // PROTOCORE_8MBPSRAM_H
