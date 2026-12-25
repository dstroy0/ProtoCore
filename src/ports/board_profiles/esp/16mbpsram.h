// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file 16mbpsram.h
 * @brief 16 MB PSRAM profile - larger RAM-backed pools than the 8 MB profile.
 *
 * Included before the chip profile (wins for memory-bound sizes). Same PSRAM-resident caveat
 * as 8mbpsram.h: the internal DRAM budget bounds the L1 slot count until an edge-cache
 * PSRAM placement lands. `#ifndef`-guarded. Thus your -D overrides still win.
 */

#ifndef PROTOCORE_16MBPSRAM_H
#define PROTOCORE_16MBPSRAM_H

// More connections and streams, where the vendor core lets the pools sit in PSRAM.
#if PROTOCORE_POOLS_IN_PSRAM
#ifndef MAX_TLS_CONNS
#define MAX_TLS_CONNS 8
#endif
#ifndef PROTOCORE_H3_MAX_STREAMS
#define PROTOCORE_H3_MAX_STREAMS 32
#endif
#endif
#ifndef PROTOCORE_EDGE_CACHE_SLOTS
#define PROTOCORE_EDGE_CACHE_SLOTS 24
#endif
#ifndef PROTOCORE_EDGE_BODY_MAX
#define PROTOCORE_EDGE_BODY_MAX 8192
#endif

#endif // PROTOCORE_16MBPSRAM_H
