// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file 32mbpsram.h
 * @brief 32 MB PSRAM profile - the largest RAM-backed pools.
 *
 * Included before the chip profile (wins for memory-bound sizes). Same PSRAM-resident caveat
 * as 8mbpsram.h. `#ifndef`-guarded. Thus your -D overrides still win.
 */

#ifndef PROTOCORE_32MBPSRAM_H
#define PROTOCORE_32MBPSRAM_H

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
#define PROTOCORE_EDGE_CACHE_SLOTS 32
#endif
#ifndef PROTOCORE_EDGE_BODY_MAX
#define PROTOCORE_EDGE_BODY_MAX 16384
#endif

#endif // PROTOCORE_32MBPSRAM_H
