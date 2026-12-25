// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file 2mbpsram.h
 * @brief 2 MB PSRAM profile - the smallest external-RAM step (e.g. classic WROVER, some C-series).
 *
 * Included before the chip profile (wins for memory-bound sizes). A modest lift over the no-PSRAM
 * floor; the larger PSRAM profiles scale further. Same PSRAM-resident caveat as 8mbpsram.h: the
 * internal DRAM budget still bounds the L1 slot count until an edge-cache PSRAM placement lands.
 * `#ifndef`-guarded. Thus your -D overrides still win.
 */

#ifndef PROTOCORE_2MBPSRAM_H
#define PROTOCORE_2MBPSRAM_H

// More connections and streams, where the vendor core lets the pools sit in PSRAM.
#if PROTOCORE_POOLS_IN_PSRAM
#ifndef MAX_TLS_CONNS
#define MAX_TLS_CONNS 3
#endif
#endif

#endif // PROTOCORE_2MBPSRAM_H
