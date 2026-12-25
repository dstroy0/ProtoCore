// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file 4mbpsram.h
 * @brief 4 MB PSRAM profile - between the 2 MB and 8 MB steps.
 *
 * Included before the chip profile (wins for memory-bound sizes). Same PSRAM-resident caveat as
 * 8mbpsram.h. `#ifndef`-guarded. Thus your -D overrides still win.
 */

#ifndef PROTOCORE_4MBPSRAM_H
#define PROTOCORE_4MBPSRAM_H

// More connections and streams, where the vendor core lets the pools sit in PSRAM.
#if PROTOCORE_POOLS_IN_PSRAM
#ifndef MAX_TLS_CONNS
#define MAX_TLS_CONNS 4
#endif
#ifndef PROTOCORE_H3_MAX_STREAMS
#define PROTOCORE_H3_MAX_STREAMS 16
#endif
#endif

#endif // PROTOCORE_4MBPSRAM_H
