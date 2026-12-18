// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file 8mbpsram.h
 * @brief 8 MB PSRAM profile - scale the RAM-backed pools up past the chip's internal SRAM.
 *
 * Included before the chip profile. Thus these win for the memory-bound sizes. Note: growing
 * the L1 slot count only pays off once the cache actually lives in PSRAM. Until an edge-cache
 * PSRAM-resident placement lands, the internal DRAM budget still bounds these. Thus the bumps
 * here stay conservative. `#ifndef`-guarded. Thus your -D overrides still win.
 */

#ifndef PROTOCORE_8MBPSRAM_H
#define PROTOCORE_8MBPSRAM_H

// PSRAM fitted: move the big TLS/HTTP-2/zlib pools off internal DRAM and raise concurrency.
#ifndef PROTOCORE_TLS_ARENA_IN_PSRAM
#define PROTOCORE_TLS_ARENA_IN_PSRAM 1
#endif
#ifndef PROTOCORE_H2_POOL_IN_PSRAM
#define PROTOCORE_H2_POOL_IN_PSRAM 1
#endif
#ifndef PROTOCORE_SSH_ZLIB_IN_PSRAM
#define PROTOCORE_SSH_ZLIB_IN_PSRAM 1
#endif
#ifndef MAX_TLS_CONNS
#define MAX_TLS_CONNS 6
#endif
#ifndef PROTOCORE_H2_MAX_STREAMS
#define PROTOCORE_H2_MAX_STREAMS 16
#endif
#ifndef PROTOCORE_H3_MAX_STREAMS
#define PROTOCORE_H3_MAX_STREAMS 16
#endif
#ifndef PROTOCORE_EDGE_CACHE_SLOTS
#define PROTOCORE_EDGE_CACHE_SLOTS 16
#endif
#ifndef PROTOCORE_EDGE_BODY_MAX
#define PROTOCORE_EDGE_BODY_MAX 8192
#endif

#endif // PROTOCORE_8MBPSRAM_H
