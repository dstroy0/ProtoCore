// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the PSRAM buffer-placement policy + DMA ping-pong index
// manager (services/storage/psram_pool). Two pure, heap-free decision paths are benched:
//   - protocore_psram_place(): given a request size, DMA requirement, and the current free-heap headroom of
//     both internal DRAM and external PSRAM, it returns DRAM / PSRAM / FAIL (large-cold -> PSRAM,
//     small-hot + DMA -> DRAM, always leaving a DRAM reserve). Benched across its large-cold, small-hot,
//     and DMA-forced branches since each takes a different arm of the policy.
//   - protocore_pingpong_swap()/fill/drain index: the classic double-buffer role flip the CPU does every DMA
//     swap. A single xor + read. Thus it is benched as a tight bookkeeping loop.
// Both are pure integer policy - no heap_caps_calloc, no PSRAM chip, no DMA engine is touched here
// (that allocation/transfer is the application's job and out of scope for this rig, which has no
// external PSRAM guaranteed and no peripheral attached). Every call exercises the real production code
// path, like the modbus worked example.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/psram_pool -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_externa/memoria_externa.h"

void dbench_run(void)
{
    // Realistic headroom figures lifted from test/test_psram_pool/test_psram_pool.cpp: ~120KB free
    // DRAM, ~2MB free PSRAM, a 4KB large/cold threshold, and a 32KB DRAM reserve.
    static const embed_word free_dram = 120000;
    static const embed_word free_psram = 2000000;
    static const embed_word threshold = 4096;
    static const embed_word reserve = 32768;

    PingPong pp;
    EMBED_CALL(exter.pingpong_init, ExternaCfg, .pingpong = &pp);

    for (;;)
    {
        DBENCH_BANNER("psram_pool");
        volatile int sink = 0;

        // Large 64KB cold asset, no DMA -> prefers PSRAM.
        DBENCH_OP("protocore_psram_place large-cold->PSRAM", 200000,
                  sink += (int)EMBED_CALL(exter.place, ExternaCfg, .size = 65536, .dma_required = EMBED_FALSE,
                                          .free_dram = free_dram, .free_psram = free_psram,
                                          .psram_threshold = threshold, .dram_reserve = reserve));
        // Small 512B hot buffer, no DMA -> prefers DRAM.
        DBENCH_OP("protocore_psram_place small-hot->DRAM", 200000,
                  sink += (int)EMBED_CALL(exter.place, ExternaCfg, .size = 512, .dma_required = EMBED_FALSE,
                                          .free_dram = free_dram, .free_psram = free_psram,
                                          .psram_threshold = threshold, .dram_reserve = reserve));
        // 8KB buffer that must be DMA-capable -> forced to DRAM (PSRAM is not DMA-capable).
        DBENCH_OP("protocore_psram_place dma->DRAM", 200000,
                  sink += (int)EMBED_CALL(exter.place, ExternaCfg, .size = 8192, .dma_required = EMBED_TRUE,
                                          .free_dram = free_dram, .free_psram = free_psram,
                                          .psram_threshold = threshold, .dram_reserve = reserve));
        // Ping-pong role flip: swap + read the new fill/drain indices (one DMA swap's worth of work).
        DBENCH_OP("protocore_pingpong_swap+index", 200000,
                  sink += EMBED_CALL(exter.pingpong_swap, ExternaCfg, .pingpong = &pp) +
                          EMBED_CALL(exter.pingpong_fill, ExternaCfg, .pingpong = &pp) +
                          EMBED_CALL(exter.pingpong_drain, ExternaCfg, .pingpong = &pp));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("psram_pool")
