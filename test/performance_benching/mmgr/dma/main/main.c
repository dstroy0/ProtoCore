// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Cycle counts of the DMA module of MMgr on the board: the open and the close of a channel, the submit of a
// transfer, and the poll. The hooks of the port are in this file, and they move no bytes. Thus the figures are the
// cost of the module, and the cost of the peripheral is not in them.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/mmgr/dma -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoriam_praetereo/memoriam_praetereo.h"

// The hooks of the port. They complete at once. Thus the time is the time of the module, with no peripheral.
static volatile embed_u32 g_bytes = 0;

embed_bool mmgr_praet_hw_open(const PraetCfg *args)
{
    (void)args;
    return EMBED_TRUE;
}

embed_bool mmgr_praet_hw_tx_submit(const PraetTransferCfg *args)
{
    g_bytes += args->bytes;
    return EMBED_TRUE;
}

void mmgr_praet_hw_close(const PraetTransferCfg *args)
{
    (void)args;
}

void mmgr_praet_hw_poll(const PraetCfg *args)
{
    (void)args;
}

void dbench_run(void)
{
    static embed_u8 payload[256];

    for (;;)
    {
        DBENCH_BANNER("dma");
        volatile embed_word sink = 0;
        DBENCH_OP("praet.close + open", 50000,
                  (EMBED_CALL(praet.close, PraetTransferCfg, .channel = 0),
                   sink += EMBED_CALL(praet.open, PraetCfg, .channel = 0, .loopback = EMBED_TRUE)));
        DBENCH_BULK("praet.tx_submit", 30000, EMBED_SIZEOF(payload),
                    sink += EMBED_CALL(praet.tx_submit, PraetTransferCfg, .channel = 0, .buf = payload,
                                       .bytes = (embed_u16)EMBED_SIZEOF(payload)));
        DBENCH_OP("praet.poll", 50000, EMBED_CALL(praet.poll, PraetCfg, .channel = 0));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dma")
