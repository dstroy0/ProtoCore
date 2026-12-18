// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the DMA peripheral ingest/egress simulator
// (mmgr/dma): protocore_dma_open/close (channel config + re-arm), protocore_dma_sim_feed +
// protocore_dma_poll (ingress -> ping-pong RX completion), protocore_dma_tx_submit + protocore_dma_poll +
// protocore_dma_sim_capture (egress produce + read-back), and a loopback channel's TX->RX
// round trip - all pure, in-memory engine work (PROTOCORE_DMA_SIMULATE, the shipped/tested
// backend). Out of scope: protocore_dma_hw_* - this rig has no physical UART/I2C/SPI loopback
// wire. Thus the real-silicon backend (PROTOCORE_DMA_SIMULATE=0) is never exercised here. The
// simulator IS the deterministic pipeline under test, identically to the host suite.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/dma -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoriam_praetereo/memoriam_praetereo.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

volatile uint32_t g_ev_bytes = 0;

void dma_bench_cb(const protocore_dma_event *ev, void *ctx)
{
    (void)ctx;
    g_ev_bytes += ev->len;
}

void dbench_run(void)
{
    // Channel 0: plain UART channel, reopened inside the config bench and reused by the
    // ingress/egress benches. Channel 1: loopback (internal TX->RX jumper), opened once.
    protocore_dma_config cfg0 = {};
    cfg0.channel = 0;
    cfg0.periph = PROTOCORE_DMA_UART;
    cfg0.loopback = false;
    cfg0.on_complete = dma_bench_cb;
    cfg0.ctx = NULL;

    protocore_dma_config cfg1 = {};
    cfg1.channel = 1;
    cfg1.periph = PROTOCORE_DMA_UART;
    cfg1.loopback = true;
    cfg1.on_complete = dma_bench_cb;
    cfg1.ctx = NULL;

    protocore_dma_open(&cfg0);
    protocore_dma_open(&cfg1);

    // Exactly one PROTOCORE_DMA_BUF_SIZE buffer's worth of payload (drives one clean RX
    // completion + ping-pong flip per feed, no partial-flush remainder).
    static uint8_t payload[PROTOCORE_DMA_BUF_SIZE];
    for (size_t i = 0; i < sizeof(payload); i++)
    {
        payload[i] = (uint8_t)(0x40 + i);
    }
    static uint8_t capbuf[PROTOCORE_DMA_BUF_SIZE * 3];

    for (;;)
    {
        DBENCH_BANNER("dma");
        volatile size_t sink = 0;

        DBENCH_OP("protocore_dma_close+open (ch reconfig)", 50000, (protocore_dma_close(0), protocore_dma_open(&cfg0)));

        DBENCH_BULK("protocore_dma_sim_feed+poll (RX)", 30000, sizeof(payload),
                    (protocore_dma_sim_feed(0, payload, (uint16_t)sizeof(payload)), protocore_dma_poll()));

        DBENCH_BULK("protocore_dma_tx_submit+poll+capture (TX)", 30000, sizeof(payload),
                    (protocore_dma_tx_submit(0, payload, (uint16_t)sizeof(payload)), protocore_dma_poll(),
                     sink += protocore_dma_sim_capture(0, capbuf, sizeof(capbuf))));

        DBENCH_BULK("protocore_dma_loopback_round_trip (TX+RX)", 20000, sizeof(payload),
                    (protocore_dma_tx_submit(1, payload, (uint16_t)sizeof(payload)), protocore_dma_poll()));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dma")
