// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the CC1101 sub-GHz radio driver (services/radio/cc1101): the TI SPI
// header-protocol framing around init/detect, variable-length send, TX-done poll, set-rx, packet
// recv (length byte + payload + RSSI decode), and the RSSI-to-dBm conversion math - all pure CPU-side
// work. Worked example for performance_benching/device/<service>/ peripheral drivers: this rig has no CC1101 module
// attached. Thus protocore_cc1101_bus::spi is a tiny canned-response stub (same shape as test/test_cc1101's
// mock_spi) that satisfies the linker without ever doing a real bus transaction - only the
// deterministic framing/parsing code that wraps each SPI call is in scope here.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/cc1101 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/radio/cc1101/cc1101.h"

static embed_u8 cc1101_work[16]; // the borrow an entry takes; Cc1101 never reads it

// Canned-response SPI stub (same shape as test/test_cc1101's mock_spi): returns just enough fixed
// data for init to detect the chip and recv to find one waiting packet. Never a real bus transaction
// - this rig has no CC1101 module attached. Thus every other address is a plain no-op.
static embed_u8 g_rxfifo[6] = {3, 0x11, 0x22, 0x33, 0x50, 0x80}; // len=3, payload, RSSI raw, LQI (test data)

static void bench_spi(const embed_u8 *tx, embed_u8 *rx, embed_u8 len, void *)
{
    embed_u8 hdr = tx[0];
    embed_u8 addr = (embed_u8)(hdr & 0x3F);
    embed_bool read = (hdr & 0x80) != 0;
    rx[0] = 0x00;             // chip status byte: state=IDLE, fifo-bytes-available=0
    if (addr == 0x31 && read) // VERSION status register
    {
        rx[1] = 0x14; // typical CC1101 VERSION (test/test_cc1101 data)
    }
    else if (addr == 0x3B && read) // RXBYTES status register
    {
        rx[1] = 6; // bytes waiting (test/test_cc1101 data)
    }
    else if (addr == 0x3F && read) // FIFO read (length byte, or burst payload+status)
    {
        for (embed_u8 i = 1; i < len; i++)
        {
            rx[i] = g_rxfifo[i - 1];
        }
    }
    // Config-register writes, command strobes, and the TX FIFO burst write all fall through as
    // no-ops: the real bus is never touched, only the caller's framing/parsing cycles are measured.
}

static protocore_cc1101_bus g_bus = {bench_spi, EMBED_NULL};

// A minimal SmartRF-style register table (test/test_cc1101's default_cfg() literal).
static const protocore_cc1101_reg REGS[] = {{0x00, 0x29}, {0x08, 0x05}};

void dbench_run(void)
{
    protocore_cc1101_config cfg = {};
    cfg.regs = REGS;
    cfg.nregs = 2;
    cfg.channel = 20;

    static const embed_u8 send_data[3] = {0xAA, 0xBB, 0xCC}; // test/test_cc1101 literal
    static embed_u8 recv_buf[16];
    static embed_i16 recv_rssi = 0;

    for (;;)
    {
        DBENCH_BANNER("cc1101");
        volatile embed_bool sinkb = EMBED_FALSE;
        volatile int sinki = 0;
        volatile embed_i16 sink16 = 0;
        DBENCH_OP("protocore_cc1101_init", 20000, sinkb = Cc1101.init(cc1101_work, &g_bus, &cfg));
        DBENCH_OP("protocore_cc1101_send", 50000,
                  sinkb = Cc1101.send(cc1101_work, &g_bus, send_data, EMBED_SIZEOF(send_data)));
        DBENCH_OP("protocore_cc1101_tx_done", 100000, sinkb = Cc1101.tx_done(cc1101_work, &g_bus));
        DBENCH_OP("protocore_cc1101_set_rx", 50000, Cc1101.set_rx(cc1101_work, &g_bus));
        DBENCH_OP("protocore_cc1101_recv", 50000,
                  sinki = Cc1101.recv(cc1101_work, &g_bus, recv_buf, EMBED_SIZEOF(recv_buf), &recv_rssi));
        DBENCH_OP("protocore_cc1101_rssi_dbm", 200000, sink16 = Cc1101.rssi_dbm(cc1101_work, 0x50));
        (void)sinkb;
        (void)sinki;
        (void)sink16;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("cc1101")
