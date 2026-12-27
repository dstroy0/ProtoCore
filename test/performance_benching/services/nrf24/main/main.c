// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the nRF24L01+ radio driver (services/radio/nrf24): the Nordic SPI
// command protocol framing around init (the full config register burst + RF_CH read-back detect),
// static-width send (W_TX_PAYLOAD, zero-padded to PROTOCORE_NRF24_PAYLOAD), TX-done poll (STATUS +
// write-1-to-clear), set-rx (PRX + CE), and payload recv (R_RX_PAYLOAD + STATUS pipe decode) - all
// pure CPU-side work. Worked example for performance_benching/device/<service>/ peripheral drivers: this rig has no
// nRF24 module attached. Thus the nrf_bus spi/ce callbacks are a tiny canned-response stub (same shape
// as test/test_nrf24's mock_spi: STATUS shifts out on the command byte, R_REGISTER returns the
// configured channel so init detects the "chip", R_RX_PAYLOAD returns a fixed payload) that satisfies
// the linker without ever doing a real SPI/CE transaction - only the deterministic framing/parsing
// code that wraps each bus call is in scope here. The RF link itself is out of scope everywhere.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/nrf24 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/radio/nrf24/nrf24.h"

static embed_u8 nrf24_work[16]; // the borrow an entry takes; Nrf24 never reads it

// Canned-response bus stub (same shape as test/test_nrf24's mock_spi). Never a real SPI/CE
// transaction - this rig has no nRF24 module attached. Every command sees STATUS on the first byte;
// a register read returns the configured channel (so init's RF_CH read-back detects the chip) and a
// payload read returns fixed test bytes. Reporting RX_DR|TX_DS|pipe2 in STATUS makes recv/tx_done
// take their full protocol path on every iteration without any stateful re-arming.
#define kStatus ((embed_u8)(0x40 | (2 << 1) | 0x20)) // RX_DR | pipe 2 | TX_DS = 0x64
#define kChannel ((embed_u8)76)                      // test/test_nrf24 default_cfg() channel

static void bench_spi(const embed_u8 *tx, embed_u8 *rx, embed_u8 len, void *)
{
    embed_u8 c = tx[0];
    rx[0] = kStatus; // STATUS is shifted out on the command byte
    if (c <= 0x1F)   // R_REGISTER (0x00 | reg)
    {
        embed_u8 reg = (embed_u8)(c & 0x1F);
        for (embed_u8 i = 1; i < len; i++)
        {
            rx[i] = (reg == 0x05) ? kChannel : 0x00; // RF_CH (0x05) reads back the configured channel
        }
    }
    else if (c == 0x61) // R_RX_PAYLOAD
    {
        for (embed_u8 i = 1; i < len; i++)
        {
            rx[i] = (embed_u8)(0x20 + (i - 1)); // canned payload (test/test_nrf24 data)
        }
    }
    // W_REGISTER / W_TX_PAYLOAD / FLUSH_TX / FLUSH_RX / NOP: STATUS-only (already in rx[0]); the
    // real bus is never touched, only the caller's framing/parsing cycles are measured.
}

static void bench_ce(embed_bool, void *)
{
    // CE keying is a GPIO toggle on real hardware; a no-op here (no radio attached).
}

static nrf_bus g_bus = {bench_spi, bench_ce, EMBED_NULL};

static const embed_u8 ADDR[5] = {0xE7, 0xE7, 0xE7, 0xE7, 0xE7}; // test/test_nrf24 ADDR literal

void dbench_run(void)
{
    nrf_config cfg = {};
    cfg.address = ADDR;
    cfg.channel = kChannel;
    cfg.data_rate = 0; // 1 Mbps
    cfg.tx_power = 3;

    static const embed_u8 send_data[3] = {0xAB, 0xCD, 0xEF}; // test/test_nrf24 send literal
    static embed_u8 recv_buf[16];
    static embed_u8 recv_pipe = 0;

    for (;;)
    {
        DBENCH_BANNER("nrf24");
        volatile embed_bool sinkb = EMBED_FALSE;
        volatile int sinki = 0;
        DBENCH_OP("protocore_nrf24_init", 20000, sinkb = Nrf24.init(nrf24_work, &g_bus, &cfg));
        DBENCH_OP("protocore_nrf24_send", 50000,
                  sinkb = Nrf24.send(nrf24_work, &g_bus, send_data, EMBED_SIZEOF(send_data)));
        DBENCH_OP("protocore_nrf24_tx_done", 100000, sinkb = Nrf24.tx_done(nrf24_work, &g_bus));
        DBENCH_OP("protocore_nrf24_set_rx", 50000, Nrf24.set_rx(nrf24_work, &g_bus));
        DBENCH_OP("protocore_nrf24_recv", 50000,
                  sinki = Nrf24.recv(nrf24_work, &g_bus, recv_buf, EMBED_SIZEOF(recv_buf), &recv_pipe));
        (void)sinkb;
        (void)sinki;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("nrf24")
