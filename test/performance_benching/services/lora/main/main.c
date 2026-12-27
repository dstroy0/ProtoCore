// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the LoRa codec + SX127x driver (services/radio/lora). Two layers are
// benched, both pure CPU work:
//   - Codec: the RadioHead-compatible 4-byte frame header. protocore_lora_frame_build() prepends it,
//     protocore_lora_frame_parse() splits a received frame back into header + payload - no hardware.
//   - Driver: the SX1276/77/78/79 register protocol (init / send / recv). The real driver reaches
//     the chip through a caller-supplied register-access bus (two read/write callbacks over SPI +
//     chip-select). This rig has no radio wired. Thus - exactly as the host test test_lora does - the
//     bus is a mock SX127x: a register file plus a FIFO with the chip's auto-incrementing address
//     pointer. That stub satisfies the driver's bus with plain memory accesses. Thus the benched cycles
//     are the register-sequence CPU cost only. The actual RF link (SPI transactions, PA, air time) is
//     deliberately out of scope everywhere here.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/lora -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/radio/lora/lora.h"

static embed_u8 lora_work[16]; // the borrow an entry takes; Lora never reads it

// --- Mock SX127x (the driver's register bus, memory-only - copied from test/test_lora) -------------
// A register file plus a FIFO whose pointer auto-increments on RegFifo (0x00) access, mirroring the
// chip. No SPI, no radio: every "bus" access is a plain array read/write. Thus only the driver's own
// register-sequencing CPU cost is measured.
typedef struct MockChip
{
    embed_u8 reg[128];
    embed_u8 fifo[256];
    embed_u16 fifo_ptr;
} MockChip;

static MockChip g_chip;      // init + send exercise this one
static MockChip g_recv_chip; // recv exercises this one, kept permanently "a frame is ready"

static embed_u8 mock_read(embed_u8 reg, void *ctx)
{
    MockChip *c = (MockChip *)ctx;
    if (reg == 0x00) // RegFifo: read at the pointer, then advance
    {
        return c->fifo[c->fifo_ptr++ & 0xFF];
    }
    return c->reg[reg & 0x7F];
}
static void mock_write(embed_u8 reg, embed_u8 val, void *ctx)
{
    MockChip *c = (MockChip *)ctx;
    if (reg == 0x0D) // RegFifoAddrPtr: sets the internal FIFO pointer
    {
        c->fifo_ptr = val;
        c->reg[0x0D] = val;
        return;
    }
    if (reg == 0x00) // RegFifo: write at the pointer, then advance
    {
        c->fifo[c->fifo_ptr++ & 0xFF] = val;
        return;
    }
    c->reg[reg & 0x7F] = val;
}

// A recv-side variant of the mock: RegIrqFlags always reports RxDone (no CRC error) and the driver's
// IRQ-clear writes are ignored. Thus a frame stays ready and protocore_lora_recv() runs its full FIFO-drain +
// RSSI path on every iteration instead of short-circuiting on the second call. Everything else behaves
// like the plain mock.
static embed_u8 recv_read(embed_u8 reg, void *ctx)
{
    MockChip *c = (MockChip *)ctx;
    if (reg == 0x00) // RegFifo
    {
        return c->fifo[c->fifo_ptr++ & 0xFF];
    }
    if (reg == 0x12) // RegIrqFlags: RxDone set, PayloadCrcError clear
    {
        return 0x40;
    }
    return c->reg[reg & 0x7F];
}
static void recv_write(embed_u8 reg, embed_u8 val, void *ctx)
{
    MockChip *c = (MockChip *)ctx;
    if (reg == 0x0D) // RegFifoAddrPtr
    {
        c->fifo_ptr = val;
        return;
    }
    if (reg == 0x12) // swallow the IRQ-flag clear so the frame stays permanently ready
    {
        return;
    }
    if (reg == 0x00) // RegFifo
    {
        c->fifo[c->fifo_ptr++ & 0xFF] = val;
        return;
    }
    c->reg[reg & 0x7F] = val;
}

static protocore_lora_bus g_bus = {mock_read, mock_write, &g_chip};
static protocore_lora_bus g_recv_bus = {recv_read, recv_write, &g_recv_chip};

static protocore_lora_config default_cfg()
{
    protocore_lora_config c = {};
    c.freq_hz = 915000000UL; // 915 MHz ISM
    c.spreading = 7;         // SF7
    c.bandwidth = 7;         // 125 kHz
    c.coding_rate = 1;       // 4/5
    c.sync_word = 0x12;      // private
    c.tx_power = 17;         // dBm, PA_BOOST
    return c;
}

// A realistic 20-byte on-air frame: RadioHead header {to=broadcast, from=2, id=0x10, flags=0} plus a
// 16-byte sensor payload (spec-conformant shape, same header layout the test builds/parses).
static const embed_u8 g_frame[20] = {0xFF, 0x02, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                     0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F};

void dbench_run(void)
{
    // Prime the init/send chip: RegVersion reads back the SX127x id so protocore_lora_init() accepts it.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_chip), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_chip)));
    g_chip.reg[0x42] = 0x12; // RegVersion = SX127x id

    // Prime the recv chip with a 20-byte frame permanently ready to be drained.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_recv_chip), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_recv_chip)));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_recv_chip.fifo), .src = (g_frame), .bytes = (EMBED_SIZEOF(g_frame)));
    g_recv_chip.reg[0x13] = (embed_u8)EMBED_SIZEOF(g_frame); // RegRxNbBytes
    g_recv_chip.reg[0x10] = 0x00;                            // RegFifoRxCurrentAddr
    g_recv_chip.reg[0x1A] = 120;                             // RegPktRssiValue -> -157 + 120 = -37 dBm

    protocore_lora_config cfg = default_cfg();
    protocore_lora_header hdr = {g_frame[0], g_frame[1], g_frame[2], g_frame[3]};
    static embed_u8 out[PROTOCORE_LORA_MAX_PAYLOAD + 4];
    static embed_u8 rxbuf[PROTOCORE_LORA_MAX_PAYLOAD + 4];

    for (;;)
    {
        DBENCH_BANNER("lora");
        volatile embed_u32 usink = 0;
        volatile int isink = 0;
        volatile embed_bool bsink = EMBED_FALSE;

        // Codec (pure, no bus): parse a 20-byte frame into header+payload, and build one back.
        protocore_lora_header ph = {};
        const embed_u8 *ppl = EMBED_NULL;
        embed_u16 plen = 0;
        DBENCH_OP("protocore_lora_frame_parse", 200000,
                  bsink ^= Lora.frame_parse(lora_work, g_frame, (embed_u16)EMBED_SIZEOF(g_frame), &ph, &ppl, &plen));
        DBENCH_OP("protocore_lora_frame_build", 200000,
                  usink += Lora.frame_build(lora_work, &hdr, g_frame + 4, 16, out, (embed_u16)EMBED_SIZEOF(out)));

        // Driver register protocol against the mock bus (memory-only; no SPI/radio).
        DBENCH_OP("protocore_lora_init", 50000, bsink ^= Lora.init(lora_work, &g_bus, &cfg));
        DBENCH_OP("protocore_lora_send", 50000,
                  bsink ^= Lora.send(lora_work, &g_bus, g_frame, (embed_u8)EMBED_SIZEOF(g_frame)));
        DBENCH_OP("protocore_lora_recv", 50000,
                  isink += Lora.recv(lora_work, &g_recv_bus, rxbuf, (embed_u8)EMBED_SIZEOF(rxbuf), EMBED_NULL));

        (void)usink;
        (void)isink;
        (void)bsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("lora")
