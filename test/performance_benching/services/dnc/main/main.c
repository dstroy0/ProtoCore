// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the CNC RS-232 DNC drip-feed codec (services/machine_tool/dnc):
// EIA RS-244 <-> ISO/ASCII tape-code character translation (odd-parity EIA table), ISO even
// parity, G-code block framing (protocore_dnc_encode_block, both tape codes), the byte-at-a-time
// block decoder (protocore_dnc_decode_feed), and the full drip-feed engine (dnc_stream) that frames a
// whole program with the '%' start/end marker and paces it against reverse-channel XON/XOFF -
// pure (no heap) and, aside from dnc_stream's send/recv seam, no I/O at all. Worked example for
// performance_benching/device/<service>/: a pure protocol codec with no hardware involved. Thus every call here
// exercises the real production code path (contrast with performance_benching/device/ads1115, a peripheral
// driver where the bus transaction itself is stubbed). dnc_stream still needs a transport seam
// (DncSendFn/DncRecvFn) to call at all; here it is wired to a tiny stub - send just counts bytes,
// recv always reports "nothing available" (never asserts XOFF) - the same no-op-stub approach
// test/test_dnc_stream/test_dnc_stream.cpp uses for its mock controller, never a real UART/socket
// transaction (this rig has no RS-232/Ethernet DNC controller attached). Sample lines are copied
// from test/test_dnc/test_dnc.cpp (test_roundtrip_program, test_encode_block_eia) and
// test/test_dnc_stream/test_dnc_stream.cpp (test_iso_roundtrip). Out of scope: dnc_stream's
// higher-level callers (there are none in this library - it is the top of the DNC stack).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/dnc -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "services/machine_tool/dnc/dnc/dnc.h"
#include "services/machine_tool/dnc/dnc_stream/dnc_stream.h"

// Transport seam stub for dnc_stream: send just counts bytes (never touches a real UART/socket),
// recv always reports "no reverse-channel bytes available" (i.e. the controller never asserts
// XOFF). Thus a full drip-feed run always completes in one straight pass - the same shape as
// test_dnc_stream.cpp's mock_send/mock_recv with every scripted failure/XOFF path disabled.
typedef struct DncBenchCtx
{
    embed_word bytes;
} DncBenchCtx;

static int dnc_bench_send(void *ctx, const embed_u8 *data, embed_word len)
{
    (void)data;
    DncBenchCtx *c = (DncBenchCtx *)ctx;
    c->bytes += len;
    return (int)len;
}

static int dnc_bench_recv(void *ctx, embed_u8 *buf, embed_word cap)
{
    (void)ctx;
    (void)buf;
    (void)cap;
    return 0; // reverse channel idle - stub only, no real transport
}

static DncStreamResult dnc_bench_run_stream(const DncCfg *cfg, const char *prog, embed_word len)
{
    DncBenchCtx ctx = {0};
    return dnc_stream(cfg, prog, len, dnc_bench_send, dnc_bench_recv, &ctx);
}

// Full byte-at-a-time decode of one pre-encoded block, mirroring test_dnc.cpp's decode_all().
static DncDecoder g_dec;
static int dnc_bench_decode_full(DncCode code, const embed_u8 *buf, embed_word len)
{
    protocore_dnc_decode_init(&g_dec, code);
    int lines = 0;
    for (embed_word i = 0; i < len; i++)
    {
        if (protocore_dnc_decode_feed(&g_dec, buf[i]) == DNC_EV_LINE)
        {
            lines++;
        }
    }
    return lines;
}

void dbench_run(void)
{
    DncCfg iso_cfg = {DNC_CODE_ISO, EMBED_FALSE, EMBED_FALSE, 0};
    DncCfg eia_cfg = {DNC_CODE_EIA, EMBED_FALSE, EMBED_FALSE, 0};

    // "G1 Z-1. F100" (test_roundtrip_program) framed as one ISO block (LF end-of-block).
    static const char iso_line[] = "G1 Z-1. F100";
    static embed_u8 iso_block[32];
    embed_word iso_block_len = protocore_dnc_encode_block(
        &iso_cfg, iso_line, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (iso_line), .cap = MMGR_CARCER_MAX),
        iso_block, EMBED_SIZEOF(iso_block));

    // "G01" (test_encode_block_eia) framed as one EIA block (0x80 end-of-block).
    static const char eia_line[] = "G01";
    static embed_u8 eia_block[32];
    embed_word eia_block_len = protocore_dnc_encode_block(
        &eia_cfg, eia_line, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (eia_line), .cap = MMGR_CARCER_MAX),
        eia_block, EMBED_SIZEOF(eia_block));

    // A 3-line ISO program (test_iso_roundtrip) drip-fed whole through dnc_stream.
    static const char prog[] = "N10 G0 X1 Y2\nN20 G1 X3 F100\nM30";
    embed_word prog_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX);

    for (;;)
    {
        DBENCH_BANNER("dnc");
        volatile embed_u8 sink8 = 0;
        volatile embed_word sink = 0;
        volatile int sinki = 0;

        DBENCH_OP("protocore_dnc_iso_to_eia", 200000, sink8 += protocore_dnc_iso_to_eia('W'));

        DBENCH_OP("protocore_dnc_eia_to_iso", 200000, sink8 += (embed_u8)protocore_dnc_eia_to_iso(0x67));

        DBENCH_BULK("protocore_dnc_encode_block (ISO)", 50000, iso_block_len,
                    sink += protocore_dnc_encode_block(
                        &iso_cfg, iso_line,
                        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (iso_line), .cap = MMGR_CARCER_MAX), iso_block,
                        EMBED_SIZEOF(iso_block)));

        DBENCH_BULK("protocore_dnc_encode_block (EIA)", 50000, eia_block_len,
                    sink += protocore_dnc_encode_block(
                        &eia_cfg, eia_line,
                        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (eia_line), .cap = MMGR_CARCER_MAX), eia_block,
                        EMBED_SIZEOF(eia_block)));

        DBENCH_BULK("protocore_dnc_decode_feed (ISO block)", 50000, iso_block_len,
                    sinki += dnc_bench_decode_full(DNC_CODE_ISO, iso_block, iso_block_len));

        DBENCH_BULK("dnc_stream (ISO, 3 lines)", 5000, prog_len,
                    sinki += (int)dnc_bench_run_stream(&iso_cfg, prog, prog_len));

        (void)sink8;
        (void)sink;
        (void)sinki;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dnc")
