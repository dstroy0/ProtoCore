// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the chunked send-pump framing (docs/FEATURE_PERFORMANCE.md section 3). That is the
// per-chunk HTTP/1.1 `transfer-coding` frame around each body piece ("<hexlen>\r\n<body>\r\n"). The pump adds it in
// src/server/io/response.c chunk_send_pump. It isolates the framing overhead. Other benches measure the ChunkSource
// that fills the body: file I/O in section 1, and template render in the request path.
//
// It compares the current snprintf("%x\r\n") size line against a hand-rolled hex writer. The parse of the format
// string dominates such a tiny write. It is a deterministic host ns/op baseline beside the on-device ESP32-S3
// numbers. The host figure is a fast RPi core, a relative baseline, and not the device cost. Build + run:
//
// ```
//   gcc -O2 -std=c11 -Itest/performance_benching/common
//   test/performance_benching/server/send_pump/host.c -o /tmp/sp && /tmp/sp
// ```

#include "host_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"

#define RESERVE 8
#define CHUNK 1440 // CHUNK_BUF_SIZE (one TCP MSS)

// The current framing (mirrors response.c chunk_send_pump exactly): snprintf the size line just before the body, and
// set the CRLF after it. `body` points CHUNK_HDR_RESERVE into a framing buffer.
static embed_word frame_snprintf(embed_u8 *framed, embed_u8 *body, embed_word n)
{
    char sz[8];
    int sn =
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(sz), .cap = (embed_word)(EMBED_SIZEOF(sz)),
                         .spec = (const mmgr_field[]){{MMGR_FK_HEX, 0u, 0u, EMBED_NULL},
                                                      {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n") - 1u), "\r\n"},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VHEX((embed_u64)((unsigned)n))}, .nvals = 1u));
    embed_u8 *start = body - sn;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (start), .src = (sz), .bytes = ((embed_word)sn));
    body[n] = '\r';
    body[n + 1] = '\n';
    (void)framed;
    return (embed_word)sn + n + 2;
}

// A hand-rolled hex size line: write the hex digits directly (no parse of a format string), then CRLF.
static embed_word frame_handrolled(embed_u8 *framed, embed_u8 *body, embed_word n)
{
    char tmp[6];
    int t = 0;
    unsigned v = (unsigned)n;
    if (v == 0)
    {
        tmp[t++] = '0';
    }
    else
    {
        while (v)
        {
            tmp[t++] = "0123456789abcdef"[v & 0xF];
            v >>= 4;
        }
    }
    // Reverse the digits directly ahead of the body, then CRLF, matching the size line layout.
    embed_u8 *start = body - (t + 2);
    int len = 0;
    while (t)
    {
        start[len++] = (embed_u8)tmp[--t];
    }
    start[len++] = '\r';
    start[len++] = '\n';
    body[n] = '\r';
    body[n + 1] = '\n';
    (void)framed;
    return (embed_word)len + n + 2;
}

int main(void)
{
    hbench_header();

    static embed_u8 framed[RESERVE + CHUNK + 2];
    embed_u8 *body = framed + RESERVE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (body), .val = (embed_u8)('x'), .bytes = (CHUNK));

    volatile embed_word sink = 0;
    double ns = 0.0;

    // Per-chunk framing of a full 1440-byte chunk: MB/s = the CPU ceiling for framing at MSS size.
    HBENCH_NS(2000000, sink += frame_snprintf(framed, body, CHUNK), ns);
    hbench_row("send-pump", "frame snprintf (1440B)", ns, (double)CHUNK);
    HBENCH_NS(2000000, sink += frame_handrolled(framed, body, CHUNK), ns);
    hbench_row("send-pump", "frame hand-rolled (1440B)", ns, (double)CHUNK);

    // Pump a 64 KiB body: frame it into 1440-byte chunks (46 chunks). MB/s over the whole body is the
    // CPU-limited pump throughput; the real limit is the network/W5500, far below this.
    const embed_word BODY = 64 * 1024;
    const embed_word NCHUNKS = (BODY + CHUNK - 1) / CHUNK;
    HBENCH_NS(
        50000,
        {
            for (embed_word c = 0; c < NCHUNKS; c++)
            {
                sink += frame_snprintf(framed, body, CHUNK);
            }
        },
        ns);
    hbench_row("send-pump", "pump 64KiB snprintf", ns, (double)BODY);
    HBENCH_NS(
        50000,
        {
            for (embed_word c = 0; c < NCHUNKS; c++)
            {
                sink += frame_handrolled(framed, body, CHUNK);
            }
        },
        ns);
    hbench_row("send-pump", "pump 64KiB hand-rolled", ns, (double)BODY);

    (void)sink;
    return 0;
}
