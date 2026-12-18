// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the chunked send-pump framing (src/server/response.cpp
// chunk_send_pump): the per-chunk "<hexlen>\r\n...\r\n" HTTP/1.1 transfer-coding framing. Compares the
// old snprintf("%x\r\n") size line against the hand-rolled Hex.u32 (shared/hex/hex.h) that
// replaced it, to size the win on the ESP32 (where newlib snprintf is heavy). Pure - the ChunkSource
// that fills the body is measured elsewhere. Build/flash: pio run -d performance_benching/server/send_pump -t upload
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "shared/hex/hex.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t hex_work[16]; // the borrow an entry takes; Hex never reads it

#define RESERVE 8
#define CHUNK 1440 // CHUNK_BUF_SIZE (one TCP MSS)
static uint8_t framed[RESERVE + CHUNK + 2];

// The old framing: snprintf the size line just ahead of the body, then the trailing CRLF.
static inline size_t frame_snprintf(uint8_t *body, size_t n)
{
    char sz[8];
    int sn = ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(sz), .cap = (size_t)(sizeof(sz)),
                              .spec = (const mmgr_field[]){{MMGR_FK_HEX, 0u, 0u, NULL},
                                                           {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\r\n") - 1u), "\r\n"},
                                                           MMGR_END},
                              .vals = (const mmgr_fval[]){MMGR_VHEX((uint64_t)((unsigned)n))}, .nvals = 1u));
    uint8_t *start = body - sn;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (start), .src = (sz), .bytes = ((size_t)sn));
    body[n] = '\r';
    body[n + 1] = '\n';
    return (size_t)sn + n + 2;
}

// The new framing: hand-written hex size line (Hex.u32) + trailing CRLF.
static inline size_t frame_hex_u32(uint8_t *body, size_t n)
{
    char digits[8];
    HexV.args.v = (uint32_t)n;
    HexV.io.out = digits;
    Hex.u32(hex_work);
    size_t nd = HexV.u8;
    uint8_t *start = body - (nd + 2);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (start), .src = (digits), .bytes = (nd));
    start[nd] = '\r';
    start[nd + 1] = '\n';
    body[n] = '\r';
    body[n + 1] = '\n';
    return (nd + 2) + n + 2;
}

void dbench_run(void)
{
    uint8_t *body = framed + RESERVE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (body), .val = (uint8_t)('x'), .bytes = (CHUNK));
    const size_t BODY = 64 * 1024;
    const size_t NCHUNKS = (BODY + CHUNK - 1) / CHUNK;
    for (;;)
    {
        DBENCH_BANNER("send_pump");
        volatile size_t sink = 0;
        DBENCH_OP("frame snprintf (1440B)", 200000, { sink += frame_snprintf(body, CHUNK); });
        DBENCH_OP("frame Hex.u32 (1440B)", 200000, { sink += frame_hex_u32(body, CHUNK); });
        DBENCH_BULK("pump 64KiB snprintf", 2000, BODY, {
            for (size_t c = 0; c < NCHUNKS; c++)
            {
                sink += frame_snprintf(body, CHUNK);
            }
        });
        DBENCH_BULK("pump 64KiB Hex.u32", 2000, BODY, {
            for (size_t c = 0; c < NCHUNKS; c++)
            {
                sink += frame_hex_u32(body, CHUNK);
            }
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("send_pump")
