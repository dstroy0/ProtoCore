// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the permessage-deflate codec (RFC 7692): Deflate.raw() + Inflate.raw(). They are the
// compress/decompress hot ops on every WebSocket data frame, after the peers negotiate permessage-deflate. The SSH
// zlib@openssh path uses them too. Both are pure (no sockets, no heap - a caller scratch). Thus they link standalone.
// The device number comes from the rig /bench endpoint; this host ns/op + MB/s is a relative baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_WEBSOCKET=1 -DPROTOCORE_ENABLE_WS_DEFLATE=1
//   test/performance_benching/network_drivers/presentation/deflate/host.c
//   src/network_drivers/presentation/codec/deflate/deflate.c
//   src/network_drivers/presentation/codec/inflate/inflate.c src/memoria_operor/memoria_operor.h.c -o /tmp/bd &&
//   /tmp/bd
// ```

#include "network_drivers/presentation/codec/deflate/deflate/deflate.h"
#include "network_drivers/presentation/codec/inflate/inflate.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "host_bench.h"

static embed_u8 inflate_work[16]; // the borrow an entry takes; Inflate never reads it

static embed_u8 deflate_work[16]; // the borrow an entry takes; Deflate never reads it

// A realistic WebSocket text frame: a JSON telemetry message (structured + repetitive -> compressible).
static const char *MSG = "{\"type\":\"telemetry\",\"ts\":1720700000,\"sensors\":["
                         "{\"id\":1,\"name\":\"temp\",\"unit\":\"C\",\"value\":21.4},"
                         "{\"id\":2,\"name\":\"humidity\",\"unit\":\"%\",\"value\":48.0},"
                         "{\"id\":3,\"name\":\"pressure\",\"unit\":\"hPa\",\"value\":1013.2}]}";

int main(void)
{
    static embed_u8 dscratch[DEFLATE_SCRATCH_SIZE];
    static embed_u8 iscratch[INFLATE_SCRATCH_SIZE];
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (MSG), .cap = MMGR_CARCER_MAX);
    embed_u8 comp[512];
    embed_u8 plain[512];
    embed_word clen = 0, plen = 0;

    Deflate.raw(deflate_work, (const embed_u8 *)MSG, n, comp, EMBED_SIZEOF(comp), &clen, dscratch,
                DEFLATE_SCRATCH_SIZE);
    // The permessage-deflate extension (RFC 7692) strips the 00 00 FF FF sync-flush trailer on send. The receiver
    // appends it back before the inflate, and calls Inflate.raw with comp_len + 4.
    comp[clen] = 0x00;
    comp[clen + 1] = 0x00;
    comp[clen + 2] = 0xFF;
    comp[clen + 3] = 0xFF;

    hbench_header();

    // deflate: compress the message frame (throughput is over the INPUT bytes).
    {
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            200000,
            {
                embed_word o = 0;
                DeflateResult deflate_value = Deflate.raw(deflate_work, (const embed_u8 *)MSG, n, comp,
                                                          EMBED_SIZEOF(comp), &o, dscratch, DEFLATE_SCRATCH_SIZE);
                sink += (int)deflate_value;
            },
            ns);
        hbench_row("ws-deflate", "deflate (json msg)", ns, (double)n);
        (void)sink;
    }
    // inflate: decompress the frame back (throughput over the OUTPUT bytes - the decompressed size).
    {
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            200000,
            {
                plen = 0;
                InflateV.raw_args.src = comp;
                InflateV.raw_args.src_len = clen + 4;
                InflateV.raw_args.dst = plain;
                InflateV.raw_args.dst_cap = EMBED_SIZEOF(plain);
                InflateV.raw_args.out_len = &plen;
                InflateV.raw_args.scratch = iscratch;
                InflateV.raw_args.scratch_len = INFLATE_SCRATCH_SIZE;
                Inflate.raw(inflate_work);
                sink += (int)InflateV.value;
            },
            ns);
        hbench_row("ws-deflate", "inflate (json msg)", ns, (double)plen);
        (void)sink;
    }

    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("compressed ") - 1u), "compressed "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" -> ") - 1u), " -> "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes (") - 1u), " bytes ("},
                             {MMGR_FK_FIX, 0u, 0u, EMBED_NULL},
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("%); round-trip ") - 1u), "%); round-trip "},
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                             MMGR_END},
        (const mmgr_fval[]){
            MMGR_VU64((embed_u64)(n)), MMGR_VU64((embed_u64)(clen)),
            MMGR_VFIX((double)(100.0 * (double)clen / (double)n)),
            MMGR_VSTR((const char *)((plen == n && ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (plain),
                                                                    .other = (MSG), .bytes = (n))) == 0)
                                         ? "OK"
                                         : "MISMATCH"))},
        4u);
    return 0;
}
