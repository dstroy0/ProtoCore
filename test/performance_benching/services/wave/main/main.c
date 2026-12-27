// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the IEEE 1609 WAVE codec (services/transportation/wave): the P-encoded PSID
// encode/decode and the WSMP (WAVE Short Message Protocol) build/parse. Pure; no radio.
//
// Build/flash:  idf.py -C test/performance_benching/wave -t upload --upload-port COM7
#include "device_bench.h"
#include "services/transportation/wave/wave.h"

void dbench_run(void)
{
    static const embed_u8 payload[32] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
                                         0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                         0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    static embed_u8 wsmp[64];
    embed_word wlen = protocore_wsmp_build(0x20, payload, EMBED_SIZEOF(payload), wsmp, EMBED_SIZEOF(wsmp));

    for (;;)
    {
        DBENCH_BANNER("wave");
        volatile embed_word sink = 0;
        static embed_u8 out[64];
        DBENCH_OP("protocore_wave_encode_psid", 200000,
                  sink += protocore_wave_encode_psid(0x20, out, EMBED_SIZEOF(out)));
        embed_u32 psid;
        DBENCH_OP("protocore_wave_decode_psid", 200000, sink += protocore_wave_decode_psid(out, 4, &psid));
        DBENCH_OP("protocore_wsmp_build (32B)", 200000,
                  sink += protocore_wsmp_build(0x20, payload, EMBED_SIZEOF(payload), out, EMBED_SIZEOF(out)));
        WsmpFrame wf;
        DBENCH_OP("protocore_wsmp_parse", 200000, sink += protocore_wsmp_parse(wsmp, wlen, &wf));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("wave")
