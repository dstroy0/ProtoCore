// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the GE SNP codec (services/fieldbus/snp): the BCC checksum and the
// frame build/parse. Pure; no serial link.
//
// Build/flash:  idf.py -C test/performance_benching/snp -t upload --upload-port COM7
#include "device_bench.h"
#include "services/fieldbus/snp/snp.h"

static embed_u8 snp_work[16]; // the borrow an entry takes; Snp never reads it

void dbench_run(void)
{
    static const embed_u8 data[24] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
                                      0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18};
    static embed_u8 frame[64];
    SnpV.build_args.control = 0x03;
    SnpV.build_args.data = data;
    SnpV.build_args.data_len = EMBED_SIZEOF(data);
    SnpV.build_args.out = frame;
    SnpV.build_args.cap = EMBED_SIZEOF(frame);
    Snp.build(snp_work);
    embed_word flen = SnpV.n;

    for (;;)
    {
        DBENCH_BANNER("snp");
        volatile embed_word sink = 0;
        SnpV.bcc_args.bytes = data;
        SnpV.bcc_args.len = EMBED_SIZEOF(data);
        DBENCH_BULK("Snp.bcc", 200000, EMBED_SIZEOF(data), sink += (Snp.bcc(snp_work), SnpV.value));
        static embed_u8 out[64];
        SnpV.build_args.control = 0x03;
        SnpV.build_args.data = data;
        SnpV.build_args.data_len = EMBED_SIZEOF(data);
        SnpV.build_args.out = out;
        SnpV.build_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Snp.build", 200000, sink += (Snp.build(snp_work), SnpV.n));
        SnpFrame sf;
        SnpV.parse_args.frame = frame;
        SnpV.parse_args.len = flen;
        SnpV.parse_args.out = &sf;
        DBENCH_OP("Snp.parse", 200000, sink += (Snp.parse(snp_work), SnpV.ok));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("snp")
