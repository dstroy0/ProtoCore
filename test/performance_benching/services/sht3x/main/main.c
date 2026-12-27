// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SHT3x codec (server/peripherals/sht3x): the CRC-8 (used to validate
// each I2C word), the raw->milli-degree / raw->milli-percent conversions, and the 6-byte response
// parser. Pure integer math - the I2C read is real-hardware and out of scope.
//
// Build/flash:  idf.py -C test/performance_benching/sht3x -t upload --upload-port COM7
#include "device_bench.h"
#include "server/peripherals/sht3x/sht3x.h"

void dbench_run(void)
{
    // A real SHT3x measurement response: T word + CRC, RH word + CRC.
    static const embed_u8 resp[6] = {0x61, 0x3D, 0x42, 0x5C, 0xE7, 0x3E};

    for (;;)
    {
        DBENCH_BANNER("sht3x");
        volatile embed_i32 sink = 0;
        Sht3xV.crc8_args.data = resp;
        Sht3xV.crc8_args.len = 2;
        DBENCH_OP("Sht3x.crc8 (2 bytes)", 200000, (Sht3x.crc8(protocore_sht3x_span()), sink += Sht3xV.crc));
        Sht3xV.temp_mc_args.raw = 0x613D;
        DBENCH_OP("Sht3x.temp_mc", 200000, (Sht3x.temp_mc(protocore_sht3x_span()), sink += Sht3xV.milli));
        Sht3xV.rh_mpct_args.raw = 0x425C;
        DBENCH_OP("Sht3x.rh_mpct", 200000, (Sht3x.rh_mpct(protocore_sht3x_span()), sink += Sht3xV.milli));
        embed_i32 t, rh;
        Sht3xV.parse_args.resp = resp;
        Sht3xV.parse_args.temp_mc = &t;
        Sht3xV.parse_args.rh_mpct = &rh;
        DBENCH_OP("protocore_sht3x_parse (6B resp)", 200000, {
            Sht3x.parse(protocore_sht3x_span());
            sink += Sht3xV.ok ? t : 0;
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("sht3x")
