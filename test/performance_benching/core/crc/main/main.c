// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the parameterized CRC engine (shared/crc/crc.h): the
// Rocksoft/Williams begin/update/final over a 1 KiB buffer, for two presets (CRC-16/MODBUS reflected,
// CRC-16/XMODEM non-reflected). This is the shared checksum core the fieldbus codecs build on. Pure,
// header-only. Build/flash: pio run -d performance_benching/core/crc -t upload
#include "device_bench.h"
#include "shared/crc/crc.h"

static embed_u8 crc_work[16]; // the borrow an entry takes; Crc never reads it

static embed_u32 crc_one(const protocore_crc_params *p, const embed_u8 *d, embed_word n)
{
    CrcV.args.params = p;
    CrcV.args.data = d;
    CrcV.args.len = n;
    Crc.begin(crc_work);
    CrcV.args.crc = CrcV.value;
    Crc.update(crc_work);
    CrcV.args.crc = CrcV.value;
    Crc.final(crc_work);
    return CrcV.value;
}

void dbench_run(void)
{
    static embed_u8 buf[1024];
    for (embed_word i = 0; i < EMBED_SIZEOF(buf); i++)
    {
        buf[i] = (embed_u8)(i * 31 + 7);
    }
    for (;;)
    {
        DBENCH_BANNER("crc");
        volatile embed_u32 sink = 0;
        DBENCH_BULK("protocore_crc CRC-16/MODBUS (1 KiB)", 20000, 1024,
                    sink += crc_one(&PROTOCORE_CRC16_MODBUS, buf, 1024));
        DBENCH_BULK("protocore_crc CRC-16/XMODEM (1 KiB)", 20000, 1024,
                    sink += crc_one(&PROTOCORE_CRC16_XMODEM, buf, 1024));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("crc")
