// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Z-Wave serial API codec (services/radio/zwave): the data-frame
// build (SOF + type + cmd + payload + XOR checksum), the validating parse, and the single-byte ACK
// build. Pure; the UART link to the Z-Wave controller is out of scope.
//
// Build/flash:  idf.py -C test/performance_benching/zwave -t upload --upload-port COM7
#include "device_bench.h"
#include "services/radio/zwave/zwave.h"

static embed_u8 zwave_work[16]; // the borrow an entry takes; Zwave never reads it

void dbench_run(void)
{
    static const embed_u8 data[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    static embed_u8 frame[32];
    embed_u16 zwave_value =
        Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x13, data, EMBED_SIZEOF(data), frame, EMBED_SIZEOF(frame));
    embed_u16 flen = zwave_value;

    for (;;)
    {
        DBENCH_BANNER("zwave");
        volatile embed_u32 sink = 0;
        static embed_u8 out[32];
        DBENCH_OP("protocore_zwave_build_frame", 200000,
                  sink +=
                  Zwave.build_frame(zwave_work, ZWAVE_REQ, 0x13, data, EMBED_SIZEOF(data), out, EMBED_SIZEOF(out)));
        DBENCH_OP("protocore_zwave_parse_frame", 200000, {
            embed_u8 type;
            embed_u8 cmd;
            const embed_u8 *pdata;
            embed_u8 pdata_len;
            int zwave_n = Zwave.parse_frame(zwave_work, frame, flen, &type, &cmd, &pdata, &pdata_len);
            sink += zwave_n >= 0 ? cmd : 0;
        });
        DBENCH_OP("protocore_zwave_build_ack", 200000, sink += Zwave.build_ack(zwave_work, out, EMBED_SIZEOF(out)));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("zwave")
