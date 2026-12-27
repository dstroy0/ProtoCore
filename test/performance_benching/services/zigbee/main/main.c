// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Zigbee ASH codec (services/radio/zigbee): the ASH CRC-16 and
// the byte-stuffed ASH frame encode/decode that carries EZSP to an NCP. Pure; the UART is elsewhere.
//
// Build/flash:  idf.py -C test/performance_benching/zigbee -t upload --upload-port COM7
#include "device_bench.h"
#include "services/radio/zigbee/zigbee.h"

static embed_u8 zigbee_work[16]; // the borrow an entry takes; Zigbee never reads it

void dbench_run(void)
{
    static const embed_u8 payload[16] = {0x00, 0x00, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44,
                                         0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC};
    static embed_u8 frame[64];
    embed_u16 zigbee_value =
        Zigbee.ash_frame_encode(zigbee_work, 0x25, payload, EMBED_SIZEOF(payload), frame, EMBED_SIZEOF(frame));
    embed_u16 flen = zigbee_value;

    for (;;)
    {
        DBENCH_BANNER("zigbee");
        volatile embed_u32 sink = 0;
        DBENCH_BULK("protocore_ash_crc16 (16B)", 200000, EMBED_SIZEOF(payload),
                    sink += Zigbee.ash_crc16(zigbee_work, payload, EMBED_SIZEOF(payload)));
        static embed_u8 out[64];
        DBENCH_OP("protocore_ash_frame_encode", 200000,
                  sink +=
                  Zigbee.ash_frame_encode(zigbee_work, 0x25, payload, EMBED_SIZEOF(payload), out, EMBED_SIZEOF(out)));
        DBENCH_OP("protocore_ash_frame_decode", 200000, {
            embed_u8 ctl;
            embed_u8 pay[64];
            embed_u16 plen = 0;
            int zigbee_n = Zigbee.ash_frame_decode(zigbee_work, frame, flen, &ctl, pay, EMBED_SIZEOF(pay), &plen);
            sink += zigbee_n >= 0 ? plen : 0;
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("zigbee")
