// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the EnOcean ESP3 serial codec (services/radio/enocean):
// Enocean.esp3_build(enocean_work, ) assembles a telegram (header + data + optional data + two CRC-8s),
// protocore_esp3_parse() frames one back out of a byte stream, and protocore_esp3_crc8() is the CRC-8
// (poly 0x07) both of those lean on. All three are pure (no UART, no radio) - this rig has no
// EnOcean TCM/USB gateway attached. Thus the transport side (reading bytes off a real serial
// port, driving a radio module) is out of scope everywhere; only the deterministic CPU-side
// codec is ever benched, matching performance_benching/device/modbus (a pure protocol codec, no hardware
// involved).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/enocean -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/radio/enocean/enocean.h"

static embed_u8 enocean_work[16]; // the borrow an entry takes; Enocean never reads it

void dbench_run(void)
{
    // RADIO_ERP1 telegram: RORG + payload + sender(4) + status, plus a 3-byte optional data
    // field (sub-telegram count + RSSI + security level) - straight out of
    // test_build_then_parse_round_trip (test/test_enocean/test_enocean.cpp), known-good and
    // spec-conformant. Builds to 17 bytes total (6 header/crc + 7 data + 3 opt + 1 crc).
    static const embed_u8 data[7] = {0xF6, 0x50, 0x01, 0x02, 0x03, 0x04, 0x30};
    static const embed_u8 opt[3] = {0x03, 0x00, 0x00};
    static embed_u8 build_out[64];
    static embed_u8 telegram[64];

    embed_u16 enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, data, EMBED_SIZEOF(data), opt,
                                               EMBED_SIZEOF(opt), telegram, EMBED_SIZEOF(telegram));
    embed_u16 tg_len = enocean_u16;

    for (;;)
    {
        DBENCH_BANNER("enocean");
        volatile embed_word sink = 0;
        protocore_esp3_packet pkt = {};

        DBENCH_OP("protocore_esp3_build", 20000,
                  sink += Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, data, EMBED_SIZEOF(data), opt,
                                             EMBED_SIZEOF(opt), build_out, EMBED_SIZEOF(build_out)));
        DBENCH_OP("protocore_esp3_parse", 20000,
                  sink += (embed_word)Enocean.esp3_parse(enocean_work, telegram, tg_len, &pkt));
        DBENCH_BULK("protocore_esp3_crc8", 20000, tg_len, sink += Enocean.esp3_crc8(enocean_work, telegram, tg_len));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("enocean")
