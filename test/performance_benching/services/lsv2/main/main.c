// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Heidenhain LSV/2 telegram codec (services/machine_tool/lsv2): the
// framer (4-byte big-endian payload-length prefix + 4-char mnemonic + payload), the typed request
// builders (login A_LG, filename command R_FL, run-info R_RI), the stream parser that slices one
// complete telegram off a byte buffer, and the error-response decoder (T_ER class+code). All pure
// (no heap, no sockets). Thus every call here exercises the real production code path - like
// performance_benching/device/modbus, a pure protocol codec with no hardware involved. The TCP/serial link to the
// control (default port 19000) is the application's. Thus nothing here does any I/O: out of scope on
// this rig, which has no peripherals attached.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/lsv2 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/machine_tool/lsv2/lsv2.h"

void dbench_run(void)
{
    static embed_u8 buf[512];

    // A T_ER error response with the 2-byte error-class + error-code payload (test golden vector),
    // parsed once so the error decoder is benched on a ready telegram (as a caller would hold it).
    static const embed_u8 err_frame[] = {0x00, 0x00, 0x00, 0x02, 'T', '_', 'E', 'R', 0x01, 0x31};
    // An S_RI run-info data reply carrying 3 payload bytes (test golden vector) for the parser.
    static const embed_u8 sri_frame[] = {0x00, 0x00, 0x00, 0x03, 'S', '_', 'R', 'I', 0xAA, 0xBB, 0xCC};
    static Lsv2Telegram err_t;
    protocore_lsv2_parse(err_frame, EMBED_SIZEOF(err_frame), &err_t, EMBED_NULL);

    // A 256-byte payload for a bulk framing pass (e.g. a C_FL file-data block): exercises the
    // header write + memcpy throughput the framer is dominated by for real transfers.
    static embed_u8 big_payload[256];
    for (embed_word i = 0; i < EMBED_SIZEOF(big_payload); i++)
    {
        big_payload[i] = (embed_u8)i;
    }

    for (;;)
    {
        DBENCH_BANNER("lsv2");
        volatile embed_word sink = 0;
        volatile embed_u8 bsink = 0;

        // ── request builders (cheap: header write + a small copy) ──────────────────────────────
        DBENCH_OP("protocore_lsv2_build_run_info", 200000,
                  sink += protocore_lsv2_build_run_info(buf, EMBED_SIZEOF(buf), LSV2_RI_PGM_STATE));
        DBENCH_OP("protocore_lsv2_build_login", 100000,
                  sink += protocore_lsv2_build_login(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_LOGIN_INSPECT, EMBED_NULL));
        DBENCH_OP("protocore_lsv2_build_filename", 100000,
                  sink += protocore_lsv2_build_filename(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_CMD_FILE_LOAD, "PGM.H"));

        // ── framer throughput over a 256-byte payload block ────────────────────────────────────
        DBENCH_BULK("protocore_lsv2_build 256B", 100000, EMBED_SIZEOF(big_payload),
                    sink += protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_CMD_FILE_SEND, big_payload,
                                                 EMBED_SIZEOF(big_payload)));

        // ── parse + response readers ───────────────────────────────────────────────────────────
        {
            Lsv2Telegram t;
            embed_word consumed = 0;
            DBENCH_OP("protocore_lsv2_parse S_RI", 200000,
                      sink += protocore_lsv2_parse(sri_frame, EMBED_SIZEOF(sri_frame), &t, &consumed) ? consumed : 0);
        }
        {
            embed_u8 ec = 0, code = 0;
            DBENCH_OP("protocore_lsv2_error decode", 200000,
                      bsink += protocore_lsv2_error(&err_t, &ec, &code) ? (embed_u8)(ec + code) : 0);
        }

        (void)sink;
        (void)bsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("lsv2")
