// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the GPIB-over-LAN (Prologix-style) command codec
// (services/instrumentation/gpib): building the ++ controller commands (addr / read / spoll / eos), escaping a data
// line for the addressed instrument (a leading ESC before each CR / LF / ESC / '+' byte, then an
// unescaped '\n'), classifying a line as command-vs-data, and parsing the adapter's decimal /
// address / version responses - all pure, no sockets. Like performance_benching/device/modbus, this is a pure
// protocol codec with no hardware involved. Thus every call here runs the real production code path;
// the raw TCP-1234 socket / serial link into the Prologix adapter is the application's and is
// deliberately out of scope (this rig has no adapter attached).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/gpib -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/instrumentation/gpib/gpib.h"

void dbench_run(void)
{
    static char cbuf[64];     // command-builder destination
    static embed_u8 dbuf[64]; // escaped-data destination

    // A worst-case data payload straight out of test/test_gpib (Prologix manual §8.1 example): every
    // one of CR/LF/ESC/'+' appears. Thus the escaper takes its escape branch on the maximum number of
    // bytes for this length - the honest throughput number for the escape hot path.
    static const embed_u8 esc_src[] = {0, 1, 2, 13, 3, 10, 4, 27, 5, 43, 6};
    // A plain SCPI command (no special bytes) - the passthrough path the escaper takes most often.
    static const embed_u8 idn_src[] = {'*', 'I', 'D', 'N', '?'};
    // A real "++ver" response and a serial-poll status byte, verbatim from test/test_gpib.
    static const char ver_resp[] = "Prologix GPIB-ETHERNET Controller version 1.6.6.0\r\n";
    static const char addr_resp[] = "9 96\r\n";
    static const char dec_resp[] = "64\r\n";

    for (;;)
    {
        DBENCH_BANNER("gpib");
        volatile embed_word sink = 0;
        volatile embed_bool bsink = EMBED_FALSE;

        // ── command builders (snprintf-backed) ──
        DBENCH_OP("protocore_gpib_addr", 50000, sink += protocore_gpib_addr(cbuf, EMBED_SIZEOF(cbuf), 9, 96));
        DBENCH_OP("protocore_gpib_read eoi", 50000,
                  sink += protocore_gpib_read(cbuf, EMBED_SIZEOF(cbuf), UNTIL_EOI, 0));
        DBENCH_OP("protocore_gpib_spoll", 50000, sink += protocore_gpib_spoll(cbuf, EMBED_SIZEOF(cbuf), 9, 96));

        // ── data-line escaping (byte-throughput hot path) ──
        DBENCH_BULK("protocore_gpib_build_data esc", 50000, EMBED_SIZEOF(esc_src),
                    sink += protocore_gpib_build_data(dbuf, EMBED_SIZEOF(dbuf), esc_src, EMBED_SIZEOF(esc_src)));
        DBENCH_BULK("protocore_gpib_build_data plain", 50000, EMBED_SIZEOF(idn_src),
                    sink += protocore_gpib_build_data(dbuf, EMBED_SIZEOF(dbuf), idn_src, EMBED_SIZEOF(idn_src)));

        // ── classifier + response parsers ──
        DBENCH_OP("protocore_gpib_is_command", 200000, bsink ^= protocore_gpib_is_command("++mode 1", 8));
        DBENCH_OP("protocore_gpib_parse_decimal", 100000,
                  bsink ^= protocore_gpib_parse_decimal(dec_resp, EMBED_SIZEOF(dec_resp) - 1, EMBED_NULL));
        DBENCH_OP("protocore_gpib_parse_addr", 100000,
                  bsink ^= protocore_gpib_parse_addr(addr_resp, EMBED_SIZEOF(addr_resp) - 1, EMBED_NULL, EMBED_NULL));
        DBENCH_OP("protocore_gpib_parse_version", 100000,
                  bsink ^= protocore_gpib_parse_version(ver_resp, EMBED_SIZEOF(ver_resp) - 1, EMBED_NULL, EMBED_NULL));

        (void)sink;
        (void)bsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("gpib")
