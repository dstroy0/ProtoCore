// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the HLK-LD2410 24 GHz mmWave radar codec (server/peripherals/ld2410):
// a pure protocol codec. Thus every call here exercises the real production code path (contrast with
// performance_benching/device/ads1115, a peripheral driver where the bus transaction is stubbed). What is benched:
//   - protocore_ld2410_parse_report over a basic (13B payload) and an engineering-mode (35B payload)
//     report frame - decode + full header/footer/length/marker validation;
//   - protocore_ld2410_stream_push, the byte-by-byte UART reassembler, driven over a whole basic frame so
//     DBENCH_BULK reports the per-byte reassembly throughput (MB/s) of the real serial hot path;
//   - protocore_ld2410_parse_ack decoding a get-MAC command-ACK frame;
//   - protocore_ld2410_cmd_get_mac building a config-command frame.
// Deliberately out of scope: the ESP32 UART binding (protocore_ld2410_begin/poll/last, which pump a
// HardwareSerial at 256000 baud) - this rig has no LD2410 wired to it. Thus only the deterministic
// CPU-side codec is ever benched. The sample frames are the byte-for-byte, spec-conformant vectors
// lifted straight from test/test_ld2410/test_ld2410.cpp (already known-good).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ld2410 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/peripherals/ld2410/ld2410.h"

// A basic (target) report frame: moving target, moving 250cm/80, static 300cm/40, detect 250cm.
static const embed_u8 BASIC[] = {
    0xF4, 0xF3, 0xF2, 0xF1, // header
    0x0D, 0x00,             // length = 13
    0x02, 0xAA, 0x01,       // type basic, head, state = moving
    0xFA, 0x00, 0x50,       // moving 250cm, energy 80
    0x2C, 0x01, 0x28,       // static 300cm, energy 40
    0xFA, 0x00,             // detect 250cm
    0x55, 0x00,             // tail, check
    0xF8, 0xF7, 0xF6, 0xF5, // footer
};

// An engineering report frame: both targets, with per-gate energies and light/out.
static const embed_u8 ENG[] = {
    0xF4, 0xF3, 0xF2, 0xF1,                     //
    0x23, 0x00,                                 // length = 35
    0x01, 0xAA, 0x03,                           // type engineering, head, state = both
    0x64, 0x00, 0x4B,                           // moving 100cm, energy 75
    0x96, 0x00, 0x3C,                           // static 150cm, energy 60
    0xC8, 0x00,                                 // detect 200cm
    0x08, 0x08,                                 // max moving gate 8, max static gate 8
    10,   20,   30,   40,   50, 60, 70, 80, 90, // moving gate energies (9)
    5,    15,   25,   35,   45, 55, 65, 75, 85, // static gate energies (9)
    0x80, 0x01,                                 // light 128, out pin 1
    0x55, 0x00,                                 // tail, check
    0xF8, 0xF7, 0xF6, 0xF5,                     //
};

// A get-MAC command-ACK frame (word 0x01A5, status 0, 6-octet MAC payload).
static const embed_u8 MAC_ACK[] = {0xFD, 0xFC, 0xFB, 0xFA, 0x0A, 0x00, 0xA5, 0x01, 0x00, 0x00,
                                   0x8F, 0x27, 0x2E, 0xB8, 0x0F, 0x65, 0x04, 0x03, 0x02, 0x01};

// Drive the byte-by-byte stream reassembler over a whole frame. Returns true if it completed one.
// protocore_ld2410_stream_push resets the stream itself on completion. Thus feeding a frame repeatedly is
// safe. Kept out-of-line so the loop body is a single expression for DBENCH_BULK.
static embed_bool feed_frame(Ld2410Stream *s, const embed_u8 *f, embed_word n, Ld2410Report *out)
{
    embed_bool got = EMBED_FALSE;
    for (embed_word i = 0; i < n; i++)
    {
        Ld2410.stream_push_args.s = s;
        Ld2410.stream_push_args.byte = f[i];
        Ld2410.stream_push_args.out = out;
        Ld2410.stream_push(protocore_ld2410_span());
        if (Ld2410.ok)
        {
            got = EMBED_TRUE;
        }
    }
    return got;
}

void dbench_run(void)
{
    static Ld2410Report rep;
    static Ld2410Ack ack;
    static Ld2410Stream stream;
    static embed_u8 cmd[32];
    Ld2410.stream_reset_args.s = &stream;
    Ld2410.stream_reset(protocore_ld2410_span());

    for (;;)
    {
        DBENCH_BANNER("ld2410");
        volatile embed_word sink = 0;

        // Each entry call stays inside its DBENCH_OP / DBENCH_BULK so the timed loop measures the
        // codec, not the read that follows it. Args that do not vary are staged just above.
        Ld2410.parse_report_args.frame = BASIC;
        Ld2410.parse_report_args.len = EMBED_SIZEOF(BASIC);
        Ld2410.parse_report_args.out = &rep;
        DBENCH_OP("Ld2410.parse_report basic", 100000,
                  (Ld2410.parse_report(protocore_ld2410_span()), sink += Ld2410.ok));
        Ld2410.parse_report_args.frame = ENG;
        Ld2410.parse_report_args.len = EMBED_SIZEOF(ENG);
        DBENCH_OP("Ld2410.parse_report eng", 100000, (Ld2410.parse_report(protocore_ld2410_span()), sink += Ld2410.ok));
        // Per-byte UART reassembly throughput over a whole basic frame (reports ns/B, MB/s).
        DBENCH_BULK("Ld2410.stream_push basic", 20000, EMBED_SIZEOF(BASIC),
                    sink += feed_frame(&stream, BASIC, EMBED_SIZEOF(BASIC), &rep));
        Ld2410.parse_ack_args.frame = MAC_ACK;
        Ld2410.parse_ack_args.len = EMBED_SIZEOF(MAC_ACK);
        Ld2410.parse_ack_args.out = &ack;
        DBENCH_OP("Ld2410.parse_ack mac", 100000, (Ld2410.parse_ack(protocore_ld2410_span()), sink += Ld2410.ok));
        Ld2410.cmd_get_mac_args.buf = cmd;
        Ld2410.cmd_get_mac_args.cap = EMBED_SIZEOF(cmd);
        DBENCH_OP("Ld2410.cmd_get_mac build", 100000, (Ld2410.cmd_get_mac(protocore_ld2410_span()), sink += Ld2410.n));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ld2410")
