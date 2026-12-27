// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the interface-bridge pure core (server/net/iface_bridge): the
// user-defined address:port -> hardware-bus rule table (register with bind-address parse + dedup, and
// the per-accepted-connection dispatch lookup) and the write-then-read transaction frame codec
// (big-endian write_len/read_len header || write payload). All four ops are pure - no heap, no sockets.
// The actual UART/SPI/I2C bus I/O and the PROTO_BRIDGE listener live in iface_bridge_hw.* and are
// deliberately OUT OF SCOPE on this rig (no bus peripherals attached), exactly like performance_benching/device/ads1115
// benches only the ADS1115 codec and never the I2C transaction. Only iface_bridge.h is included. Thus the
// Library Dependency Finder never compiles the hardware half - nothing to stub.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/iface_bridge -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "server/net/iface_bridge/iface_bridge/iface_bridge.h"
#include "shared/ip/ip.h"

void dbench_run(void)
{
    // Spec-conformant sample data copied straight out of test/test_iface_bridge (already known-good):
    // a 3-byte write payload and the complete request frame it builds into (write_len=3, read_len=5).
    static const embed_u8 wr[3] = {0xAA, 0xBB, 0xCC};
    static const embed_u8 frame[7] = {0x00, 0x03, 0x00, 0x05, 0xAA, 0xBB, 0xCC};
    static embed_u8 out[64];

    // A UART stream target, mirroring uart_target() in the host test.
    BridgeTarget uart;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&uart), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(uart)));
    uart.bus = BRIDGE_BUS_UART;
    uart.mode = BRIDGE_MODE_STREAM;
    uart.unit = 1;
    uart.rate = 115200;

    for (;;)
    {
        DBENCH_BANNER("iface_bridge");
        volatile embed_word sink = 0;

        // 1) Register path: build the rule, validate/parse the bind address (protocore_ip_parse), scan for a
        //    port+proto duplicate, and insert. First iteration inserts; the rest exercise the identical
        //    parse+dedup-scan cost (the dominant work the config-time register path does).
        IfaceBridge.clear(protocore_iface_bridge_span());
        // The entry call stays inside DBENCH_OP so the timed loop measures the parse and the
        // dedup scan, not the read that follows them.
        IfaceBridgeV.map_args.ip = "192.168.1.50";
        IfaceBridgeV.map_args.port = 4001;
        IfaceBridgeV.map_args.proto = BRIDGE_PROTO_TCP;
        IfaceBridgeV.map_args.target = &uart;
        DBENCH_OP("IfaceBridge.map", 50000,
                  (IfaceBridge.map(protocore_iface_bridge_span()), sink += IfaceBridgeV.ok ? 1u : 0u));

        // 2) Listener dispatch: find the rule bound to a port+proto - run on every accepted connection.
        IfaceBridgeV.find_args.port = 4001;
        IfaceBridgeV.find_args.proto = BRIDGE_PROTO_TCP;
        DBENCH_OP("IfaceBridge.find", 200000,
                  (IfaceBridge.find(protocore_iface_bridge_span()), sink += (embed_address)IfaceBridgeV.rule));

        // 3) Transaction frame build (write-then-read request), MB/s over the whole emitted frame.
        IfaceBridgeV.txn_build_args.out = out;
        IfaceBridgeV.txn_build_args.cap = EMBED_SIZEOF(out);
        IfaceBridgeV.txn_build_args.write_data = wr;
        IfaceBridgeV.txn_build_args.write_len = (embed_u16)EMBED_SIZEOF(wr);
        IfaceBridgeV.txn_build_args.read_len = 5;
        DBENCH_BULK("protocore_iface_bridge_txn_build", 100000, (embed_word)PROTOCORE_BRIDGE_TXN_HDR + EMBED_SIZEOF(wr),
                    (IfaceBridge.txn_build(protocore_iface_bridge_span()), sink += IfaceBridgeV.n));

        // 4) Transaction frame parse: the per-request codec on the hot transaction-listener path
        //    (header decode + bounds check, returns a pointer into the buffer - no copy).
        {
            embed_u16 wl = 0;
            embed_u16 rl = 0;
            const embed_u8 *wd = EMBED_NULL;
            IfaceBridgeV.txn_parse_args.buf = frame;
            IfaceBridgeV.txn_parse_args.len = EMBED_SIZEOF(frame);
            IfaceBridgeV.txn_parse_args.write_len = &wl;
            IfaceBridgeV.txn_parse_args.read_len = &rl;
            IfaceBridgeV.txn_parse_args.write_data = &wd;
            DBENCH_OP("IfaceBridge.txn_parse", 200000,
                      (IfaceBridge.txn_parse(protocore_iface_bridge_span()), sink += IfaceBridgeV.n));
        }

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("iface_bridge")
