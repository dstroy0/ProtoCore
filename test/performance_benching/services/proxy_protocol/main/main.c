// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the HAProxy PROXY protocol codec (network_drivers/transport/proxy_protocol):
// the v1 (text) and v2 (binary) TCP/IPv4 header builders and the unified parser a server uses to
// recover the real client IPv4 when it sits behind a load balancer. Every operation here is pure
// (no sockets, no heap, no transport) - the header bytes are prepended once before the proxied
// stream. Thus parsing/building them is the entire CPU cost, and it is exactly what this rig times.
// The transport that would carry these bytes is out of scope (this codec never touches a socket).
//
// Benched (realistic sample data lifted verbatim from test/test_proxy_protocol/test_proxy_protocol.cpp:
// 203.0.113.50 -> 203.0.113.10, host-order uint32):
//   - proxy_v1_build  : build the "PROXY TCP4 ..." text header (snprintf dotted-quad formatting)
//   - proxy_v2_build  : build the 28-octet v2 binary TCP/IPv4 header (memcpy signature + big-endian pack)
//   - proxy_parse v1  : detect + tokenize + parse a complete v1 text header back to a ProxyInfo
//   - proxy_parse v2  : detect the 12-octet signature + unpack the v2 binary address block
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/proxy_protocol -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "network_drivers/transport/proxy_protocol/proxy_protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t proxy_protocol_work[16]; // the borrow an entry takes; ProxyProtocol never reads it

// 203.0.113.50 / 203.0.113.10 in host-order uint32 (straight from the host test).
static const uint32_t SRC = 0xCB007132u;
static const uint32_t DST = 0xCB00710Au;

void dbench_run(void)
{
    static char v1buf[64];
    static uint8_t v2buf[32];
    static uint8_t parsebuf[64];
    ProxyInfo info;
    size_t consumed = 0;

    // Pre-build a canonical v1 text header and a v2 binary header once. Thus the parse benches
    // time only the parser (not the builder that produced their input).
    static uint8_t v1hdr[64];
    static uint8_t v2hdr[32];
    ProxyProtocolV.v1_build_args.buf = (char *)v1hdr;
    ProxyProtocolV.v1_build_args.cap = sizeof(v1hdr);
    ProxyProtocolV.v1_build_args.src_addr = SRC;
    ProxyProtocolV.v1_build_args.dst_addr = DST;
    ProxyProtocolV.v1_build_args.src_port = 12345;
    ProxyProtocolV.v1_build_args.dst_port = 80;
    ProxyProtocol.v1_build(proxy_protocol_work);
    size_t v1len = ProxyProtocolV.n;
    ProxyProtocolV.v2_build_args.buf = v2hdr;
    ProxyProtocolV.v2_build_args.cap = sizeof(v2hdr);
    ProxyProtocolV.v2_build_args.src_addr = SRC;
    ProxyProtocolV.v2_build_args.dst_addr = DST;
    ProxyProtocolV.v2_build_args.src_port = 12345;
    ProxyProtocolV.v2_build_args.dst_port = 80;
    ProxyProtocol.v2_build(proxy_protocol_work);
    size_t v2len = ProxyProtocolV.n;

    for (;;)
    {
        DBENCH_BANNER("proxy_protocol");
        volatile size_t sink = 0;

        // v1 (text) build: dotted-quad snprintf formatting - the more expensive builder. Staged
        // inside the argument: DBENCH_OP re-evaluates it. Thus the operands belong in the timed
        // expression and not above it.
        DBENCH_OP("ProxyProtocol.v1_build (TCP4 text)", 50000,
                  (ProxyProtocolV.v1_build_args.buf = v1buf, ProxyProtocolV.v1_build_args.cap = sizeof(v1buf),
                   ProxyProtocolV.v1_build_args.src_addr = SRC, ProxyProtocolV.v1_build_args.dst_addr = DST,
                   ProxyProtocolV.v1_build_args.src_port = 12345, ProxyProtocolV.v1_build_args.dst_port = 80,
                   ProxyProtocol.v1_build(proxy_protocol_work), sink += ProxyProtocolV.n));
        // v2 (binary) build: signature memcpy + big-endian pack - cheap. Thus a large N.
        DBENCH_OP("ProxyProtocol.v2_build (TCP4 binary)", 200000,
                  (ProxyProtocolV.v2_build_args.buf = v2buf, ProxyProtocolV.v2_build_args.cap = sizeof(v2buf),
                   ProxyProtocolV.v2_build_args.src_addr = SRC, ProxyProtocolV.v2_build_args.dst_addr = DST,
                   ProxyProtocolV.v2_build_args.src_port = 12345, ProxyProtocolV.v2_build_args.dst_port = 80,
                   ProxyProtocol.v2_build(proxy_protocol_work), sink += ProxyProtocolV.n));

        (void)parsebuf;
        // v1 parse: detect "PROXY ", find CRLF, tokenize, parse_ipv4 x2 + parse_u16 x2.
        DBENCH_OP("ProxyProtocol.parse v1 (TCP4 text)", 50000,
                  (ProxyProtocolV.parse_args.buf = v1hdr, ProxyProtocolV.parse_args.len = v1len,
                   ProxyProtocolV.parse_args.out = &info, ProxyProtocolV.parse_args.consumed = &consumed,
                   ProxyProtocol.parse(proxy_protocol_work), sink += ProxyProtocolV.ok));
        // v2 parse: match the 12-octet signature, unpack the fixed binary address block.
        DBENCH_OP("ProxyProtocol.parse v2 (TCP4 binary)", 200000,
                  (ProxyProtocolV.parse_args.buf = v2hdr, ProxyProtocolV.parse_args.len = v2len,
                   ProxyProtocolV.parse_args.out = &info, ProxyProtocolV.parse_args.consumed = &consumed,
                   ProxyProtocol.parse(proxy_protocol_work), sink += ProxyProtocolV.ok));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("proxy_protocol")
