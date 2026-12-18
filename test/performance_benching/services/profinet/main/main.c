// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the PROFINET DCP frame codec (services/fieldbus/profinet): the
// 10-octet DCP header build + parse, a single DCP option/suboption block build (with the odd->even
// pad path exercised via a 3-byte NameOfStation), and walking a multi-block DCP body. All four are
// pure (no heap, no sockets). Thus every call here exercises the real production code path - a pure
// protocol codec like performance_benching/device/modbus (contrast with performance_benching/device/ads1115, where the
// bus half is stubbed). The raw-L2 transmit (ethertype 0x8892, services/fieldbus/rawl2) is the device step and is
// deliberately out of scope: this rig has no NIC, and protocore_pn_dcp_walk's callback is a tiny no-op
// sink so nothing here touches hardware or a transport.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/profinet -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/fieldbus/profinet/profinet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t profinet_work[16]; // the borrow an entry takes; Profinet never reads it

// No-op block sink for protocore_pn_dcp_walk: counts into a volatile so the walk is not optimized away.
// Mirrors the host test's `collect` callback but without the bookkeeping (nothing here touches the
// wire or any transport - the walk is pure CPU work).
static volatile uint32_t g_walk_sink = 0;
static void walk_sink(uint8_t option, uint8_t suboption, const uint8_t *value, size_t value_len, void *arg)
{
    (void)value;
    (void)arg;
    g_walk_sink += (uint32_t)option + (uint32_t)suboption + (uint32_t)value_len;
}

void dbench_run(void)
{
    // A two-block DCP body to walk, built once with the real block builder (spec-conformant, straight
    // from test/test_profinet: DEVICE/NameOfStation "plc" (odd -> even-padded) + IP/IPParameter "ABCD").
    static uint8_t body[64];
    size_t body_len = 0;
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_NAME_OF_STATION;
    ProfinetV.dcp_block_args.value = (const uint8_t *)"plc";
    ProfinetV.dcp_block_args.value_len = 3;
    ProfinetV.dcp_block_args.out = body + body_len;
    ProfinetV.dcp_block_args.cap = sizeof(body) - body_len;
    Profinet.dcp_block(profinet_work);
    body_len += ProfinetV.n;
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_IP;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_IP_PARAM;
    ProfinetV.dcp_block_args.value = (const uint8_t *)"ABCD";
    ProfinetV.dcp_block_args.value_len = 4;
    ProfinetV.dcp_block_args.out = body + body_len;
    ProfinetV.dcp_block_args.cap = sizeof(body) - body_len;
    Profinet.dcp_block(profinet_work);
    body_len += ProfinetV.n;

    // A known-good Identify-request header (from test/test_profinet test_header_roundtrip) to parse.
    static const uint8_t ident_hdr[] = {0xFE, 0xFE, 0x05, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x08};

    static uint8_t hdr_out[16];
    static uint8_t blk_out[16];

    for (;;)
    {
        DBENCH_BANNER("profinet");
        volatile size_t sink = 0;
        PnDcpHeader h;

        ProfinetV.dcp_header_args.frame_id = PN_FRAMEID_DCP_IDENT_REQ;
        ProfinetV.dcp_header_args.service_id = PN_DCP_SERVICE_IDENTIFY;
        ProfinetV.dcp_header_args.service_type = PN_DCP_TYPE_REQUEST;
        ProfinetV.dcp_header_args.xid = 0x11223344;
        ProfinetV.dcp_header_args.response_delay = 0;
        ProfinetV.dcp_header_args.data_length = 8;
        ProfinetV.dcp_header_args.out = hdr_out;
        ProfinetV.dcp_header_args.cap = sizeof(hdr_out);
        DBENCH_OP("Profinet.dcp_header (Identify)", 200000, sink += (Profinet.dcp_header(profinet_work), ProfinetV.n));
        ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
        ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_NAME_OF_STATION;
        ProfinetV.dcp_block_args.value = (const uint8_t *)"plc";
        ProfinetV.dcp_block_args.value_len = 3;
        ProfinetV.dcp_block_args.out = blk_out;
        ProfinetV.dcp_block_args.cap = sizeof(blk_out);
        DBENCH_OP("Profinet.dcp_block (NameOfStation)", 200000,
                  sink += (Profinet.dcp_block(profinet_work), ProfinetV.n));
        ProfinetV.dcp_parse_header_args.frame = ident_hdr;
        ProfinetV.dcp_parse_header_args.len = sizeof(ident_hdr);
        ProfinetV.dcp_parse_header_args.out = &h;
        DBENCH_OP("Profinet.dcp_parse_header", 200000,
                  sink += (size_t)(Profinet.dcp_parse_header(profinet_work), ProfinetV.ok));
        ProfinetV.dcp_walk_args.blocks = body;
        ProfinetV.dcp_walk_args.len = body_len;
        ProfinetV.dcp_walk_args.cb = walk_sink;
        ProfinetV.dcp_walk_args.arg = NULL;
        DBENCH_OP("Profinet.dcp_walk (2 blocks)", 100000,
                  sink += (size_t)(Profinet.dcp_walk(profinet_work), ProfinetV.ok));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("profinet")
