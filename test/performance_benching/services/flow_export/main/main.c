// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the flow-record export codec (services/net/flow_export):
// NetFlow v5 fixed header/record builders, plus the NetFlow v9 / IPFIX template-then-data
// cursor (flow_*_begin -> flow_export_template -> flow_export_data_begin ->
// flow_export_data_record -> flow_export_finish, which patches the message length/count and,
// for v9, pads each FlowSet to a 4-octet boundary). Worked example for performance_benching/device/<service>/:
// a pure protocol codec with no hardware involved (same category as performance_benching/device/modbus) - every
// call here exercises the real production code path against wire-byte-verified sample data
// lifted straight from test/test_flow_export/test_flow_export.cpp. Out of scope: the flow
// cache (5-tuple + counters) and the UDP send itself (protocore_udp_sendto), which are the app's
// concern, not this codec's.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/flow_export -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/net/flow_export/flow_export.h"

// Wraps the v9/IPFIX cursor's begin->template->data_begin->data_record->finish sequence into a
// single call so it can be dropped straight into DBENCH_OP as one "build a message" operation
// (mirrors test_ipfix_message_bytes / test_v9_count_and_padding in test_flow_export.cpp).

static embed_word build_ipfix_message(embed_u8 *buf, embed_word cap)
{
    static const FlowFieldSpecifier fields[] = {{8, 4}, {12, 4}}; // sourceIPv4Address, destinationIPv4Address
    static const embed_u8 rec[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    embed_u8 *const work = protocore_flow_export_span();
    FlowExportV.out.buf = buf;
    FlowExportV.out.cap = cap;
    FlowExportV.message.export_time = 0x11223344;
    FlowExportV.message.sequence_number = 1;
    FlowExportV.message.observation_domain_id = 0x2A;
    FlowExport.ipfix_begin(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExportV.template_id = 256;
    FlowExportV.tmpl.fields = fields;
    FlowExportV.tmpl.field_count = 2;
    FlowExport.template_set(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExport.data_set_begin(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExportV.data.record = rec;
    FlowExportV.data.len = EMBED_SIZEOF(rec);
    FlowExport.data_record(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExport.data_set_end(work);
    FlowExport.message_finish(work);
    return FlowExportV.n; // 44 octets
}

static embed_word build_v9_message(embed_u8 *buf, embed_word cap)
{
    static const FlowFieldSpecifier fields[] = {{1, 4}, {10, 2}}; // a record of 6 octets
    static const embed_u8 rec[] = {0x00, 0x00, 0x00, 0x64, 0x00, 0x07};
    embed_u8 *const work = protocore_flow_export_span();
    FlowExportV.out.buf = buf;
    FlowExportV.out.cap = cap;
    FlowExportV.message.sys_uptime = 1000;
    FlowExportV.message.unix_secs = 0x5F000000;
    FlowExportV.message.sequence_number = 7;
    FlowExportV.message.observation_domain_id = 1;
    FlowExport.v9_begin(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExportV.template_id = 256;
    FlowExportV.tmpl.fields = fields;
    FlowExportV.tmpl.field_count = 2;
    FlowExport.template_set(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExport.data_set_begin(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExportV.data.record = rec;
    FlowExportV.data.len = EMBED_SIZEOF(rec);
    FlowExport.data_record(work);
    if (!FlowExportV.ok)
    {
        return 0;
    }
    FlowExport.data_set_end(work);
    FlowExport.message_finish(work);
    return FlowExportV.n; // 48 octets, with 2 octets of padding
}

void dbench_run(void)
{
    static FlowV5Header h = {};
    h.count = 1;
    h.sys_uptime = 1000;
    h.unix_secs = 0x5F5E1100;
    h.unix_nsecs = 0;
    h.flow_sequence = 1;
    h.engine_type = 0;
    h.engine_id = 0;
    h.sampling_interval = 0;

    static FlowV5Record r = {};
    r.src_addr = 0x0A000001;
    r.dst_addr = 0x0A000002;
    r.next_hop = 0x0A0000FE;
    r.input = 1;
    r.output = 2;
    r.d_pkts = 10;
    r.d_octets = 1500;
    r.first = 100;
    r.last = 200;
    r.src_port = 12345;
    r.dst_port = 80;
    r.tcp_flags = 0x18;
    r.prot = 6;
    r.tos = 0;
    r.src_as = 0;
    r.dst_as = 0;
    r.src_mask = 24;
    r.dst_mask = 24;

    static embed_u8 hdr_buf[FLOW_V5_HEADER_SIZE];
    static embed_u8 rec_buf[FLOW_V5_RECORD_SIZE];
    static embed_u8 ipfix_buf[64];
    static embed_u8 v9_buf[64];

    for (;;)
    {
        DBENCH_BANNER("flow_export");
        volatile embed_word sink = 0;
        FlowExportV.v5.header = &h;
        FlowExportV.v5.record = &r;
        FlowExportV.out.buf = hdr_buf;
        FlowExportV.out.cap = EMBED_SIZEOF(hdr_buf);
        DBENCH_BULK("FlowExport.v5_header", 20000, FLOW_V5_HEADER_SIZE,
                    (FlowExport.v5_header(protocore_flow_export_span()), sink += FlowExportV.n));
        FlowExportV.out.buf = rec_buf;
        FlowExportV.out.cap = EMBED_SIZEOF(rec_buf);
        DBENCH_BULK("FlowExport.v5_record", 20000, FLOW_V5_RECORD_SIZE,
                    (FlowExport.v5_record(protocore_flow_export_span()), sink += FlowExportV.n));
        DBENCH_OP("flow_ipfix_build_message", 20000, sink += build_ipfix_message(ipfix_buf, EMBED_SIZEOF(ipfix_buf)));
        DBENCH_OP("flow_v9_build_message", 20000, sink += build_v9_message(v9_buf, EMBED_SIZEOF(v9_buf)));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("flow_export")
