// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the IEC 61850 GOOSE publisher codec (services/energy/goose): the
// BER-encoded IECGoosePdu builder (protocore_goose_pdu - the `61 { 80 gocbRef .. AB allData }` structure
// with the minimal-length positive-INTEGER leading-zero rule) and the full Ethernet-frame wrap
// (protocore_goose_frame - dst/src/0x88B8 + 8-octet GOOSE header + the PDU). Both are pure builders: zero
// heap, no sockets, no stdlib. GOOSE is publish-only here so there is no parser/subscriber to bench,
// and the actual raw-L2 transmit (esp_eth_transmit) is a device transport step that is deliberately
// OUT OF SCOPE on this rig - only the deterministic CPU-side codec is timed. A pure protocol codec
// with no hardware involved (like performance_benching/device/modbus). Thus every call exercises the real production
// path with no stubbing required. Sample data is a protection-trip control block copied verbatim
// from the known-good performance_benching/bench_goose.cpp / test/test_goose.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/goose -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/energy/goose/goose.h"

void dbench_run(void)
{
    // A protection-trip GOOSE control block (two boolean dataset entries in allData: 83 01 00, 83 01 01).
    static const embed_u8 utc[8] = {0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a};
    static const embed_u8 all_data[] = {0x83, 0x01, 0x00, 0x83, 0x01, 0x01};
    protocore_goose g = {};
    g.gocb_ref = "IED1LD0/LLN0$GO$gcb01";
    g.time_allowed_to_live = 2000;
    g.dat_set = "IED1LD0/LLN0$DataSet1";
    g.go_id = "IED1_GOOSE";
    g.t = utc;
    g.st_num = 1;
    g.sq_num = 0;
    g.simulation = EMBED_FALSE;
    g.conf_rev = 1;
    g.nds_com = EMBED_FALSE;
    g.num_entries = 2;
    g.all_data = all_data;
    g.all_data_len = EMBED_SIZEOF(all_data);

    // IEC 61850 GOOSE multicast dst / an arbitrary IED src for the frame wrap.
    static const embed_u8 dst[6] = {0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01};
    static const embed_u8 src[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};

    static embed_u8 pdu[256];
    static embed_u8 frame[300];
    embed_word pdu_len = protocore_goose_pdu(&g, pdu, EMBED_SIZEOF(pdu));
    embed_word frame_len = protocore_goose_frame(dst, src, 0x0001, &g, frame, EMBED_SIZEOF(frame));

    for (;;)
    {
        DBENCH_BANNER("goose");
        volatile embed_word sink = 0;
        // protocore_goose_pdu: BER-encode the IECGoosePdu (11 control fields + the allData blob) - the publish core.
        DBENCH_OP("protocore_goose_pdu build", 50000, sink += protocore_goose_pdu(&g, pdu, EMBED_SIZEOF(pdu)));
        // Same, reported as throughput over the produced PDU bytes (encode MB/s).
        DBENCH_BULK("protocore_goose_pdu bulk", 50000, pdu_len,
                    sink += protocore_goose_pdu(&g, pdu, EMBED_SIZEOF(pdu)));
        // protocore_goose_frame: wrap the PDU in the Ethernet + 8-octet GOOSE header (the full L2 datagram).
        DBENCH_OP("protocore_goose_frame build", 50000,
                  sink += protocore_goose_frame(dst, src, 0x0001, &g, frame, EMBED_SIZEOF(frame)));
        DBENCH_BULK("protocore_goose_frame bulk", 50000, frame_len,
                    sink += protocore_goose_frame(dst, src, 0x0001, &g, frame, EMBED_SIZEOF(frame)));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("goose")
