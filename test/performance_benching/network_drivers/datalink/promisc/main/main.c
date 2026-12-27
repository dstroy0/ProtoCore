// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Wi-Fi promiscuous capture helpers (network_drivers/datalink/promisc):
// wifi_frame_parse() decodes an 802.11 MAC header (type/subtype + the to/from-DS src/dst/bssid
// layout, QoS, sequence), and the shared libpcap framing (protocore_pcap_record_header /
// protocore_pcap_global_header) wraps a captured frame for a wired collector - all pure, no radio. The
// esp_wifi promiscuous bring-up (protocore_promisc_begin/_end) is real-hardware and out of scope here;
// only the deterministic per-frame CPU path (the hot path the rx callback runs) is benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/promisc -t upload --upload-port COM7
// ```
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/datalink/promisc/promisc.h"
#include "shared/pcap/pcap.h"

// Build a 3-address 802.11 MAC header (24 bytes): fc0, fc1, a1, a2, a3, seq. (from test/test_promisc)
static void hdr3(embed_u8 *f, embed_u8 fc0, embed_u8 fc1, const embed_u8 *a1, const embed_u8 *a2, const embed_u8 *a3,
                 embed_u16 seq)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (f), .val = (embed_u8)(0), .bytes = (24));
    f[0] = fc0;
    f[1] = fc1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f + 4), .src = (a1), .bytes = (6));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f + 10), .src = (a2), .bytes = (6));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (f + 16), .src = (a3), .bytes = (6));
    embed_u16 sc = (embed_u16)(seq << 4);
    f[22] = (embed_u8)sc;
    f[23] = (embed_u8)(sc >> 8);
}

static embed_u8 promisc_work[16]; // the borrow of an entry that has no state

void dbench_run(void)
{
    static const embed_u8 AP[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    static const embed_u8 CLI[6] = {0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb};
    static const embed_u8 SRC[6] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
    static const embed_u8 BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

    static embed_u8 beacon[64], data_fromds[64], qos[64];
    hdr3(beacon, 0x80, 0x00, BCAST, AP, AP, 1);     // Mgmt/Beacon, no DS bits
    hdr3(data_fromds, 0x08, 0x02, CLI, AP, SRC, 7); // Data, from-DS
    hdr3(qos, 0x88, 0x01, AP, CLI, AP, 3);          // QoS Data, to-DS

    static embed_u8 pcaprec[32], pcapglob[32];

    for (;;)
    {
        DBENCH_BANNER("promisc");
        volatile embed_u32 sink = 0;
        WifiFrameInfo fi;
        DBENCH_OP("wifi_frame_parse beacon(mgmt)", 200000,
                  sink += Promisc.wifi_frame_parse(promisc_work, beacon, EMBED_SIZEOF(beacon), &fi));
        DBENCH_OP("wifi_frame_parse data(from-ds)", 200000,
                  sink += Promisc.wifi_frame_parse(promisc_work, data_fromds, EMBED_SIZEOF(data_fromds), &fi));
        DBENCH_OP("wifi_frame_parse qos data", 200000,
                  sink += Promisc.wifi_frame_parse(promisc_work, qos, EMBED_SIZEOF(qos), &fi));
        PcapV.args.out = pcaprec;
        PcapV.args.cap = EMBED_SIZEOF(pcaprec);
        PcapV.rec.ts_sec = 1720700000u;
        PcapV.rec.ts_usec = 123456u;
        PcapV.rec.caplen = 128u;
        PcapV.rec.origlen = 128u;
        DBENCH_OP("Pcap.record_header", 200000, (Pcap.record_header(promisc_work), sink += PcapV.n));
        PcapV.args.out = pcapglob;
        PcapV.args.cap = EMBED_SIZEOF(pcapglob);
        PcapV.args.linktype = PROTOCORE_DLT_IEEE802_11;
        DBENCH_OP("Pcap.global_header", 200000, (Pcap.global_header(promisc_work), sink += PcapV.n));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("promisc")
