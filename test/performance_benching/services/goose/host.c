// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the IEC 61850 GOOSE publisher codec. GOOSE is Generic Object Oriented Substation Event,
// the raw-L2 multicast that IEC 61850 uses for protection trips. The bench covers the BER `IECGoosePdu` builder, and
// the full Ethernet-frame wrap (dst/src/0x88B8 + 8-octet GOOSE header + PDU). GOOSE is publish-only here, with no
// parser and thus no fuzz-attack surface. A subscriber peer would need raw-L2 multicast HW. Thus this is a bench-only
// codec.
//
// Pure (no socket), links standalone. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_GOOSE=1 -DPROTOCORE_ENABLE_RAWL2=1 test/performance_benching/services/goose/host.c
//   src/services/energy/goose/goose.c src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c
//   -o /tmp/bg && /tmp/bg
// ```

#define PROTOCORE_ENABLE_GOOSE 1
#define PROTOCORE_ENABLE_RAWL2 1
#include "services/energy/goose/goose.h"

#include "host_bench.h"

int main(void)
{
    // A protection-trip GOOSE control block (two boolean dataset entries in allData: 83 01 00, 83 01 01).
    const embed_u8 utc[8] = {0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a};
    const embed_u8 all_data[] = {0x83, 0x01, 0x00, 0x83, 0x01, 0x01};
    protocore_goose g = {0};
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

    embed_u8 pdu[256];
    embed_word pdu_len = protocore_goose_pdu(&g, pdu, EMBED_SIZEOF(pdu));

    const embed_u8 dst[6] = {0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01}; // IEC 61850 GOOSE multicast
    const embed_u8 src[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    embed_u8 frame[300];
    embed_word frame_len = protocore_goose_frame(dst, src, 0x0001, &g, frame, EMBED_SIZEOF(frame));

    hbench_header();

    // protocore_goose_pdu: BER-encode the IECGoosePdu (11 control fields + the allData blob) - the publish core.
    {
        embed_u8 buf[256];
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(5000000, sink += protocore_goose_pdu(&g, buf, EMBED_SIZEOF(buf)), ns);
        hbench_row("goose", "goose_pdu (build)", ns, (double)pdu_len);
        (void)sink;
    }

    // protocore_goose_frame: wrap the PDU in the Ethernet header + 8-octet GOOSE header (the full L2 datagram).
    {
        embed_u8 buf[300];
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(5000000, sink += protocore_goose_frame(dst, src, 0x0001, &g, buf, EMBED_SIZEOF(buf)), ns);
        hbench_row("goose", "goose_frame (build)", ns, (double)frame_len);
        (void)sink;
    }

    return 0;
}
