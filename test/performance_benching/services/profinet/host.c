// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the PROFINET DCP codec (Discovery and Configuration Protocol, the raw-L2
// device-discovery/naming layer). It covers the 10-octet DCP header builder, the header parser, and the block walker.
// The walker reads `[option][suboption][blockLength][value]` TLVs. It is the fuzz-target receive op, where a
// block-length lie must not over-read. Pure (no socket), links standalone. The device figure comes from the rig /bench
// op; this host ns/op + MB/s is a relative baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_PROFINET=1 test/performance_benching/services/profinet/host.c
//   src/services/fieldbus/profinet/profinet.c src/memoria_operor/memoria_operor.h.c
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
//   src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/bp && /tmp/bp
// ```

#define PROTOCORE_ENABLE_PROFINET 1
#include "services/fieldbus/profinet/profinet.h"

#include "host_bench.h"

static embed_u8 profinet_work[16]; // the borrow an entry takes; Profinet never reads it

static void walk_cb(embed_u8 option, embed_u8 suboption, const embed_u8 *value, embed_word value_len, void *arg)
{
    (void)option;
    (void)suboption;
    (void)value;
    *(embed_word *)arg += value_len;
}

int main(void)
{
    // A DCP Identify response naming the station "et200sp" (a NameOfStation block).
    const char *name = "et200sp";
    embed_u8 blocks[64];
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_NAME_OF_STATION;
    ProfinetV.dcp_block_args.value = (const embed_u8 *)name;
    ProfinetV.dcp_block_args.value_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX);
    ProfinetV.dcp_block_args.out = blocks;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(blocks);
    Profinet.dcp_block(profinet_work);
    embed_word blen = ProfinetV.n;
    embed_u8 hdr[16];
    ProfinetV.dcp_header_args.frame_id = PN_FRAMEID_DCP_IDENT_RES;
    ProfinetV.dcp_header_args.service_id = PN_DCP_SERVICE_IDENTIFY;
    ProfinetV.dcp_header_args.service_type = PN_DCP_TYPE_RESPONSE_SUCCESS;
    ProfinetV.dcp_header_args.xid = 0x12345678u;
    ProfinetV.dcp_header_args.response_delay = 0;
    ProfinetV.dcp_header_args.data_length = (embed_u16)blen;
    ProfinetV.dcp_header_args.out = hdr;
    ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(hdr);
    Profinet.dcp_header(profinet_work);
    embed_word hlen = ProfinetV.n;

    hbench_header();

    // protocore_pn_dcp_header: build the DCP header (frameID / service / xid / delay / dataLength) - transmit op.
    {
        embed_u8 buf[16];
        volatile embed_word sink = 0;
        double ns = 0.0;
        ProfinetV.dcp_header_args.frame_id = PN_FRAMEID_DCP_IDENT_RES;
        ProfinetV.dcp_header_args.service_id = PN_DCP_SERVICE_IDENTIFY;
        ProfinetV.dcp_header_args.service_type = PN_DCP_TYPE_RESPONSE_SUCCESS;
        ProfinetV.dcp_header_args.xid = 0x12345678u;
        ProfinetV.dcp_header_args.response_delay = 0;
        ProfinetV.dcp_header_args.data_length = (embed_u16)blen;
        ProfinetV.dcp_header_args.out = buf;
        ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(buf);
        Profinet.dcp_header(profinet_work);
        HBENCH_NS(5000000, sink += ProfinetV.n, ns);
        hbench_row("profinet", "dcp_header (build)", ns, (double)hlen);
        (void)sink;
    }

    // protocore_pn_dcp_parse_header: validate + decode the header (receive op).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                PnDcpHeader out;
                ProfinetV.dcp_parse_header_args.frame = hdr;
                ProfinetV.dcp_parse_header_args.len = hlen;
                ProfinetV.dcp_parse_header_args.out = &out;
                Profinet.dcp_parse_header(profinet_work);
                if (ProfinetV.ok)
                {
                    sink += out.data_length + out.xid;
                }
            },
            ns);
        hbench_row("profinet", "dcp_parse_header", ns, (double)hlen);
        (void)sink;
    }

    // protocore_pn_dcp_walk: walk the option/suboption/blockLength TLVs after the header (the fuzz-target parser;
    // a block-length lie must not over-read past the block buffer).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                embed_word acc = 0;
                ProfinetV.dcp_walk_args.blocks = blocks;
                ProfinetV.dcp_walk_args.len = blen;
                ProfinetV.dcp_walk_args.cb = walk_cb;
                ProfinetV.dcp_walk_args.arg = &acc;
                Profinet.dcp_walk(profinet_work);
                if (ProfinetV.ok)
                {
                    sink += acc;
                }
            },
            ns);
        hbench_row("profinet", "dcp_walk (blocks)", ns, (double)blen);
        (void)sink;
    }

    return 0;
}
