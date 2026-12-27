// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the BACnet/IP codec (ASHRAE 135): the BVLC envelope (Annex J) + the NPDU
// network layer (Clause 6) - build + validate/slice. Pure (no socket). Thus it links standalone. The device
// figure comes from the rig /bench op; this host ns/op + MB/s is a relative baseline. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_BACNET=1 test/performance_benching/services/bacnet/host.c
//   src/services/fieldbus/bacnet/bacnet.c src/memoria_operor/memoria_operor.h.c -o /tmp/bb && /tmp/bb
// ```

#define PROTOCORE_ENABLE_BACNET 1
#include "services/fieldbus/bacnet/bacnet.h"

#include "host_bench.h"

static embed_u8 bacnet_work[16]; // the borrow an entry takes; Bacnet never reads it

int main(void)
{
    // An 8-octet APDU inside an NPDU (with a destination address + hop count), inside a BVLC Original-Unicast envelope.
    // It is a realistic received BACnet/IP datagram.
    embed_u8 apdu[8];
    for (int i = 0; i < 8; i++)
    {
        apdu[i] = (embed_u8)(i * 9 + 2);
    }
    const embed_u8 dadr[2] = {0x01, 0x02};

    embed_u8 npdu[64];
    BacnetV.npdu_build_args.buf = npdu;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(npdu);
    BacnetV.npdu_build_args.expecting_reply = EMBED_TRUE;
    BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
    BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
    BacnetV.npdu_build_args.dnet = 100;
    BacnetV.npdu_build_args.dadr = dadr;
    BacnetV.npdu_build_args.dadr_len = 2;
    BacnetV.npdu_build_args.hop_count = 255;
    BacnetV.npdu_build_args.apdu = apdu;
    BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(apdu);
    Bacnet.npdu_build(bacnet_work);
    embed_word npdu_len = BacnetV.n;

    embed_u8 frame[128];
    BacnetV.bvlc_build_args.buf = frame;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(frame);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
    BacnetV.bvlc_build_args.npdu = npdu;
    BacnetV.bvlc_build_args.npdu_len = npdu_len;
    Bacnet.bvlc_build(bacnet_work);
    embed_word frame_len = BacnetV.n;

    hbench_header();

    // Bacnet.bvlc_parse: validate the Annex-J envelope + slice out the NPDU - the first op on every datagram.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                embed_u8 fn = 0;
                const embed_u8 *np = EMBED_NULL;
                embed_word nl = 0;
                BacnetV.bvlc_parse_args.buf = frame;
                BacnetV.bvlc_parse_args.len = frame_len;
                BacnetV.bvlc_parse_args.function = &fn;
                BacnetV.bvlc_parse_args.npdu = &np;
                BacnetV.bvlc_parse_args.npdu_len = &nl;
                Bacnet.bvlc_parse(bacnet_work);
                if (BacnetV.ok)
                {
                    sink += nl;
                }
            },
            ns);
        hbench_row("bacnet", "Bacnet.bvlc_parse", ns, (double)frame_len);
        (void)sink;
    }

    // Bacnet.npdu_parse: validate version/control + walk the optional address fields + slice the APDU - the receive op.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                NpduInfo info;
                BacnetV.npdu_parse_args.buf = npdu;
                BacnetV.npdu_parse_args.len = npdu_len;
                BacnetV.npdu_parse_args.out = &info;
                Bacnet.npdu_parse(bacnet_work);
                if (BacnetV.ok)
                {
                    sink += info.apdu_len;
                }
            },
            ns);
        hbench_row("bacnet", "Bacnet.npdu_parse", ns, (double)npdu_len);
        (void)sink;
    }

    // Bacnet.npdu_build: frame an APDU with a destination address + hop count - the transmit op.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        BacnetV.npdu_build_args.buf = npdu;
        BacnetV.npdu_build_args.cap = EMBED_SIZEOF(npdu);
        BacnetV.npdu_build_args.expecting_reply = EMBED_TRUE;
        BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
        BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
        BacnetV.npdu_build_args.dnet = 100;
        BacnetV.npdu_build_args.dadr = dadr;
        BacnetV.npdu_build_args.dadr_len = 2;
        BacnetV.npdu_build_args.hop_count = 255;
        BacnetV.npdu_build_args.apdu = apdu;
        BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(apdu);
        Bacnet.npdu_build(bacnet_work);
        HBENCH_NS(5000000, sink += BacnetV.n, ns);
        hbench_row("bacnet", "Bacnet.npdu_build", ns, (double)npdu_len);
        (void)sink;
    }

    return 0;
}
