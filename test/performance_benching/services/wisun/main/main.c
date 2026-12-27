// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Wi-SUN FAN codec (services/radio/wisun): the RFC 7252 CoAP
// request builder (the per-request hot op over the mesh) and the pure node-registry bookkeeping
// (register / find). Pure; no radio.
//
// Build/flash:  idf.py -C test/performance_benching/wisun -t upload --upload-port COM7
#include "device_bench.h"
#include "services/radio/wisun/wisun.h"

static embed_u8 wisun_work[16]; // the borrow an entry takes; Wisun never reads it

void dbench_run(void)
{
    static const embed_u8 v6[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    protocore_ip br = protocore_ip_from_v6_bytes(v6);
    static WisunNode storage[8];
    static WisunFan fan;

    for (;;)
    {
        DBENCH_BANNER("wisun");
        volatile embed_word sink = 0;
        static const embed_u8 body[4] = {0x01, 0x02, 0x03, 0x04};
        static embed_u8 out[128];
        DBENCH_OP("protocore_wisun_build_coap (CON PUT)", 200000,
                  sink += Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_PUT, 0x1234, EMBED_NULL, 0, "led",
                                           body, EMBED_SIZEOF(body), out, EMBED_SIZEOF(out)));
        Wisun.init(wisun_work, &fan, &br, storage, 8);
        embed_u8 na[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
        DBENCH_OP("protocore_wisun_node_register", 100000, {
            na[15] = (embed_u8)(sink & 0x7F) + 2;
            protocore_ip addr = protocore_ip_from_v6_bytes(na);
            int wisun_i32 = Wisun.node_register(wisun_work, &fan, &addr, 0);
            sink += (embed_word)(wisun_i32 >= 0 ? 1 : 0);
        });
        protocore_ip find = protocore_ip_from_v6_bytes(na);
        embed_word idx;
        DBENCH_OP("protocore_wisun_node_find", 200000, sink += Wisun.node_find(wisun_work, &fan, &find, &idx));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("wisun")
