// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the NTP server (RFC 5905 server mode). The call protocore_ntp_server_build_response()
// parses a 48-octet client request, and stamps the mode-4 server reply. It echoes VN, copies the client transmit stamp
// into origin, and fills the reference/receive/transmit timestamps. Pure (no clock, no socket). Thus it links
// standalone; the host build has no device UDP binding. The device figure comes from the rig /bench op; this host
// ns/op + MB/s is a relative baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_TIME_SOURCE=1 -DPROTOCORE_ENABLE_NTP_SERVER=1
//   test/performance_benching/services/ntp_server/host.c
//   src/network_drivers/application/ntp_server/ntp_server.c
//   src/server/clock/time_source/time_source.c src/network_drivers/transport/udp.c
//   src/network_drivers/transport/udp/udp_listener.c src/network_drivers/transport/udp/udp_client.c
//   src/network_drivers/transport/net_addr.c src/server/clock/clock.c src/memoria_operor/memoria_operor.h.c
//   src/cellularum_laboro/cellularum_laboro.h.c src/shared/ip/ip.c -o /tmp/bn && /tmp/bn
// ```

#define PROTOCORE_ENABLE_TIME_SOURCE 1
#define PROTOCORE_ENABLE_NTP_SERVER 1
#include "network_drivers/application/ntp_server/ntp_server.h"

#include "host_bench.h"

int main(void)
{
    // A well-formed client request: LI 0, VN 4, mode 3 (client); a transmit timestamp in bytes 40..47.
    embed_u8 req[PROTOCORE_NTP_PACKET_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (req), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(req)));
    req[0] = 0x23; // 00 100 011
    for (int i = 40; i < 48; i++)
    {
        req[i] = (embed_u8)(i * 3 + 1);
    }
    embed_u8 out[PROTOCORE_NTP_PACKET_LEN];

    hbench_header();

    // build one mode-4 server reply per client request (the whole per-query server cost).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        NtpServerV.build_response_args.req = req;
        NtpServerV.build_response_args.req_len = EMBED_SIZEOF(req);
        NtpServerV.build_response_args.stratum = 2;
        NtpServerV.build_response_args.refid = PROTOCORE_NTP_REFID_LOCL;
        NtpServerV.build_response_args.protocore_ntp_secs = 0xE9A1B2C3u;
        NtpServerV.build_response_args.protocore_ntp_frac = 0x80000000u;
        NtpServerV.build_response_args.out = out;
        NtpServerV.build_response_args.out_cap = EMBED_SIZEOF(out);
        NtpServer.build_response(protocore_ntp_server_span());
        HBENCH_NS(5000000, sink += NtpServerV.n, ns);
        hbench_row("ntp", "build_response (48-octet)", ns,
                   (double)(PROTOCORE_NTP_PACKET_LEN * 2)); // request + reply moved
        (void)sink;
    }

    return 0;
}
