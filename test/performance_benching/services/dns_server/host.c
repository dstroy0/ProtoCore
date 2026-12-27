// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the authoritative DNS server (RFC 1035). The call DnsServer.build_response() parses an
// A/IN query, and appends the compressed A answer (or NXDOMAIN on a miss). Pure (no clock, no socket). Thus it links
// standalone; the host build has no device UDP binding. The device figure comes from the rig /bench op; this host
// ns/op + MB/s is a relative baseline. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_DNS_SERVER=1 test/performance_benching/services/dns_server/host.c
//   src/network_drivers/application/dns/dns_server.c src/network_drivers/application/dns/dns_wire.c
//   src/network_drivers/transport/udp.c src/network_drivers/transport/udp/udp_listener.c
//   src/network_drivers/transport/udp/udp_client.c src/network_drivers/transport/net_addr.c
//   src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c src/shared/ip/ip.c -o /tmp/bd &&
//   /tmp/bd
// ```

#define PROTOCORE_ENABLE_DNS_SERVER 1
#include "network_drivers/application/dns/dns_server/dns_server.h"

#include "host_bench.h"

// Always resolves. Thus build_response takes the A-answer path (the heaviest).
static embed_u32 resolve_hit(const char *name)
{
    (void)name;
    return 0xC0A80105u; // 192.168.1.5
}

static embed_u32 resolve_miss(const char *name)
{
    (void)name;
    return 0; // -> NXDOMAIN
}

int main(void)
{
    // "test.lan" A IN: 12-byte header + question (04 test 03 lan 00 + qtype/qclass).
    const embed_u8 query[] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
                              't',  'e',  's',  't',  0x03, 'l',  'a',  'n',  0x00, 0x00, 0x01, 0x00, 0x01};
    const embed_word qlen = EMBED_SIZEOF(query);
    embed_u8 out[192]; // >= PROTOCORE_DNS_NAME_MAX (128) + one A answer

    hbench_header();

    // A hit: parse question + append the compressed A answer.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(5000000, sink += DnsServer.build_response(query, qlen, 60, resolve_hit, out, EMBED_SIZEOF(out)), ns);
        hbench_row("dns", "build_response (A hit)", ns, (double)qlen);
        (void)sink;
    }
    // A miss -> NXDOMAIN (parse only, no answer RR).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(5000000, sink += DnsServer.build_response(query, qlen, 60, resolve_miss, out, EMBED_SIZEOF(out)), ns);
        hbench_row("dns", "build_response (NXDOMAIN)", ns, (double)qlen);
        (void)sink;
    }

    return 0;
}
