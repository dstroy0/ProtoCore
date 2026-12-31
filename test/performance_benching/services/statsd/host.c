// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the StatsD metrics client: protocore_statsd_format() builds one `name:value|type
// [|@rate][|#tags]` line - the per-metric hot op the device runs before each protocore_udp_sendto(). Pure (no
// socket, no heap). statsd.c also holds the emit helpers which reference protocore_udp_sendto(). Thus link udp.c
// for the host no-op UDP stubs. The device number comes from the rig /bench protocore_statsd_format op; this
// host ns/op + MB/s is a relative baseline:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_STATSD=1 test/performance_benching/services/statsd/host.c
//   src/services/iot/statsd/statsd.c src/network_drivers/transport/udp.c
//   src/network_drivers/transport/udp/udp_listener.c src/network_drivers/transport/udp/udp_client.c
//   src/network_drivers/transport/net_addr.c src/memoria_operor/memoria_operor.h.c src/shared/ip/ip.c
//   -o /tmp/bst && /tmp/bst
// ```

#define PROTOCORE_ENABLE_STATSD 1
#include "services/iot/statsd/statsd.h"

#include "host_bench.h"

/** @brief Format one sampled, tagged counter line into @p out; the octets written. */
static embed_word statsd_counter_line(char *out, embed_word cap)
{
    StatsdV.line.out = out;
    StatsdV.line.cap = cap;
    StatsdV.metric.name = "api.requests";
    StatsdV.metric.type = STATSD_COUNTER;
    StatsdV.metric.rate_milli = 100u;
    StatsdV.value.text = "1";
    StatsdV.tags.metric = "env:prod,host:pc-rig";
    Statsd.format(protocore_statsd_span());
    return StatsdV.n;
}

int main(void)
{
    char out[256];
    embed_word len = statsd_counter_line(out, EMBED_SIZEOF(out));

    hbench_header();

    // format one sampled counter line with tags (the per-metric cost before the UDP send).
    volatile embed_word sink = 0;
    double ns = 0.0;
    HBENCH_NS(3000000, sink += statsd_counter_line(out, EMBED_SIZEOF(out)), ns);
    hbench_row("statsd", "Statsd.format (counter)", ns, (double)len);
    (void)sink;

    return 0;
}
