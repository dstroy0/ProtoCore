// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Wi-Fi sniffer core (services/radio/wifi_sniffer): the 802.11
// frame parse, the running stats update, and the roam-hysteresis decision - the per-frame CPU path
// the promiscuous rx callback runs. The channel-hop scan and the radio are out of scope.
//
// Build/flash:  idf.py -C test/performance_benching/wifi_sniffer -t upload --upload-port COM7
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/radio/wifi_sniffer/wifi_sniffer.h"

void dbench_run(void)
{
    // A 24-byte 802.11 beacon MAC header (mgmt/beacon, no DS bits) + a little body.
    static embed_u8 frame[40];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frame), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(frame)));
    frame[0] = 0x80; // mgmt, beacon
    for (int i = 4; i < 22; i++)
    {
        frame[i] = (embed_u8)(i * 7 + 1);
    }

    for (;;)
    {
        DBENCH_BANNER("wifi_sniffer");
        volatile embed_u32 sink = 0;
        WifiFrame wf;
        WifiStats st;
        WifiSnifferV.stats_reset_args.s = &st;
        WifiSniffer.stats_reset(protocore_wifi_sniffer_span());
        WifiSnifferV.parse_args.frame = frame;
        WifiSnifferV.parse_args.len = EMBED_SIZEOF(frame);
        WifiSnifferV.parse_args.out = &wf;
        DBENCH_OP("WifiSniffer.parse", 200000,
                  (WifiSniffer.parse(protocore_wifi_sniffer_span()), sink += WifiSnifferV.ok));
        DBENCH_OP("protocore_wifi_stats_add", 200000, {
            WifiSnifferV.stats_add_args.s = &st;
            WifiSnifferV.stats_add_args.f = &wf;
            WifiSniffer.stats_add(protocore_wifi_sniffer_span());
            sink += 1;
        });
        WifiSnifferV.should_roam_args.cur_rssi = -72;
        WifiSnifferV.should_roam_args.cand_rssi = -58;
        WifiSnifferV.should_roam_args.hysteresis_db = 8;
        DBENCH_OP("WifiSniffer.should_roam", 200000,
                  (WifiSniffer.should_roam(protocore_wifi_sniffer_span()), sink += WifiSnifferV.ok));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("wifi_sniffer")
