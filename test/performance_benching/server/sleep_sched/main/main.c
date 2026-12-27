// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the sleep scheduler (server/sleep_sched): SleepSched.next
// computes the next light-sleep window from the idle streak (0 while busy, then a window ramped
// between min and max). Pure wrap-safe integer math; the actual esp_light_sleep call is elsewhere.
//
// Build/flash:  idf.py -C test/performance_benching/sleep_sched -t upload --upload-port COM7
#include "device_bench.h"
#include "server/core/sleep_sched/sleep_sched.h"

static embed_u8 sleep_sched_work[16]; // the borrow an entry takes; SleepSched never reads it

/** @brief The next light-sleep window at @p now given @p last_active_ms, under @p cfg. */
static embed_u32 sleep_next(embed_u32 now, embed_u32 last_active_ms, const protocore_sleep_cfg *cfg)
{
    SleepSchedV.ask.now = now;
    SleepSchedV.ask.last_active_ms = last_active_ms;
    SleepSchedV.ask.cfg = cfg;
    SleepSched.next(sleep_sched_work);
    return SleepSchedV.ms;
}

void dbench_run(void)
{
    static const protocore_sleep_cfg cfg = {30000, 100, 8000, 2000}; // idle_ms, min_ms, max_ms, ramp_ms

    for (;;)
    {
        DBENCH_BANNER("sleep_sched");
        volatile embed_u32 sink = 0;
        embed_u32 now = 100000;
        // Sweep the idle streak so the ramp/clamp branches are all exercised.
        DBENCH_OP("SleepSched.next", 200000, {
            sink += sleep_next(now, now - (sink & 0xFFFF), &cfg);
            now += 7;
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("sleep_sched")
