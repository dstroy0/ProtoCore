// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the wear-leveling slot picker (services/storage/wearlevel): pick the
// least-worn slot, mark a write, and report the spread (max-min erase count). Pure array scans over
// a fixed erase-count table; no flash I/O.
//
// Build/flash:  idf.py -C test/performance_benching/wearlevel -t upload --upload-port COM7
#include "device_bench.h"
#include "server/storage/wearlevel/wearlevel.h"

static embed_u8 wearlevel_work[16]; // the borrow an entry takes; Wearlevel never reads it

#define SLOTS 16

/** @brief The least-worn slot of the @p n counts at @p counts. */
static embed_word wear_pick(const embed_u32 *counts, embed_word n)
{
    WearlevelV.args.counts = counts;
    WearlevelV.args.n = n;
    Wearlevel.pick(wearlevel_work);
    return WearlevelV.n_out;
}

/** @brief Record a write to slot @p idx of the @p n counts at @p counts. */
static void wear_mark(embed_u32 *counts, embed_word n, embed_word idx)
{
    WearlevelV.args.counts_rw = counts;
    WearlevelV.args.n = n;
    WearlevelV.args.idx = idx;
    Wearlevel.mark(wearlevel_work);
}

/** @brief Max count - min count across the @p n counts at @p counts. */
static embed_u32 wear_spread(const embed_u32 *counts, embed_word n)
{
    WearlevelV.args.counts = counts;
    WearlevelV.args.n = n;
    Wearlevel.imbalance(wearlevel_work);
    return WearlevelV.spread;
}

void dbench_run(void)
{
    static embed_u32 counts[SLOTS];

    for (;;)
    {
        DBENCH_BANNER("wearlevel");
        for (int i = 0; i < SLOTS; i++)
        {
            counts[i] = (embed_u32)(i * 3 + 1);
        }
        volatile embed_u32 sink = 0;
        DBENCH_OP("Wearlevel.pick (16 slots)", 200000, sink += (embed_u32)wear_pick(counts, SLOTS));
        DBENCH_OP("Wearlevel.mark", 200000, {
            wear_mark(counts, SLOTS, sink % SLOTS);
            sink += 1;
        });
        DBENCH_OP("Wearlevel.imbalance", 200000, sink += wear_spread(counts, SLOTS));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("wearlevel")
