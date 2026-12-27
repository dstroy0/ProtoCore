// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the southbound driver registry (services/southbound): the
// name -> driver dispatch for read / write / read_block, over a registered mock driver. Pure
// bookkeeping + an indirect call; the real fieldbus driver is the application's.
//
// Build/flash:  idf.py -C test/performance_benching/southbound -t upload --upload-port COM7
#include "device_bench.h"
#include "services/southbound/southbound/southbound.h"

static embed_i32 g_points[64];
static int drv_read(void *, embed_u32 point, embed_i32 *out)
{
    if (point >= 64)
    {
        return -1;
    }
    *out = g_points[point];
    return 0;
}
static int drv_write(void *, embed_u32 point, embed_i32 value)
{
    if (point >= 64)
    {
        return -1;
    }
    g_points[point] = value;
    return 0;
}
static int drv_read_block(void *, embed_u32 first, embed_i32 *out, embed_word n)
{
    for (embed_word i = 0; i < n && first + i < 64; i++)
    {
        out[i] = g_points[first + i];
    }
    return (int)n;
}

static embed_i32 sb_read(const char *name, embed_u32 point, embed_i32 *value_out)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value_out = value_out;
    Southbound.read(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_write(const char *name, embed_u32 point, embed_i32 value)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value = value;
    Southbound.write(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_read_block(const char *name, embed_u32 first, embed_i32 *out, embed_word n)
{
    SouthboundV.name = name;
    SouthboundV.block.first = first;
    SouthboundV.block.out = out;
    SouthboundV.block.n = n;
    Southbound.read_block(protocore_southbound_span());
    return SouthboundV.i32;
}

void dbench_run(void)
{
    static const SouthboundDriver drv = {"plc1", drv_read, drv_write, drv_read_block, EMBED_NULL, EMBED_NULL};
    Southbound.clear(protocore_southbound_span());
    SouthboundV.drv = &drv;
    Southbound.add(protocore_southbound_span());

    for (;;)
    {
        DBENCH_BANNER("southbound");
        volatile int sink = 0;
        embed_i32 v = 0;
        DBENCH_OP("Southbound.read (dispatch)", 200000, sink += sb_read("plc1", 5, &v));
        DBENCH_OP("Southbound.write (dispatch)", 200000, sink += sb_write("plc1", 5, sink));
        embed_i32 block[16];
        DBENCH_OP("Southbound.read_block x16", 100000, sink += sb_read_block("plc1", 0, block, 16));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("southbound")
