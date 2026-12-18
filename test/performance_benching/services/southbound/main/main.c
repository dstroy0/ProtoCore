// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the southbound driver registry (services/southbound): the
// name -> driver dispatch for read / write / read_block, over a registered mock driver. Pure
// bookkeeping + an indirect call; the real fieldbus driver is the application's.
//
// Build/flash:  idf.py -C test/performance_benching/southbound -t upload --upload-port COM7
#include "device_bench.h"
#include "services/southbound/southbound/southbound.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static int32_t g_points[64];
static int drv_read(void *, uint32_t point, int32_t *out)
{
    if (point >= 64)
    {
        return -1;
    }
    *out = g_points[point];
    return 0;
}
static int drv_write(void *, uint32_t point, int32_t value)
{
    if (point >= 64)
    {
        return -1;
    }
    g_points[point] = value;
    return 0;
}
static int drv_read_block(void *, uint32_t first, int32_t *out, size_t n)
{
    for (size_t i = 0; i < n && first + i < 64; i++)
    {
        out[i] = g_points[first + i];
    }
    return (int)n;
}

static int32_t sb_read(const char *name, uint32_t point, int32_t *value_out)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value_out = value_out;
    Southbound.read(protocore_southbound_span());
    return SouthboundV.i32;
}

static int32_t sb_write(const char *name, uint32_t point, int32_t value)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value = value;
    Southbound.write(protocore_southbound_span());
    return SouthboundV.i32;
}

static int32_t sb_read_block(const char *name, uint32_t first, int32_t *out, size_t n)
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
    static const SouthboundDriver drv = {"plc1", drv_read, drv_write, drv_read_block, NULL, NULL};
    Southbound.clear(protocore_southbound_span());
    SouthboundV.drv = &drv;
    Southbound.add(protocore_southbound_span());

    for (;;)
    {
        DBENCH_BANNER("southbound");
        volatile int sink = 0;
        int32_t v = 0;
        DBENCH_OP("Southbound.read (dispatch)", 200000, sink += sb_read("plc1", 5, &v));
        DBENCH_OP("Southbound.write (dispatch)", 200000, sink += sb_write("plc1", 5, sink));
        int32_t block[16];
        DBENCH_OP("Southbound.read_block x16", 100000, sink += sb_read_block("plc1", 0, block, 16));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("southbound")
