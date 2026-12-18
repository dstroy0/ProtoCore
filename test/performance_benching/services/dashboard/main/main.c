// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the dashboard widget-table JSON serializers
// (server/web/dashboard core): protocore_dashboard_set() (the per-sample hot path that feeds
// telemetry into the widget table), the layout/values JSON serializers that back the
// page's initial fetch and each SSE publish, and the inbound control-message parser +
// dispatcher (WebSocket control messages from the page). All pure - no heap, no server,
// no SSE/WebSocket transport - so every call here exercises the real production code
// path. Worked example for performance_benching/device/<service>/: a pure protocol codec with no
// hardware involved (contrast with performance_benching/device/ads1115, a peripheral driver where the
// bus transaction itself is stubbed). protocore_dashboard_begin()/protocore_dashboard_publish()
// (server/SSE wiring in dashboard_routes.cpp) are deliberately out of scope, same split
// test_matrix.json draws for the host test suite: never called here.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/dashboard -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/web/dashboard/dashboard.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Two widgets (a scaled gauge + a plain value), the same shape as test/test_dashboard/test_dashboard.cpp.
static const protocore_widget kWidgets[] = {
    {PROTOCORE_WIDGET_GAUGE, "Temp", "temp", 0, 100, "C"},
    {PROTOCORE_WIDGET_VALUE, "Count", "count", 0, 0, ""},
};

// Satisfies protocore_dashboard_on_control()'s callback requirement; dispatch never touches
// hardware. Thus a no-op is exactly what the host test uses too.
static void noop_control_cb(const char *, float)
{
}

void dbench_run(void)
{
    DashboardV.configure_args.widgets = kWidgets;
    DashboardV.configure_args.count = 2;
    Dashboard.configure(protocore_dashboard_span());
    DashboardV.on_control_args.cb = noop_control_cb;
    Dashboard.on_control(protocore_dashboard_span());
    DashboardV.set_args.key = "temp";
    DashboardV.set_args.value = 23.5f;
    Dashboard.set(protocore_dashboard_span());
    DashboardV.set_args.key = "count";
    DashboardV.set_args.value = 7.0f;
    Dashboard.set(protocore_dashboard_span());

    static char layout_buf[512];
    static char values_buf[256];
    static char key_out[32];
    static const char kControlMsg[] = "{\"k\":\"temp\",\"v\":3.5}";
    float parsed_value = 0.0f;
    // The bytes of the module, taken once. Every entry below gets them.
    uint8_t *w = protocore_dashboard_span();

    for (;;)
    {
        DBENCH_BANNER("dashboard");
        volatile bool sinkb = false;
        volatile int sinki = 0;

        // The bench sets the arguments outside the timed expression and calls the entry inside it. Thus the time is the
        // time of one call, and not of the work before it.
        DashboardV.set_args.key = "temp";
        DashboardV.set_args.value = 23.5f;
        DBENCH_OP("Dashboard.set", 100000, (Dashboard.set(w), sinkb = DashboardV.ok));
        DashboardV.layout_json_args.out = layout_buf;
        DashboardV.layout_json_args.cap = sizeof(layout_buf);
        DBENCH_OP("Dashboard.layout_json", 20000, (Dashboard.layout_json(w), sinki += DashboardV.value));
        DashboardV.values_json_args.out = values_buf;
        DashboardV.values_json_args.cap = sizeof(values_buf);
        DBENCH_OP("Dashboard.values_json", 50000, (Dashboard.values_json(w), sinki += DashboardV.value));
        DashboardV.parse_control_args.msg = kControlMsg;
        DashboardV.parse_control_args.key_out = key_out;
        DashboardV.parse_control_args.key_cap = sizeof(key_out);
        DashboardV.parse_control_args.value_out = &parsed_value;
        DBENCH_OP("Dashboard.parse_control", 50000, (Dashboard.parse_control(w), sinkb = DashboardV.ok));
        DashboardV.dispatch_control_args.msg = kControlMsg;
        DBENCH_OP("Dashboard.dispatch_control", 50000, (Dashboard.dispatch_control(w), sinkb = DashboardV.ok));

        (void)sinkb;
        (void)sinki;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dashboard")
