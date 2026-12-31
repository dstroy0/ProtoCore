// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the dashboard core (server/web/dashboard). It measures the call that puts a
// sample into the widget table, and the two JSON serializers behind the page and each SSE publish. It also measures the
// parser and the dispatcher of the control messages.
//
// These calls use neither the heap nor the server. Thus each one runs the production code path. The routes and the
// publish of the server have no place here, and test_matrix.json draws the same line for the host tests.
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

// Two widgets (a scaled gauge + a plain value), the same shape as test/test_dashboard/test_dashboard.cpp.
static const protocore_widget kWidgets[] = {
    {PROTOCORE_WIDGET_GAUGE, "Temp", "temp", 0, 100000, "C"},
    {PROTOCORE_WIDGET_VALUE, "Count", "count", 0, 0, ""},
};

// The callback that protocore_dashboard_on_control() needs. A dispatch uses no hardware. Thus it does nothing.
static void noop_control_cb(const char *, embed_i64)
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
    DashboardV.set_args.value_milli = 23500;
    Dashboard.set(protocore_dashboard_span());
    DashboardV.set_args.key = "count";
    DashboardV.set_args.value_milli = 7000;
    Dashboard.set(protocore_dashboard_span());

    static char layout_buf[512];
    static char values_buf[256];
    static char key_out[32];
    static const char kControlMsg[] = "{\"k\":\"temp\",\"v\":3.5}";
    embed_i64 parsed_value = 0;
    // The bytes of the module, taken once. Every entry below gets them.
    embed_u8 *w = protocore_dashboard_span();

    for (;;)
    {
        DBENCH_BANNER("dashboard");
        volatile embed_bool sinkb = EMBED_FALSE;
        volatile int sinki = 0;

        // The bench sets the arguments outside the timed expression and calls the entry inside it. Thus the time is the
        // time of one call, and not of the work before it.
        DashboardV.set_args.key = "temp";
        DashboardV.set_args.value_milli = 23500;
        DBENCH_OP("Dashboard.set", 100000, (Dashboard.set(w), sinkb = DashboardV.ok));
        DashboardV.layout_json_args.out = layout_buf;
        DashboardV.layout_json_args.cap = EMBED_SIZEOF(layout_buf);
        DBENCH_OP("Dashboard.layout_json", 20000, (Dashboard.layout_json(w), sinki += DashboardV.value));
        DashboardV.values_json_args.out = values_buf;
        DashboardV.values_json_args.cap = EMBED_SIZEOF(values_buf);
        DBENCH_OP("Dashboard.values_json", 50000, (Dashboard.values_json(w), sinki += DashboardV.value));
        DashboardV.parse_control_args.msg = kControlMsg;
        DashboardV.parse_control_args.key_out = key_out;
        DashboardV.parse_control_args.key_cap = EMBED_SIZEOF(key_out);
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
