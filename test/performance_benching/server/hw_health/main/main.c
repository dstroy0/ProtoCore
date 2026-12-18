// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the hardware-health decision cores (server/signaling/hw_health): the
// four pure verdict functions an app feeds with samples it has already read from the hardware -
//   - protocore_hwhealth_rail_sample(): fold one rail millivolt reading into the worst-droop min + sag/
//     brownout counters (power-rail voltage-drop logger),
//   - protocore_hwhealth_rail_json(): serialize that monitor to a "/health" JSON fragment (strbuf-backed),
//   - protocore_hwhealth_spi_result(): the hysteretic SPI-clock backoff state machine (halve on a run of CRC
//     failures, step back up on a run of good transfers),
//   - protocore_hwhealth_gpio_short(): driven-vs-readback short-circuit verdict,
//   - protocore_hwhealth_cap_leak(): compare a measured RC decay time to expected (64-bit tolerance band).
// All five are pure (zero heap, no stdlib, no peripheral touched). Thus every call here exercises the
// real production code path. Deliberately out of scope: the ADC / SPI / GPIO reads that PRODUCE these
// samples - this rig has no rig hardware attached, and the library never does that I/O itself anyway
// (the app hands it numbers). No transport or linker stub is needed: nothing here calls out.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/hw_health -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/signaling/hw_health/hw_health.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t hw_health_work[16]; // the borrow an entry takes; HwHealth never reads it

void dbench_run(void)
{
    // Rail monitor: nominal 3.3V, warn 3.1V, crit 2.9V (same params the host test exercises).
    HwRailMonitor rail;
    HwHealthV.rail.m = &rail;
    HwHealthV.rail.nominal_mv = 3300;
    HwHealthV.rail.warn_mv = 3100;
    HwHealthV.rail.crit_mv = 2900;
    HwHealth.rail_init(hw_health_work);

    // SPI backoff: 8MHz start, floor 1MHz, ceil 8MHz, halve after 3 fails, double after 4 oks.
    HwSpiBackoff spi;
    HwHealthV.spi.s = &spi;
    HwHealthV.spi.start_hz = 8000000;
    HwHealthV.spi.min_hz = 1000000;
    HwHealthV.spi.max_hz = 8000000;
    HwHealthV.spi.fail_trip = 3;
    HwHealthV.spi.ok_trip = 4;
    HwHealth.spi_init(hw_health_work);

    static char json[96];

    for (;;)
    {
        DBENCH_BANNER("hw_health");
        volatile uint32_t sink = 0;

        // Power-rail voltage-drop logger: fold one sag-region sample (3050 mV < 3100 warn) into the
        // worst-droop min + counters.
        HwHealthV.rail.m = &rail;
        HwHealthV.rail.mv = 3050;
        DBENCH_OP("HwHealth.rail_sample", 200000, HwHealth.rail_sample(hw_health_work);
                  sink += (uint32_t)HwHealthV.rail_verdict);

        // Serialize the monitor to the "/health" JSON fragment (strbuf u32 formatting).
        HwHealthV.rail.m_ro = &rail;
        HwHealthV.out_args.out = json;
        HwHealthV.out_args.cap = sizeof(json);
        DBENCH_OP("HwHealth.rail_json", 100000, HwHealth.rail_json(hw_health_work); sink += (uint32_t)HwHealthV.n);

        // Hysteretic SPI-clock backoff: feed a failing CRC result through the state machine.
        HwHealthV.spi.s = &spi;
        HwHealthV.spi.crc_ok = EMBED_FALSE;
        DBENCH_OP("HwHealth.spi_result", 200000, HwHealth.spi_result(hw_health_work); sink += HwHealthV.hz);

        // GPIO short-circuit test: drove high, read low -> shorted to ground.
        HwHealthV.probe.driven_high = EMBED_TRUE;
        HwHealthV.probe.read_high = EMBED_FALSE;
        DBENCH_OP("HwHealth.gpio_short", 200000, HwHealth.gpio_short(hw_health_work);
                  sink += (uint32_t)HwHealthV.gpio_verdict);

        // Cap-leakage: measured 90 ms vs 100 ms expected, 10% band (64-bit tolerance math).
        HwHealthV.probe.measured_ms = 90;
        HwHealthV.probe.expected_ms = 100;
        HwHealthV.probe.tol_pct = 10;
        DBENCH_OP("HwHealth.cap_leak", 200000, HwHealth.cap_leak(hw_health_work);
                  sink += (uint32_t)HwHealthV.cap_verdict);

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("hw_health")
