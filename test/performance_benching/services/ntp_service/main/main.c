// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SNTP wall-clock service (network_drivers/application/ntp_service). The
// service is a thin wrapper over the ESP-IDF SNTP client: the network half (configTzTime / the
// async pool.ntp.org sync in protocore_ntp_begin) is real transport and is deliberately OUT OF SCOPE on
// this rig - we never start SNTP. Thus nothing here touches WiFi or a socket. What IS benched is the
// one pure, deterministic CPU path the service owns: formatting the current epoch as the RFC 7231
// IMF-fixdate HTTP `Date` header (HttpClock.date -> shared protocore_http_date -> gmtime_r + strftime),
// plus the cheap epoch/synced poll accessors and the time_source registry adapter.
//
// Time seam: PROTOCORE_ENABLE_NTP defaults to 0 (and test_matrix.json's flag set for this service does not
// enable it). Thus the host branch of ntp_service.cpp is what compiles here - it exposes the
// protocore_ntp_set_test_epoch() seam the unit tests use to inject a wall clock. We forward-declare it
// (the header only declares it for !ARDUINO) and seed a realistic modern epoch once at task start,
// so HttpClock.date runs its full gmtime_r + strftime path instead of the epoch==0 fast-out.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ntp_service -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "network_drivers/application/ntp_service/ntp_service.h"
#include "shared/http_date/http_date.h" // protocore_http_date() - the shared IMF-fixdate formatter

#include "server/io/http_clock/http_clock.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Host/test time seam (see file header): defined by the host branch of ntp_service.cpp, which is the
// branch that compiles when PROTOCORE_ENABLE_NTP is 0. The public header hides its declaration behind
// !defined(ARDUINO). Thus forward-declare it here (matching C++ linkage) to inject a wall clock.
NtpServiceV.set_test_epoch_args.epoch = time_t epoch;
NtpService.set_test_epoch(protocore_ntp_service_span());
extern void NtpServiceV.ok;

void dbench_run(void)
{
    // Seed a realistic modern wall clock (2023-11-14 22:13:20 UTC) so the Date formatter has real
    // broken-down-time work to do; no SNTP is ever started.
    NtpServiceV.set_test_epoch_args.epoch = (time_t)1700000000;
    NtpService.set_test_epoch(protocore_ntp_service_span());

    // RFC 7231's own canonical example epoch: "Sun, 06 Nov 1994 08:49:37 GMT" - a known-good,
    // spec-conformant literal for the direct-formatter bench (isolates gmtime_r + strftime cost).
    static const time_t rfc_epoch = (time_t)784111777;
    static char datebuf[40]; // RFC IMF-fixdate is 29 chars + NUL; 40 is comfortable headroom

    uint8_t *work = protocore_ntp_service_span();

    for (;;)
    {
        DBENCH_BANNER("ntp_service");
        volatile size_t sinkz = 0;
        volatile uint32_t sinku = 0;
        volatile int sinkb = 0;

        // The Date-header path end to end: read the (seeded) epoch, break it down, strftime. HttpClock
        // picks the clock; with only the NTP client compiled in, that is this service.
        DBENCH_OP("HttpClock.date", 20000, (HttpClock.date(protocore_http_clock_span()), sinkz += HttpClockV.n));
        // The shared formatter directly with a fixed spec epoch: pure gmtime_r + strftime, no clock read.
        DBENCH_OP("protocore_http_date", 20000, sinkz += protocore_http_date(rfc_epoch, datebuf, sizeof(datebuf)));
        // Cheap poll accessors the app calls to gate the Date header on / read the wall clock.
        DBENCH_OP("NtpService.epoch", 200000, sinku += (uint32_t)(NtpService.epoch(work), NtpServiceV.value));
        DBENCH_OP("NtpService.synced", 200000, sinkb += (NtpService.synced(work), NtpServiceV.ok) ? 1 : 0);
        // The multi-source time registry adapter (server/clock/time_source feeds the Date header from
        // this).
        DBENCH_OP("NtpService.time_source", 200000, sinku += (NtpService.time_source(work), NtpServiceV.ms));

        (void)sinkz;
        (void)sinku;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ntp_service")
