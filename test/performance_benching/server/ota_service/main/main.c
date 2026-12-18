// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for server/update/ota_service - EXCEPT there is nothing pure to
// benchmark here. Thus this sketch deliberately benches nothing and exists only to keep
// server/update/ota_service under the same performance_benching/device/<service>/ umbrella and to prove the real
// production ota_service.cpp still compiles and links on-device (built with -DPROTOCORE_ENABLE_OTA=1).
//
// Why nothing is benched (a NOTE-4 service): ota_service.h exposes exactly one call,
// OtaService.begin over args.path / args.user / args.pass. It is a one-time, side-effectful REGISTRATION - it
// stores the Basic-auth credentials, installs the HTTP parser's streaming-body hooks
// (http_parser_set_stream_hooks) and adds a POST route (server.on) - not a deterministic, loopable
// codec. Everything ota_service actually DOES is real hardware/transport that this peripheral-less
// rig must never touch: it streams the uploaded image straight into the ESP32 `Update` flash API
// (Update.begin / Update.write / Update.end / Update.abort), replies over the socket (server.send),
// and on success reboots (ESP.restart()). The only pure CPU-side logic in the module is the HTTP
// Basic-auth check (ota_check_auth), which is a static internal function that just delegates to the
// shared Base64.decode primitive (RFC 7617 credential decode) - that primitive is benched under
// its own umbrella, and it is not a separable part of ota_service's own surface. Unlike
// performance_benching/device/ads1115 - where the I2C transaction is stubbed but a deterministic config-word /
// conversion codec remains to bench - ota_service has no such codec to isolate. Thus the honest result
// is an empty benchmark (same call as performance_benching/device/i2c and performance_benching/device/mdns_service). We
// still #include the header and take (never call) the address of OtaService.begin so the compiler/linker prove the
// real production symbol is valid in this context.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ota_service -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/update/ota_service/ota_service.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    // Reference the real production symbol so it is compiled/linked, but NEVER call it: invoking
    // OtaService.begin would mutate the live server's route table + parser stream hooks and wire up
    // the ESP32 `Update` flash path - side-effectful setup, not a pure microbench, and out of scope
    // for this peripheral-less rig.
    void (*volatile fn)(struct OtaServiceInternal *) = OtaService.begin;
    (void)fn;

    for (;;)
    {
        DBENCH_BANNER("ota_service");
        // NOTE-4 service: ota_service is a one-time registration over the ESP32 `Update` flash API
        // (real flash I/O + reboot), with no pure, hardware-independent codec to time. Nothing is
        // benched here on purpose - see the file header for the full rationale.
        protocore_console_put(
            PROTOCORE_CONSOLE_OUT,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (uint16_t)(sizeof("DB (no pure op to bench: ota_service is Update-flash registration only)\n") - 1u),
                 "DB (no pure op to bench: ota_service is Update-flash registration only)\n"},
                MMGR_END},
            NULL, 0u);
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ota_service")
