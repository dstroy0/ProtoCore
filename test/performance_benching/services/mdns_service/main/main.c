// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark scaffold for services/mdns_service.
//
// DELIBERATELY EMPTY OF TIMED OPS (a NOTE-4 service). mdns_service is a thin wrapper over the
// ESP-IDF `mdns` component: protocore_mdns_begin() -> mdns_init()/mdns_hostname_set()/mdns_service_add(),
// protocore_mdns_txt() -> mdns_service_txt_item_set(), protocore_mdns_add_service() -> mdns_service_add(). Every
// real code path is a direct pass-through into the mDNS responder, which performs real network/OS
// I/O (starts the responder, joins the multicast group, transmits DNS-SD records). The only pure
// CPU-side logic in the module is a couple of trivial null / empty-string argument guards - not a
// separable codec, checksum, or packer worth timing. Per the performance_benching/device NOTE-4 policy we do NOT
// fabricate a benchmark for such a service. This sketch exists only to compile-verify the real
// production mdns_service.cpp on-device (built with -DPROTOCORE_ENABLE_MDNS=1) and prints an explanatory
// banner. This rig has no network attached. Thus none of the protocore_mdns_* transport functions are ever
// called here.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/mdns_service -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "network_drivers/application/mdns_service/mdns_service.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    for (;;)
    {
        DBENCH_BANNER("mdns_service");
        // No timed operations: mdns_service is a 100% pass-through wrapper over the ESP-IDF `mdns`
        // component (real network/OS I/O), with no pure, hardware-independent codec to bench. See
        // the file header for the full rationale. Calling protocore_mdns_begin()/protocore_mdns_txt()/
        // protocore_mdns_add_service() would start the real mDNS responder and transmit on the network,
        // which is out of scope for this peripheral-less bench rig.
        protocore_console_put(
            PROTOCORE_CONSOLE_OUT,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (uint16_t)(sizeof("DB note: mdns_service is a pure ESP-IDF mdns pass-through - nothing to bench\n") -
                            1u),
                 "DB note: mdns_service is a pure ESP-IDF mdns pass-through - nothing to bench\n"},
                MMGR_END},
            NULL, 0u);
        DBENCH_DONE();
    }
}

DBENCH_MAIN("mdns_service")
