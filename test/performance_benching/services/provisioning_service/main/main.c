// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the provisioning form-field parser (server/core/provisioning_service):
// protocore_prov_form_field() locates a whole field name in an x-www-form-urlencoded body (matching only at
// the start or just after '&'), then copies its value while URL-decoding '+' -> space and '%XX' hex
// escapes into a caller buffer - pure, no heap, no I/O. This is the ONE non-trivial, always-compiled
// piece of the service and the only part the host test suite (test/test_matrix.json) exercises.
//
// Deliberately OUT OF SCOPE: the captive portal proper - softAP, the UDP catch-all DNS responder,
// and NVS credential persistence (Preferences). Those live behind `#if PROTOCORE_ENABLE_PROVISIONING &&
// defined(ARDUINO)`. They need WiFi, transport and flash peripherals, and this bare S3 devkit has none of them.
// Thus, as the host test does, the bench leaves PROTOCORE_ENABLE_PROVISIONING at its default 0, and times only
// the parser. The parser needs no stub: its one dependency is the pure hex helper.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/provisioning_service -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/core/provisioning_service/provisioning_service.h"

static embed_u8 prov_work[16]; // the borrow of an entry that has no state

void dbench_run(void)
{
    // Realistic first-boot credentials POST body: an SSID that needs '+'-decoding and a passphrase
    // that needs '%XX'-decoding, with a trailing field so a lookup has to walk past a match too.
    // "My+Home+AP" -> "My Home AP", "p%40ssw0rd%21" -> "p@ssw0rd!".
    static const char body[] = "ssid=My+Home+AP&psk=p%40ssw0rd%21&save=1";
    static char ssid[33]; // matches prov_save_handler's on-target buffer
    static char psk[64];  // matches prov_save_handler's on-target buffer

    for (;;)
    {
        DBENCH_BANNER("provisioning_service");
        volatile embed_word sink = 0;

        // First field, '+'-decoded value.
        DBENCH_OP("protocore_prov_form_field ssid (+)", 100000,
                  sink += Prov.form_field(prov_work, body, "ssid", ssid, EMBED_SIZEOF(ssid)));
        // Second field, '%XX'-decoded value (the hot path through protocore_hex_val).
        DBENCH_OP("protocore_prov_form_field psk (%XX)", 100000,
                  sink += Prov.form_field(prov_work, body, "psk", psk, EMBED_SIZEOF(psk)));
        // Absent field: whole-body scan that never matches (worst-case lookup).
        DBENCH_OP("protocore_prov_form_field miss", 100000,
                  sink += Prov.form_field(prov_work, body, "channel", ssid, EMBED_SIZEOF(ssid)));
        (void)sink;

        DBENCH_DONE();
    }
}

DBENCH_MAIN("provisioning_service")
