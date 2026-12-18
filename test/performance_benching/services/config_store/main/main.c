// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the typed NVS config store (server/storage/config_store): the
// string/u32/blob getters' bounds-checked default-fallback path, and the string setter's guarded
// length scan. On ESP32 (ARDUINO) config_store's get/set functions are thin wrappers directly over
// Arduino `Preferences` (real NVS flash) - unlike performance_benching/device/ads1115 there is no separable pure
// codec step to call instead. Thus actually opening NVS here would make every op below a real flash
// transaction (slow, and repeated writes wear flash - unacceptable for a block that loops forever).
// This rig's NVS partition is therefore never opened: protocore_config_begin() is deliberately never
// called. Thus `Preferences`'s own internal "not started" guard makes every call below return its
// safe default/no-op immediately - real production code, zero flash access - mirroring how
// performance_benching/device/ads1115 simply never calls the I2C-touching protocore_ads1115_begin/read_raw/read_uv. The
// CPU cost this rig CAN measure is what get/set do before (or instead of) touching flash: the
// bounds-checked copy-the-default logic in protocore_config_get_str, and the length scan in
// protocore_config_set_str. Sample keys/values are copied from test/test_config_store/test_config_store.cpp
// (already known-good).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/config_store -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/storage/config_store/config_store.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    // protocore_config_begin() is deliberately never called - see file header. Every op below therefore
    // takes Preferences' "not started" guard path; NVS flash is never touched.
    static char out_str[4];
    static uint8_t out_blob[5];

    for (;;)
    {
        DBENCH_BANNER("config_store");

        volatile size_t sink_sz = 0;
        volatile bool sinkb = false;
        volatile uint32_t sink32 = 0;

        ConfigStoreV.get_str_args.key = "k";
        ConfigStoreV.get_str_args.out = out_str;
        ConfigStoreV.get_str_args.out_cap = sizeof(out_str);
        ConfigStoreV.get_str_args.def = "123456789";
        // Missing-key default fallback: strnlen(def) + capacity clamp + memcpy + null-terminate.
        // out_cap=4 truncates the 9-char default to 3 chars - the same clamp path exercised by
        // test_str_truncates_to_capacity (same literal "123456789" / 4-byte buffer).
        DBENCH_OP("protocore_config_get_str (default, trunc)", 50000,
                  (ConfigStore.get_str(protocore_config_store_span()), sink_sz += ConfigStoreV.n));

        ConfigStoreV.set_str_args.key = "ssid";
        ConfigStoreV.set_str_args.val = "myssid";
        // Setter's guarded path: strnlen(val, PROTOCORE_CONFIG_VAL_MAX+1) is computed and compared
        // against Preferences::putString's (guarded, no-op) return - the real per-call cost of a
        // set() before NVS has ever been opened. Key/value from test_str_round_trip.
        DBENCH_OP("protocore_config_set_str (guarded)", 50000,
                  (ConfigStore.set_str(protocore_config_store_span()), sinkb |= ConfigStoreV.ok));

        ConfigStoreV.get_u32_args.key = "ip";
        ConfigStoreV.get_u32_args.def = 0xC0A80164u;
        // Missing-key u32 default (key/default from test_u32_round_trip's sample IP, 192.168.1.100).
        DBENCH_OP("protocore_config_get_u32 (default)", 100000,
                  (ConfigStore.get_u32(protocore_config_store_span()), sink32 += ConfigStoreV.ms));

        ConfigStoreV.get_blob_args.key = "psk";
        ConfigStoreV.get_blob_args.out = out_blob;
        ConfigStoreV.get_blob_args.out_cap = sizeof(out_blob);
        // Missing-key blob lookup (key from test_blob_missing_returns_zero / test_blob_round_trip).
        DBENCH_OP("protocore_config_get_blob (missing)", 100000,
                  (ConfigStore.get_blob(protocore_config_store_span()), sink_sz += ConfigStoreV.n));

        (void)sink_sz;
        (void)sinkb;
        (void)sink32;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("config_store")
