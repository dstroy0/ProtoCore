// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for schema-driven config export/restore (server/storage/config_io):
// protocore_config_export() serializes a schema's current values from the config store into `key=value`
// lines; protocore_config_import() parses such a blob back into the store. Both functions call through to
// server/storage/config_store, and both call protocore_config_begin() internally on *every* invocation - on
// ESP32 that is the real `nvs_*` calls of ESP-IDF. Thus (unlike modbus's pure protocol codec)
// each iteration here really does close/reopen the NVS namespace handle, and import performs a real
// flash write per field. There is no missing/unattached peripheral to work around here (contrast
// with performance_benching/device/ads1115, where the I2C bus is skipped entirely because no ADS1115 breakout is
// attached to this rig): NVS is on-die and always present. Thus the calls run for real and not
// being stubbed. But they are genuinely expensive (flash open/write latency, not just CPU cycles),
// so N is kept small (tens, not thousands) to bound both wall-clock time and NVS flash wear, and a
// dedicated "bench" NVS namespace is used so this never touches the device's real wifi/net config
// keys. Sample schema/values are copied from test/test_config_io/test_config_io.cpp (already
// known-good, host-tested).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/config_io -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/storage/config_io/config_io.h"
#include "server/storage/config_store/config_store.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static const protocore_cfg_field SCHEMA[] = {
    {"ssid", PROTOCORE_CFG_STR},
    {"port", PROTOCORE_CFG_U32},
    {"name", PROTOCORE_CFG_STR},
};
static const size_t N_FIELDS = sizeof(SCHEMA) / sizeof(SCHEMA[0]);

// Known-good round-trip blob (test_round_trip in test_config_io.cpp), reused so import parses real,
// spec-conformant "key=value" lines and not invented data.
static const char IMPORT_BLOB[] = "ssid=abc\nport=1234\nname=x\n";

static uint8_t config_io_work[16]; // the borrow an entry takes; ConfigIo never reads it

void dbench_run(void)
{
    ConfigStoreV.begin_args.ns = "bench";
    ConfigStore.begin(protocore_config_store_span());
    // Seed the schema's values once, outside the timed loop (mirrors modbus's one-time
    // Modbus.set_holding_reg seeding) - the export bench below re-serializes these every call.
    ConfigStoreV.set_str_args.key = "ssid";
    ConfigStoreV.set_str_args.val = "myssid";
    ConfigStore.set_str(protocore_config_store_span());
    ConfigStoreV.set_u32_args.key = "port";
    ConfigStoreV.set_u32_args.val = 8080;
    ConfigStore.set_u32(protocore_config_store_span());
    ConfigStoreV.set_str_args.key = "name";
    ConfigStoreV.set_str_args.val = "node1";
    ConfigStore.set_str(protocore_config_store_span());

    static char buf[256];

    for (;;)
    {
        DBENCH_BANNER("config_io");
        volatile size_t sink = 0;
        // The entry call stays inside DBENCH_OP so the timed loop measures the NVS round trip, not
        // the read that follows it. The args do not vary. Thus they are staged once.
        // Reopens NVS + 3 reads per call; small N bounds real flash latency, not just CPU cycles.
        ConfigIoV.export_args.ns = "bench";
        ConfigIoV.export_args.fields = SCHEMA;
        ConfigIoV.export_args.n = N_FIELDS;
        ConfigIoV.export_args.out = buf;
        ConfigIoV.export_args.cap = sizeof(buf);
        DBENCH_OP("ConfigIo.export_lines", 50, (ConfigIo.export_lines(config_io_work), sink += ConfigIoV.n));
        // Reopens NVS + 3 writes per call (real flash commits); smaller N than export.
        ConfigIoV.import_args.ns = "bench";
        ConfigIoV.import_args.fields = SCHEMA;
        ConfigIoV.import_args.n = N_FIELDS;
        ConfigIoV.import_args.text = IMPORT_BLOB;
        ConfigIoV.import_args.len = sizeof(IMPORT_BLOB) - 1;
        DBENCH_OP("ConfigIo.import_lines", 20, (ConfigIo.import_lines(config_io_work), sink += ConfigIoV.n));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("config_io")
