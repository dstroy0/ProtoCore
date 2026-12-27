// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the flash partition-map monitor (server/storage/partition_monitor):
// protocore_partition_kind() (the type/subtype -> human "kind" classifier) and protocore_partition_json() (the
// {"partitions":[...]} serializer). Both are pure - no flash, no server - so every call here
// exercises the real production code path. Like performance_benching/device/ads1115 (a peripheral driver), only the
// deterministic CPU-side core is benched: protocore_partition_collect() is the ESP32-only esp_partition /
// esp_ota_ops flash walk (a no-op on host builds) and is deliberately out of scope. Thus nothing here
// touches flash or any peripheral.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/partition_monitor -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/storage/partition_monitor/partition_monitor.h"

static embed_u8 partition_monitor_work[16]; // the borrow an entry takes; PartitionMonitor never reads it

void dbench_run(void)
{
    // A realistic ESP32-S3 dual-OTA partition table (labels/types/subtypes/offsets/sizes straight
    // out of a factory csv layout) - the exact shape protocore_partition_collect() would hand the
    // serializer at runtime. Field ordering matches the protocore_partition_info test fixtures.
    static const protocore_partition_info table[] = {
        {"nvs", 1, 0x02, 0x009000, 0x005000, EMBED_FALSE},      // data / nvs
        {"otadata", 1, 0x00, 0x00E000, 0x002000, EMBED_FALSE},  // data / otadata
        {"phy_init", 1, 0x01, 0x010000, 0x001000, EMBED_FALSE}, // data / phy
        {"app0", 0, 0x10, 0x020000, 0x180000, EMBED_TRUE},      // app / ota_0 (running)
        {"app1", 0, 0x11, 0x1A0000, 0x180000, EMBED_FALSE},     // app / ota_1
        {"spiffs", 1, 0x82, 0x320000, 0x0D0000, EMBED_FALSE},   // data / spiffs
        {"coredump", 1, 0x03, 0x3F0000, 0x010000, EMBED_FALSE}, // data / coredump
    };
    static const embed_u8 count = (embed_u8)(EMBED_SIZEOF(table) / EMBED_SIZEOF(table[0]));
    static char buf[1024];

    // volatile inputs keep the classifier honest (the compiler can't fold a constant-argument call
    // to a constant string). Exercises the app if-chain (ota range) and the data switch (littlefs).
    volatile embed_u8 app_type = 0, app_sub = 0x10;
    volatile embed_u8 dat_type = 1, dat_sub = 0x83;

    for (;;)
    {
        DBENCH_BANNER("partition_monitor");
        volatile embed_u32 sink = 0;
        volatile int jsink = 0;

        PartitionMonitorV.kind_args.type = app_type;
        PartitionMonitorV.kind_args.subtype = app_sub;
        DBENCH_OP("PartitionMonitor.kind app (ota)", 200000,
                  (PartitionMonitor.kind(partition_monitor_work), sink += (embed_u32)PartitionMonitorV.text[0]));
        PartitionMonitorV.kind_args.type = dat_type;
        PartitionMonitorV.kind_args.subtype = dat_sub;
        DBENCH_OP("PartitionMonitor.kind data (littlefs)", 200000,
                  (PartitionMonitor.kind(partition_monitor_work), sink += (embed_u32)PartitionMonitorV.text[0]));

        // Serializer throughput: report MB/s over the JSON produced for the full 7-entry table.
        PartitionMonitorV.json_args.parts = table;
        PartitionMonitorV.json_args.count = count;
        PartitionMonitorV.json_args.out = buf;
        PartitionMonitorV.json_args.cap = EMBED_SIZEOF(buf);
        PartitionMonitor.json(partition_monitor_work);
        int jlen = PartitionMonitorV.n;
        PartitionMonitorV.json_args.parts = table;
        PartitionMonitorV.json_args.count = count;
        PartitionMonitorV.json_args.out = buf;
        PartitionMonitorV.json_args.cap = EMBED_SIZEOF(buf);
        DBENCH_BULK("protocore_partition_json (7 parts)", 20000, (jlen > 0 ? (embed_word)jlen : 1),
                    (PartitionMonitor.json(partition_monitor_work), jsink += PartitionMonitorV.n));

        (void)sink;
        (void)jsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("partition_monitor")
