# PartitionMonitor - a flash partition-map endpoint

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_PARTITION_MONITOR`

## What this example teaches

The flash of the ESP32 has a partition table (factory app, OTA, NVS, LittleFS, ...).
`protocore_partition_monitor_begin()` serves that table as JSON at `/partitions`. It gives the label, the
kind, the type and `subtype`, the flash offset and the size of each entry. It also gives the app slot that
runs now. It is a diagnostics endpoint with one call, it is useful with an OTA dashboard, and it needs no
special hardware.

**One call mounts the endpoint:**

```cpp
PartitionMonitorV.begin_args.path = "/partitions";
PartitionMonitor.begin(partition_monitor_work);
```

The handler reads the partition table from the ESP-IDF API, and writes it directly into the response (no
heap).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PARTITION_MONITOR=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/PartitionMonitor/PartitionMonitor.ino
```

```sh
curl http://<ip>/partitions   # JSON: labels, offsets, sizes, running slot
```

## Annotated source

The complete sketch ([`PartitionMonitor.ino`](PartitionMonitor.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file PartitionMonitor.ino
 * @brief Flash partition-map monitor endpoint (PROTOCORE_ENABLE_PARTITION_MONITOR).
 *
 * Serves the device's flash partition table as JSON at /partitions: each entry's
 * label, kind (factory / ota / nvs / littlefs / ...), type/subtype, flash offset,
 * size, and which app slot is currently running. Handy for diagnostics and OTA
 * dashboards - no special hardware needed.
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_PARTITION_MONITOR=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, then GET http://<ip>/partitions.
 */

#define PROTOCORE_ENABLE_PARTITION_MONITOR 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/storage/partition_monitor/partition_monitor.h"

static embed_u8 partition_monitor_work[16]; // the borrow an entry takes; PartitionMonitor never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    PartitionMonitorV.begin_args.path = "/partitions";
    PartitionMonitor.begin(partition_monitor_work);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
