# UdpTelemetry - fire-and-forget UDP telemetry

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_UDP_TELEMETRY`

## What this example teaches

For metrics at a high rate, you often do not want the cost or the backpressure of TCP. This builds an
InfluxDB line protocol record, and sends it to a collector over UDP once each second. It uses no heap. It
waits for no ACK, and does not send a record again. Point it at Telegraf or at the UDP listener of InfluxDB, or only at `nc -u -l 8094` to
see the packets.

**Set the destination once:**

```cpp
UdpTelemetryV.collector.addr = COLLECTOR_IP;
UdpTelemetryV.collector.port = COLLECTOR_PORT;
UdpTelemetry.begin(protocore_udp_telemetry_span());
```

**Build a line into a buffer that the caller owns, then send it.** `protocore_line_*` adds typed fields.
The `i` at the end of an integer, which InfluxDB uses, comes from the `_int`/`_uint` helper functions.
`protocore_udp_telemetry_write()` sends one datagram:

```cpp
char buf[PROTOCORE_UDP_TELEMETRY_BUF];
UdpTelemetryV.line.buf = buf;
UdpTelemetryV.line.cap = EMBED_SIZEOF(buf);
UdpTelemetryV.line.measurement = "esp32";
UdpTelemetry.measurement(protocore_udp_telemetry_span());
UdpTelemetryV.fields.key = "heap";
UdpTelemetryV.fields.u64 = ESP.getFreeHeap();
UdpTelemetry.field_uint(protocore_udp_telemetry_span());
UdpTelemetryV.fields.key = "rssi";
UdpTelemetryV.fields.i64 = protocore_physical_rssi();
UdpTelemetry.field_int(protocore_udp_telemetry_span());
UdpTelemetryV.fields.key = "temp";
UdpTelemetryV.fields.f32 = temperatureRead();
UdpTelemetryV.fields.decimals = 1;
UdpTelemetry.field_float(protocore_udp_telemetry_span());
UdpTelemetry.write(protocore_udp_telemetry_span());
```

There is no server here - the device is purely a telemetry source - so `loop()`
just casts on a timer.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_UDP_TELEMETRY=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/UdpTelemetry/UdpTelemetry.ino
```

```sh
nc -u -l 8094   # watch the line-protocol datagrams (set COLLECTOR_PORT to match)
```

## Annotated source

The complete sketch ([`UdpTelemetry.ino`](UdpTelemetry.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file UdpTelemetry.ino
 * @brief Fire-and-forget UDP telemetry cast (PROTOCORE_ENABLE_UDP_TELEMETRY).
 *
 * Builds an InfluxDB line-protocol record (`esp32 heap=...i,rssi=...i,temp=...`)
 * and casts it to a collector over UDP once a second - zero-heap, no ACK, no
 * retry. Point it at Telegraf/InfluxDB's UDP listener, or just watch the packets:
 *     nc -u -l 8094        # then run this sketch casting to your host:8094
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_UDP_TELEMETRY=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_UDP_TELEMETRY 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/udp_telemetry/udp_telemetry.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// Where the telemetry datagrams go (your collector's UDP host + port).
static const char *COLLECTOR_IP = "192.168.1.10";
static const embed_u16 COLLECTOR_PORT = 8094;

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

    UdpTelemetryV.collector.addr = COLLECTOR_IP;
    UdpTelemetryV.collector.port = COLLECTOR_PORT;
    UdpTelemetry.begin(protocore_udp_telemetry_span());
}

void loop()
{
    static embed_u32 last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        char buf[PROTOCORE_UDP_TELEMETRY_BUF];
        UdpTelemetryV.line.buf = buf;
        UdpTelemetryV.line.cap = EMBED_SIZEOF(buf);
        UdpTelemetryV.line.measurement = "esp32";
        UdpTelemetry.measurement(protocore_udp_telemetry_span());
        UdpTelemetryV.fields.key = "heap";
        UdpTelemetryV.fields.u64 = ESP.getFreeHeap();
        UdpTelemetry.field_uint(protocore_udp_telemetry_span());
        UdpTelemetryV.fields.key = "rssi";
        UdpTelemetryV.fields.i64 = protocore_physical_rssi();
        UdpTelemetry.field_int(protocore_udp_telemetry_span());
        UdpTelemetryV.fields.key = "temp";
        UdpTelemetryV.fields.f32 = temperatureRead();
        UdpTelemetryV.fields.decimals = 1;
        UdpTelemetry.field_float(protocore_udp_telemetry_span());
        UdpTelemetry.write(protocore_udp_telemetry_span());
        if (UdpTelemetryV.ok)
        {
            Serial.printf("cast: %s\n", buf);
        }
    }
}
```
