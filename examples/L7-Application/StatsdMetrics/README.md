# StatsdMetrics - send live numbers from your ESP32 to a metrics dashboard

This example makes your ESP32 **report measurements**, such as "free memory is 210 KB" or "I answered a
request", to a metrics collector. Thus you can look at graphs of your device over time. This text is for a
person who is new to monitors, and it needs no knowledge of them.

## What is a "metric", and what is StatsD?

A **metric** is just a named number you record over and over: a temperature, a count of
requests, how long something took. Collect them over time, and you can draw a graph. Then you can
see a trend: "the free memory goes down slowly", or "the traffic is highest at noon".

**StatsD** is a very small and very popular format to send those numbers. Each metric is one
short line of text sent over the network:

```
esp32.heap.free:210000|g      <- a gauge: "the value right now is 210000"
esp32.loops:1|c               <- a counter: "add 1 to a running total"
esp32.loop.work_ms:3|ms       <- a timing: "that took 3 milliseconds"
```

The `|g`, `|c`, `|ms` on the end says what kind of number it is. That is all of the protocol.
Many tools know it: **Telegraf**, **Graphite/StatsD**, **Datadog**, and more.

There are two ways to get metrics from a device. A collector can **ask** the device for them, as the
Prometheus `/metrics` example does. Or the device can **push** them itself. StatsD
is the push way - great when your device is behind a home router and nothing on the internet
can reach in to ask it.

## What you will need

- An **ESP32 board** + your WiFi details.
- A **collector** on your network that listens for StatsD. Easiest options:
    - **Just watch the raw lines** (no install): on any computer run `nc -u -l 8125` - it
      prints every StatsD line the ESP32 sends. Perfect for a first look.
    - **A real dashboard:** [Telegraf](https://docs.influxdata.com/telegraf/) with an
      `[[inputs.statsd]]` block feeding InfluxDB + Grafana, or the classic StatsD + Graphite.

## Set it up

1. Find your collector computer's IP address and make sure it is on the same network.
2. Open [`StatsdMetrics.ino`](StatsdMetrics.ino), and set `SSID`, `PASSWORD` and `STATSD_HOST` (the IP of
   the collector). Leave `STATSD_PORT` at **8125** (the StatsD standard).
3. Upload and open the Serial Monitor at **115200**. You will see `pushed metrics` every 10
   seconds.
4. On the collector, watch them arrive (`nc -u -l 8125` shows lines like
   `esp32.heap.free:210000|g|#device:esp32-demo`).

The `|#device:esp32-demo` on the end is a **tag** - an optional label (here set once in
`protocore_statsd_begin`) that lets your dashboard group metrics by device. A plain StatsD collector
ignores it, and Datadog/Telegraf use it.

## Put your own numbers in

The API is one call for each metric. Put these calls where the event that you want to count occurs:

```cpp
embed_u8 *const work = protocore_statsd_span();

StatsdV.metric.name = "orders.placed"; // a counter (how often)
StatsdV.metric.rate_milli = 1000u;     // 100u tells the server that you send 1 in 10
StatsdV.value.i64 = 1;
Statsd.count(work);

StatsdV.metric.name = "tank.level_pct"; // a gauge (the current value)
StatsdV.value.i64 = level;
Statsd.gauge(work);

StatsdV.metric.name = "connections"; // nudge a gauge up or down
StatsdV.value.i64 = 1;
Statsd.gauge_delta(work);

StatsdV.metric.name = "sensor.read_ms"; // how long something took
StatsdV.value.ms = elapsed;
Statsd.timing(work);

StatsdV.metric.name = "unique.users"; // count distinct values
StatsdV.value.member = client_id;
Statsd.set(work);
```

## Troubleshooting

- **Nothing arrives at the collector.** StatsD sends UDP with no answer, and thus the ESP32
  never knows if a datagram arrived. Check `STATSD_HOST` again, and check that the collector listens on UDP 8125. Also, many home routers **isolate wireless clients** from each other. If the
  collector is on WiFi too, put it on a wired port or disable that isolation.
- **Numbers look wrong in the graph.** A gauge (`|g`) is the value _at this time_. A counter
  (`|c`) is a _total_ that the collector adds up for each interval. Select the correct type for your data.

## Build and run (PlatformIO)

The feature lives in the library. Thus the flag must reach the whole build:

```bash
pio ci examples/L7-Application/StatsdMetrics \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_STATSD=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

`protocore_statsd_begin(host, port, tags)` stores the target and optional global tags in fixed BSS.
Each `protocore_statsd_*` call writes the value as text itself. It does not use the `printf` float/64-bit
format, which needs more support on some targets. It builds the `name:value|type[|@rate][|#tags]` line
with the pure function `protocore_statsd_format()`. It sends the line with the UDP service of the
transport (`Udp.client->sendto`), and uses no heap.
