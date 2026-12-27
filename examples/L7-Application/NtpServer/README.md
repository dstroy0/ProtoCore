# NtpServer - make your ESP32 the clock for your whole network

This makes a low cost ESP32 an **NTP time server**. Other computers, each camera, each PLC and other devices on your network can ask it "what time is it?".
Then they set their own clocks from it. They can do this also when your
network has **no internet at all**. This text is for a person who is completely new to it.

The time is more important than people think. With a correct time, the time of each log line agrees, and
each TLS certificate is valid. Scheduled jobs start on time, and you can trust the security logs. On an isolated
or offline network, there is usually nothing to get the time from. This example gives a time source.

---

## Where does the ESP32 get the time? (a fallback chain)

The ESP32 can't invent the time - it has to learn it from somewhere. This example tries two
sources, best first, and serves whichever is available:

1. **A GPS receiver (best).** GPS satellites send the time of an atomic clock, at no cost, with no
   internet. They send it to each place under open sky. This is the best source for an offline site. When a GPS module has
   a connection and a fix, the ESP32 serves **stratum 1**. In NTP, that means "I am a primary reference
   clock".
2. **The internet NTP pool (fallback).** If there is no GPS fix yet but the device _does_
   have internet, it falls back to `pool.ntp.org`.

`protocore_time_now()` asks the sources in priority order, and returns the first good answer. Thus you
get GPS when it has a lock, and the internet pool when it does not, with no gap.

```
  GPS module ──(NMEA)──▶  ESP32  ◀──(fallback)── pool.ntp.org
                           │
                           ▼  serves NTP on UDP/123
        your PCs, cameras, PLCs, other ESP32s ...
```

---

## What you will need

- An **ESP32 board** + USB cable, the Arduino IDE or PlatformIO, and your WiFi details.
- **Optional but recommended: a GPS module** (any NMEA GPS - NEO-6M/7M/8M, etc., ~`$8`).
  Without one, the example still works with the internet fallback.

---

## Part 1 - (Optional) Wire up the GPS module

A GPS module speaks a simple text protocol called **NMEA 0183** over a serial wire. You only
need three wires:

| GPS module pin | connect to ESP32                         |
| -------------- | ---------------------------------------- |
| `VCC`          | `3V3` (or `5V`)                          |
| `GND`          | `GND`                                    |
| `TX`           | GPIO **16** (`GPS_RX_PIN` in the sketch) |

That is all. The sketch only listens to the GPS, and thus its `RX` needs no connection. Give the module a
clear view of the sky. The first fix can take one or two minutes. A LED that goes on and off usually means
"fix acquired". If you use different pins, change `GPS_RX_PIN` at the top of the sketch.

No GPS? Skip this part - the internet fallback covers you.

---

## Part 2 - Flash it

Open [`NtpServer.ino`](NtpServer.ino), set your `SSID` and `PASSWORD`, upload, and open
the Serial Monitor at **115200**. You will see:

```
IP: 192.168.1.174
NTP server listening on UDP/123 (point your devices at this IP)
[ntp] epoch=1783197559 source=ntp
```

`source=ntp` means it uses the internet fallback; once your GPS gets a fix it flips to
`source=gps`. `epoch` is the current time in seconds since 1970 (a big number that ticks up).

---

## Part 3 - Point another device at it and check

Use the ESP32's IP from the Serial Monitor. From another computer on the same network:

- **Linux / macOS:** `sntp -d 192.168.1.174` (or `ntpdate -q 192.168.1.174`)
- **Windows:** `w32tm /stripchart /computer:192.168.1.174 /dataonly /samples:3`

You should get a time back that matches the wall clock. To actually _sync_ a Linux box to it,
add `server 192.168.1.174 iburst` to `/etc/chrony/chrony.conf` (or `/etc/ntp.conf`) and
restart the service; on Windows, `w32tm /config /manualpeerlist:192.168.1.174 /syncfromflags:manual /update`.

---

## Troubleshooting

- **`source=none-yet` forever.** No GPS fix _and_ no internet. Give the GPS a sky view, or
  connect the ESP32 to a network that can reach `pool.ntp.org`.
- **The other computer times out.** Many home routers **isolate wireless devices** from each
  other ("AP/client isolation"); then a client cannot get to the ESP32. Turn that off, or put
  the device that asks on a wired port. (A router almost never blocks UDP port 123 itself, as it does for
  email.)
- **GPS shows the wrong time by a whole number of hours.** GPS/NTP work in **UTC**; that is
  correct. Each client applies its own time zone. The server always serves UTC, as it should.

---

## Build and run (PlatformIO)

The feature lives in the library. Thus its flags must reach the whole build:

```bash
pio ci examples/L7-Application/NtpServer \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_NTP_SERVER=1 -DPROTOCORE_ENABLE_TIME_SOURCE=1 -DPROTOCORE_ENABLE_NMEA0183=1 -DPROTOCORE_ENABLE_NTP=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flags from `build_opt.h` beside the sketch automatically.)

---

## How it works (for the curious)

`NtpServer.begin()` (with `NtpServerV.begin_args.stratum` and `.refid`) binds UDP/123 through the UDP
service of the transport of the library. It answers each 48-byte NTP request from `protocore_time_now()`.
It sends back the transmit time stamp of the client, and thus the client can measure the round trip
delay.

The time comes from the **time sources** that you register with
`protocore_time_source_add(name, priority, fn)`. Here they are a GPS parser (priority 1) and the SNTP
client (priority 2). The GPS parser reads standard `$GPRMC` sentences with the `nmea0183` codec, which uses
no heap. It takes the UTC time and date, and converts them to a Unix time stamp.

Each buffer has a fixed size, with no heap. The host test `native_ntp_server` checks the response against
the RFC 5905 wire format.
