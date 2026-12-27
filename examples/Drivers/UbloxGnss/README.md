# UbloxGnss - read a GPS as text (NMEA) and binary (UBX) on one wire

This example reads a **u-blox GNSS module** (the popular **GT-U7**, or a NEO-6/7/8/M8). It writes your
position, the satellite count and the firmware version of the receiver to the Serial Monitor.

It shows the two languages of a u-blox receiver on the same UART: **NMEA** sentences that a person can
read, and compact **UBX** binary frames. It also shows how the library reads both, and _answers_ in UBX.

## Two languages on one wire

Every u-blox GPS streams two things at once over its serial pin:

- **NMEA 0183** - ASCII lines like `$GPGGA,123519,4807.038,N,...` that each GPS sends. Easy to read,
  but not compact.
- **UBX** - the own **binary** format of u-blox: `B5 62 <class> <id> <length> <payload> <checksum>`.
  It is compact. It is the only way to **configure** the receiver, or to get the **NAV-PVT** fix, which
  has the position, velocity and time in one frame.

The two formats share the same wire, byte by byte. The demultiplexer of this sketch
(`protocore_ubx_stream_feed`) separates them. It gives each complete UBX frame, with a correct checksum, to
the UBX decoder. It gives each other byte to a usual NMEA line reader.

## "Accept and send"

The sketch does both directions:

- **Send** (at boot): it asks the receiver for its version (`UBX-MON-VER` poll). It turns on the binary
  position fix (`UBX-CFG-MSG`, to turn on `UBX-NAV-PVT`).
- **Accept** (all the time): it writes the version string, the configuration **ACK**, the binary
  **NAV-PVT** fix, and each NMEA **GGA** line.

## What you will need

- An **ESP32 board** with a USB cable.
- A **u-blox GT-U7** (or NEO-6M/7M/8M) GPS module with its antenna.
- Four or five jumper wires, and a **clear view of the sky** (GPS does not work well in a house).

## Part 1 - Wire it up

The module talks over a **UART** (two data wires, crossed over):

| GPS pin | ESP32 pin   | Why                                   |
| ------- | ----------- | ------------------------------------- |
| `VCC`   | `3V3`       | power                                 |
| `GND`   | `GND`       | ground                                |
| `TX`    | GPIO **16** | GPS talks -> ESP32 listens (RX)       |
| `RX`    | GPIO **17** | ESP32 talks -> GPS listens (TX)       |
| `PPS`   | GPIO **4**  | 1 pulse/second (optional; timing use) |

The data wires **cross**: GPS `TX` -> ESP32 RX (GPIO 16), GPS `RX` -> ESP32 TX (GPIO 17). This sketch
needs the `RX` wire only because it **sends** UBX. A sketch that only reads does not need it. If the
second UART of your board is on different pins, change `GNSS_RX` / `GNSS_TX` at the top of
[`UbloxGnss.ino`](UbloxGnss.ino).

**On a development board with `TX`/`RX` printed on a header:** those pins are the UART0 of the chip, and
they connect to the USB serial console. Do **not** put the GPS there, or it interferes with the console. Use
plain GPIO numbers such as 16/17.

## Part 2 - Flash and watch

Upload, open the Serial Monitor at **115200**, and give the antenna a view of the sky. You will see:

```
=== PC u-blox GNSS (NMEA + UBX) ===
sent: UBX-MON-VER poll + UBX-NAV-PVT enable
UBX MON-VER sw="EXT CORE 1.00 (59842)"
UBX ACK-ACK for 06 01
NMEA GGA fix=0 sats=0 lat= lon=
UBX NAV-PVT fix=0 sats=4 lat=0.0000000 lon=0.0000000 alt=0.00m pps=0
...
UBX NAV-PVT fix=3 sats=9 lat=48.1173000 lon=11.5167000 alt=545.40m pps=12
NMEA GGA fix=1 sats=9 lat=4807.038N lon=01131.000E
```

- The **MON-VER** line proves that your `send` worked: the receiver answered a UBX poll.
- The **ACK-ACK** line proves the receiver accepted the `UBX-NAV-PVT` enable.
- `fix=0` means **no satellite fix yet** (cold start, or in a house). When `fix` becomes `2` or `3`, the
  latitude and longitude come in, and the **PPS** pin starts its pulses (the counter goes up).

Outside, the first fix can take from 30 seconds to a few minutes.

## Where this fits

This is the pattern "read a low cost breakout board, and connect it to the network", which the library
uses in many examples. From here, give the fix to the **Time Source** feature (GPS is a stratum-1 clock).
Or serve it to a web page over **WebSocket**, or become an **NTP server** with the GPS time (see the
NtpServer example).
For RTK with an accuracy of some centimeters, the **NtripCaster** example streams RTCM3 corrections.

## Troubleshooting

- **Nothing comes out, or `parsed` stays 0.** Check that the two data wires **cross over** (GPS TX -> GPIO
  16), and that the module has power. Also check that the baud matches (`GNSS_BAUD`, default 9600; some
  modules start at 38400).
- **NMEA comes out, but no `UBX MON-VER`.** The `send` wire (GPS RX -> ESP32 TX GPIO 17) has no connection,
  or the UBX protocol of the module is off. NMEA alone still proves the reception.
- **`fix=0` all the time.** GPS needs a view of the sky. Move the antenna to a window, or outside.

## Build and run (PlatformIO)

The codec functions are in the library. Thus the flags must get to the whole build:

```bash
pio ci examples/Drivers/UbloxGnss \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_NMEA0183=1 -DPROTOCORE_ENABLE_UBX=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flags from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

A UBX frame is two sync bytes (`B5 62`), and a class and id that name the message. Then come a
little-endian payload length, the payload, and a two-byte **Fletcher checksum** over all of the bytes
between.

`protocore_ubx_stream_feed` is a state machine that reads one byte at a time. It finds the sync bytes,
reads the length, and collects exactly that number of payload bytes while it calculates the checksum. It
gives a frame only when the checksum matches. Else it finds the next sync bytes again.

Each byte that is not part of a UBX frame goes directly through. Thus a usual NMEA line reader runs on
the other bytes. The build is the reverse. `protocore_ubx_build` puts a payload in a frame, and adds the
checksum. `protocore_ubx_build_poll` sends the empty "please send me this message" request.

All of it has a fixed size, with **no heap**. The host test `native_ubx_codec` covers it, against the
published u-blox poll frames. Only the UART read and write run on the ESP32. See [`src/services/timing_position/ubx/ubx.h`](../../../src/services/timing_position/ubx/ubx.h) and
[`src/services/timing_position/nmea0183/nmea0183.h`](../../../src/services/timing_position/nmea0183/nmea0183.h).
