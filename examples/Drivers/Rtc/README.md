# Rtc - give your ESP32 a battery-backed clock

An ESP32 loses the date and the time each time that it loses power. This example adds a **real-time clock
(RTC)**. That is a very small chip with its own coin cell battery, which can count the time for years.
Thus the board knows the correct time **at the moment of its boot, with no internet**. This text is for a
person who is new to electronics. It is a good first project for `soldering` and wiring.

## Why bother?

With no clock, an ESP32 that has just started thinks that it is 1970, until it can get to a time server.
That breaks each function that needs the time: the time of a log line, a TLS certificate check, and a
scheduled task.
On an offline network there may be no time server at all. A ~$2 RTC module (a **DS3231** is the
accurate, popular choice; a **DS1307** also works) solves the problem permanently.

## What you will need

- An **ESP32 board** + your WiFi details.
- A **DS3231** (or DS1307) RTC module and a **CR2032** coin cell for it.
- Four jumper wires (the module talks over **I2C**, a simple 2-wire bus).

## Part 1 - Wire it up (4 wires)

| RTC module pin | ESP32 pin   |
| -------------- | ----------- |
| `VCC`          | `3V3`       |
| `GND`          | `GND`       |
| `SDA`          | GPIO **21** |
| `SCL`          | GPIO **22** |

(21/22 are the default I2C pins of the ESP32. If your board uses different pins, change
`Wire.begin(SDA, SCL)`. The driver calls plain `Wire.begin()`.) Put the coin cell into the
module, and thus it counts the time with no power from the board.

## Part 2 - Flash and watch it learn the time

Open [`Rtc.ino`](Rtc.ino), set your `SSID`/`PASSWORD`, upload, and open the Serial Monitor
at **115200**. On a **new** module, you see:

```
RTC at boot: 0 (not set yet)
IP: 192.168.1.174
RTC set from NTP: 1783197559     <- it fetched the real time once and wrote it to the chip
[time] now=1783197559 source=rtc
```

The clever part: the first time the board reaches the internet it reads the correct time from
NTP and **writes it into the RTC chip**. From then on the RTC is the source of truth.

## Part 3 - Pull the plug (the whole point)

Disconnect the ESP32, wait a short time, and connect it again **with WiFi off or not available**. This
time it already knows the time, from the chip and its battery:

```
RTC at boot: 1783197612 (battery-backed time!)
```

It needs no network. An RTC gives you this.

## Where this fits

`protocore_time_now()` asks your registered time sources, with the best first. Here the RTC is source #1.
Thus your whole application only calls `protocore_time_now()`, and gets a good time offline.

For the full chain, add GPS and upstream NTP: **GPS (best) -> RTC (offline) -> NTP**. Then give the result
to the NTP server, and it serves the time to your whole LAN. See the [`UbloxGnss`](../UbloxGnss) and
[`NtpServer`](../../L7-Application/NtpServer) examples.

## Troubleshooting

- **`RTC at boot: 0` each time, also after a set.** The coin cell is not there, it is empty, or it is in
  the wrong direction. The chip cannot count the time without it. Also check that the SDA wire and the
  SCL wire are not in the wrong positions.
- **No RTC line comes out, or the RTC never gets a set.** The board cannot see the chip on I2C. Check
  `VCC`/`GND` again, and check that SDA->21, SCL->22. A quick I2C scanner sketch should find a
  device at address `0x68`.
- **Time is off by whole hours.** An RTC (as NTP) holds **UTC**. Apply your time zone in your
  own code when you show it.

## Build and run (PlatformIO)

The feature lives in the library. Thus its flags must reach the whole build:

```bash
pio ci examples/Drivers/Rtc \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_RTC=1 -DPROTOCORE_ENABLE_TIME_SOURCE=1 -DPROTOCORE_ENABLE_NTP=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flags from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

The DS1307/DS3231 store the time in seven **BCD** registers (each nibble is one decimal digit)
at I2C address `0x68`. `Rtc.read_epoch()` reads those seven bytes. `Rtc.regs_to_epoch()` converts them into a Unix
time stamp. It knows the 12/24-hour encoding, the leap years, and the clock halt and century bits of the
chip. `Rtc.set_epoch()` does the reverse, to set the chip.

All the date math uses integers and no heap. The host test `native_rtc` covers the conversions across the
2000-2099 range, with a round trip, and also past the 32-bit limit of 2038. Only the register read and
write touch I2C.
