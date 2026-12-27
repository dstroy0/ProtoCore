# Sht3x - measure temperature and humidity

This example reads a **Sensirion SHT3x** sensor (SHT30 / SHT31 / SHT35), and writes the temperature and
the humidity once each second. This text is for a person who is new to electronics. It is a good first
project for `soldering` and wiring. Most weather stations and room monitors start from this sensor,
because it is small, accurate and low in cost.

## Why this sensor?

Many low cost sensors drift, or give wrong values. The factory does the calibration of the SHT3x, and it also sends a
**checksum** (a CRC-8) with each value. This example checks it. Thus a loose wire comes out correctly as
"checksum failed", and not as a wrong number that looks correct. That is a good habit to learn early.

## What you will need

- An **ESP32 board** with a USB cable.
- An **SHT3x** breakout board (often sold as **GY-SHT31**, or on a `Qwiic`/STEMMA board).
- Four jumper wires.

## Part 1 - Wire it up (4 wires)

The sensor talks over **I2C** (two shared data wires).

| SHT3x pin   | ESP32 pin   | Why       |
| ----------- | ----------- | --------- |
| `VIN`/`3V3` | `3V3`       | power     |
| `GND`       | `GND`       | ground    |
| `SDA`       | GPIO **21** | I2C data  |
| `SCL`       | GPIO **22** | I2C clock |

Most breakout boards fix the address at **0x44**. If your board connects the `ADDR` pin to `3V3`, the
address is `0x45`. Then change `Sht3xV.begin_args.addr = 0x44`.

## Part 2 - Flash and read

Open [`Sht3x.ino`](Sht3x.ino), upload, and open the Serial Monitor at **115200**:

```
SHT3x ready
temp=22.417 C   humidity=41.882 %
temp=22.430 C   humidity=41.905 %
```

Blow on the sensor, and the humidity goes up quickly. Hold it between your fingers, and the temperature
goes up. The ESP32 calculates those numbers from the raw 16-bit values of the sensor, after the checksum
passes.

## Where this fits

`Sht3x.read()` (with `Sht3xV.read_args.temp_mc` and `.rh_mpct`) gives you the temperature and the
humidity in **thousandths**. Thus `22417` means 22.417 C, and `41882` means 41.882 %RH. Integers use no
heap, and need no floating point format.

From here, a real project is a short step. Serve the value on a web page, publish it over **MQTT**, show it
in a chart over **WebSocket**, or push it to **StatsD**. This is the pattern "read a low cost breakout
board, and connect it to the network". The RTC, radar and touch pad examples use the same pattern.

## Troubleshooting

- **"SHT3x not found".** Check `SDA`->21, `SCL`->22, power, and whether your board is at `0x44`
  or `0x45`. An I2C scanner sketch should find it.
- **"read failed (checksum or bus error)".** Usually a loose wire, or a wire that is too long.
  That message shows that the CRC does its work: the sketch rejects the value, and does not trust it.
- **The humidity reads high or low near walls, or near your mouth.** That is real. The sensor measures the
  air directly at its surface. After you touch it, give it a few seconds to become stable.

## Build and run (PlatformIO)

The feature lives in the library. Thus its flag must reach the whole build:

```bash
pio ci examples/Drivers/Sht3x \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SHT3X=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

A `single-shot` measurement command (`0x2400`) tells the SHT3x to measure. ~15 ms later, it returns six
bytes. They are a 16-bit temperature word and its CRC, then a 16-bit humidity word and its CRC.

`Sht3x.crc8()` calculates each checksum again. That is the Sensirion CRC-8: polynomial 0x31, with a start
value of `0xFF`. Its documented check value, `0xBEEF` -> `0x92`, is one of the unit tests. `Sht3x.parse()`
rejects the whole value when one of the two fails.

The raw values convert linearly: `T = -45 + 175 * raw / 65535`, `RH = 100 * raw / 65535`. The math uses
integers in thousandths, and thus there is no floating point. The host test `native_sht3x` covers all of
that. Only the command write and the read of six bytes run on the ESP32.
