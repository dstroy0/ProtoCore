# Ads1115 - measure voltages precisely with a 16-bit ADC

This example reads an analog voltage with an **ADS1115**, and writes it once each second. An ADC
("analog-to-digital converter") turns a real voltage into a number that the ESP32 can use. The voltage can
come from a battery, a knob, or a light or temperature sensor. The ADS1115 does it much more precisely
than the ADC of the ESP32. This text is for a person who is new to electronics. It is a good first project
for `soldering` and wiring.

## Why not just use the ESP32's ADC?

The ESP32 has a built-in ADC, but it is noisy, not very linear, and only about 12-bit. The
ADS1115 is **16-bit**, and much more accurate. It has a **programmable gain**. With a high gain, it
measures very small signals (down to a ±0.256 V range). With a low gain, it measures up to ±6.144 V. It is
on the I2C bus, and thus it uses none of the analog pins of the ESP32.

## What you will need

- An **ESP32 board** with a USB cable.
- An **ADS1115** breakout board (from `Adafruit` or from a different company).
- Something to measure: a **potentiometer** (a knob) is perfect for a first test, or a battery.
- Jumper wires.

## Part 1 - Wire it up

The board talks over **I2C** and has four analog inputs (AIN0..AIN3).

| ADS1115 pin | ESP32 pin   | Why                          |
| ----------- | ----------- | ---------------------------- |
| `VDD`       | `3V3`       | power                        |
| `GND`       | `GND`       | ground                       |
| `SDA`       | GPIO **21** | I2C data                     |
| `SCL`       | GPIO **22** | I2C clock                    |
| `ADDR`      | `GND`       | sets the address to **0x48** |

For a first test, wire a **potentiometer**: its two outer pins to `3V3` and `GND`, and its
middle pin (the sliding contact) to **`AIN0`**. Now, when you turn the knob, the voltage on AIN0 changes
from one end to the other.

Keep the measured voltage between 0 and about 4 V here (the ±4.096 V gain), and never above the `VDD`
of the board. To measure a higher voltage (such as a 12 V battery), use a resistor divider.

## Part 2 - Flash and read

Open [`Ads1115.ino`](Ads1115.ino), upload, and open the Serial Monitor at **115200**:

```
ADS1115 ready - reading AIN0 at +/-4.096 V full scale
AIN0 = 1.650 V
AIN0 = 2.980 V
```

Turn the knob, and the voltage follows it smoothly, with a resolution of 1 mV.

## Where this fits

`Ads1115.read_uv()` (with `Ads1115V.read_uv_args`) gives you the voltage of a channel in **µV**, as an
integer, and thus with no floating point.

With it, you can log the charge of a battery, or read a sensor that gives a voltage. You can also publish
the value over **MQTT** or on a web page. That is the pattern "read a low cost breakout board, and connect
it to the network". The RTC, radar, touch pad and SHT3x examples use the same pattern. To measure small
signals, change `ADS1115_GAIN_1` to a higher gain. For the plain 16-bit count, use `Ads1115.read_raw()`.

## Troubleshooting

- **It always reads 0 or the full scale.** Check `SDA`->21, `SCL`->22 and the power. Also check that the
  part that you measure shares **GND** with the ESP32. Confirm the input is on AIN0 (channel 0).
- **"read failed".** A bus error - usually a loose wire or the wrong address (`ADDR` to `GND` is
  `0x48`; to `VDD` it is `0x49`). An I2C scanner should find it.
- **The number is not stable.** Long wires with no shield get noise. A potentiometer that you connect
  directly is the best first test.

## Build and run (PlatformIO)

The feature lives in the library. Thus its flag must reach the whole build:

```bash
pio ci examples/Drivers/Ads1115 \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ADS1115=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

A read of the ADS1115 is two I2C transfers. Write the 16-bit **configuration register** to start a
conversion, then read the 16-bit **conversion register**.

`Ads1115.config_single()` builds that configuration word from the bit fields of the data sheet. They are
the start bit, the channel multiplexer, the gain, the `single-shot` mode, the data rate and the disabled
comparator. Thus `ch0, ±4.096 V, 128 SPS` becomes `0xC383`.

The result is a signed 16-bit number across the full scale range. `Ads1115.raw_to_uv()` scales it to µV
(for ±4.096 V, that is 125 µV for each count). The host test `native_ads1115` covers both. Only the two
register transfers run on the ESP32.
