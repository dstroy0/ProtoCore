# Mpr121 - twelve touch buttons from one little chip

This example uses an **MPR121** capacitive touch chip, to make wires or copper pads into touch keys. Touch a
pad, and the Serial Monitor shows which one. Hold a pad, and the LED on the board comes on. This text is for
a person who is new to electronics. It is a good first project for `soldering` and wiring. You can even use
pieces of aluminum foil, or fruit, as the keys.

## How does "capacitive touch" work?

Your body holds a tiny electrical charge. When your finger comes near a pad, it changes how much
charge that pad can hold (its _capacitance_). The MPR121 measures that change on twelve pads at
the same time. It tells the ESP32 over **I2C** exactly which pads you touch, with no moving parts and no
visible keys. It is the same idea as the touch keys on an elevator or a microwave oven.

## What you will need

- An **ESP32 board** with a USB cable.
- An **MPR121** breakout board (from `Adafruit`, or from a different company).
- Six jumper wires, plus a wire (or foil, or a coin) for at least one touch pad.

## Part 1 - Wire it up

The chip talks over **I2C** (two shared data wires) and has an address pin.

| MPR121 pin  | ESP32 pin   | Why                          |
| ----------- | ----------- | ---------------------------- |
| `VIN`/`3V3` | `3V3`       | power                        |
| `GND`       | `GND`       | ground                       |
| `SDA`       | GPIO **21** | I2C data                     |
| `SCL`       | GPIO **22** | I2C clock                    |
| `ADDR`      | `GND`       | sets the address to **0x5A** |

Then run a wire from a pad labeled **`0` .. `11`** (ELE0..ELE11) to something you will touch -
a bare wire end, a square of foil, a drawing pin, or a piece of fruit.

## Part 2 - Flash and touch

Open [`Mpr121.ino`](Mpr121.ino), upload, and open the Serial Monitor at **115200**. You
should see:

```
MPR121 ready - touch a pad (ELE0..ELE11)
electrode 0 touched
electrode 0 released
electrode 3 touched
```

Touch and release a pad, and the matching line comes out. The LED on the board is on while you hold a pad.
That is a working touch pad with 12 keys.

## Where this fits

`Mpr121.read_touched()` gives you a 12-bit mask, with one bit for each electrode. `Mpr121.is_touched()`
tests one.

From here, you can build a real project. Examples are a touch pad that sends a code over **HTTP**, a set
of light switches published over **MQTT**, or a musical "fruit piano". This is the pattern "read a low
cost breakout board, and connect it to the network". The RTC, radar and GPS examples use the same pattern.

## Reading raw values (for tuning)

In addition to the on/off mask, `Mpr121.read_filtered()` returns the raw 10-bit capacitance value of one
electrode. Watch that number go up as your finger comes near. That is the way to select better **touch /
release limits** (the default values are 12 / 6).

The library builds the whole register start sequence: the reset, the default NXP filter values, the
limits and the electrode enable. The host test `native_mpr121` checks those exact bytes.

## Troubleshooting

- **"MPR121 not found".** Check `SDA`->21, `SCL`->22, power, and the `ADDR` pin. `ADDR` to `GND`
  is address `0x5A`; to `3V3` it is `0x5B`. An I2C scanner sketch should find the chip.
- **Touches trigger by themselves, or never trigger.** Long pad wires pick up noise. Keep them
  short to start, and remember the pad senses a finger that is _near_ it. A hard press is not necessary.
- **The LED is the wrong way (on at rest).** On some boards, the LED is on when the pin is low. Change
  `HIGH` / `LOW` in the sketch, or use another GPIO.

## Build and run (PlatformIO)

The feature lives in the library. Thus its flag must reach the whole build:

```bash
pio ci examples/Drivers/Mpr121 \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MPR121=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

The MPR121 reports a 16-bit status word. Bits 0-11 are the twelve electrodes. Bit 12 is a combined
"proximity" electrode, and bit 15 is a fault flag for too much current.
`Mpr121.touched()` takes only the 12 electrode bits from that word. `Mpr121.word10()` takes the 10-bit
filtered and baseline values of the chip.

The start of the chip is a fixed list of register writes. They are a soft reset, the default filter and
analog front end values of NXP AN3944, and a touch and release limit for each electrode. The last write
is the electrode configuration register, which starts the chip.

`Mpr121.build_init()` gives that whole list as `(register, value)` byte pairs. The host test checks each
byte. Only the actual register read and write run on the ESP32.
