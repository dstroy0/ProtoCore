# Pca9685 - drive 16 servos or LEDs from two wires

This example uses a **PCA9685** board to control a servo motor. It moves the servo smoothly from one end to
the other, and back. It uses only the two I2C wires of the ESP32. The same board drives up to **16** servo
motors or LEDs at the same time. People use it to build robot arms, robots with legs and large LED
displays.

This text is for a person who is new to electronics. It is a good first project for `soldering`
and wiring.

## What does the PCA9685 do?

A smooth motor or LED needs **PWM** (pulse-width modulation). PWM turns the power on and off very fast,
and the _fraction_ of the on time sets the position or the brightness. The ESP32 can do some PWM channels
itself. But the PCA9685 adds **16 dedicated 12-bit PWM channels** with their own precise timer. Thus the
ESP32 does less work, and you can connect more boards in a chain. A servo,
specifically, reads a pulse about every 20 ms (**50 Hz**); a pulse of ~1.5 ms means "center".

## What you will need

- An **ESP32 board** with a USB cable.
- A **PCA9685** 16-channel servo board (from `Adafruit` or from a different company).
- A small **servo motor** (SG90 or equivalent).
- A **separate 5-6 V power supply** for the servo (batteries or a wall adapter) - see the
  warning below.
- Jumper wires.

## Part 1 - Wire it up

The board talks over **I2C** and has a separate power input for the motors.

| PCA9685 pin  | Connect to   | Why                                      |
| ------------ | ------------ | ---------------------------------------- |
| `VCC`        | `3V3`        | powers the chip's logic                  |
| `GND`        | `GND`        | shared ground                            |
| `SDA`        | GPIO **21**  | I2C data                                 |
| `SCL`        | GPIO **22**  | I2C clock                                |
| `V+` (screw) | 5-6 V supply | powers the **servos** (not from the ESP) |

Plug the servo onto the **channel 0** 3-pin header (match the colors: brown/black = GND, red =
V+, yellow/orange = signal).

**Do not power a servo from the 3V3 pin of the ESP32.** A servo that moves can pull much more current
than the board can supply. That causes a brownout, and the ESP32 starts again. Use the `V+` screw
terminal with its own supply, and connect the two grounds together.

## Part 2 - Flash and watch it sweep

Open [`Pca9685.ino`](Pca9685.ino), upload, and open the Serial Monitor at **115200**:

```
PCA9685 ready - sweeping the servo on channel 0
```

The servo should sweep from one end to the other and back, continuously. Move the servo to a
different channel header and change `SERVO_CH` in the sketch to match.

## Where this fits

`Pca9685.set_servo_us()` sets the position of a servo by its pulse width. `Pca9685.set_pwm()` sets a raw
12-bit duty cycle, which is good to make an LED less bright.

With it, you can drive a servo from a web page, from a slider over **WebSocket**, or from a schedule. That
is the idea "connect the network to the real world", but as an **output**. The sensor examples read
values, and this example moves parts.

## Dimming LEDs instead

An LED does not care about servo pulses - it just wants a duty cycle. Wire an LED (through a
resistor) to a channel and call `protocore_pca9685_set_pwm(channel, 0, level)` where `level` is 0
(off) to 4095 (full brightness). `PCA9685_FULL_ON` / `PCA9685_FULL_OFF` switch a channel fully on
or off with no PWM at all.

## Troubleshooting

- **"PCA9685 not found".** Check `SDA`->21, `SCL`->22, and `VCC`/`GND`. The default address is
  `0x40`; the six solder pads on the board change it (thus you can connect many boards in a
  chain).
- **The ESP32 starts again when the servo moves.** That is the usual sign of servo power from the ESP32.
  Give each servo its own supply on `V+`, and share the ground.
- **The servo makes a noise, or does not get to the ends.** Servo motors are different. Make the range
  larger or smaller: change the `500` / `2500` µs limits in the sketch (some need 1000-2000).

## Build and run (PlatformIO)

The feature lives in the library. Thus its flag must reach the whole build:

```bash
pio ci examples/Drivers/Pca9685 \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PCA9685=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

The PCA9685 makes PWM from a 25 MHz oscillator, divided by a **PRESCALE** value. `Pca9685.prescale()`
calculates it as `round(25e6 / (4096 * freq)) - 1` (thus 50 Hz -> 121).

Each channel has a 12-bit **ON** count and a 12-bit **OFF** count, at register `0x06 + 4 * channel`. A
servo pulse of _N_ µs becomes an OFF count of `N * 4096 * freq / 1e6` (`Pca9685.us_to_count`).
`Pca9685.set_pwm_bytes` puts the 5-byte I2C write together.

The host test `native_pca9685` covers all of that math and the register encoding, with the full on and
full off flag. Only the I2C writes run on the ESP32.
