# Ld2410 - sense people with a mmWave radar

This example makes an **HLK-LD2410** radar module a person detector. The LED on the board comes on when a
person is near, and the Serial Monitor shows the distance to the person. This text is for a person who is
new to electronics. It is a good first project for `soldering` and wiring.

## What makes this radar special?

A PIR ("passive infrared") motion sensor only sees you when you _move_, and not through
anything. The LD2410 is a **24 GHz `mmWave` radar**. It sends radio waves to you, and measures the
echo. Thus it can find:

- A **moving** target (you, when you go past), and
- A **stationary** target (you, when you sit completely still). It senses the very small motion of your
  chest when you take air in and out.

It works in complete darkness. It is not a camera, and thus it records no images. It senses through thin
plastic or a thin wall. A module costs only a few dollars.

## What you will need

- An **ESP32 board** with a USB cable.
- An **HLK-LD2410** (or LD2410B / LD2410C) radar module.
- Four jumper wires.

## Part 1 - Wire it up (4 wires)

The module talks over a **UART** (a simple 2-wire serial link: one wire each way).

| LD2410 pin   | ESP32 pin    | Why                                     |
| ------------ | ------------ | --------------------------------------- |
| `VCC` / `5V` | `5V` / `VIN` | power (the module regulates it to 3.3V) |
| `GND`        | `GND`        | ground                                  |
| `TX` / `OUT` | GPIO **16**  | radar talks -> ESP32 listens (RX)       |
| `RX`         | GPIO **17**  | ESP32 talks -> radar listens (TX)       |

The two data wires **cross over**. The TX of the module goes to the RX of the ESP32, and the reverse. If
the UART2 of your board is on different pins, change `RADAR_RX` / `RADAR_TX` at the top of
[`Ld2410.ino`](Ld2410.ino).

## Part 2 - Flash and wave your hand

Open the sketch, upload, and open the Serial Monitor at **115200**. Wave your hand or walk in
front of the module and you will see the onboard LED turn on and lines like:

```
LD2410 radar ready - wave a hand in front of it
[radar] moving            distance= 84cm  moving= 84cm/72  static=  0cm/0
[radar] stationary        distance=112cm  moving=  0cm/0   static=112cm/38
[radar] clear             distance=  0cm  moving=  0cm/0   static=  0cm/0
```

- **distance** is how far away the detected person is, in centimeters.
- The number after each distance (`/72`, `/38`) is the **signal energy** (0-100) - how strong
  and confident the detection is.
- The line comes out only when the state **changes**. Thus you can still read the monitor. The LED always
  shows the current state.

Now stay completely still. A low cost PIR sensor decides that you left. The LD2410 still senses you as a
**stationary** target. That is the important point.

## Where this fits

`Ld2410.poll()` does the decode of each radar frame. `Ld2410.present()` and `Ld2410.distance_cm()` give
you a yes/no and a distance.

From here, a real project is a short step. Publish the presence over **MQTT**, push it to a live web page
over **WebSocket**, or give it to the **preempt queue** (Foundation examples). Then a presence event can
preempt other work. This is the pattern "read a low cost breakout board, and connect it to the network".
The GPS, RTC and fieldbus sensor examples use the same pattern.

## Engineering mode (per-gate energies)

The sketch calls `Ld2410.set_engineering()` with `on = true`, which asks the module for more detail. The
radar divides its range into nine **gates** (distance bins), and reports the energy in each.

Those values go into `moving_gate_energy[0..8]` and `static_gate_energy[0..8]` of the report that
`Ld2410.last()` gives. They are useful to adjust the sensitivity at each distance, or to draw a small bar
chart. Give `false` for the simpler report.

## Troubleshooting

- **Nothing comes out, or always "clear".** Check that the two data wires **cross over** (module TX ->
  GPIO 16, module RX -> GPIO 17), and that the module has power. The UART of the LD2410 runs at
  **256000 baud**, and the sketch sets that for you. Do not change the Serial Monitor baud (115200), which
  is only for the messages that the sketch writes.
- **It detects "ghosts" when no person is there.** A moving fan, moving cloth or metal reflects the radar.
  Point it at the area that you want to monitor, and away from moving objects.
- **The LED is the wrong way (on when clear).** On some boards, the LED is on when the pin is low. Change
  `HIGH` / `LOW` in the sketch, or use a different GPIO.

## Build and run (PlatformIO)

The feature lives in the library. Thus its flag must reach the whole build:

```bash
pio ci examples/Drivers/Ld2410 \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_LD2410=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

The LD2410 sends a framed report ~10 times each second. It has a fixed **header** (`F4 F3 F2 F1`), a
length, the data and an end mark (`F8 F7 F6 F5`). Serial data can arrive in parts across reads, or with
noise.

Thus `Ld2410.stream_push()` puts each frame together again, one byte at a time. It finds the header, reads
the length, collects exactly that number of bytes, and checks the end mark. Then `Ld2410.parse_report()`
takes out the state, the distances, the energies and (in engineering mode) the value of each gate.

It is a buffer of fixed size with **no heap**, and it **finds the next frame again** when it loses a byte.
The host test `native_ld2410` covers the frame decoder. Only the UART read and write run on the ESP32.
