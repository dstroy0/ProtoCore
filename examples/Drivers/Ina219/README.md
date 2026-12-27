# Ina219 - measure current and power

This example uses an **INA219** to measure how much **current** a circuit takes, and how much **power** it
uses, and not only the voltage. It writes the bus voltage, the current and the power once each second. This
text is for a person who is new to electronics. It is the base of each "how long does my battery last?" or
"why is this so hot?" test.

## Voltage vs. current vs. power

- **Voltage** (volts) is the electrical "pressure" - the Ads1115 example measures that.
- **Current** (amps) is how much electricity actually _flows_ through the circuit.
- **Power** (watts) is voltage x current: the energy that the circuit actually uses.

The current of your circuit flows through a small **shunt resistor**. The INA219 measures the current from
the very small voltage drop across that resistor. It combines the current with the bus voltage, and
reports the power.

## What you will need

- An **ESP32 board** with a USB cable.
- An **INA219** breakout board (from `Adafruit` or from a different company; most have a 0.1 ohm shunt).
- A small **load** to measure (an LED with a resistor, a small motor, another board).
- Jumper wires.

## Part 1 - Wire it up

Two connections are I2C; the other two put the board **in series** with the part that you
measure (all the current flows through it).

| INA219 pin | Connect to          | Why                       |
| ---------- | ------------------- | ------------------------- |
| `VCC`      | `3V3`               | powers the chip           |
| `GND`      | `GND`               | shared ground             |
| `SDA`      | GPIO **21**         | I2C data                  |
| `SCL`      | GPIO **22**         | I2C clock                 |
| `Vin+`     | your supply **(+)** | current enters here       |
| `Vin-`     | your load **(+)**   | ...and leaves to the load |

Thus the path is: **supply (+) -> `Vin+` -> [shunt] -> `Vin-` -> load (+) -> load (-) -> GND**. The
negative side of the load and the negative side of the supply share GND with the ESP32.

## Part 2 - Flash and measure

Open [`Ina219.ino`](Ina219.ino), upload, and open the Serial Monitor at **115200**:

```
INA219 ready
bus=5.008 V  current=42.100 mA  power=210 mW
```

Switch your load on and off (or change it) and watch the current and power change. That is a
real power meter you built.

## Where this fits

`Ina219.read_current_ua()` / `Ina219.read_power_uw()` (and `Ina219.read_bus_mv()`) give you the numbers as
integers in µA, µW and mV, with no floating point.

With them, you can log the power of a device over time, or publish it over **MQTT**. You can show the
battery discharge in a chart over **WebSocket**, or send an alert when a part takes too much current. The
Ads1115 example measures voltage, and this example measures the current and the power.

## Changing the range (shunt and LSB)

`Ina219.begin()` (with `Ina219V.begin_args.addr`, `.current_lsb_ua` and `.shunt_mohm`) sets the math.
The default values are `100` µA for each bit, and a shunt of `100` mΩ (0.1 ohm). They give a range of about
3.2 A, with a resolution of ~0.1 mA, which fits most breakout boards. If your board has a different shunt,
or you want a finer resolution over a smaller range, change those two numbers. The driver calculates the
calibration again for you.

## Troubleshooting

- **"INA219 not found".** Check `SDA`->21, `SCL`->22, and power. The default address is `0x40`;
  the `A0`/`A1` solder pads change it (thus you can monitor several supply lines at the same
  time).
- **The current reads 0 with a connected load.** The load must be _in series_ through `Vin+` -> `Vin-`,
  and not connected directly to your supply. Check the path above again.
- **The numbers have the wrong scale.** The shunt of your board is probably not 0.1 ohm. Set
  `Ina219V.begin_args.shunt_mohm` to match it.

## Build and run (PlatformIO)

The feature lives in the library. Thus its flag must reach the whole build:

```bash
pio ci examples/Drivers/Ina219 \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_INA219=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

The bus voltage register holds the voltage in its upper 13 bits, at 4 mV for each bit (`Ina219.bus_mv`
shifts and scales it). The shunt voltage register is a signed value, at 10 µV for each bit
(`Ina219.shunt_uv`).

To read the current and the power directly, the chip needs a **calibration** value. It comes from the
shunt resistance and the current LSB that you select. `Ina219.calibration()` calculates
`40960000 / (current_lsb_ua * shunt_mohm)` (thus 100 µA and 0.1 ohm give 4096). `Ina219.current_ua` /
`Ina219.power_uw` scale the raw registers. The power LSB is 20 times the current LSB.

The host test `native_ina219` covers all of that math. Only the register reads and writes run on the
ESP32.
