# 77. SEN0192 microwave motion sensor

Detect motion with a **DFRobot SEN0192** - a 10.525 GHz microwave Doppler sensor (`PROTOCORE_ENABLE_SEN0192`).
It is a 3-pin part (V / G / digital OUT). Its OUT line is active while it senses movement in its range,
which you can adjust. Different from a PIR, it works **through a thin enclosure that is not metal**. Ambient
light or temperature has no effect on it.

The sensor has no protocol, only one digital line. Thus `services/sensor/sen0192` tracks it as a **presence
signal with debounce**. Presence becomes active on motion. It stays active for `PROTOCORE_SEN0192_HOLD_MS`
after the last motion sample. Thus short gaps between Doppler returns do not make presence change again and
again. The presence state machine is pure, and the host test `native_sen0192` covers it.

Only the GPIO read touches hardware.

This sketch turns on the LED of the board while there is motion, and writes each detection over Serial.

## Wiring

| SEN0192 | ESP32                            |
| ------- | -------------------------------- |
| OUT     | GPIO `PROTOCORE_SEN0192_PIN` (4) |
| VCC     | 5V                               |
| GND     | GND                              |

The input pin, the hold time and the OUT polarity are **ServerConfig** values. Thus the pin assignment of a
driver is in one place. Set them with build flags, with no code change:

- `PROTOCORE_SEN0192_PIN` (default `4`) - the GPIO the OUT line is on
- `PROTOCORE_SEN0192_HOLD_MS` (default `2000`) - how long presence stays active after the last motion
- `PROTOCORE_SEN0192_ACTIVE_HIGH` (default `1`) - set `0` if the OUT of your module is high at rest and goes low on motion

## Build and flash

Enable the feature for the whole build (already in `build_opt.h` for the Arduino IDE). With PlatformIO:

```sh
pio ci examples/Drivers/Sen0192 --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SEN0192=1 -DMAX_CONNS=2"
```

Flash, open Serial @ 115200, and walk in front of the sensor:

```
SEN0192 microwave motion ready on GPIO4 - walk in front of it
[motion] DETECTED  (event #1)
[motion] clear
[motion] DETECTED  (event #2)
```

Adjust the range of the module with its potentiometer on the board (MIN makes it shorter, MAX makes it
longer, 2–16 m).
