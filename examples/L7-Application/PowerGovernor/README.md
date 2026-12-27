# PowerGovernor - clock the SoC to what the work, the die, and the supply allow

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_POWER_MGMT`

## What this example teaches

`services/radio_power` owns the radio and `services/sleep_sched` decides how long to sleep. Neither
owns the SoC itself, which is where the rest of the power budget goes. `services/power_mgmt` answers
one question every tick: what should the CPU clock be right now.

| Input              | Effect                                                                     |
| ------------------ | -------------------------------------------------------------------------- |
| load               | busy work gets the ceiling; an idle server drops to the floor              |
| die temperature    | a hot part clocks down, with a lower threshold to restore                  |
| brownout reset     | come up at the floor for a settle window instead of re-collapsing the rail |
| unused peripherals | a build with no BLE hands back the Bluetooth power domain                  |

The order of priority is the design: **brownout is first, then thermal, then load**. A board that cannot
hold its supply must not get a higher clock only because it is busy. A hot board must not get it either.

## The feedback loop is the API

The throttle flag of the previous tick goes back into the next call:

```cpp
Power.brownout(protocore_power_mgmt_span());
PowerV.plan_args.brownout_boot = PowerV.ok;
PowerV.plan_args.cfg = &g_cfg;
PowerV.plan_args.load_pct = sample_load_pct();
PowerV.plan_args.temp_c = g_temp;
PowerV.plan_args.since_boot_ms = now;
PowerV.plan_args.was_throttled = g_plan.throttled;
Power.decide(protocore_power_mgmt_span());
PowerPlan p = PowerV.plan;
PowerV.out_args.plan = &p;
Power.apply(protocore_power_mgmt_span());

g_plan = p;
```

Give `false` there, and you get a governor with one threshold, which oscillates.

## Verified on hardware

**HW-verified (2026-07-19)** on an **ESP32-S3** with its real internal die sensor.

Boot and idle scaling:

```
released the Bluetooth power domain
boot clock: 240 MHz, die 36 C
clock -> 80 MHz (throttled=0 recovering=0 die=37 C)     <- idle server drops itself 240 -> 80
```

Load scaling over HTTP, with the physical answer of the die:

```
idle          {"cpu_mhz":80, "throttled":false,"recovering":false,"temp_c":36}
GET /busy     {"cpu_mhz":240,"throttled":false,"recovering":false,"temp_c":38}   <- +2 C under load
after         {"cpu_mhz":80, "throttled":false,"recovering":false,"temp_c":37}
```

## Thermal: what the hardware taught us

At idle, the die is near 35 C. Thus to make the real sensor actually cross the limits, a test build moves
them to `hot=37 / cool=35`. The trace of each tick:

```
clock -> 240 MHz (throttled=0 die=35 C)
clock ->  80 MHz (throttled=1 die=37 C)     <- engages at exactly temp_hot_c
clock -> 240 MHz (throttled=0 die=35 C)     <- releases at exactly temp_cool_c
clock ->  80 MHz (throttled=1 die=37 C)
```

The hysteresis is exact. It starts at 37, stops at 35, and never stops at 36. But it still oscillates, and
the reason is important:

**The hysteresis band must be wider than the temperature change that the clock change itself causes.**
On this S3, a change from 240 to 80 MHz makes the die ~2 C cooler in one 500 ms tick. The change back up
makes it hotter by the same value. With a 2 C band, the effect of the throttle itself moves the die back
across the release limit. Thus the oscillation continues, also when the compare is correct.

Thus the default is `hot=80 / cool=70`: a 10 C band, much wider than the change. Adjust the two
values together, and not one at a time.

### What is not covered here

The host test `native_power_mgmt` covers the brownout recovery, but no hardware test causes a brownout. A
real brownout needs a bench supply that can make the rail voltage go down when you want. The detection
side is live: the code reads `esp_reset_reason()` at boot, and holds the result. The host test covers the
policy that it gives the result to.

## Routes

| HttpRoute | What it does                                                           |
| --------- | ---------------------------------------------------------------------- |
| `/power`  | `{"cpu_mhz":80,"throttled":false,"recovering":false,"temp_c":36}`      |
| `/busy`   | reports full load for 5 s so the clock can be watched climb and settle |

## Tunables

| Flag                          | Default | Meaning                                           |
| ----------------------------- | ------- | ------------------------------------------------- |
| `PROTOCORE_POWER_MHZ_MAX`     | 240     | clock when there is work to do                    |
| `PROTOCORE_POWER_MHZ_MIN`     | 80      | clock when idle, throttled, or recovering         |
| `PROTOCORE_POWER_BUSY_PCT`    | 40      | load at/above which the ceiling is used           |
| `PROTOCORE_POWER_TEMP_HOT_C`  | 80      | throttle at/above this die temperature            |
| `PROTOCORE_POWER_TEMP_COOL_C` | 70      | release at/below - keep the band wide (see above) |
| `PROTOCORE_POWER_RECOVER_MS`  | 10000   | floor-clock hold after a brownout reset           |

A part with no usable internal sensor (classic ESP32) reports `(-32767 - 1)`. The governor reads that as "no
value", and not as very cold. Thus it never starts a throttle, and never stops one with no signal.

## Build footprint

| Board    | Flash           |
| -------- | --------------- |
| ESP32-S3 | 911,323 B (69%) |

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_POWER_MGMT=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/PowerGovernor/PowerGovernor.ino
```
