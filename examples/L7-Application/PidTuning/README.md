# PidTuning - a PID control loop + the offline tuning workflow

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_CONTROL`

## What this example teaches

`services/system/control` is a PID controller that uses the FPU and no heap. To tune a PID by hand on the
hardware is slow and has risk. Thus this example shows the **offline** workflow. The device runs the loop
and records it, and you get the run as a CSV.

Then [`tools/pid_tune.py`](../../../tools/pid_tune.py) identifies the plant, and does a simulation of
possible gains. It gives you better `Kp/Ki/Kd`, with no tests on the motor.

**The control loop** runs at a fixed rate and records each step:

```cpp
float sp = setpoint_now(now);      // a square wave to excite the plant
float meas = plant_read();         // your sensor (ADC, encoder, ...)
float u = pid_update(&pid, sp, meas, dt);
plant_write(u, dt);                // your actuator (PWM, dshot, CiA 402 target, ...)
```

So it runs on **any ESP32 with no extra hardware**, `plant_read()`/`plant_write()`
here are a simulated process of the first order. To tune a real loop, replace those two
functions with your sensor read and actuator write - nothing else changes.

**The server gives the run as a CSV that describes itself**, at `GET /log.csv`. First is a `# pid ...`
metadata line, with the gains, the limits and the rate of the run. Thus the tuner needs no flags. Then come
the `t_s,setpoint,measurement,output,dt_s` columns.

## The tuning loop

```sh
curl http://<ip>/log.csv > run.csv                        # capture a run
python tools/pid_tune.py run.csv --autotune --png tune.png # identify + tune + plot
```

`pid_tune.py` does exactly the same PID as `control.c`: the derivative on the measurement, the
conditional anti-windup, and the limits on the output. Thus the simulation matches what the device
actually does. It writes the plant fit that it identifies, and a recommended gain set, for example:

```
log header: kp=1.5  ki=4  kd=0.05  out_min=0  out_max=50  dt=0.02
identified ARX plant  na=2 nb=2  ...  fit R^2=0.998
autotuned gains:  Kp=10.3  Ki=110  Kd=0
```

Change `KP` / `KI` / `KD` at the top of the sketch to the recommended values, and flash again. Then use
`GET /reset` to record a new run, and check it again. Other modes: `--sweep` (compare
0.5x / 1x / 2x the gains), or `--kp N --ki N --kd N` to simulate one set. The tuner
needs `numpy` (+ `matplotlib` for the plot, `scipy` for `--autotune`):
`python -m pip install numpy matplotlib scipy`.

**Tip.** The best identification comes from a run with real excitation. Here the setpoint is a square
wave, which gives steps to the plant, and thus the fit has a good condition. A loop that holds only one
setpoint gives the tuner little data.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_CONTROL=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/PidTuning/PidTuning.ino
```

Flash, open Serial @ 115200 for the IP, then run the tune loop above. `GET /` shows
the current gains + live state and the exact commands.
