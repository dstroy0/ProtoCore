# PackML - the OMAC packaging-machine state model over HTTP

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_PACKML`

## What this example teaches

**PackML** (OMAC / ISA-88) is the state model of packaging and process machines. With it, a line
controller can command and monitor each machine in the same way, usually over OPC UA. **ISA-TR88.00.02**
defines it ("Machine and Unit States: An Implementation Example of ISA-88", ISBN 978-1-64331-224-8).
`services/machine_tool/packml` is a pure implementation of it in fixed BSS: a state engine, and a
PackTags service that it owns. This sketch runs it as a simulated machine and serves it over HTTP.

The machine lives in one of **17 states**. Seven are stable **wait** states (the machine waits for a
command or condition): `Stopped(2)`, `Idle(4)`, `Execute(6)`, `Held(11)`, `Suspended(5)`,
`Complete(17)`, `Aborted(9)`. Ten are temporary **`Acting`** states, which go to
the next state by themselves when their action ends: `Resetting`, `Starting`, `Holding`, `Unholding`, `Suspending`, `Unsuspending`,
`Completing`, `Stopping`, `Aborting`, `Clearing`. The numbers are the ISA-TR88.00.02
`StateCurrent` wire values. Thus a PackTags `Status.StateCurrent` needs no translation.

Commands drive the transitions. **Stop** and **`Abort`** are valid in almost all states. `Abort` goes
from each state into the fault branch, and Stop goes into the shutdown branch. The other commands are for
specific states:

```
Stopped --Reset--> Resetting --SC--> Idle --Start--> Starting --SC--> Execute
Execute --(run done)--> Completing --SC--> Complete --Reset--> Resetting --> Idle
Execute --Hold--> Holding --SC--> Held --Unhold--> Unholding --SC--> Execute
Execute --Suspend--> Suspending --SC--> Suspended --Unsuspend--> Unsuspending --SC--> Execute
any --Abort--> Aborting --SC--> Aborted --Clear--> Clearing --SC--> Stopped
any --Stop--> Stopping --SC--> Stopped
```

`SC` is State-Complete: the machine signals that the action of the `Acting` state is complete. The pure
engine is three functions and two test functions:

```cpp
PackMlState s = PackMlState::STOPPED;
s = protocore_packml_command(s, PackMlCommand::RESET);   // -> Resetting  (invalid command -> unchanged)
s = protocore_packml_state_complete(s);                  // -> Idle       (acting states auto-advance)
s = protocore_packml_command(s, PackMlCommand::START);   // -> Starting
s = protocore_packml_state_complete(s);                  // -> Execute
s = protocore_packml_execute_complete(s);                // -> Completing (production run finished)
protocore_packml_command_valid(s, PackMlCommand::HOLD);  // is a command legal here?
protocore_packml_is_acting(s);                           // transient (auto-advancing) vs wait state?
```

Above the engine, the **owned service** (`protocore_packml_svc_*`) holds the PackTags that a real machine
reports. They are the current state and unit mode, `MachSpeedActual`, and the `ProdProcessedCount` /
`ProdDefectiveCount` production counters. They also include the `StateCurrentTime` / `AccTimeSinceReset`
timer values. Thus the sketch only sends commands and reads a status snapshot.

## Run it

No hardware other than the ESP32. `loop()` does a simulation of the "machine". Each `Acting` state completes
after a short time, and the machine makes a unit each second in the Execute state. Endpoints:

```
GET /packml            -> live PackTags JSON
GET /packml/reset      GET /packml/start     GET /packml/stop
GET /packml/hold       GET /packml/unhold    GET /packml/suspend
GET /packml/unsuspend  GET /packml/abort     GET /packml/clear   GET /packml/complete
```

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PACKML=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/PackML/PackML.ino
```

Flash, then drive it:

```
$ curl http://192.168.1.42/packml
{"stateCurrent":2,"state":"Stopped","unitMode":1,"machSpeedActual":0.0,...}
$ curl http://192.168.1.42/packml/reset      # Stopped -> Resetting -> (dwell) -> Idle
$ curl http://192.168.1.42/packml/start      # Idle -> Starting -> Execute
$ curl http://192.168.1.42/packml            # now Execute, counters climbing
{"stateCurrent":6,"state":"Execute","unitMode":1,"machSpeedActual":120.0,"prodProcessedCount":7,...}
$ curl http://192.168.1.42/packml/complete   # end the run -> Completing -> Complete
```

An illegal command in the current state answers `409` with `"accepted":false` and leaves the state
put (e.g. `start` while `Stopped`).

## Annotated source

The complete sketch is [`PackML.ino`](PackML.ino). The state engine and the service are in
[`src/services/machine_tool/packml/packml.h`](../../../src/services/machine_tool/packml/packml.h). The model
of 17 states, the `StateCurrent` numbers, the command set and the transitions obey ISA-TR88.00.02. It is a
pure codec, and the host test `native_packml` covers it.

A real installation gives the same PackTags over OPC UA. Here they go over the HTTP server of the library.
Use it with the [Umati](../Umati/README.md), [HaasMdc](../HaasMdc/README.md) and Fanuc FOCAS machine tool
examples.
