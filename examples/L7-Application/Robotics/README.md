# Robotics - OPC UA for Robotics MotionDeviceSystem model

**Layer:** L7-Application · **Flags:** `PROTOCORE_ENABLE_OPCUA` + `PROTOCORE_ENABLE_ROBOTICS`

This makes the board an **OPC UA for Robotics** server.

**OPC 40010-1** ("OPC UA for Robotics - Part 1: Vertical Integration", VDMA / OPC Foundation) is the OPC
UA companion specification for industrial robots. It is the standard for how a motion device reports its
identity and its live motion state. Thus each OPC UA client reads the **same structure from each vendor**.
This example gives that model over OPC UA on TCP/4840, as the example **Umati** does for machine tools.

## What it exposes

A `MotionDeviceSystem` object under the Objects directory, with the standard OPC 40010-1 components (with
their BrowseNames):

```
MotionDeviceSystem
  MotionDevices (Folder)
    MotionDevice     Manufacturer, Model, ProductCode, SerialNumber, MotionDeviceCategory
      ParameterSet   OnPath, InControl, SpeedOverride
      Axes (Folder)
        Axis_1..N    ActualPosition, ActualSpeed, ActualAcceleration, MotionProfile
  Controllers (Folder)
    Controller       Manufacturer, Model, ProductCode, SerialNumber
      Software       Manufacturer, Model, SoftwareRevision
  SafetyStates (Folder)
    SafetyState
      ParameterSet   OperationalMode, EmergencyStop, ProtectiveStop
```

You fill a `RoboticsMotionDeviceSystem` structure, and update its live fields on each `loop()` from your
robot I/O. The server reads directly from it. `protocore_robotics_install(&mds)` binds the structure, and
registers the OPC UA Browse and Read resolver functions. That is all that is necessary. A build flag sets
the number of axes (`PROTOCORE_ROBOTICS_AXES`, default 6). Each bound axis becomes an `Axis_k` object with
its four live variables.

## What you teach

One model of the companion specification, and one structure. The values have the standard OPC 40010-1
BrowseNames. Thus a usual OPC UA client finds and reads them in the same way as on a real robot cell. It is
a **read-only model for monitors** (the robot reports, the client observes). It uses the OPC UA Binary
server of the example **OpcUa**.

## Configure and flash

1. Set `SSID` / `PASSWORD` at the top of `Robotics.ino`.
2. Build with both flags set (already in `build_opt.h` for the Arduino IDE):
    ```sh
    pio ci examples/L7-Application/Robotics --board esp32dev --lib "." \
      --project-option="build_flags=-DPROTOCORE_ENABLE_OPCUA=1 -DPROTOCORE_ENABLE_ROBOTICS=1 -DMAX_CONNS=2"
    ```
3. Flash, open Serial @115200, note the IP.

## Verify with an OPC UA client

Any OPC UA client works. With python `asyncua`:

```python
import asyncio
from asyncua import Client

async def main():
    async with Client("opc.tcp://<BOARD_IP>:4840") as c:
        objects = c.nodes.objects
        for system in await objects.get_children():            # MotionDeviceSystem
            print("System:", await system.read_browse_name())
            for folder in await system.get_children():         # MotionDevices / Controllers / SafetyStates
                print(" ", await folder.read_browse_name())

asyncio.run(main())
```

Browse from `Objects` to `MotionDeviceSystem`, then into `MotionDevices -> MotionDevice -> Axes ->
Axis_1 -> ActualPosition` and read it a few times - it tracks the simulated robot. UaExpert and
open62541 browse the same tree.

## Scope

The model has one MotionDevice / Controller / SafetyState, and `PROTOCORE_ROBOTICS_AXES` axes (the common
embedded robot). The names of the values are the names of OPC 40010-1. The model does not have the
**TypeDefinitions** or the **PowerTrains** of the companion specification. The server does not serve the
Robotics namespace in its `NamespaceArray` node, because that needs an array Variant in the base OPC UA
server. A usual OPC UA client still reads the structure, and reads each value by its BrowseName.
