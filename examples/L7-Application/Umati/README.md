# Umati - OPC UA for Machine Tools (umati) MachineTool model

**Layer:** L7-Application · **Flags:** `PROTOCORE_ENABLE_OPCUA` + `PROTOCORE_ENABLE_UMATI`

This makes the board a **umati** machine tool server.

umati ("universal machine technology interface", VDW /
OPC Foundation, **OPC 40501-1**) is the OPC UA companion specification for machine tools. It is the
standard for how a machine reports its identity and its live state. Thus each umati / OPC UA client reads
the **same structure from each vendor**. This example gives that model over OPC UA on TCP/4840.

## What it exposes

A `MachineTool` object under the Objects directory, with the standard umati components (with the
BrowseNames of OPC 40501-1):

```
MachineTool
  Identification   Manufacturer, Model, SerialNumber, YearOfConstruction, SoftwareRevision,
                   ProductInstanceUri
  Monitoring
    MachineTool    OperationMode, PowerOnDuration
    Channel        ChannelState, FeedOverride, RapidOverride, ActiveProgram
    Spindle        RotationSpeed, OverrideValue, IsRotating
    Axis_X/Y/Z     ActualPosition
  Production       ActiveProgram, ProducedPartCount
  Notification     ActiveMessage, Severity
```

You fill a `UmatiMachineTool` structure, and update its live fields on each `loop()` from your machine I/O.
The server reads directly from it. `protocore_umati_install(&mt)` binds the structure, and registers the OPC
UA Browse and Read resolver functions. That is all that is necessary.

## What you teach

One model of the companion specification, and one structure. The values have the standard umati
BrowseNames. Thus a usual OPC UA client finds and reads them in the same way as on a real CNC. It is a
**read-only model for monitors** (the machine reports, the client observes). It uses the OPC UA Binary
server of the example **OpcUa**.

## Configure and flash

1. Set `SSID` / `PASSWORD` at the top of `Umati.ino`.
2. Build with both flags set (already in `build_opt.h` for the Arduino IDE):
    ```sh
    pio ci examples/L7-Application/Umati --board esp32dev --lib "." \
      --project-option="build_flags=-DPROTOCORE_ENABLE_OPCUA=1 -DPROTOCORE_ENABLE_UMATI=1 -DMAX_CONNS=2"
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
        for machine in await objects.get_children():          # MachineTool
            print("Machine:", await machine.read_browse_name())
            for comp in await machine.get_children():          # Identification / Monitoring / ...
                print(" ", await comp.read_browse_name())

asyncio.run(main())
```

Browse from `Objects` to `MachineTool`, then into `Monitoring -> Spindle -> RotationSpeed` and read it
a few times - it tracks the simulated machine. UaExpert and the umati dashboard browse the same tree.

## Scope

The model has one Channel / Spindle and three linear axes (the common embedded machine). The names of the
values are the names of OPC 40501-1. The model does not have the full **TypeDefinitions** of the companion
specification. The server does not serve the MachineTool namespace in its `NamespaceArray` node, because
that needs an array Variant in the base OPC UA server. A usual OPC UA client still reads the structure, and
reads each value by its BrowseName.
