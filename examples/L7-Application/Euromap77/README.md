# Euromap77 - OPC UA for injection moulding machines (IMM <-> MES)

**Layer:** L7-Application · **Flags:** `PROTOCORE_ENABLE_OPCUA` + `PROTOCORE_ENABLE_EUROMAP77`

This makes the board an **EUROMAP 77** server for an injection molding machine (IMM).

**EUROMAP 77** is the OPC UA companion specification for an IMM that talks to a MES. It has the number
**OPC 40077**, and its shared types come from **EUROMAP 83** / OPC 40083. It is the standard for how an
IMM reports its identity, its status and the live production counters of the active job. Thus each OPC UA
/ MES client reads the **same structure from each machine vendor**.

This example gives that model over OPC UA on TCP/4840. It is for the plastics industry what the examples
**Umati** (machine tools) and **Robotics** are for their industries.

## What it exposes

An `IMM_MES_Interface` object under the Objects directory, with the standard EUROMAP 77 components (with
their BrowseNames):

```
IMM_MES_Interface
  MachineInformation  Manufacturer, Model, SerialNumber, ProductCode, HardwareRevision,
                      SoftwareRevision, DeviceRevision, ManufacturerUri
  MachineStatus       IsPresent, MachineMode
  Jobs
    ActiveJob         JobName, JobDescription, Material, ProductName, MouldId, ExpectedCycleTime,
                      NumCavities, NominalParts
    ActiveJobValues   JobCycleCounter, MachineCycleCounter, LastCycleTime, AverageCycleTime,
                      JobPartsCounter, JobGoodPartsCounter, JobBadPartsCounter, JobStatus
```

You fill an `EmImm` structure, and update its live fields on each `loop()` from your machine I/O. The
server reads directly from it. `protocore_em77_install(&imm)` binds the structure, and registers the OPC UA
Browse and Read resolver functions. That is all that is necessary. The production counters are **UInt64**,
because EUROMAP 77 defines them as 64-bit values. The server sends them with the UInt64 encoding of the
OPC UA Variant.

## What you teach

One model of the companion specification, and one structure. The values have the standard EUROMAP 77
BrowseNames. Thus a usual OPC UA / MES client finds and reads them in the same way as on a real IMM. It is
a **read-only model for monitors** (the machine reports, the MES observes). It uses the OPC UA Binary
server of the example **OpcUa**.

## Configure and flash

1. Set `SSID` / `PASSWORD` at the top of `Euromap77.ino`.
2. Build with both flags set (already in `build_opt.h` for the Arduino IDE):
    ```sh
    pio ci examples/L7-Application/Euromap77 --board esp32dev --lib "." \
      --project-option="build_flags=-DPROTOCORE_ENABLE_OPCUA=1 -DPROTOCORE_ENABLE_EUROMAP77=1 -DMAX_CONNS=2"
    ```
3. Flash, open Serial @115200, note the IP.

## Verify with an OPC UA client

Any OPC UA client works. With python `asyncua`:

```python
import asyncio
from asyncua import Client

async def main():
    async with Client("opc.tcp://<BOARD_IP>:4840") as c:
        for iface in await c.nodes.objects.get_children_descriptions():   # IMM_MES_Interface
            print("Interface:", iface.BrowseName.Name)

asyncio.run(main())
```

Browse from `Objects` to `IMM_MES_Interface`, then into `Jobs -> ActiveJobValues -> JobCycleCounter` and
read it a few times. It goes up as the simulated machine runs. UaExpert and open62541 browse the same
tree; the UInt64 counters decode without narrowing.

## Scope

The model has one IMM with its active job (the common MES feed of one machine). The names of the values are
the names of EUROMAP 77. The model does not have the **TypeDefinitions**, the methods or the file/dataset
transfer of the companion specification. It also does not have the arrays with more than one element
(InjectionUnits, `Moulds`). A usual OPC UA client still reads the structure, and reads each value by its
BrowseName. As for Umati / Robotics, each server build has one active companion model, because they share
the one OPC UA read and browse handler.
