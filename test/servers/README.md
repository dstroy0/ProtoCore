# Real-protocol interop harness

This directory holds the **interop peers**. They are small programs that test the device (with this
library) against _real reference implementations from a third party_ of each protocol. They do not test
only against a round trip in our own code. The project rule is: _verify against an authoritative independent
implementation_. These peers make that rule one easy command.

Why? A test can write a message with our code and read it with our code. Then the two sides can have the
same error. A test of the device with `net-snmp`, `mosquitto`, `pymodbus`, `aiocoap`, `asyncua` or
the `websockets` library proves real interop. When a real manager, broker or client accepts it, the wire
format is correct.

## What "client" and "server" mean here

A protocol has two ends. For each peer, **one end is the device** (your ESP32
running this library) and **the other end is the reference tool** this harness
runs. Two shapes:

- **The device is the server** (HTTP, WebSocket, SNMP agent, Modbus slave, CoAP
  server, OPC-UA server). The harness runs a reference **client** that connects
  to the device, tests it, and writes PASS/FAIL. You give it `--host` (the
  device IP).
- **The device is the client** (MQTT client, Modbus master, OPC-UA client). The
  harness runs a reference **server/broker** and waits; you point the device at
  the IP of this machine. These run until you press Ctrl-C.

```
 device-as-server:   [ ESP32 server ] <--- interop client (this harness) --- you
 device-as-client:   [ ESP32 client ] ---> interop server/broker (this harness)
```

## Install

```bash
pip install -r test/servers/requirements.txt
```

Two peers prefer a native binary on PATH (they are not Python packages):

| peer          | needs              | install                                             |
| ------------- | ------------------ | --------------------------------------------------- |
| `snmp`        | net-snmp CLI tools | `apt install snmp` / `choco install net-snmp`       |
| `mqtt-broker` | `mosquitto` broker | `apt install mosquitto` / `choco install mosquitto` |

`http` uses only the Python standard library. `snmp` falls back to the `pysnmp`
package and `mqtt-broker` to the `amqtt` broker (both in `requirements.txt`) when the
native tools are not on PATH. Thus those peers also work with only `pip` packages.

### Verified against hardware

The peers cover seven families. Each is against a real implementation from a third party: `http` (stdlib),
`ws` (`websockets`), `coap` (`aiocoap`), `modbus-client` (`pymodbus`), `snmp` (`pysnmp`), MQTT (device
client -> real `mosquitto`), and `opcua-client` (`asyncua`: connect and session, browse Objects, read
node). On a host that accepts inbound connections on 1883, `mqtt-broker --seconds N` does the MQTT check
locally.

## Usage

```bash
python test/servers/interop.py --list             # list every peer
python test/servers/interop.py <protocol> --help  # options for one peer
```

### Device-as-server peers (give them the device IP)

```bash
python test/servers/interop.py http  --host 192.168.1.85
python test/servers/interop.py ws    --host 192.168.1.85 --path /ws --echo
python test/servers/interop.py snmp  --host 192.168.1.85 --community public
python test/servers/interop.py coap  --host 192.168.1.85 --path /sensor
python test/servers/interop.py modbus-client --host 192.168.1.85 --unit 1
python test/servers/interop.py opcua-client  --host 192.168.1.85
```

Each writes a check list. It returns `0` when all checks pass, `1` on an interop FAIL, and `2` when a
dependency is not there.

### Device-as-client peers (point the device at this machine)

```bash
python test/servers/interop.py mqtt-broker   --port 1883     # device connects + publishes
python test/servers/interop.py modbus-server --port 502      # device master reads/writes
python test/servers/interop.py opcua-server  --port 4840     # device client reads
```

These run until Ctrl-C and print what the device does (e.g. the broker monitor
echoes every topic the device publishes).

## Pointing the device at a peer

For a peer where the device is the client, set the target host of the device to the LAN IP of this
machine. For a peer where the device is the server, flash the feature (`PROTOCORE_ENABLE_*`), read the IP
that it writes, and give it as `--host`.

## Adding a peer

Put a module in [`peers/`](peers/). It gives `NAME` / `HELP` / `add_args(parser)` / `run(args) -> bool` at
the module level, or a `PEERS` list of objects with those attributes (for a client and server pair). Add it
to `_MODULES` in [`interop.py`](interop.py).

Use the shared `Probe` from [`peers/_common.py`](peers/_common.py), and thus the output and the exit codes
stay the same in each peer. Use `require(...)` to fail with an install note, and not a traceback, when an
optional dependency is not there.
