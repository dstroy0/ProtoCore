# Host examples (C, CMake, TAP)

Each example here is a program of the host in plain C. It runs the library and its own TCP/IP stack on a TAP
device of Linux. Each one is the twin of an example in [`examples/esp-idf/`](../esp-idf/README.md): the same
services, with the TAP device in place of Wi-Fi.

| Example                      | Twin of                                                               | Services                                           |
| ---------------------------- | --------------------------------------------------------------------- | -------------------------------------------------- |
| [`minimal/`](minimal/)       | [`esp-idf/minimal`](../esp-idf/minimal/)                              | HTTP on TCP port 80, one route                     |
| [`Industrial/`](Industrial/) | [`esp-idf/Industrial_ESPIDF`](../esp-idf/Industrial_ESPIDF/README.md) | HTTP dashboard, Modbus TCP on 502, SNMP on UDP 161 |

The program takes the address 10.77.0.2/24 on the TAP device. The host side of the device has 10.77.0.1/24.
The stack claims its address with the probes of RFC 5227 first, and so the first reply comes some seconds
after the start.

## What you need

- Linux, with the `tun` module (`/dev/net/tun`).
- CMake 3.16 or later, a build tool that CMake can drive, and a C11 compiler.
- The libraries under `include/`: `git submodule update --init`.

## Build and run

From the root of the repository:

```sh
cmake -S examples/host/minimal -B build/host/minimal -G Ninja
cmake --build build/host/minimal

sudo ip tuntap add dev pctap0 mode tap user "$(id -un)"
sudo ip addr add 10.77.0.1/24 dev pctap0
sudo ip link set pctap0 up

build/host/minimal/minimal pctap0 &
curl http://10.77.0.2/
```

For the industrial example, use `Industrial` in place of `minimal`. Then:

```sh
curl http://10.77.0.2/
snmpget -v2c -c public 10.77.0.2 1.3.6.1.2.1.1.1.0
snmpget -v2c -c public 10.77.0.2 1.3.6.1.4.1.49374.10.0
```

A Modbus TCP client reads the input register 0 (the uptime in seconds) and writes the holding register 0 (the
setpoint). The dashboard shows the setpoint.

## How the build works

[`host_example.cmake`](host_example.cmake) holds the build that the examples share. The `CMakeLists.txt` of
an example sets its `PROTOCORE_ENABLE_*` features as CMake options, and then includes it. The options decide
which modules of `src/` the build has, and the program links each of them. The device answers of the host
come from [`test/core_setup/hal/host`](../../test/core_setup/hal/host/).

The program has one thread. Each loop moves the clock of the stack to the monotonic clock of the host. Then
it runs one pass of the stack (`protocore_net_pass`), and then the server (`handle`).

## The test

The **Host Examples** CI job builds each example, makes the TAP device, and runs
[`check_host_example.py`](check_host_example.py). The check sends one request to each service and compares
the reply with what the example gives:

```sh
python3 examples/host/check_host_example.py minimal build/host/minimal/minimal
```
