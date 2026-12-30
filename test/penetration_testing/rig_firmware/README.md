# ESP32-S3 test-rig firmware

The **target firmware** for the network attack tool (`../pc_pentest.py`) and the JTAG performance profile
harness. It starts the server with a large feature set. It gives the oracle endpoints that the tools need.
Thus each attack and each benchmark runs against a real device.

This is a standalone PlatformIO project that uses the library from the repo root
(`lib_deps = symlink://../..`). It is **reproducible**. Thus you can build each run again, byte for byte,
and you can trace each bug that it finds to an exact build.

## What it exposes

| HttpRoute                                  | Purpose                                                                 |
| ------------------------------------------ | ----------------------------------------------------------------------- |
| `GET /`                                    | liveness baseline                                                       |
| `GET /health`                              | `{"heap":<free>}` - the determinism-oracle heap source                  |
| `GET /diag` `GET /stats` `GET /metrics`    | feature snapshot + heap (auto-detection + oracle)                       |
| `GET /bench`                               | cycle-accurate CCOUNT microbench of hot pure ops (JSON)                 |
| `POST /api/echo`                           | body echo (upload / smuggling surface)                                  |
| `GET /secure`                              | Basic-auth protected (`rig` / `admin` / `admin`)                        |
| `GET /ws` (WebSocket), `GET /events` (SSE) | upgrade surface                                                         |
| `GET /mqtt/probe?host=&port=`              | device-as-client MQTT trigger (connect out + sub/pub) for the attack    |
| `GET /probe` `/current` `/sample`          | MTConnect agent (ANSI/MTC1.4): devices + streams XML; sample from/count |
| `POST /redis/parse`                        | RESP reply-parser fuzz surface (runs resp_parse on the POST body)       |
| `GET /redis/probe?host=&port=`             | device-as-Redis-client (connect out + PING/SET/GET) for interop         |
| `/dav` (WebDAV, RFC 4918)                  | Share of the flash filesystem (OPTIONS/PROPFIND/PUT/COPY/...)           |
| CoAP UDP/5683 (RFC 7252)                   | `/info` `/hello` `/echo` + `.well-known/core`; Observe + Block-wise     |
| SNMP UDP/161 (v1/v2c, RFC 1157/3416)       | MIB-II system group + a private free-heap Gauge32; Get/GetNext/GetBulk  |
| OPC UA TCP/4840 (IEC 62541)                | handshake + SecureChannel + Session + Read/Write/Browse (ns=1 objects)  |
| Modbus TCP/502 (Modbus App Protocol)       | slave with 16 holding regs + coils/inputs; FC 1-6/15/16 + exceptions    |

The features that the build turns on (see `platformio.ini`):

- DIAG, STATS, METRICS, AUTH (+lockout), FILE_SERVING, RANGE, ETAG, ACCEPT_THROTTLE, CSRF.
- WEBDAV (`/dav` share of the flash), COAP (+OBSERVE +BLOCK on UDP/5683), SNMP (v1/v2c agent on UDP/161).
- OPCUA (Binary server on TCP/4840), MODBUS (TCP slave on :502).
- MQTT (3.1.1 client codec, only for `/bench`, with no broker connection).
- MTCONNECT (ANSI/MTC1.4 agent: `/probe` `/current` `/sample`).
- WEBSOCKET + SSE, which are on by default, and WS_DEFLATE (`permessage-deflate` on `/ws`).

## Hardware: W5500 SPI Ethernet (both rigs)

**Board: ESP32-S3-DevKitC.** Each of the two rig boards has a WIZnet **W5500** SPI Ethernet module, to
verify the wired link on hardware. That is the SPI Ethernet path, which is different from the WiFi station
start above. Bus: **HSPI**.

| W5500 signal | ESP32-S3 GPIO | Note                                      |
| ------------ | ------------- | ----------------------------------------- |
| SCS (CS)     | **GPIO 7**    | chip select                               |
| RST          | **GPIO 5**    | reset                                     |
| INT          | **GPIO 6**    | interrupt                                 |
| SCLK         | GPIO 12       | HSPI clock (ESP32-S3-DevKitC default) [1] |
| MOSI         | GPIO 11       | HSPI MOSI (ESP32-S3-DevKitC default) [1]  |
| MISO         | GPIO 13       | HSPI MISO (ESP32-S3-DevKitC default) [1]  |
| VCC          | 3V3           | the W5500 runs at 3.3 V                   |
| GND          | GND           |                                           |

CS / RST / INT are the wired pins (GPIO 7 / 5 / 6). [1] The table gives the default SPI pins of the
ESP32-S3-DevKitC for SCLK / MOSI / MISO. Confirm them against the actual wires before the first link start.

## Reproducible build + flash

Necessary: PlatformIO, and one of the two ESP32-S3 rig boards on the host (native USB, VID:PID
`303A:1001`). The board target is `esp32-s3-devkitc-1`. The platform is `pioarduino 55.03.311`
(arduino-esp32 3.3.11 on ESP-IDF 5.5.5), fixed at its tag. The WiFi credentials come from the environment, and **never go into a commit**:

```sh
cd penetration_testing/rig_firmware
RIG_WIFI_SSID='your-ssid' RIG_WIFI_PASS='your-pass' \
  pio run -e rig_s3_tls -t upload --upload-port /dev/ttyACM0
```

Record the exact toolchain of a build. Put it in the bug log when you record a finding:

```sh
pio system info | grep -i version
pio pkg list -e rig_s3 | grep -iE 'espressif32|framework-arduino|toolchain|esptool'
git rev-parse HEAD            # library commit under test
```

### The environments

| Environment          | Main                   | What it is                                                         |
| -------------------- | ---------------------- | ------------------------------------------------------------------ |
| `rig_s3`             | `main.cpp`             | the full rig, with all the features above                          |
| `rig_s3_tls`         | `main_tls.cpp`         | HTTPS only                                                         |
| `rig_s3_ssh`         | `main_ssh.cpp`         | the SSH server, with the `PROTOCORE_SSH_KEX_BENCH` wall time probe |
| `rig_s3_smb`         | `main_smb.cpp`         | the SMB2 client                                                    |
| `rig_s3_cryptobench` | `main_cryptobench.cpp` | the crypto benchmark sweep                                         |
| `rig_s3_shim`        | `main_shim.cpp`        | the C library names of the ESP port, with no network               |
| `rig_c6_shim`        | `main_shim.cpp`        | the same test on an ESP32-C6                                       |
| `rig_s3_linktest`    | `main_linktest.cpp`    | the join of the station                                            |

`main.cpp` uses the `PC` class, which the library does not have. `rig_s3` does not build until its main uses the
current API.

The network of the rig has WPA2 with a password, or no encryption and an empty `RIG_WIFI_PASS`.

## Read the rig's IP

Do **not** use `pio monitor`. The automatic reset on RTS stops the USB-JTAG of the S3. Use the log tool
that does no reset (one for each rig board), and search its log file with `grep`:

```sh
protocore_serial_logger.py /dev/ttyACM0 ~/serial-ttyACM0.log &
grep -a 'RIG_IP=' ~/serial-ttyACM0.log | tail -1
```

## Attack it

```sh
python3 ../pc_pentest.py --host <rig-ip> --diag --intensity high --json report.json --authorized
```

## JTAG perf profiling (cycle-accurate)

The built-in USB-JTAG is a USB interface separate from the CDC serial. Thus `openocd` and the log tool can
run at the same time. `-Og -ggdb3` holds all the symbols in the `.elf`, for a profile with no added
instrumentation.

```sh
# 1) gdb server over the built-in USB-JTAG
openocd -f board/esp32s3-builtin.cfg          # -> gdb server on :3333

# 2) attach with symbols; PC-sample (statistical profiler) or read CCOUNT for cycles/op
xtensa-esp32s3-elf-gdb .pio/build/rig_s3/firmware.elf \
  -ex 'target remote :3333' -ex 'monitor halt' -ex 'p/x $pc' -ex 'monitor resume'
```

## Bugs

Record each bug that this rig finds in [`docs/BUGS.md`](../../../docs/BUGS.md): an attack finding, a
performance problem, or a crash. Record the library commit, the fixed build, the exact attack or bench
command, and the observed and expected behavior. Thus each bug is reproducible.
