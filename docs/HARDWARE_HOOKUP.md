# Hardware Hookup and Settings Guide

Many codec modules of this library do not talk to a web browser. They talk to **real machines**:
programmable logic controllers (PLCs), solar inverter units, sensors on the power grid, controllers in
buildings, and other ESP32 boards. To use them, you must connect the ESP32 to that machine with the
correct wires, the correct adapter chip, and the correct communication settings.

This guide is the reference for the wires and the settings of each codec that needs external hardware.
It does not think that you know electronics. It tells what each connection is and what part you must buy.
It also tells how to connect it, and what numbers to type into your sketch.

> **One rule before all other rules.** The pins of the ESP32 operate at **3.3 volts, and they cannot
> accept 5 volts.** A 5 V signal, a 12/24 V industrial signal, or an RS-232/RS-485 line connected
> **directly** to a GPIO pin can destroy the chip. Each serial bus below needs an adapter chip (a
> "transceiver" or "level shifter") between the machine and the ESP32. Never omit it.

**What is universal here, and what is not.** Most of this guide is electrical, and electricity does not
change with the microcontroller that you bought. RS-485 is RS-485, and a twisted pair is a twisted pair.
A link with no common ground fails on each board. That material applies on all boards.

The **specific** parts are for the ESP32: the toolchain commands, `LED_BUILTIN`, the TWAI controller and
ESP-NOW. The reason is that the ESP32 is the silicon that this library runs on now. They are specific on
purpose. The words "the UART peripheral of your board" teach a new user nothing.

A guide for the first steps that hides hardware that the library does not support yet would be worse,
and not more portable. When a second architecture comes (see [ROADMAP.md](ROADMAP.md)), the parts for a
specific platform go into an annex for each platform. The electrical material stays exactly where it is.

**The library never sets a pin map.** Each driver takes its connections through the API: an I2C address,
explicit pin numbers, or a bus structure that the caller gives. Thus _you_ decide what connects where,
and you tell the call. For this reason, there is no connection diagram for each module below. There is
nothing to set. The generated [module reference](#module-reference) tells what each module needs.

## Contents

- [Start here: make the LED of a board blink](#start-here-get-a-board-blinking)
    - [What you need](#what-you-need)
    - [Step 1: does the computer see the board?](#step-1-does-the-computer-see-the-board)
    - [Step 2: upload blink](#step-2-upload-blink)
    - [Step 3: when the upload fails](#step-3-when-the-upload-fails)
- [General practices](#general-practices)
- [How the codec modules work](#how-these-codecs-work)
- [The three ways a codec reaches its device](#the-three-ways-a-codec-reaches-its-device)
- [Table for quick reference](#quick-reference-table)
- [Serial field bus codec modules (you connect a transceiver)](#serial-field-bus-codecs-you-wire-a-transceiver)
    - [RS-485 wiring (the common case)](#rs-485-wiring-the-common-case)
    - [RS-232 wiring](#rs-232-wiring)
    - [Choose and use the UART](#choosing-and-using-the-uart)
    - [Modbus RTU](#modbus-rtu)
    - [DF1 (Allen-Bradley)](#df1-allen-bradley)
    - [Host Link (Omron)](#host-link-omron)
    - [DNP3 and C37.118 over serial](#dnp3-and-c37118-over-serial)
    - [M-Bus (meters)](#m-bus-meters)
    - [SDI-12 (environmental sensors)](#sdi-12-environmental-sensors)
    - [DMX512 / RDM (lighting)](#dmx512--rdm-lighting)
    - [NMEA 0183 (GPS / marine)](#nmea-0183-gps--marine)
    - [IO-Link (smart sensors)](#io-link-smart-sensors)
- [CAN field bus codec modules (you connect a transceiver)](#can-field-bus-codecs-you-wire-a-transceiver)
    - [CAN wiring](#can-wiring)
    - [CANopen](#canopen)
    - [J1939](#j1939)
    - [DeviceNet](#devicenet)
    - [NMEA 2000](#nmea-2000)
- [Industrial network codec modules (over Wi-Fi or Ethernet)](#networked-industrial-codecs-over-wi-fi-or-ethernet)
    - [Get on the network](#getting-on-the-network)
    - [Modbus TCP and Modbus master](#modbus-tcp-and-modbus-master)
    - [SunSpec](#sunspec)
    - [S7comm (Siemens)](#s7comm-siemens)
    - [MELSEC (Mitsubishi)](#melsec-mitsubishi)
    - [FINS (Omron)](#fins-omron)
    - [BACnet/IP](#bacnetip)
    - [EtherNet/IP and CIP](#ethernetip-and-cip)
    - [DNP3 and C37.118 over IP](#dnp3-and-c37118-over-ip)
    - [IEC 60870-5 (-104 and -101)](#iec-60870-5--104-and--101)
    - [OPC UA (server and client)](#opc-ua-server-and-client)
    - [SNMP (agent and traps)](#snmp-agent-and-traps)
- [Radio: ESP-NOW](#radio-esp-now)
- [Sensor and peripheral breakout boards (I2C / UART, no transceiver)](#sensor-and-peripheral-breakouts-i2c--uart-no-transceiver)
    - [The shared I2C bus](#the-shared-i2c-bus)
    - [Time: RTC and GPS](#time-rtc-and-gps)
    - [Sensors: radar, touch, temperature/humidity, voltage, current](#sensing-radar-touch-temperaturehumidity-voltage-current)
    - [Actuation: servos and LEDs](#actuation-servos-and-leds)
- [Payload codec modules on a link that you already have](#payload-codecs-that-ride-an-existing-link)
- [Electrical safety and reliability](#electrical-safety-and-reliability)

## Start here: get a board blinking

Before you connect anything to a machine, prove that the simple part works. Your computer can talk to your
board, and your board runs your code. Almost each "the codec does not work" problem is here, and not in
the protocol. Ten minutes now can save hours later.

### What you need

- **A board.** Each ESP32 class board with a USB socket. A board in the style of a DevKitC is the usual
  start point.
- **A data USB cable.** This is the most common failure. Many cables that came with a phone or a battery
  pack only **charge**: power goes through, and data does not. The power LED of the board can come on
  while the computer never shows a serial port. Then think first of the cable, and try another before you
  change anything else.
- **A computer** with the toolchain installed (Arduino IDE, `arduino-cli`, or PlatformIO).

### Step 1: does the computer see the board?

Connect the board, and list the serial ports:

```sh
arduino-cli board list          # or: pio device list
```

You want a line that names a port. Its form depends on the USB chip of your board:

| USB chip of the board | Typical port name       | Note                                   |
| --------------------- | ----------------------- | -------------------------------------- |
| CP210x                | `COM3` / `/dev/ttyUSB0` | Silicon Labs; it can need a driver     |
| CH340 / CH343         | `COM8` / `/dev/ttyUSB0` | WCH; very common on boards of low cost |
| Native USB            | `COM4` / `/dev/ttyACM0` | The chip itself is the USB device      |

**Nothing comes into view?** Do these steps in this order. The order is from the most frequent cause to
the least frequent:

1. **Try a different USB cable.** See above. This is the most likely cause by a large margin.
2. **Try a different USB port**, if possible one directly on the computer, and not on a hub.
3. **Install the USB serial driver** for the chip of your board (CP210x or CH340). A board with native
   USB needs no driver.
4. On Linux, **add yourself to the `dialout` group**, then log out and log in again. If you do not, the
   port is there but you cannot open it:
    ```sh
    sudo usermod -aG dialout "$USER"
    ```

### Step 2: upload blink

Blink is the "hello world" of hardware. It proves that the toolchain can compile, that the upload path
works, and that the board runs your code. You cannot trust anything else until it works.

```cpp
void setup()
{
    pinMode(LED_BUILTIN, OUTPUT);
}

void loop()
{
    digitalWrite(LED_BUILTIN, HIGH);
    delay(500);
    digitalWrite(LED_BUILTIN, LOW);
    delay(500);
}
```

```sh
arduino-cli compile --fqbn esp32:esp32:esp32 blink
arduino-cli upload  --fqbn esp32:esp32:esp32 -p <your-port> blink
```

If the LED flashes, the simple part works, and each later problem is a real problem.

> Not each board defines `LED_BUILTIN`, and some boards have no user LED at all. If the sketch does not
> compile, use a pin number that the pin diagram of your board shows as free. Then watch that pin with a
> multimeter, or with an LED and a resistor.

### Step 3: when the upload fails

These are the failures that you will actually see, and what each one means.

**`Failed to connect to ESP32: Timed out waiting for packet header`**
The board is not in download mode. Most boards go into it by themselves, but some cannot.

- Hold the **BOOT** (or **IO0**) button, push **EN** (or **RESET**) once, then release BOOT. Then start
  the upload again.
- If your board has only one button, hold it while you connect the USB cable.

**"Serial port busy" / "Access denied" / "Resource temporarily unavailable"**
Another program already has the port open. A serial monitor in another window is the usual cause, and
thus close it. On Linux, `fuser /dev/ttyUSB0` names the process that holds it.

**The upload is successful, then the board starts again and again**
Open the serial monitor, and read the message. Two messages are common:

- `Brownout detector was triggered`: the board does not get sufficient power. Use a better cable, a hub
  with its own power, or an external supply. Wi-Fi and radios use hundreds of mA in bursts,
  much more than when they are idle.
- A **`panic` / backtrace**: your code stopped with a fault. The backtrace names the fault. It is not a
  hardware problem.

**The serial monitor shows nothing, or shows random characters.**
The baud rate of the monitor is not the same as the baud rate of the sketch. `Serial.begin(115200)`
needs the monitor at 115200. A wrong baud rate gives text that looks almost correct, where you expect no
text. That near correctness is what confuses you.

**It worked yesterday, and it does not work today.**
Check first what changed physically: a jumper wire that moved, a different USB port, a different cable.
Hardware problems are usually mechanical.

## General practices

The practices below prevent most of the damage, and most of the failures that confuse you. Start them before you
need them.

**Remove the power before you change the wires.** Make each connection with no power on the board. A short
circuit occurs when you move a live wire.

**Check before you apply power.** Look at each connection again before you apply power, mainly the power
and the ground. If you connect 3.3 V and GND the wrong way around, the parts fail at once,
and you see no sign.

**All devices share a ground.** Two devices that send signals to each other must have their grounds
connected. With no common ground, a "signal" has no reference. Then the link does not work, or it works
at random. This is the most common connection mistake after the USB cable.

**3.3 V cannot accept 5 V.** This rule comes again because it is important. Each 5 V, 12 V or 24 V signal
needs a level shifter or a transceiver between it and a pin. Industrial equipment is almost never 3.3 V.

**Keep the signal wires short, and keep each pair together.** A long run with no shield gets noise. For a
differential bus (RS-485, CAN), twist the two wires of a pair together. That pair is what
rejects the interference.

**Put a label on both ends of each wire.** You cannot read a harness of ten wires an hour after you make
it.

**Change one thing at a time.** When something stops, undo the last single change. If you make two
changes at the same time, you cannot tell which one caused the failure.

**Think of the connection first.** Look for a loose jumper wire, or a header that is not fully in its
socket. Also look for a bad solder joint, or a cable that can only charge. These cause more failures than
code does.

## How these codecs work

Each protocol codec in this library is **pure**. It turns a message into bytes, and bytes back into a
message. It does **not** open the serial port or the network socket for you. **Your sketch owns the
wire.** Thus the library stays deterministic, and the same codec can run over a UART, a radio, Wi-Fi or a
host test.

Thus three tasks are yours:

1. **The hardware**: connect the adapter chip, or join the network (this guide).
2. **The transport**: open the UART or the socket, and move the bytes. Use Arduino `HardwareSerial`, or
   the UDP/TCP transport of this library where the text says so.
3. **The settings**: the baud rate, the parity, the port number and the device addresses.

The codec does the difficult part in the middle: the frame format, each checksum and CRC, and the wire
format. A check against the published specification verifies each of them. Each section below links to
the matching header in `src/services/`, and to its description in [FEATURES.md](FEATURES.md).

## The three ways a codec reaches its device

| Family               | What carries the bytes                             | Extra hardware that you supply                         |
| -------------------- | -------------------------------------------------- | ------------------------------------------------------ |
| **Serial field bus** | A UART pin pair, through an adapter chip           | An RS-485 or RS-232 transceiver, wires, termination    |
| **CAN field bus**    | The TWAI controller of the ESP32 (or MCP2515, SPI) | A CAN transceiver (SN65HVD230), wires, 120 ohm ends    |
| **Network**          | TCP or UDP over the Wi-Fi of the ESP32 (or a PHY)  | Usually only Wi-Fi: the device and a shared network    |
| **Radio (ESP-NOW)**  | The 2.4 GHz radio in the ESP32                     | None: only a second board of the ESP class as the peer |

## Quick-reference table

"Flag" is the `PROTOCORE_ENABLE_*` macro you set to compile the codec in (all default
**off**). "Talks to" is the machine on the other end.

| Codec         | Flag                             | Transport                  | External hardware               | Typical settings                | Talks to                           |
| ------------- | -------------------------------- | -------------------------- | ------------------------------- | ------------------------------- | ---------------------------------- |
| Modbus RTU    | `PROTOCORE_ENABLE_MODBUS_RTU`    | Serial (RS-485/232)        | RS-485 transceiver              | 19200 8E1, unit 1-247           | Modbus sensors, drives, meters     |
| Modbus TCP    | `PROTOCORE_ENABLE_MODBUS`        | TCP                        | Wi-Fi/Ethernet                  | port 502                        | Modbus PLCs and gateways           |
| Modbus master | `PROTOCORE_ENABLE_MODBUS_MASTER` | TCP (client)               | Wi-Fi/Ethernet                  | port 502                        | Modbus slave devices               |
| SunSpec       | `PROTOCORE_ENABLE_SUNSPEC`       | Modbus (RTU or TCP)        | per Modbus row                  | model base reg 40000            | Solar inverters, meters, batteries |
| DF1           | `PROTOCORE_ENABLE_DF1`           | Serial (RS-232/485)        | RS-232 or RS-485 transceiver    | 19200, full-duplex              | Allen-Bradley (Rockwell) PLCs      |
| Host Link     | `PROTOCORE_ENABLE_HOSTLINK`      | Serial (RS-232/422/485)    | transceiver                     | 9600 7E2, unit 00-31            | Omron PLCs (C-mode)                |
| FINS          | `PROTOCORE_ENABLE_FINS`          | UDP                        | Wi-Fi/Ethernet                  | UDP port 9600                   | Omron PLCs (FINS)                  |
| MELSEC        | `PROTOCORE_ENABLE_MELSEC`        | TCP or UDP                 | Wi-Fi/Ethernet                  | port set on the PLC             | Mitsubishi PLCs (MC 3E)            |
| S7comm        | `PROTOCORE_ENABLE_S7COMM`        | TCP (ISO-on-TCP)           | Wi-Fi/Ethernet                  | port 102, rack/slot             | Siemens S7-300/400/1200/1500       |
| BACnet/IP     | `PROTOCORE_ENABLE_BACNET`        | UDP                        | Wi-Fi/Ethernet                  | UDP port 47808                  | Building automation controllers    |
| EtherNet/IP   | `PROTOCORE_ENABLE_ENIP`          | TCP + UDP                  | Wi-Fi/Ethernet                  | TCP 44818, UDP 2222             | Allen-Bradley / ODVA devices       |
| CIP           | `PROTOCORE_ENABLE_CIP`           | over EtherNet/IP           | Wi-Fi/Ethernet                  | (rides ENIP)                    | CIP objects on ODVA devices        |
| DNP3          | `PROTOCORE_ENABLE_DNP3`          | Serial or TCP              | transceiver or Wi-Fi            | TCP 20000, 16-bit addresses     | SCADA / utility outstations        |
| C37.118       | `PROTOCORE_ENABLE_C37118`        | Serial, TCP or UDP         | transceiver or Wi-Fi            | no fixed port (often 4712/4713) | Power-grid PMUs / PDCs             |
| M-Bus         | `PROTOCORE_ENABLE_MBUS`          | Serial (M-Bus bus)         | M-Bus level converter (TSS721)  | 2400 8E1, primary addr 1-250    | Water / gas / heat / power meters  |
| SDI-12        | `PROTOCORE_ENABLE_SDI12`         | Serial (1-wire SDI-12)     | level / direction circuit       | 1200 7E1, sensor addr 0-9/A-Z   | Soil / water / weather sensors     |
| DMX512 / RDM  | `PROTOCORE_ENABLE_DMX`           | Serial (RS-485)            | RS-485 transceiver (MAX485)     | 250k 8N2, up to 512 channels    | Stage / architectural lighting     |
| NMEA 0183     | `PROTOCORE_ENABLE_NMEA0183`      | Serial (UART / RS-422)     | none (TTL) or RS-422 receiver   | 4800 or 9600 8N1                | GPS / marine instruments           |
| IO-Link       | `PROTOCORE_ENABLE_IOLINK`        | Serial (3-wire SDCI)       | IO-Link transceiver (MAX14819)  | 4.8 / 38.4 / 230.4 kbit/s       | Smart sensors / actuators          |
| IEC 60870     | `PROTOCORE_ENABLE_IEC60870`      | TCP (-104) / serial (-101) | Wi-Fi or RS-232/485 transceiver | TCP 2404; -101 link address     | Utility RTUs / SCADA outstations   |
| CANopen       | `PROTOCORE_ENABLE_CANOPEN`       | CAN (TWAI or SPI)          | CAN transceiver                 | 125k-1M bit/s, node 1-127       | Motion drives, I/O, CANopen nodes  |
| J1939         | `PROTOCORE_ENABLE_J1939`         | CAN (TWAI or SPI)          | CAN transceiver                 | 250k bit/s, 29-bit ids          | Trucks, tractors, gensets, marine  |
| DeviceNet     | `PROTOCORE_ENABLE_DEVICENET`     | CAN (TWAI or SPI)          | CAN transceiver (+ 24 V bus)    | 125/250/500k, MAC 0-63          | DeviceNet I/O, drives (CIP/CAN)    |
| NMEA 2000     | `PROTOCORE_ENABLE_NMEA2000`      | CAN (TWAI or SPI)          | CAN transceiver (+ N2K tap)     | 250k bit/s, Fast Packet         | Marine GPS / wind / depth / engine |
| OPC UA        | `PROTOCORE_ENABLE_OPCUA`         | TCP                        | Wi-Fi/Ethernet                  | port 4840, SecurityPolicy None  | OPC UA clients / SCADA             |
| OPC UA client | `PROTOCORE_ENABLE_OPCUA_CLIENT`  | TCP (client)               | Wi-Fi/Ethernet                  | port 4840                       | OPC UA servers                     |
| SNMP          | `PROTOCORE_ENABLE_SNMP`          | UDP                        | Wi-Fi/Ethernet                  | UDP 161 (agent), 162 (trap)     | Network monitoring systems         |
| ESP-NOW       | `PROTOCORE_ENABLE_ESPNOW`        | 2.4 GHz radio              | none (a peer ESP board)         | shared channel, peer MAC        | Other ESP32 / ESP8266 boards       |

## Serial field-bus codecs (you wire a transceiver)

A "serial field bus" sends data one bit at a time on a wire, as the classic serial port did. An industrial
bus uses a stronger electrical standard than a plain UART, and thus the signal can go through long cables
with noise. The ESP32 cannot drive those wires directly. A small **transceiver** chip sits between the
UART of the ESP32 and the bus.

### RS-485 wiring (the common case)

RS-485 is the most common standard of factory wiring. It sends each bit as the **difference**
between two wires (called **A**/**D-** and **B**/**D+**), which rejects electrical
noise and reaches over a kilometer. Many devices share one pair of wires (a
"multidrop" bus). Thus only one device may transmit at a time.

**What you need:** an RS-485 transceiver. Prefer a **3.3 V** part so its logic
pins match the ESP32 directly: `MAX3485`, `SP3485`, `ADM3485`, or `THVD1450`.
The classic `MAX485` is a 5 V part. If you use one, add a level shifter for the logic level on its data
pins. An "RS-485 to TTL" breakout module of low cost has the chip and the screw terminals together.

**The connections:**

| Transceiver pin             | Connect to                                     |
| --------------------------- | ---------------------------------------------- |
| `RO` (receiver out)         | ESP32 UART **RX**                              |
| `DI` (driver in)            | ESP32 UART **TX**                              |
| `DE` + `RE` (tied together) | One ESP32 **GPIO** (the direction control pin) |
| `A` / `B`                   | The bus pair, to the same A/B on every device  |
| `VCC` / `GND`               | 3.3 V and ground, shared with the ESP32        |

Because two wires carry traffic both directions, you must tell the transceiver
when to talk and when to listen. That is the **direction control pin**: drive the
GPIO **high** to transmit, and **low** to receive. Some modules change direction by themselves, and need
no GPIO. They are simpler, but slightly less reliable at a high baud rate.

**Two more parts that matter on a real bus:**

- **Termination**: a **120 ohm** resistor across A and B at **each of the two far
  ends** of the cable (not in the middle). It stops signal reflections.
- **Fail-safe bias**: one set of pull resistors (approximately 560-680 ohm) at one point on the bus. One
  resistor pulls B up to VCC, and one pulls A down to GND. An idle bus
  reads as a clean logic level. Many modules include these.

A 2-wire ("half-duplex") bus is by far the most common. A 4-wire ("full-duplex")
RS-485 uses two pairs (one to transmit, one to receive) and does not need the
direction pin.

### RS-232 wiring

RS-232 is the old PC serial port. It has one wire for each direction, and the voltage on it goes between
approximately +/-3 and +/-15 volts. It connects one point to one point (one device on each port), with
short cables. You need a **level shifter**, such as the **3.3 V `MAX3232`**, between the RS-232 connector
of the device and the ESP32 UART:

| MAX3232 side          | Connect to          |
| --------------------- | ------------------- |
| TTL `T1IN`            | ESP32 UART **TX**   |
| TTL `R1OUT`           | ESP32 UART **RX**   |
| RS-232 `T1OUT`/`R1IN` | RX/TX of the device |
| `VCC`/`GND`           | 3.3 V and ground    |

Cross TX to RX and RX to TX (a `null-modem` crossover) if both ends are devices.
A PC-and-modem pair does not need it.

### Choosing and using the UART

The ESP32 has three hardware UARTs. **UART0 is the USB programming/console port;
leave it alone.** Use **UART1** or **UART2** for the field bus. On the classic
ESP32, `Serial2` uses **GPIO16 (RX)** and **GPIO17 (TX)** by default, but you can map a UART to almost each
free GPIO. Do not use the boot **strapping pins** (GPIO0, 2, 5, 12, 15) or the **flash pins** (GPIO6-11).
On the ESP32-S3/C3, select a free GPIO through the pin matrix.

Open the port with the baud rate and framing your device expects, then pump bytes
through the codec. A half-duplex RS-485 send looks like this:

```cpp
#include "services/fieldbus/modbus/modbus/modbus.h"

HardwareSerial &bus = Serial2;
const int DE_RE = 4; // RS-485 direction-control GPIO

void setup() {
  pinMode(DE_RE, OUTPUT);
  digitalWrite(DE_RE, LOW);                // listen by default
  bus.begin(19200, SERIAL_8E1, 16, 17);    // Modbus default: 19200, 8 data, even, 1 stop
}

// after the codec builds a reply of length n into resp[]:
//   digitalWrite(DE_RE, HIGH);            // take the bus
//   bus.write(resp, n);
//   bus.flush();                          // wait for the last bit out
//   digitalWrite(DE_RE, LOW);             // release, back to listening
```

The frame decision (where one message ends and the next starts) is the task of the transport. For Modbus RTU that is the **3.5-character idle gap** between frames; collect
a frame, then hand it to the codec.

### Modbus RTU

- **Flag:** `PROTOCORE_ENABLE_MODBUS_RTU` (turns on `PROTOCORE_ENABLE_MODBUS` too).
- **Hardware:** RS-485 transceiver (occasionally RS-232 point-to-point).
- **Settings:** the Modbus spec default is **19200 baud, 8 data bits, even
  parity, 1 stop bit (8E1)**; **9600 8N1** is also very common. Every device on a
  bus must use the **same** baud and framing. Each slave has a **unit address**
  from **1 to 247** (0 is a broadcast with no reply).
- **Codec:** `protocore_modbus_rtu_process_adu()` checks the CRC-16 and the unit address, and gives the
  frame to the PDU layer, which a host test covers. The code drops a bad CRC, or an address that does not
  match, with no reply. That is exactly what the specification requires. See
  `src/services/fieldbus/modbus/modbus/modbus.h`.

### DF1 (Allen-Bradley)

- **Flag:** `PROTOCORE_ENABLE_DF1`.
- **Hardware:** RS-232 to a PLC serial port (a DB9), or RS-485 for multidrop;
  use the matching transceiver above.
- **Settings:** commonly **19200** (also 9600/4800), full-duplex DF1. The codec
  supports both check types: **BCC** (a simple checksum) and **CRC-16/ARC**;
  match the setting of the PLC channel. The node and station address is in the PCCC application header,
  inside the frame.
- **Codec:** `protocore_df1_build_frame` / `protocore_df1_parse_frame` handle the `DLE STX ... DLE
ETX` framing and byte-stuffing. See `src/services/fieldbus/df1/df1.h`.

### Host Link (Omron)

- **Flag:** `PROTOCORE_ENABLE_HOSTLINK`.
- **Hardware:** RS-232, RS-422, or RS-485 to an Omron PLC Host Link port.
- **Settings:** a typical Omron Host Link port is **9600 baud, 7 data bits, even
  parity, 2 stop bits (7E2)**; confirm the PLC's setting. Each PLC has a **unit
  number 00-31** that begins every command frame.
- **Codec:** `protocore_hostlink_build` / `protocore_hostlink_parse` build the `@` + unit + code +
  text + FCS + `*`CR ASCII frame and validate the XOR checksum (FCS). See
  `src/services/fieldbus/hostlink/hostlink.h`.

### DNP3 and C37.118 over serial

Both can run over serial and over IP. Connect them as Modbus RTU (an RS-485 or RS-232 transceiver). For
the address and the codec calls, see their entries under the
[network codec modules](#dnp3-and-c37118-over-ip). The frame format does not depend on the transport.

### M-Bus (meters)

`PROTOCORE_ENABLE_MBUS`. Wired M-Bus is the European bus for utility meters (water, gas, heat,
electricity). Electrically, it is **not** RS-485. It is a powered two-wire bus of its own. The master
sends by voltage modulation, and the meter sends its reply by current modulation.

Thus you need an **M-Bus master level converter** between an ESP32 UART and the bus. A module on a TSS721
is the option of low cost. Connect the ESP32 `TX`/`RX` to the UART side of the module, and the two M-Bus
terminals to the meters. The typical line settings are **2400 baud, 8E1**, and each meter has a primary
address 1-250.

The codec is the frame and record layer:

- Wake and address a meter: `protocore_mbus_build_snd_nke(buf, cap, addr)` (link reset), then
  `protocore_mbus_build_req_ud2(buf, cap, addr, fcb)` to ask for data. Change the value of `fcb` on each
  poll.
- Read the reply: `protocore_mbus_parse()` checks the frame, and gives you C / A / CI and the user data.
  Then walk the values with `protocore_mbus_record_next()`. The DIF of each record gives the data type
  and length, and the VIF gives the unit.

A natural **wireless meter gateway** does a poll of the meters over the M-Bus, and publishes their values over
MQTT / HTTP. The code reads only the LVAR raw/ASCII variable form, and not the other LVAR forms with a BCD
length. See `src/services/fieldbus/mbus/mbus.h`.

### SDI-12 (environmental sensors)

`PROTOCORE_ENABLE_SDI12`. SDI-12 is the bus at **1200 baud on a single wire**, for soil, water and weather
sensors. One data line carries both directions (half duplex, **7E1**). The recorder addresses a sensor by
one character (0-9, A-Z, `a-z`).

The electrical layer is a 5 V line, with a marking and break convention. Thus on a 3.3 V ESP32, add a
small level and direction circuit between a UART and the bus. That can be two transistors, or an SDI-12
interface board that you buy.

A measurement has two steps. Start it, wait, and then get the values:

- `protocore_sdi12_build_measure(buf, cap, addr, false)` sends `aM!`. Read the reply with
  `protocore_sdi12_parse_measure()`, to learn how many seconds to wait and how many values to expect.
- After the wait, `protocore_sdi12_build_data(buf, cap, addr, 0)` sends `aD0!`. Split the reply into
  `float` values with `protocore_sdi12_parse_values()`.
- For the forms with CRC protection (`aMC!` / `aCC!`), check the reply with `protocore_sdi12_check_crc()`.

Poll a string of sensors, and publish the values over Wi-Fi. See `src/server/peripherals/sdi12/sdi12.h`.

### DMX512 / RDM (lighting)

`PROTOCORE_ENABLE_DMX`. DMX512 drives stage lights and the lights of a structure over **RS-485**, at
**250 kbit/s, 8N2**. Thus connect the same RS-485 transceiver as in the RS-485 section above. A `MAX485` is
the classic part of low cost. DMX goes in one direction, and it works by position. Each light listens on a
start address, and reads N channel slots that follow it.

- Send a universe: fill a channel array, and call
  `protocore_dmx_build(buf, cap, DMX_SC_DIMMER, channels, n)`. Your transport sends a **break**, and then
  the bytes that the call returns.
- `protocore_dmx_get_channel()` reads a channel from a received packet. The first channel is 1.

**RDM** (ANSI E1.20) adds device management in two directions on the same pair. The transceiver must
change to receive for the reply, and RDM needs a correct direction time sequence. Build a request with
`protocore_dmx_rdm_build()`. Set the destination and source `protocore_dmx_rdm_uid()`, the command class
and the PID. Read a reply with `protocore_dmx_rdm_parse()`, which checks the RDM checksum.

Find, address and configure each light from a web UI. That gives a clean **wireless light controller**.
See `src/server/peripherals/dmx/dmx.h`.

### NMEA 0183 (GPS / marine)

`PROTOCORE_ENABLE_NMEA0183`. The classic GPS and marine sentence protocol. A small GPS breakout board
gives **3.3 V TTL serial**, which connects directly to an ESP32 RX pin, with no transceiver. That is
usually **9600 baud, 8N1** (older units use 4800). Large marine instruments use **RS-422**, and for those
you add an RS-422 receiver. The data goes mostly in one direction: the receiver talks, and you listen.

- Read a fix: collect a line, then call `protocore_nmea0183_parse(line, len, &m)`. Check `m.type` ("GGA",
  "RMC", "VTG", ...), and get the fields with `protocore_nmea0183_field_float()` /
  `protocore_nmea0183_field_int()`. Field 0 is the address, and the data fields are 1..n.
- To send, for example a configuration to a receiver, call `protocore_nmea0183_build()`. It adds the `$`,
  the checksum, and CR/LF around your body of fields with commas.

Decode the position, speed and heading, and publish them again over Wi-Fi. That can be a web map, MQTT,
or a bridge from NMEA 0183 to NMEA 2000, with the codec of the next section. See
`src/services/timing_position/nmea0183/nmea0183.h`.

### IO-Link (smart sensors)

`PROTOCORE_ENABLE_IOLINK`. IO-Link (SDCI) is the link from one point to one point to modern smart sensors
and actuators. Each port has a single device, over a 3-wire cable (L+, L-, and the C/Q data line).

The data line does **not** use plain UART levels. It goes up to the 24 V supply. Thus you need an
**IO-Link master transceiver** for this purpose (a chip of the `MAX14819` or `L6360` class), between an
ESP32 UART and the port. The transceiver also makes the wake pulse, and it drives the line. The UART runs
at one of the three SDCI rates (**COM1 4.8 / COM2 38.4 / COM3 230.4 kbit/s**).

This codec is the **message** layer of the data link. Mainly it is the SDCI checksum, which is easy to
get wrong:

- Master message: lay out the `M-sequence`. That is the control byte of `protocore_iolink_mc()`, the
  `On-request` and process bytes, and a checksum and type byte from `protocore_iolink_ckt()`. Then
  `protocore_iol_finalize(msg, len, check_index)` fills the checksum.
- Device reply: `protocore_iol_verify(msg, len, check_index)` checks the checksum and status byte of the
  reply. Read its Event and PD-valid flags.

The `M-sequence` and the ISDU layout of each device come from the IODD profile of the device. Thus the
data of a sensor goes to Wi-Fi through a single transceiver. See `src/services/fieldbus/iolink/iolink.h`.

## CAN field-bus codecs (you wire a transceiver)

CAN (Controller Area Network) is a two-wire differential bus (CAN_H / CAN_L). Factory automation and
vehicle systems use it. It has a low cost and it is robust. The ESP32 already has a CAN controller in it (its
name is **TWAI**). Thus you only add a **transceiver** chip to drive the differential pair.

### CAN wiring

You need a CAN transceiver between the ESP32 and the bus. There are two options of low cost:

- **SN65HVD230 breakout board (~$1)**: 3.3 V, and it connects directly to the TWAI controller of the
  ESP32. Connect the ESP32 `TX` GPIO -> transceiver `D` (TXD), and the transceiver `R` (RXD) -> ESP32
  `RX` GPIO, and also 3V3 and GND. CAN_H / CAN_L go to the bus.
- **MCP2515 + TJA1050 module (~$2)**: a separate CAN controller that you talk to over **SPI**. Use it if
  you do not want to use the internal TWAI, or if you need a second CAN channel. Connect SPI
  (SCK/MOSI/MISO/CS) and an interrupt GPIO.

These bus rules are important:

- Put a **120 ohm** resistor at **both ends** of the bus. Many breakout boards have a jumper for it.
- Keep each stub short.
- Set each node to the **same bit rate**. The common rates are 125 kbit/s, 250 k, 500 k and 1 Mbit/s.

All nodes on a CAN bus must agree on the bit rate.

### CANopen

`PROTOCORE_ENABLE_CANOPEN`. CANopen (CiA 301) is the most common higher layer protocol for CAN in factory
automation: motion drives, I/O blocks and sensors. Each node has an id 1-127. The codec builds and reads
the messages. Your sketch moves the frames with the TWAI driver, or with the MCP2515:

- Start a node: `protocore_canopen_build_nmt(&frame, CANOPEN_NMT_START, node)`.
- Read an object (expedited SDO): `protocore_canopen_build_sdo_read(&frame, node, index, sub)`. Send it,
  then call `protocore_canopen_parse_sdo_response()` on the reply.
- Write an object: `protocore_canopen_build_sdo_write(...)`.
- Watch that a node is alive: call `protocore_canopen_parse_heartbeat()` on each `0x700+node` frame, and
  `protocore_canopen_parse_emcy()` on each emergency.
- Receive process data: `protocore_canopen_parse()` puts each frame in a class, and the `data[]` of a TPDO
  is the raw mapped payload.

This is the classic **wireless bridge**. Poll the CANopen drives over the wire, and publish their state
over MQTT / HTTP / a WebSocket. Each SDO transfer is of the expedited type (<= 4 bytes). The segmented and block
transfers do not exist yet. See `src/services/fieldbus/canopen/canopen.h`.

### J1939

`PROTOCORE_ENABLE_J1939`. The higher layer CAN protocol for heavy road and farm machines, marine use and
generator sets. The connections are the same as above (a transceiver and the end resistors). But it uses
**29-bit extended** ids, almost always at **250 kbit/s**. The codec writes and reads the id: the priority,
the PGN, the source and the destination. It also puts together messages of more than one packet:

- Read a received frame: `protocore_j1939_decode_id(frame.id, &id)` gives you the PGN, the source and the
  destination. The 8 data bytes are the signals (SPNs) of the parameter group. You scale them as the PGN
  definition says.
- Ask a device for a PGN: `protocore_j1939_build_request(&frame, my_addr, dest, pgn)`.
- Announce your address:
  `protocore_j1939_build_address_claim(&frame, my_addr, protocore_j1939_build_name(...))`.
- Long messages (> 8 bytes, for example diagnostics): give each received frame to
  `protocore_j1939_tp_feed(&rx, &frame)`. When it returns `J1939_TP_COMPLETE`, `rx.buf` holds the complete
  message for `rx.pgn`. To send one, call `protocore_j1939_build_bam_cm()`, then
  `protocore_j1939_build_tp_dt()` for each part of 7 bytes.

A classic **wireless gateway** reads the PGNs of the engine, the transmission or the generator set from
the bus. It publishes them over MQTT or on a web dashboard. See `src/services/fieldbus/j1939/j1939.h`.

### DeviceNet

`PROTOCORE_ENABLE_DEVICENET`. DeviceNet is **CIP over CAN**: the same CIP objects as EtherNet/IP, but on a
CAN wire. Electrically it is CAN with one difference. A DeviceNet cable carries **24 V power** beside
CAN_H / CAN_L.

A real drop also needs the power wires and the standard 5-pin connector. But the signals are usual CAN.
Thus the **same transceiver connections** as above apply. Use 125, 250 or 500 kbit/s, and each node has a
MAC id 0-63.

This module gives the link layer of DeviceNet. You build the body of the CIP message with the
`protocore_cip_*` functions (turn on `PROTOCORE_ENABLE_CIP`):

- Address a frame: `protocore_devicenet_encode_id(&id, DEVICENET_GROUP_2, msg_id, mac)` selects the
  message group and the MAC id. `protocore_devicenet_decode_id()` does the opposite.
- Send a short explicit request: build the CIP body with `protocore_cip_*`. Then
  `protocore_devicenet_build_explicit(&frame, group, msg_id, mac, body, len)` puts the message header
  byte first. That fits when the body is 7 bytes or less.
- Receive a long response: give the data bytes of each frame to
  `protocore_devicenet_frag_feed(&rx, body, len)`. On `DEVICENET_FRAG_COMPLETE`, `rx.buf` holds the
  complete CIP response, which you read with `protocore_cip_*`.

Connect a DeviceNet segment to Wi-Fi in the same way as each other CAN bus. See
`src/services/fieldbus/devicenet/devicenet.h`.

### NMEA 2000

`PROTOCORE_ENABLE_NMEA2000`. The backbone of marine instruments (GPS, wind, depth, AIS, engine data).
Electrically it is CAN at **250 kbit/s**, and as a protocol it is J1939. Thus the connections use the same
transceiver setup.

A real N2K backbone uses a powered trunk, with a "T" connector at each drop. Connect your transceiver to a drop. It only
needs CAN_H / CAN_L / GND. Leave the N2K power to the backbone.

NMEA 2000 carries most data in a single frame of 8 bytes, or through **Fast Packet** (up to 223 bytes).
The codec uses the J1939 id functions, and it adds Fast Packet:

- Receive: read the id with `protocore_j1939_decode_id()`. For a PGN of a single frame, read the 8 bytes
  directly. For a Fast Packet PGN, give each frame to `protocore_n2k_fastpacket_feed(&rx, &frame)` until
  `N2K_FP_COMPLETE`. Then read `rx.buf` as the PGN definition says.
- Send: call `protocore_n2k_build_single()` for a short PGN. For a long one, call
  `protocore_n2k_fastpacket_build_frame()` in a loop, `protocore_n2k_fastpacket_num_frames()` times.

Connect the backbone to Wi-Fi, and turn the data of the boat into a web dashboard or an MQTT feed. See
`src/services/timing_position/nmea2000/nmea2000.h`.

## Networked industrial codecs (over Wi-Fi or Ethernet)

These codec modules get to a device over a network, and not over a wire for that purpose only. The
"external hardware" is usually only the **target device and a shared network**. The Wi-Fi of the ESP32
gives the link.

### Getting on the network

- **Wi-Fi (the verified path):** join the ESP32 (station mode) to the **same network** as the device. Or
  join it to a network with a route to the device. The device needs an IP address that the ESP32 can reach.
  Many PLCs ship with a fixed default IP, which you set with the tool of the vendor.
- **Wired Ethernet (advanced):** for a wired link, add an external Ethernet PHY. That can be an RMII part,
  such as the LAN8720, or an SPI part, such as the W5500. A hardware test on an ESP32-S3 (arduino-esp32
  3.x) **verified the W5500 SPI path**. A download stream of 200 MB completed byte for byte, and the heap
  did not grow. Wired Ethernet removes the Wi-Fi RTT, and thus it is good for large transfers. Wi-Fi stays
  the default.
    - **The SPI sets the throughput limit, and not the PHY.** SPI feeds the 100 Mbit PHY of the W5500. The
      register protocol for each frame keeps the real throughput well below the line rate. The
      measurements on an ESP32-S3 (`send_chunked`, with breadboard wires) are ~7.2 Mbit/s at the default
      SPI clock of 20 MHz, and ~8.2 Mbit/s at 24 MHz. The rate stops near the internal limit of the W5500,
      ~8.3 Mbit/s, at approximately 30 MHz. For a speed near 100 Mbit, use an RMII PHY (LAN8720).
    - **The SPI clock and the signal integrity.** `PROTOCORE_ETH_W5500_SPI_MHZ` sets the SPI clock
      (default 20, and the W5500 allows up to 33.3 MHz). A higher clock needs clean, short wires. With
      breadboard jumper wires, long transfers stay reliable up to approximately 24 MHz. Above ~33 MHz, the
      SPI reads become bad: a wrong chip ID, or short transfers. Thus keep the clock low, unless the W5500
      is on a short, clean PCB trace.
- **Ports and firewalls:** open the TCP/UDP port of the protocol (see the table above) between the ESP32
  and the device. On a flat factory LAN, no step is necessary. Across routers, you can need a firewall
  rule.

### Modbus TCP and Modbus master

- **Flags:** `PROTOCORE_ENABLE_MODBUS` makes the ESP32 the **slave or server**, with the TCP server of
  this library and the `PROTO_MODBUS` listener. `PROTOCORE_ENABLE_MODBUS_MASTER` makes the ESP32 the
  **master or client**, and your sketch owns the TCP connection.
- **Settings:** **TCP port 502.** The request carries a **unit identifier**: often 1, or 255 (`0xFF`) for a
  native TCP device. There is no serial parity or baud here. Modbus TCP puts the same PDU in an MBAP
  header.
- **Codec:** the same `protocore_modbus_*` data model and PDU dispatch as RTU, with no CRC, because TCP
  already gives the integrity. See `src/services/fieldbus/modbus/modbus/modbus.h`.

### SunSpec

- **Flag:** `PROTOCORE_ENABLE_SUNSPEC`.
- **Hardware:** the same as your Modbus link (RS-485 for RTU, Wi-Fi/Ethernet for TCP). SunSpec is a **map
  on top of the Modbus holding registers**, and not a new wire.
- **Settings:** the device gives a chain of "models". The chain starts at a base holding register
  (usually **40000**, sometimes 50000), which has the ASCII **`SunS`** signature. Read that register block
  over Modbus, and then walk it.
- **Codec:** `protocore_sunspec_check_marker` / `protocore_sunspec_begin` / `protocore_sunspec_next_model`,
  and typed point readers. Thus a solar inverter, a meter or a battery can work with other devices. See
  `src/services/energy/sunspec/sunspec.h`.

### S7comm (Siemens)

- **Flag:** `PROTOCORE_ENABLE_S7COMM` (it needs `PROTOCORE_ENABLE_COTP`).
- **Hardware:** Wi-Fi/Ethernet to a Siemens S7 PLC.
- **Settings:** **TCP port 102** (ISO-on-TCP). A **rack and slot** number gives the address of the CPU of
  the connection. For example, rack 0 / slot 1 or slot 2 on an S7-300, and rack 0 / slot 1 on an
  S7-1200/1500. The PLC must also allow "PUT/GET" access for external reads.
- **Codec:** `protocore_s7comm_build_setup` / `protocore_s7comm_build_read_request` /
  `protocore_s7comm_parse_header` / `protocore_s7comm_read_next_item`, in a frame from
  `protocore_cotp_build_dt` + `protocore_cotp_tpkt_build`. See `src/services/fieldbus/s7comm/s7comm.h`.

### MELSEC (Mitsubishi)

- **Flag:** `PROTOCORE_ENABLE_MELSEC`.
- **Hardware:** Wi-Fi/Ethernet to a Mitsubishi PLC with an open MC protocol port.
- **Settings:** **TCP or UDP**, on the **port that you configure on the PLC**. The MC protocol has no
  fixed IANA port. This codec uses the **binary 3E** frame. Select the word or bit devices (D, M, X, Y,
  R, ...) by their device code.
- **Codec:** `protocore_melsec_build_read` / `protocore_melsec_parse_response`. See
  `src/services/fieldbus/melsec/melsec.h`.

### FINS (Omron)

- **Flag:** `PROTOCORE_ENABLE_FINS`.
- **Hardware:** Wi-Fi/Ethernet to an Omron PLC. FINS also has a serial counterpart, and for serial, use
  [Host Link](#host-link-omron).
- **Settings:** **FINS/UDP, port 9600** by default. The address is a set of three values, **network /
  node / unit**, for both the source and the destination. By convention, the node number is usually the
  same as the last byte of the IP of the PLC.
- **Codec:** `protocore_fins_build_command` / `protocore_fins_build_memory_area_read` /
  `protocore_fins_parse_response`, over the UDP transport of this library (`Udp.client->sendto`). See
  `src/services/fieldbus/fins/fins.h`.

### BACnet/IP

- **Flag:** `PROTOCORE_ENABLE_BACNET`.
- **Hardware:** Wi-Fi/Ethernet to a network for the automation of buildings.
- **Settings:** **UDP port 47808** (hexadecimal 0xBAC0). A **device instance** number identifies each
  device. A site with more than one subnet uses a BBMD and a `network number`. The codec builds the BVLC
  and NPDU envelope, and the APDU object and service layer goes on top.
- **Codec:** see `src/services/fieldbus/bacnet/bacnet.h`.

### EtherNet/IP and CIP

- **Flags:** `PROTOCORE_ENABLE_ENIP` (the encapsulation) and `PROTOCORE_ENABLE_CIP` (the object messages,
  which turn ENIP on by themselves).
- **Hardware:** Wi-Fi/Ethernet to an ODVA / Allen-Bradley device.
- **Settings:** **TCP port 44818** for explicit messages: register a session, then send requests. **UDP
  port 2222** carries the implicit (cyclic I/O) data. CIP gives the address of an object by a **class /
  instance / attribute** path (an EPATH).
- **Codec:** `enip_*` builds the 24-byte encapsulation header and the CPF items.
  `protocore_cip_build_epath` + `protocore_cip_build_get_attribute_single` build the CIP request. See
  `src/services/fieldbus/enip/enip.h` and `src/services/fieldbus/cip/cip.h`.

### DNP3 and C37.118 over IP

- **DNP3** (`PROTOCORE_ENABLE_DNP3`): the IEEE 1815 SCADA outstation link. Over IP, it uses **TCP (or
  UDP) port 20000**. The **source and destination addresses** of the data link are 16-bit. The codec makes
  the frames of the `0x0564` data link layer, and checks their CRC. The transport function layer and the
  application layer (objects and function codes) go on top. See `src/services/energy/dnp3/dnp3.h`.
- **C37.118** (`PROTOCORE_ENABLE_C37118`): the IEEE C37.118.2 `synchrophasor` stream from a PMU/PDC of the
  power grid. There is **no port that IANA assigns**, and TCP/UDP 4712 and 4713 are common conventions. An
  **IDCODE** identifies each PMU/PDC. A Command frame starts and stops the data stream. See
  `src/services/energy/c37118/c37118.h`.

### IEC 60870-5 (-104 and -101)

`PROTOCORE_ENABLE_IEC60870`. The European SCADA protocol of utilities. It has two transport forms, and this
codec does both:

- **-104 over TCP (port 2404)**: no hardware other than Wi-Fi. Open the link with a `U-format` `STARTDT act`
  (`protocore_iec104_build_u`). Then send and receive `I-format` APDUs: `protocore_iec104_build_i` puts an
  ASDU in a frame, and `protocore_iec104_parse` reads one back. Acknowledge with the `S-format`. Build the
  ASDU with `protocore_iec_asdu_build_header` + `protocore_iec_put_ioa` and the information elements of
  its type.
- **-101 over serial**: connect an RS-232 or RS-485 transceiver, as in the serial section. Make the frames
  with `protocore_iec101_build_fixed` / `protocore_iec101_build_variable`, and read them with
  `protocore_iec101_parse`. The ASDU payload is the same as for -104.

This makes a clean **gateway that converts the protocol**. Take -101 from an old RTU on the serial side,
and give it again as -104 over Wi-Fi, or do the opposite. That works because both use the same ASDU
layer. See `src/services/energy/iec60870/iec60870.h`.

### OPC UA (server and client)

- **Flags:** `PROTOCORE_ENABLE_OPCUA` makes the ESP32 the **server**, with the TCP listener of this
  library. `PROTOCORE_ENABLE_OPCUA_CLIENT` makes the ESP32 connect out to another server, and your sketch
  owns the socket. You can turn on one or both.
- **Hardware:** Wi-Fi/Ethernet.
- **Settings:** **TCP port 4840**, the default OPC UA Binary endpoint, with the URL
  `opc.tcp://<ip>:4840`. This library has only **SecurityPolicy `None`** (no message encryption). Thus
  configure the peer to allow an endpoint with no encryption, or put the link on a network that you trust
  and that is separate.
- **Codec:** see `src/services/opcua/` and `src/services/opcua/opcua_client/`.

### SNMP (agent and traps)

- **Flags:** `PROTOCORE_ENABLE_SNMP` (the agent), `PROTOCORE_ENABLE_SNMP_V3` (USM authentication and
  privacy) and `PROTOCORE_ENABLE_SNMP_TRAP` (an outbound trap or inform).
- **Hardware:** Wi-Fi/Ethernet to your monitor system.
- **Settings:** the agent listens on **UDP port 161**. A trap or an inform goes to the manager on **UDP
  port 162**. The v1/v2c forms use a **community string**: a shared password, which goes as plaintext.
  Thus on a network with no trust, use **v3** (a USM user with authentication and privacy keys).
- **Codec:** see `src/services/net/snmp/`.

## Radio: ESP-NOW

- **Flag:** `PROTOCORE_ENABLE_ESPNOW`.
- **Hardware:** **only a second board.** ESP-NOW uses the 2.4 GHz radio of the ESP32 to talk directly to
  other ESP32/ESP8266 boards, with no router or access point between them.
- **Settings:** the peers must be on the **same Wi-Fi channel**. You give the address of a peer by its
  **6-byte MAC address**, and you register it before you send. The optional payload encryption uses a
  16-byte primary key (PMK) and a local key (LMK) for each peer. The messages are short (up to ~250
  bytes), and thus you must send larger data in parts.
- **Codec:** a typed envelope and a peer registry. The send side binds to the `esp_now` API of ESP-IDF.
  See `src/services/radio/espnow/`.

## Sensor and peripheral breakouts (I2C / UART, no transceiver)

The ESP32 does not talk only to industrial machines. This library also drives the **sensor and actuator
breakout boards** of low cost that you put on a breadboard. They are a clock, a presence radar, touch
pads, a thermometer, a servo driver and two kinds of meter.

These boards are not like the field bus types above. They operate at **3.3 V and connect directly**, with no
transceiver and no level shifter. Most use **I2C** (two shared wires), and the LD2410 and a GPS use plain
**UART**.

Each is a `PROTOCORE_ENABLE_*` flag (default off), with a pure codec that a host test covers. Each also
has an example for a new user, with each step explained, under `examples/Drivers/`.

| Breakout         | Flag                        | Bus  | Address | Wiring                              | Measures / does                    |
| ---------------- | --------------------------- | ---- | ------- | ----------------------------------- | ---------------------------------- |
| DS3231 / DS1307  | `PROTOCORE_ENABLE_RTC`      | I2C  | 0x68    | SDA 21, SCL 22 (+ coin cell)        | Battery-backed wall-clock time     |
| SHT3x (GY-SHT31) | `PROTOCORE_ENABLE_SHT3X`    | I2C  | 0x44    | SDA 21, SCL 22                      | Temperature + humidity             |
| MPR121           | `PROTOCORE_ENABLE_MPR121`   | I2C  | 0x5A    | SDA 21, SCL 22, ADDR->GND           | 12 capacitive touch buttons        |
| ADS1115          | `PROTOCORE_ENABLE_ADS1115`  | I2C  | 0x48    | SDA 21, SCL 22, ADDR->GND           | 16-bit analog voltage (4 channels) |
| INA219           | `PROTOCORE_ENABLE_INA219`   | I2C  | 0x40    | SDA 21, SCL 22, Vin+/Vin- in series | Current + power of a load          |
| PCA9685          | `PROTOCORE_ENABLE_PCA9685`  | I2C  | 0x40    | SDA 21, SCL 22, V+ = servo supply   | 16 PWM / servo outputs             |
| LD2410           | `PROTOCORE_ENABLE_LD2410`   | UART | -       | module TX -> GPIO 16, RX -> GPIO 17 | mmWave human presence / motion     |
| GT-U7 GPS (NMEA) | `PROTOCORE_ENABLE_NMEA0183` | UART | -       | module TX -> GPIO 16 (9600 baud)    | Position / time (NMEA 0183)        |

### The shared I2C bus

With I2C, many chips can share only **two** wires: **SDA** (data) and **SCL** (clock). On the classic
ESP32, these are **GPIO 21 (SDA)** and **GPIO 22 (SCL)** by default. Connect the SDA of each I2C breakout
board to 21, and its SCL to 22. They all share the pair. Give each board `3V3` and `GND`. The ESP32 tells
them apart by their different **address**.

Most breakout boards already have the small pull-up resistor for each line, which I2C needs. If two boards have the same
address, change one with its address solder pads. The PCA9685 and the INA219 both use 0x40 by default.

Each I2C driver starts the bus and give its address through one shared owner
(`server/peripherals/i2c/i2c.h`). Thus there is a single place to move the pins:
**`PROTOCORE_I2C_SDA_PIN` / `PROTOCORE_I2C_SCL_PIN`**. The default is `-1`, which means the default of
the platform, 21 / 22. Set both to free GPIOs to move the whole bus.

Two more settings are with them:

- **`PROTOCORE_I2C_HZ`** (default `100000`) is the bus clock. Each driver here works in the
  100 kHz standard mode. A device with the 400 kHz fast mode can use it, if the wires are short and each
  line has a good pull-up resistor.
- **`PROTOCORE_I2C_TIMEOUT_MS`** (default `50`) puts a bound on one transfer. When a device stops its
  clock, only that read stops, and not the main loop.

**Beside wired Ethernet.** Only the **classic ESP32 (WROOM/WROVER)** and the **ESP32-P4** have the
internal RMII Ethernet MAC that a **LAN8720** PHY needs. The **ESP32-S3 / C3 have no RMII MAC**. They do
wired Ethernet over **SPI**, with a **W5500**.

On an RMII board, the LAN8720 uses **GPIO 21 (TX_EN)** and **GPIO 22 (TXD1)**. These are the pins that
I2C uses by default. On boards that route the 50 MHz RMII clock there, it also uses GPIO 16/17. Thus
with an RMII PHY on, you **must** move each peripheral bus off those pins.

Set `-DPROTOCORE_I2C_SDA_PIN=32 -DPROTOCORE_I2C_SCL_PIN=33`, or another free pair, to move the I2C
sensors. Give **other RX/TX pins** to `protocore_ld2410_begin(rx, tx)`, or to the
`Serial.begin(baud, SERIAL_8N1, rx, tx)` of your GPS (for example GPIO 4 / 2). Do not use the other
RMII pins (19, 23, 25, 26, 27, 18) or the strapping pins (0, 2, 5, 12, 15).

On an S3 with a W5500, there is no RMII conflict. But still keep the I2C/UART pins away from the SPI
pins of the W5500.

### Time: RTC and GPS

- **RTC (DS3231 / DS1307), `PROTOCORE_ENABLE_RTC`**: a clock chip with a battery at I2C 0x68. Thus the
  board knows the time at the moment that it starts, also offline. Connect SDA/SCL, put in its coin cell,
  and register `protocore_rtc_time_source` with the chain of time sources. `protocore_rtc_read_epoch()` /
  `protocore_rtc_set_epoch()` read and set it. Example: Rtc.
- **GPS (u-blox GT-U7), `PROTOCORE_ENABLE_NMEA0183`**: the GT-U7 is a u-blox 7 GPS. It streams **NMEA
  0183** sentences over a plain 3.3 V UART at **9600 baud**. It also has a **PPS** pin, which gives one
  pulse each second for accurate time.
    - Connect its **TX to an ESP32 RX**. Its RX is optional, and you need it only to send a configuration.
    - Collect a line, call `protocore_nmea0183_parse()` on it, and then read the fix with the field helper
      functions. See [NMEA 0183](#nmea-0183-gps--marine) above, and the TimeSourceFallback example.
    - In a chain of time sources, it is the best source: **GPS -> RTC -> upstream NTP**. Give all three to
      the NTP server, to serve the time to your whole LAN.

### Sensing: radar, touch, temperature/humidity, voltage, current

- **LD2410 radar (`mmWave`), `PROTOCORE_ENABLE_LD2410`**: a 24 GHz presence sensor that sees a person who
  is still, from the small motion of the chest. It works in the dark and through thin walls, over a UART
  at **256000 baud**. Cross the data wires (module TX -> ESP32 RX). `Ld2410.poll()` reads each frame, and
  `Ld2410.present()` / `Ld2410.distance_cm()` act on it. Example: Ld2410.
- **MPR121 capacitive touch, `PROTOCORE_ENABLE_MPR121`**: it turns 12 wires or pads into a touch button each
  (I2C 0x5A). `protocore_mpr121_read_touched()` returns a 12-bit mask. Example: Mpr121.
- **SHT3x temperature / humidity, `PROTOCORE_ENABLE_SHT3X`**: a Sensirion sensor with a CRC check (I2C
  0x44). `protocore_sht3x_read()` returns the temperature and the humidity as integers, in thousandths.
  Example: Sht3x.
- **ADS1115 16-bit ADC, `PROTOCORE_ENABLE_ADS1115`**: four accurate analog inputs, with a gain that you
  can set (I2C 0x48). `protocore_ads1115_read_uv()` gives the voltage of a channel in µV. Example: Ads1115.
- **INA219 current / power, `PROTOCORE_ENABLE_INA219`**: it sits **in series** with a load
  (`Vin+` -> shunt -> `Vin-`). It reports the voltage, the current and the power (I2C 0x40).
  `protocore_ina219_read_current_ua()` / `protocore_ina219_read_power_uw()`. Example: Ina219.

### Actuation: servos and LEDs

- **PCA9685 PWM with 16 channels, `PROTOCORE_ENABLE_PCA9685`**: it drives up to 16 servo motors or LEDs
  from the I2C bus (0x40), with its own accurate PWM timer. Give power to the **servo motors** from the
  `V+` screw terminal of the board (a separate 5-6 V supply), and never from the ESP32.
  `protocore_pca9685_set_servo_us()` sets the position of a servo, and `protocore_pca9685_set_pwm()` sets
  the brightness of an LED. Example: Pca9685.

These all have the same shape as the field bus codec modules. Each is a pure codec that a unit test can
cover on a PC. Each also has a thin binding that does the actual I2C / UART transfer on the ESP32.

## Payload codecs that ride an existing link

These codec modules format data, but they do **not** add a new physical connection. They use the
transport that already carries the data (MQTT, CoAP, HTTP). Thus their hardware needs are only those of
that transport.

- **SenML** (`PROTOCORE_ENABLE_SENML`, which turns on CBOR): a standard JSON/CBOR shape for sensor
  measurements. The "hardware" is the sensor that gives the values. Send the encoded payload over
  MQTT/CoAP/HTTP. See `src/services/iot/senml/`.
- **Sparkplug B** (`PROTOCORE_ENABLE_SPARKPLUG`, which turns on Protobuf): an MQTT payload and topic
  convention for SCADA. It needs an **MQTT broker** and a Sparkplug host (see the setup of the MQTT
  client), and no new wires. See `src/services/iot/sparkplug/`.
- **LwM2M TLV** (`PROTOCORE_ENABLE_LWM2M`): the value encoding for device management, over **CoAP** (the
  CoAP/UDP service of this library), with no new wires. See `src/services/iot/lwm2m/`.
- **Protobuf, CBOR, MessagePack, gRPC-Web, NATS, STOMP, Redis, WAMP, AMQP, CloudEvents, flow export,
  Proxy protocol**: pure data and format codec modules. They work over Wi-Fi sockets, or as parts of
  other code. They need no special hardware other than the network.

## Electrical safety and reliability

Field wires are in more severe conditions than a breadboard. These practices protect the ESP32, and keep
the bus reliable:

- **Match the voltage.** Use a 3.3 V transceiver, or add a level shifter. Never connect an RS-232/RS-485
  line or a 5/12/24 V signal directly to a GPIO.
- **Share a ground.** A serial link needs a common ground reference between the ESP32 and the device, in
  addition to the data wires.
- **Isolate when the grounds are different.** The ESP32 and the machine can be on different power systems,
  and this is very common in industry. Then use an **isolated** RS-485 transceiver (for example the
  ADM2483/ADM2587), or a digital isolator. This breaks ground loops, and gives protection against a surge.
- **Terminate and bias the bus** (the 120 ohm and bias resistors above). When a link works on the bench
  but fails on the long cable, the cause is usually no termination.
- **Protect the inputs.** On long outdoor runs, or runs near many motors, add TVS diodes across the data
  lines for surge protection. Keep the data cable away from the power cable.
- **Give the transceiver correct power.** A bus driver can use more current than a sensor. Do not supply
  it from a weak 3.3 V rail.
- **One talker at a time.** On a 2-wire RS-485 bus, make sure that the direction pin goes back to receive
  quickly after each transmission. If it does not, two devices send at the same time.

For the security posture of each protocol, see [SECURITY.md](SECURITY.md). Many industrial protocols have
**no authentication or encryption**, and they must run on a network that you trust. For the full
description and the specification reference of each codec, see [FEATURES.md](FEATURES.md) and
[STANDARDS.md](STANDARDS.md).

## Module reference

<!-- BEGIN GENERATED HARDWARE TABLE (tools/ci_tooling/generate/gen_hardware_ref.py) -->

<!-- prettier-ignore-start -->

**76 modules** attach to something physical. Each one takes its connections **through the
API**: an I2C address, explicit pins, or a bus structure that the caller gives. Thus the library never
sets a pin map, and this document gives none. A pure codec has no start call at all, and you own the
link.

### Foundation

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `rtc` | caller-supplied link | `protocore_rtc_begin(const uint8_t *work)` | `PROTOCORE_ENABLE_RTC` |
| `time_source` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_TIME_SOURCE` |

### Physical & Data Link (L1-L2)

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `ads1115` | caller-supplied link | `protocore_ads1115_begin(uint8_t *work)` | `PROTOCORE_ENABLE_ADS1115` |
| `dshot` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_DSHOT` |
| `fdc2214` | caller-supplied link | `protocore_fdc2214_begin(uint8_t *work)` | `PROTOCORE_ENABLE_FDC2214` |
| `ina219` | caller-supplied link | `protocore_ina219_begin(uint8_t *work)` | `PROTOCORE_ENABLE_INA219` |
| `ld2410` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_LD2410` |
| `ldc1614` | caller-supplied link | `protocore_ldc1614_begin(uint8_t *work)` | `PROTOCORE_ENABLE_LDC1614` |
| `mpr121` | caller-supplied link | `protocore_mpr121_begin(uint8_t *work)` | `PROTOCORE_ENABLE_MPR121` |
| `pca9685` | caller-supplied link | `protocore_pca9685_begin(uint8_t *work)` | `PROTOCORE_ENABLE_PCA9685` |
| `pn532` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_PN532` |
| `sht3x` | caller-supplied link | `protocore_sht3x_begin(uint8_t *work)` | `PROTOCORE_ENABLE_SHT3X` |
| `vl53l0x` | caller-supplied link | `protocore_vl53l0x_begin(uint8_t *work)` | `PROTOCORE_ENABLE_VL53L0X` |
| `ble_gatt` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_BLE_GATT` |
| `cc1101` | SPI (caller-supplied bus) | `protocore_cc1101_init(const uint8_t *work, const protocore_cc1101_bus *bus, const protocore_cc1101_config *cfg)` | `PROTOCORE_ENABLE_CC1101` |
| `enocean` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_ENOCEAN` |
| `espnow` | caller-supplied link | `protocore_espnow_begin(uint8_t *work)` | `PROTOCORE_ENABLE_ESPNOW` |
| `lora` | SPI (caller-supplied bus) | `protocore_lora_init(const uint8_t *work, const protocore_lora_bus *bus, const protocore_lora_config *cfg)` | `PROTOCORE_ENABLE_LORA` |
| `nrf24` | SPI (caller-supplied bus) | `protocore_nrf24_init(const uint8_t *work, const nrf_bus *bus, const nrf_config *cfg)` | `PROTOCORE_ENABLE_NRF24` |
| `promisc` | caller-supplied link | `protocore_promisc_begin(uint8_t *work, uint8_t channel, protocore_promisc_sink_fn sink)` | `PROTOCORE_ENABLE_PROMISC` |
| `radio_sniff` | CAN | _none (pure codec)_ | `PROTOCORE_ENABLE_RADIO_SNIFF` |
| `sigfox` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_SIGFOX` |
| `thread` | caller-supplied link | `protocore_thread_spinel_reader_init(const uint8_t *work, SpinelReader *r, const uint8_t *value, uint16_t len)` | `PROTOCORE_ENABLE_THREAD` |
| `wifi_sniffer` | caller-supplied link | `protocore_wifi_sniffer_scan_init(const uint8_t *work)` | `PROTOCORE_ENABLE_WIFI_SNIFFER` |
| `wisun` | caller-supplied link | `protocore_wisun_init(const uint8_t *work, WisunFan *fan, const protocore_ip *border_router, WisunNode *storage, size_t cap)` | `PROTOCORE_ENABLE_WISUN` |
| `zigbee` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_ZIGBEE` |
| `zwave` | CAN | _none (pure codec)_ | `PROTOCORE_ENABLE_ZWAVE` |
| `rawl2` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_RAWL2` |

### Industrial & Fieldbus

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `dmx` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_DMX` |
| `sdi12` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_SDI12` |
| `ads` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_ADS` |
| `bacnet` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_BACNET` |
| `canopen` | CAN | `protocore_canopen_sdo_reasm_init(const uint8_t *work)` | `PROTOCORE_ENABLE_CANOPEN` |
| `cclink` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_CCLINK` |
| `cia402` | CAN | _none (pure codec)_ | `PROTOCORE_ENABLE_CIA402` |
| `cip` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_CIP` |
| `cotp` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_COTP` |
| `devicenet` | CAN | _none (pure codec)_ | `PROTOCORE_ENABLE_DEVICENET` |
| `df1` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_DF1` |
| `directnet` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_DIRECTNET` |
| `enip` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_ENIP` |
| `fins` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_FINS` |
| `hart` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_HART` |
| `hostlink` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_HOSTLINK` |
| `interbus` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_INTERBUS` |
| `iolink` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_IOLINK` |
| `lonworks` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_LONWORKS` |
| `mbplus` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_MBPLUS` |
| `melsec` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_MELSEC` |
| `modbus` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_MODBUS` |
| `powerlink` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_POWERLINK` |
| `profibus` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_PROFIBUS` |
| `profinet` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_PROFINET` |
| `s7comm` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_S7COMM` |
| `sercos` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_SERCOS` |
| `snp` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_SNP` |

### SCADA, Energy & Monitoring

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `mbus` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_MBUS` |

### Transportation & ITS

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `j1939` | CAN | _none (pure codec)_ | `PROTOCORE_ENABLE_J1939` |
| `nmea0183` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_NMEA0183` |
| `nmea2000` | CAN | _none (pure codec)_ | `PROTOCORE_ENABLE_J1939` |

### Application (L7) - Other

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `ad9238` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_AD9238` |
| `hmmd` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_HMMD` |
| `pmbus` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_PMBUS` |
| `rcwl0516` | caller-supplied link | `protocore_rcwl0516_presence_init(const uint8_t *work, PresenceCore *c, uint32_t debounce_ms, uint32_t hold_ms, uint32_t now)` | `PROTOCORE_ENABLE_RCWL0516` |
| `sen0192` | caller-supplied link | `protocore_sen0192_motion_init(const uint8_t *work, Sen0192Motion *m, uint32_t hold_ms, embed_bool active_high)` | `PROTOCORE_ENABLE_SEN0192` |
| `smbus` | caller-supplied link | `protocore_smbus_begin(const uint8_t *work)` | `PROTOCORE_ENABLE_SMBUS` |
| `gpib` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_GPIB` |
| `hislip` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_HISLIP` |
| `scpi` | caller-supplied link | `protocore_scpi_status_init(ScpiStatus *s)` | `PROTOCORE_ENABLE_SCPI` |
| `vxi11` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_VXI11` |
| `simatic` | codec only - caller owns the link | _none (pure codec)_ | `PROTOCORE_ENABLE_SIMATIC` |
| `ubx` | caller-supplied link | `protocore_ubx_stream_init(protocore_ubx_stream *st)` | `PROTOCORE_ENABLE_UBX` |

### peripherals

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `i2c` | codec only - caller owns the link | _none (pure codec)_ | - |
| `spi` | codec only - caller owns the link | _none (pure codec)_ | - |
| `uart` | codec only - caller owns the link | _none (pure codec)_ | - |

### timing position

| Module | Attaches via | Bring-up call | Feature flag |
| ------ | ------------ | ------------- | ------------ |
| `gnss` | codec only - caller owns the link | _none (pure codec)_ | - |

<!-- prettier-ignore-end -->

<!-- END GENERATED HARDWARE TABLE -->
