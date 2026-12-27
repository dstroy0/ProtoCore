# ModbusTcp - a Modbus TCP slave/server

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_MODBUS`

## What this example teaches

Modbus TCP is the most common language of industrial automation. This serves a small Modbus data model
(coils, discrete inputs, holding and input registers) on TCP/502. Thus a SCADA system, a PLC or a tool
such as `mbpoll` can read and write it. It also shows the second listener pattern: a protocol that is not
HTTP, bound to its own port on the same server.

**A second protocol listener on its own port:**

```cpp
Modbus.server_init(protocore_modbus_span());
ModbusV.set_holding_reg_args.addr = 0;
ModbusV.set_holding_reg_args.value = 0x1234;
Modbus.set_holding_reg(protocore_modbus_span()); // client-writable registers
ModbusV.set_input_reg_args.addr = 0;
ModbusV.set_input_reg_args.value = 0;
Modbus.set_input_reg(protocore_modbus_span());        // application-published (read-only to client)
ModbusV.on_write_args.cb = on_write;
Modbus.on_write(protocore_modbus_span());

listen(502, PROTO_MODBUS);
proto_begin(EMBED_NULL);
```

**Who owns what.** The application writes the input registers and discrete inputs, which the client can
only read, to publish the sensor state. It reads the holding registers and coils that the client wrote.
`protocore_modbus_on_write(fc, start, count)` tells it about each write of the client. The loop publishes
a live uptime value into an input register that the client can poll.

**Security note.** Modbus has no authentication or encryption: run it only on a
control network that you trust, behind the accept throttle of each IP
([L4-Transport/PerIpThrottle](../../L4-Transport/PerIpThrottle)).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MODBUS=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/ModbusTcp/ModbusTcp.ino
```

```sh
mbpoll -m tcp -t 4:hex -r 1 -c 2 <ip>   # read holding regs 0..1
mbpoll -m tcp -t 0 -r 1 1 <ip>          # write coil 0 = 1
```

## Annotated source

The complete sketch ([`ModbusTcp.ino`](ModbusTcp.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ModbusTcp.ino
 * @brief Modbus TCP slave/server (Modbus Application Protocol) on TCP/502.
 *
 * Serves a small data model (coils, discrete inputs, holding + input registers)
 * over Modbus TCP. A SCADA/PLC client or a tool like `mbpoll` can read and write
 * it:
 *     mbpoll -m tcp -t 4:hex -r 1 -c 2 <ip>      # read holding regs 0..1
 *     mbpoll -m tcp -t 0 -r 1 1 <ip>             # write coil 0 = 1
 *
 * The application owns the data model: it writes input registers / discrete
 * inputs (read-only to the client) to publish sensor state, reads holding
 * registers / coils the client has written, and is notified of client writes via
 * protocore_modbus_on_write(). Modbus has no authentication or encryption - run it only on
 * a trusted control network (front it with the per-IP accept throttle).
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_MODBUS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_MODBUS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/fieldbus/modbus/modbus/modbus.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Notified whenever a client writes a coil or holding register.
static void on_write(embed_u8 fc, embed_u16 start, embed_u16 count)
{
    Serial.printf("client write: fc=0x%02X start=%u count=%u\n", fc, start, count);
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    Modbus.server_init(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 0;
    ModbusV.set_holding_reg_args.value = 0x1234;
    Modbus.set_holding_reg(protocore_modbus_span()); // client-writable registers
    ModbusV.set_input_reg_args.addr = 0;
    ModbusV.set_input_reg_args.value = 0;
    Modbus.set_input_reg(protocore_modbus_span());        // application-published (read-only to client)
    ModbusV.on_write_args.cb = on_write;
    Modbus.on_write(protocore_modbus_span());

    listen(502, PROTO_MODBUS);
    proto_begin(EMBED_NULL);
    Serial.println("Modbus TCP slave on :502");
}

void loop()
{
    handle();

    // Publish a live value into an input register the client can poll.
    static embed_u32 last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        ModbusV.set_input_reg_args.addr = 0;
        ModbusV.set_input_reg_args.value = (embed_u16)(millis() / 1000);
        Modbus.set_input_reg(protocore_modbus_span()); // uptime seconds
    }
}
```
