# OpcUa - an OPC UA Binary server

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_OPCUA`

## What this example teaches

OPC UA is the most common industrial interoperability protocol. This opens an OPC UA Binary endpoint on
TCP/4840. It has the type codec and the UA-TCP (UACP) frame format. It has the Hello/Acknowledge
handshake, the SecureChannel (OpenSecureChannel, SecurityPolicy None), and the Session (CreateSession +
ActivateSession). It also has the Read / Write / Browse services.

Thus a real client (UaExpert, open62541, Python `asyncua`) completes the handshake and opens a secure
channel. It starts a session, does a browse of the Objects directory, and reads and writes node values.
As Modbus ([ModbusTcp](../ModbusTcp)), it is one more protocol on its own port. It shares the pool and the
event loop of the HTTP server.

**Three resolver functions map a very small address space to live values.** Read returns a value
for a node id (false -> `BadNodeIdUnknown`):

```cpp
static bool protocore_opcua_read(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out) {
    if (ns != 1 || attribute != OPCUA_ATTR_VALUE) return false;
    switch (id) {
    case 1:  out->type = OpcUaVariantType::OPCUA_VAR_UINT32; out->u32 = millis() / 1000;    return true; // Uptime
    case 2:  out->type = OpcUaVariantType::OPCUA_VAR_UINT32; out->u32 = ESP.getFreeHeap();  return true; // FreeHeap
    case 10: out->type = OpcUaVariantType::OPCUA_VAR_UINT32; out->u32 = setpoint;           return true; // writable
    default: return false;
    }
}
```

Write returns an OPC UA StatusCode - `0` (Good) on success, or a Bad code the client
surfaces:

```cpp
static embed_u32 protocore_opcua_write(embed_u16 ns, embed_u32 id, embed_u32 attribute, const OpcUaVariant *value) {
    if (ns == 1 && id == 10 && attribute == OPCUA_ATTR_VALUE && value->type == OpcUaVariantType::OPCUA_VAR_UINT32) {
        setpoint = value->u32; return 0; // Good
    }
    return (ns == 1 && id == 10) ? OPCUA_STATUS_BAD_NOT_WRITABLE : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
}
```

Browse fills the references under the standard Objects directory (`ns=0;i=85`). Thus the variables come
into view in the address space tree of a client.

**Register each handler, then listen before `begin()`:**

```cpp
protocore_opcua_set_read_handler(protocore_opcua_read);
protocore_opcua_set_write_handler(protocore_opcua_write);
protocore_opcua_set_browse_handler(protocore_opcua_browse);
listen(4840, PROTO_OPCUA); // before begin() - it activates the listeners
begin_http(80, EMBED_NULL);
```

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_OPCUA=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/OpcUa/OpcUa.ino
```

Connect a client to `opc.tcp://<ip>:4840` (UaExpert, or
`python -m asyncua.tools.uals -u opc.tcp://<ip>:4840`) and browse and read the Objects
directory.

## Annotated source

The complete sketch ([`OpcUa.ino`](OpcUa.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file OpcUa.ino
 * @brief OPC UA Binary server - SecureChannel + Session + Read/Write + Browse (PROTOCORE_ENABLE_OPCUA).
 *
 * Opens an OPC UA endpoint on TCP/4840. Implements the OPC UA Binary type codec,
 * UA-TCP (UACP) framing, the Hello/Acknowledge handshake, the SecureChannel
 * (OpenSecureChannel, SecurityPolicy None), the Session (CreateSession +
 * ActivateSession), the Read service, the Browse service, and CloseSession /
 * CloseSecureChannel. Thus a client (UaExpert, open62541, Python asyncua, ...)
 * completes the handshake, opens a secure channel, activates a session, browses the
 * Objects folder, and reads node values, all via registered resolvers.
 *
 *   listen(4840, ProtoConn::PROTO_OPCUA)  -> HEL/ACK, OPN, CreateSession, ActivateSession, Read, Browse, Close
 *
 * The HTTP server on :80 runs alongside, sharing the same connection pool and
 * event loop - OPC UA is just another protocol on its own port.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_OPCUA=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_OPCUA 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/opcua/opcua.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static embed_u32 setpoint = 100; // a writable variable, exposed at ns=1;i=10

// Read resolver: map a tiny address space (namespace 1) onto live values. A client
// Reads node ns=1;i=1 (uptime), i=2 (free heap), i=3 (a Double) or i=10 (the writable
// setpoint). Return false for anything else and the server answers BadNodeIdUnknown.
static bool protocore_opcua_read(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    if (ns != 1 || attribute != OPCUA_ATTR_VALUE)
    {
        return false;
    }
    switch (id)
    {
    case 1:
        out->type = OPCUA_VAR_UINT32;
        out->u32 = millis() / 1000;
        return true;
    case 2:
        out->type = OPCUA_VAR_UINT32;
        out->u32 = ESP.getFreeHeap();
        return true;
    case 3:
        out->type = OPCUA_VAR_DOUBLE;
        out->f64 = 23.5;
        return true;
    case 10:
        out->type = OPCUA_VAR_UINT32;
        out->u32 = setpoint;
        return true;
    default:
        return false;
    }
}

// Write resolver: only ns=1;i=10 (the setpoint) is writable. Returns a StatusCode -
// Good (0) on success, or a Bad code the client surfaces as the write result.
static embed_u32 protocore_opcua_write(embed_u16 ns, embed_u32 id, embed_u32 attribute, const OpcUaVariant *value)
{
    if (ns == 1 && id == 10 && attribute == OPCUA_ATTR_VALUE && value->type == OPCUA_VAR_UINT32)
    {
        setpoint = value->u32;
        return 0; // Good
    }
    return (ns == 1 && id == 10) ? OPCUA_STATUS_BAD_NOT_WRITABLE : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
}

// Browse resolver: the standard Objects folder (ns=0;i=85) organizes our three
// variables (ns=1;i=1..3). Browsing anything else is BadNodeIdUnknown.
static embed_i32 protocore_opcua_browse(embed_u16 ns, embed_u32 id, OpcUaReference *out, embed_u32 max)
{
    if (ns != 0 || id != 85) // i=85 == Objects folder
    {
        return -1;
    }
    static const char *names[3] = {"Uptime", "FreeHeap", "Temperature"};
    embed_i32 n = 0;
    for (embed_u32 i = 0; i < 3 && (embed_u32)n < max; i++, n++)
    {
        out[n].ref_type_id = OPCUA_REFTYPE_ORGANIZES;
        out[n].is_forward = true;
        out[n].target_ns = 1;
        out[n].target_id = i + 1;
        out[n].browse_name_ns = 1;
        out[n].browse_name = names[i];
        out[n].display_name = names[i];
        out[n].node_class = OPCUA_NODECLASS_VARIABLE;
        out[n].type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
    }
    return n;
}

void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET,
              [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "OPC UA on :4840"); });
    protocore_opcua_set_read_handler(protocore_opcua_read);     // serve Reads for ns=1;i=1..3,10
    protocore_opcua_set_write_handler(protocore_opcua_write);   // accept Writes to ns=1;i=10 (the setpoint)
    protocore_opcua_set_browse_handler(protocore_opcua_browse); // list those under the Objects folder
    listen(4840, PROTO_OPCUA);  // OPC UA Binary endpoint - before begin() (it activates listeners)
    begin_http(80, EMBED_NULL);
    Serial.println("OPC UA endpoint: opc.tcp://<ip>:4840 (handshake + SecureChannel + Session + Read/Write + Browse)");
}

void loop()
{
    handle();
}
```
