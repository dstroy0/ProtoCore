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
 * Objects folder, and reads node values, all via registered resolvers. Namespace 1 holds
 * these variables, the same as the host twin in examples/host/OpcUa:
 *
 *   ns=1;i=1    Uptime        UInt32, read-only
 *   ns=1;i=2    FreeHeap      UInt32, read-only
 *   ns=1;i=3    Temperature   Double, read-only
 *   ns=1;i=10   Setpoint      UInt32, writable
 *   ns=1;i=20   BoolValue     Boolean, writable
 *   ns=1;i=21   Int32Value    Int32, writable
 *   ns=1;i=22   UInt32Value   UInt32, writable
 *   ns=1;i=23   Int64Value    Int64, writable
 *   ns=1;i=24   UInt64Value   UInt64, writable
 *   ns=1;i=25   FloatValue    Float, writable
 *   ns=1;i=26   DoubleValue   Double, writable
 *   ns=1;i=27   StringValue   String of 31 octets at most, writable
 *
 * A Write of the wrong type gets BadTypeMismatch. A String past 31 octets gets BadOutOfRange,
 * and the old value stays. A Browse of a list longer than one BrowseResult holds gives a
 * ContinuationPoint, and BrowseNext gives the rest.
 *
 *   listen(4840, ProtoConn::PROTO_OPCUA)  -> HEL/ACK, OPN, CreateSession, ActivateSession,
 *                                            Read, Write, Browse, BrowseNext, Close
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
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/opcua.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// The octets of StringValue, without its terminator.
#define OPCUA_STRING_MAX 31u

// The first id and the count of the typed variables, one of each scalar type of the codec.
#define OPCUA_TYPED_FIRST 20u
#define OPCUA_TYPED_COUNT 8u

// One variable of namespace 1: its id and its browse name.
struct OpcUaSketchVariable
{
    embed_u32 id;
    const char *name;
};

// The variables, in the order of Browse.
static const OpcUaSketchVariable VARIABLES[] = {
    {1u, "Uptime"},       {2u, "FreeHeap"},    {3u, "Temperature"},  {10u, "Setpoint"},
    {20u, "BoolValue"},   {21u, "Int32Value"}, {22u, "UInt32Value"}, {23u, "Int64Value"},
    {24u, "UInt64Value"}, {25u, "FloatValue"}, {26u, "DoubleValue"}, {27u, "StringValue"},
};
static const embed_u32 VARIABLE_COUNT = EMBED_SIZEOF(VARIABLES) / EMBED_SIZEOF(VARIABLES[0]);

// The type of each typed variable, by id - OPCUA_TYPED_FIRST.
static const OpcUaVariantType TYPED[OPCUA_TYPED_COUNT] = {
    OPCUA_VAR_BOOL,   OPCUA_VAR_INT32, OPCUA_VAR_UINT32, OPCUA_VAR_INT64,
    OPCUA_VAR_UINT64, OPCUA_VAR_FLOAT, OPCUA_VAR_DOUBLE, OPCUA_VAR_STRING};

static embed_u32 setpoint = 100;              // a writable variable, exposed at ns=1;i=10
static OpcUaVariant typed[OPCUA_TYPED_COUNT]; // ns=1;i=20 to i=27, one of each scalar type
static char text[OPCUA_STRING_MAX + 1u];      // the octets of StringValue

// The first values of the typed variables.
static void values_init()
{
    for (embed_u32 k = 0; k < OPCUA_TYPED_COUNT; k++)
    {
        typed[k].type = TYPED[k];
    }
    text[0] = 'x';
    typed[OPCUA_TYPED_COUNT - 1u].str = text;
    typed[OPCUA_TYPED_COUNT - 1u].str_len = 1;
}

// Read resolver: map a tiny address space (namespace 1) onto live values. A client
// Reads node ns=1;i=1 (uptime), i=2 (free heap), i=3 (a Double), i=10 (the writable
// setpoint) or i=20..27 (one writable variable of each scalar type). Return false for
// anything else and the server answers BadNodeIdUnknown.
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
        break;
    }
    if (id >= OPCUA_TYPED_FIRST && id < OPCUA_TYPED_FIRST + OPCUA_TYPED_COUNT)
    {
        *out = typed[id - OPCUA_TYPED_FIRST];
        return true;
    }
    return false;
}

// Write resolver: the setpoint and the typed variables take a value of their own type.
// Returns a StatusCode - Good (0) on success, or a Bad code the client surfaces as the
// write result. A String past OPCUA_STRING_MAX octets fails and changes nothing.
static embed_u32 protocore_opcua_write(embed_u16 ns, embed_u32 id, embed_u32 attribute, const OpcUaVariant *value)
{
    if (ns != 1 || attribute != OPCUA_ATTR_VALUE)
    {
        return OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
    }
    if (id == 10)
    {
        if (value->type != OPCUA_VAR_UINT32)
        {
            return PROTOCORE_UA_BAD_TYPE_MISMATCH;
        }
        setpoint = value->u32;
        return OPCUA_STATUS_GOOD;
    }
    if (id < OPCUA_TYPED_FIRST || id >= OPCUA_TYPED_FIRST + OPCUA_TYPED_COUNT)
    {
        // Uptime, FreeHeap and Temperature are read-only. Each other id names no variable.
        return (id >= 1 && id <= 3) ? OPCUA_STATUS_BAD_NOT_WRITABLE : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
    }
    OpcUaVariant *stored = &typed[id - OPCUA_TYPED_FIRST];
    if (value->type != stored->type)
    {
        return PROTOCORE_UA_BAD_TYPE_MISMATCH;
    }
    if (value->type != OPCUA_VAR_STRING)
    {
        *stored = *value;
        return OPCUA_STATUS_GOOD;
    }
    // The decoded String points into the receive buffer. Thus the sketch keeps a copy of its own.
    if (value->str_len > (embed_i32)OPCUA_STRING_MAX)
    {
        return PROTOCORE_UA_BAD_OUT_OF_RANGE;
    }
    // A null String (length -1) and an empty one both keep no octets.
    const embed_word len = (value->str_len > 0) ? (embed_word)value->str_len : 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text, .src = value->str, .bytes = len);
    text[len] = '\0';
    stored->str = text;
    stored->str_len = value->str_len;
    return OPCUA_STATUS_GOOD;
}

// Browse resolver: the standard Objects folder (ns=0;i=85) organizes each variable of
// namespace 1. The server asks for one window of the list at a time, and the resolver
// fills the entries of that window. Browsing anything else is BadNodeIdUnknown.
static embed_i32 protocore_opcua_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    if (ns != 0 || id != 85) // i=85 == Objects folder
    {
        return -1;
    }
    for (embed_u32 i = 0; i < VARIABLE_COUNT; i++)
    {
        OpcUaReference *out = protocore_opcua_browse_entry(window, i);
        if (!out)
        {
            continue;
        }
        out->ref_type_id = OPCUA_REFTYPE_ORGANIZES;
        out->is_forward = true;
        out->target_ns = 1;
        out->target_id = VARIABLES[i].id;
        out->browse_name_ns = 1;
        out->browse_name = VARIABLES[i].name;
        out->display_name = VARIABLES[i].name;
        out->node_class = OPCUA_NODECLASS_VARIABLE;
        out->type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
    }
    return (embed_i32)VARIABLE_COUNT;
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
    values_init();
    protocore_opcua_set_read_handler(protocore_opcua_read);     // serve Reads for ns=1;i=1..3,10,20..27
    protocore_opcua_set_write_handler(protocore_opcua_write);   // accept Writes to ns=1;i=10,20..27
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
