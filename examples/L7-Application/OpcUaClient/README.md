# OpcUaClient - an OPC UA Binary client

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_OPCUA`, `PROTOCORE_ENABLE_OPCUA_CLIENT`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

The client counterpart to [OpcUa](../OpcUa). The `protocore_opcua_client` codec builds
OPC UA requests and reads responses. It works with each transport, and thus the application owns the
socket. This sketch needs no other device. It runs the OPC UA server on :4840. **Also**, after it connects,
it opens the outbound TCP client of the library (`TcpClient`) to its own address, and walks the whole client sequence against it:

```
Hello/Ack -> OpenSecureChannel -> GetEndpoints -> CreateSession -> ActivateSession
          -> Browse(Objects) -> Read(values) -> Write(setpoint)+read-back
          -> CloseSession -> CloseSecureChannel
```

**The codec is pairs of a request build and a response parse.** Each step has a
`protocore_opcua_client_<step>()` that fills the request buffer, and a `protocore_opcua_client_on_<step>()`
that reads the reply:

```cpp
n = exchange(sock, protocore_opcua_client_hello("opc.tcp://self:4840", c_req, EMBED_SIZEOF(c_req)));
if (!n || !protocore_opcua_client_on_ack(c_resp, n, &ack)) { /* HELLO/ACK failed */ }

n = exchange(sock, protocore_opcua_client_open(&c, c_req, EMBED_SIZEOF(c_req)));
if (!n || !protocore_opcua_client_on_open(&c, c_resp, n)) { /* OpenSecureChannel failed */ }
```

**The app owns framing and I/O.** Because the codec never touches the socket, you
write the send/receive yourself. The `exchange()` helper writes one request, then
reads the 8-byte UACP header to learn `MessageSize` and reads exactly that many
bytes (the whole transport contract in ~20 lines):

```cpp
static embed_word exchange(int cid, embed_word reqlen) {
    if (reqlen == 0 || !Tcp.client->send(cid, c_req, reqlen)) return 0;
    embed_word got = 0; embed_u32 deadline = millis() + 3000;
    while (got < 8 && millis() < deadline) if (Tcp.client->available(cid)) got += Tcp.client->read(cid, c_resp + got, 8 - got);
    if (got < 8) return 0;
    embed_u32 size = (embed_u32)c_resp[4] | ((embed_u32)c_resp[5] << 8) | ((embed_u32)c_resp[6] << 16) | ((embed_u32)c_resp[7] << 24);
    if (size < 8 || size > EMBED_SIZEOF(c_resp)) return 0;
    while (got < size && millis() < deadline) if (Tcp.client->available(cid)) got += Tcp.client->read(cid, c_resp + got, size - got);
    return got == size ? size : 0;
}
```

Point `run_client()` at each OPC UA server to use the client by itself. The server in this example only
makes the example complete by itself. Each read and write item is a small structure (`OpcUaReadItem` /
`OpcUaWriteItem`) that you fill before the call.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_OPCUA=1 -DPROTOCORE_ENABLE_OPCUA_CLIENT=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/OpcUaClient/OpcUaClient.ino
```

Flash, and watch Serial at 115200. A few seconds after boot, the device runs the full client sequence
against its own server. It writes the browse, read and write results to the serial port.

## Annotated source

The complete sketch ([`OpcUaClient.ino`](OpcUaClient.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file OpcUaClient.ino
 * @brief OPC UA Binary client - drive a server over TCP (PROTOCORE_ENABLE_OPCUA_CLIENT).
 *
 * services/protocore_opcua_client builds OPC UA requests and parses responses; it is
 * transport-agnostic. Thus the app owns the socket. This sketch runs the OPC UA
 * server (services/fieldbus/opcua) on :4840 AND, once connected, opens the library's
 * outbound TCP client (protocore_client) to its own address and walks the full client
 * sequence against it:
 *
 *   Hello/Ack -> OpenSecureChannel -> GetEndpoints -> CreateSession -> ActivateSession
 *             -> Browse(Objects) -> Read(values) -> Write(setpoint)+read-back
 *             -> CloseSession -> CloseSecureChannel
 *
 * The results are printed over Serial. Point SERVER_HOST at any OPC UA server to use
 * the client on its own; the bundled server just makes the example self-contained.
 *
 * Enable both flags for the build (platformio.ini):
 *     build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_OPCUA=1 -DPROTOCORE_ENABLE_OPCUA_CLIENT=1
 */

#define PROTOCORE_ENABLE_OPCUA 1
#define PROTOCORE_ENABLE_OPCUA_CLIENT 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/opcua/opcua.h"
#include "services/opcua/opcua_client/opcua_client.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// --- server side: a tiny address space (ns=1;i=1,2 read-only, i=3 writable) ---
static embed_u32 setpoint = 100;

static bool srv_read(embed_u16 ns, embed_u32 id, embed_u32 attr, OpcUaVariant *out)
{
    if (ns != 1 || attr != OPCUA_ATTR_VALUE)
    {
        return false;
    }
    if (id == 1)
    {
        out->type = OPCUA_VAR_UINT32;
        out->u32 = millis() / 1000;
        return true;
    }
    if (id == 2)
    {
        out->type = OPCUA_VAR_DOUBLE;
        out->f64 = 23.5;
        return true;
    }
    if (id == 3)
    {
        out->type = OPCUA_VAR_UINT32;
        out->u32 = setpoint;
        return true;
    }
    return false;
}

static embed_u32 srv_write(embed_u16 ns, embed_u32 id, embed_u32 attr, const OpcUaVariant *value)
{
    if (ns == 1 && id == 3 && attr == OPCUA_ATTR_VALUE && value->type == OPCUA_VAR_UINT32)
    {
        setpoint = value->u32;
        return 0; // Good
    }
    return (ns == 1 && id == 3) ? OPCUA_STATUS_BAD_NOT_WRITABLE : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
}

// Browse resolver: the Objects folder (ns=0;i=85) organizes the two variables. The server asks for one window of the
// list at a time, and the resolver fills the entries of that window.
static embed_i32 srv_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    if (ns != 0 || id != 85)
    {
        return -1;
    }
    static const char *names[2] = {"Uptime", "Temperature"};
    for (embed_u32 i = 0; i < 2; i++)
    {
        OpcUaReference *out = protocore_opcua_browse_entry(window, i);
        if (!out)
        {
            continue;
        }
        out->ref_type_id = OPCUA_REFTYPE_ORGANIZES;
        out->is_forward = true;
        out->target_ns = 1;
        out->target_id = i + 1;
        out->browse_name_ns = 1;
        out->browse_name = names[i];
        out->display_name = names[i];
        out->node_class = OPCUA_NODECLASS_VARIABLE;
        out->type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
    }
    return 2;
}

// --- client side: send one framed message, read one framed reply over protocore_client ---
static embed_u8 c_req[512];
static embed_u8 c_resp[2048];

static embed_word exchange(int cid, embed_word reqlen)
{
    if (reqlen == 0)
    {
        return 0;
    }
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_req;
    TcpClientV.io.len = reqlen;
    TcpClient.send(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        return 0;
    }
    // Read the 8-byte UACP header, then the rest of MessageSize.
    embed_word got = 0;
    embed_u32 deadline = millis() + 3000;
    while (got < 8 && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n)
        {
            TcpClientV.cid = cid;
            TcpClientV.io.buf = c_resp + got;
            TcpClientV.io.cap = 8 - got;
            TcpClient.read(protocore_tcp_client_span());
            got += TcpClientV.n;
        }
    }
    if (got < 8)
    {
        return 0;
    }
    embed_u32 size =
        (embed_u32)c_resp[4] | ((embed_u32)c_resp[5] << 8) | ((embed_u32)c_resp[6] << 16) | ((embed_u32)c_resp[7] << 24);
    if (size < 8 || size > EMBED_SIZEOF(c_resp))
    {
        return 0;
    }
    while (got < size && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n)
        {
            TcpClientV.cid = cid;
            TcpClientV.io.buf = c_resp + got;
            TcpClientV.io.cap = size - got;
            TcpClient.read(protocore_tcp_client_span());
            got += TcpClientV.n;
        }
    }
    return got == size ? size : 0;
}

static void run_client(void)
{
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    char host[16];
    ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(PhysicalV.ip[0])), MMGR_VU64((embed_u64)(PhysicalV.ip[1])), MMGR_VU64((embed_u64)(PhysicalV.ip[2])), MMGR_VU64((embed_u64)(PhysicalV.ip[3]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(host), .cap = (embed_word)(EMBED_SIZEOF(host)), .spec = spec, .vals = values, .nvals = 4u); }());
    DialV.dial.host = host;
    DialV.dial.port = 4840;
    DialV.dial.timeout_ms = 8000;
    for (;;)
    {
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY)
        {
            break;
        }
        delay(5); // a name resolves over a few calls, and a dotted quad needs one
    }
    int cid = DialV.i32;
    if (cid < 0)
    {
        Serial.println("[opcua-client] connect failed");
        return;
    }
    OpcUaClient c;
    protocore_opcua_client_init(&c);
    OpcUaAckInfo ack;
    embed_word n;

    n = exchange(cid, protocore_opcua_client_hello("opc.tcp://self:4840", c_req, EMBED_SIZEOF(c_req)));
    if (!n || !protocore_opcua_client_on_ack(c_resp, n, &ack))
    {
        Serial.println("[opcua-client] HELLO/ACK failed");
        return;
    }
    n = exchange(cid, protocore_opcua_client_open(&c, c_req, EMBED_SIZEOF(c_req)));
    if (!n || !protocore_opcua_client_on_open(&c, c_resp, n))
    {
        Serial.println("[opcua-client] OpenSecureChannel failed");
        return;
    }
    n = exchange(cid, protocore_opcua_client_get_endpoints(&c, "opc.tcp://self:4840", c_req, EMBED_SIZEOF(c_req)));
    Serial.printf("[opcua-client] GetEndpoints -> %d endpoint(s)\n",
                  n ? (int)protocore_opcua_client_on_get_endpoints(c_resp, n) : -1);
    n = exchange(cid, protocore_opcua_client_create_session(&c, "esp32", "opc.tcp://self:4840", c_req, EMBED_SIZEOF(c_req)));
    if (!n || !protocore_opcua_client_on_create_session(&c, c_resp, n))
    {
        Serial.println("[opcua-client] CreateSession failed");
        return;
    }
    n = exchange(cid, protocore_opcua_client_activate_session(&c, c_req, EMBED_SIZEOF(c_req)));
    if (!n || !protocore_opcua_client_on_activate_session(c_resp, n))
    {
        Serial.println("[opcua-client] ActivateSession failed");
        return;
    }
    Serial.printf("[opcua-client] session active (channel=%u token=%u)\n", c.channel_id, c.token_id);

    // Browse the Objects folder.
    n = exchange(cid, protocore_opcua_client_browse(&c, 0, 85, c_req, EMBED_SIZEOF(c_req)));
    OpcUaClientRef refs[4];
    embed_i32 nrefs = n ? protocore_opcua_client_on_browse(c_resp, n, refs, 4) : -1;
    for (embed_i32 i = 0; i < nrefs; i++)
    {
        Serial.printf("[opcua-client] browse: %s -> ns%u;i=%u\n", refs[i].browse_name, refs[i].target_ns,
                      refs[i].target_id);
    }

    // Read the two variables.
    OpcUaReadItem items[2] = {{1, 1, true, OPCUA_ATTR_VALUE}, {1, 2, true, OPCUA_ATTR_VALUE}};
    n = exchange(cid, protocore_opcua_client_read(&c, items, 2, c_req, EMBED_SIZEOF(c_req)));
    OpcUaVariant vals[2];
    embed_u32 sts[2];
    embed_i32 nv = n ? protocore_opcua_client_on_read(c_resp, n, vals, sts, 2) : -1;
    if (nv == 2)
    {
        Serial.printf("[opcua-client] read: Uptime=%u Temperature=%.1f\n", vals[0].u32, vals[1].f64);
    }

    // Write the setpoint (ns=1;i=3) then read it back.
    OpcUaWriteItem wi[1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (wi), .bytes = (EMBED_SIZEOF(wi)), .val = (embed_u8)(0));
    wi[0].ns = 1;
    wi[0].id = 3;
    wi[0].numeric = true;
    wi[0].attribute = OPCUA_ATTR_VALUE;
    wi[0].value.type = OPCUA_VAR_UINT32;
    wi[0].value.u32 = 555;
    n = exchange(cid, protocore_opcua_client_write(&c, wi, 1, c_req, EMBED_SIZEOF(c_req)));
    embed_u32 wres[1];
    embed_i32 nw = n ? protocore_opcua_client_on_write(c_resp, n, wres, 1) : -1;
    OpcUaReadItem rb[1] = {{1, 3, true, OPCUA_ATTR_VALUE}};
    n = exchange(cid, protocore_opcua_client_read(&c, rb, 1, c_req, EMBED_SIZEOF(c_req)));
    OpcUaVariant rbv[1];
    embed_u32 rbs[1];
    embed_i32 nrb = n ? protocore_opcua_client_on_read(c_resp, n, rbv, rbs, 1) : -1;
    if (nw == 1 && nrb == 1)
    {
        Serial.printf("[opcua-client] write setpoint=555 (status 0x%08X), read-back=%u\n", wres[0], rbv[0].u32);
    }

    exchange(cid, protocore_opcua_client_close_session(&c, c_req, EMBED_SIZEOF(c_req)));
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_req;
    TcpClientV.io.len = protocore_opcua_client_close_channel(c_req, EMBED_SIZEOF(c_req));
    TcpClient.send(protocore_tcp_client_span());
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[opcua-client] done");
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

    static char url[48];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("opc.tcp://") - 1u), "opc.tcp://"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":4840") - 1u), ":4840"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(PhysicalV.ip[0])), MMGR_VU64((embed_u64)(PhysicalV.ip[1])), MMGR_VU64((embed_u64)(PhysicalV.ip[2])), MMGR_VU64((embed_u64)(PhysicalV.ip[3]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(url), .cap = (embed_word)(EMBED_SIZEOF(url)), .spec = spec, .vals = values, .nvals = 4u); }());
    protocore_opcua_set_endpoint_url(url); // advertised in GetEndpoints / CreateSession
    protocore_opcua_set_read_handler(srv_read);
    protocore_opcua_set_write_handler(srv_write);
    protocore_opcua_set_browse_handler(srv_browse);
    on_http("/", HTTP_GET,
              [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "OPC UA client demo"); });
    listen(4840, PROTO_OPCUA); // server endpoint, before begin()
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();

    // Run the client exchange once, a few seconds after boot (server is up by then).
    static bool done = false;
    if (!done && millis() > 4000)
    {
        done = true;
        run_client(); // Tcp.client->open resolves the dotted-quad host directly
    }
}
```
