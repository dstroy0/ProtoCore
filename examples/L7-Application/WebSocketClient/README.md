# WebSocketClient - the device connects to a WebSocket server

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_WS_CLIENT`

## What this example teaches

The mirror of the server-side WebSocket: here the device is the **client**. It
connects to a remote WebSocket endpoint, and sends a text message once each second. It writes to the
serial port each message that the server sends back. This example points at a public echo service, and
thus it receives its own messages. Each client frame has a mask, as RFC 6455 says. `ws_client_loop()`
manages ping/pong and close.

**Register the receive callback, then connect:**

```cpp
WsClientV.msg.on_message = on_message;
WsClient.on_message(protocore_ws_client_span());

WsClientV.handshake.host = HOST;
WsClientV.handshake.port = PORT;
WsClientV.handshake.resource_name = PATH;
WsClient.connect(protocore_ws_client_span());
```

**Pump and send each loop.** `ws_client_loop()` services the connection (ping/pong,
close, inbound frames); `ws_client_send_text()` sends:

```cpp
void loop()
{
    WsClient.loop(protocore_ws_client_span());

    static embed_u32 last = 0;
    static embed_u32 n = 0;
    WsClient.connected(protocore_ws_client_span());
    if (WsClientV.ok && millis() - last >= 1000)
    {
        last = millis();
        char msg[48];
        // numer.build writes the text here.
        WsClientV.msg.text = msg;
        WsClient.send_text(protocore_ws_client_span());
    }
}
```

This example talks to a plain `ws://` echo endpoint on port 80.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WS_CLIENT=1 -DPROTOCORE_WS_CLIENT_BUF_SIZE=512 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/WebSocketClient/WebSocketClient.ino
```

`PROTOCORE_WS_CLIENT_BUF_SIZE=512` makes each outbound WS buffer (there are four) smaller than the default
of 1 KB. The size of the receive ring is a power of two, as `ws_client.c` asserts. 512 B is sufficient for the small text messages of this example. A board with more DRAM can use the
default.

Flash and watch Serial @ 115200: the echo server returns each message the device
sends.

## Annotated source

The complete sketch ([`WebSocketClient.ino`](WebSocketClient.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file WebSocketClient.ino
 * @brief Outbound WebSocket client: the device connects to a WS server.
 *
 * Connects to a remote WebSocket endpoint, sends a text message once a second,
 * and prints whatever the server sends back (this demo points at a public echo
 * service. Thus it receives its own messages). Point HOST/PORT/PATH at your own
 * dashboard / control plane.
 *
 * Flash, open Serial @ 115200. Client frames are masked per RFC 6455;
 * ping/pong and close are handled by ws_client_loop().
 *
 * The client speaks ws://. Optional services are gated by a compile flag the *library*
 * sources must also see; for PlatformIO enable it for the whole build:
 *     build_flags = -DPROTOCORE_ENABLE_WS_CLIENT=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds
 * as-is.)
 */

#define PROTOCORE_ENABLE_WS_CLIENT 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/net/ws_client/ws_client.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *HOST = "ws.postman-echo.com"; // public WebSocket echo
static const embed_u16 PORT = 80;
static const char *PATH = "/raw";

void on_message(embed_u8 opcode, const embed_u8 *payload, embed_word len)
{
    Serial.printf("RX (op %u): %.*s\n", opcode, (int)len, (const char *)payload);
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

    WsClientV.msg.on_message = on_message;
    WsClient.on_message(protocore_ws_client_span());

    WsClientV.handshake.host = HOST;
    WsClientV.handshake.port = PORT;
    WsClientV.handshake.resource_name = PATH;
    WsClient.connect(protocore_ws_client_span());
    if (WsClientV.ok)
    {
        Serial.println("WebSocket connected");
    }
    else
    {
        Serial.println("WebSocket connect failed");
    }
}

void loop()
{
    WsClient.loop(protocore_ws_client_span());

    static embed_u32 last = 0;
    static embed_u32 n = 0;
    WsClient.connected(protocore_ws_client_span());
    if (WsClientV.ok && millis() - last >= 1000)
    {
        last = millis();
        char msg[48];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("hello from esp32 #") - 1u), "hello from esp32 #"}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)n++))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(msg), .cap = (embed_word)(EMBED_SIZEOF(msg)), .spec = spec, .vals = values, .nvals = 1u); }());
        WsClientV.msg.text = msg;
        WsClient.send_text(protocore_ws_client_span());
    }
}
```
