# WebSocket - bidirectional WebSocket echo

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_WEBSOCKET`

## What this example teaches

This registers a WebSocket endpoint (RFC 6455) at `/ws`, with a callback for connect, message and close.
It sends each text frame back with an `echo: ` prefix. A tiny test page at `/` connects and lets you type.

**One call, three callback functions.** `on_ws(path, connect, message, close)` connects the whole
endpoint:

```cpp
on_ws("/ws", ws_connect, ws_message, ws_close);
```

**Read the frame that comes in.** When a message arrives, the payload is in `ws_pool[ws_id].buf` (it ends
with a NUL, up to `WS_FRAME_SIZE`). You reply with
`ws_send_text()` (or `ws_send_binary()`):

```cpp
void ws_message(embed_u8 ws_id) {
    char out[WS_FRAME_SIZE + 8];
    snprintf(out, EMBED_SIZEOF(out), "echo: %s", (const char *)ws_pool[ws_id].buf);
    ws_send_text(ws_id, out);
}
```

The connect callback sends a first message to the new client. The close callback is where you release the
state of the connection (none here). Each WebSocket uses one connection slot (with the limit
`MAX_WS_CONNS`). For `wss://` over TLS see
[SecureWebSocket](../SecureWebSocket); for transparent compression see
[WebSocketCompression](../WebSocketCompression).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WEBSOCKET=1 -DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/WebSocket/WebSocket.ino
```

Flash, browse to `http://<ip>/`, and type. Each line comes back to you.

## Annotated source

The complete sketch ([`WebSocket.ino`](WebSocket.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file WebSocket.ino
 * @brief Bidirectional WebSocket echo (RFC 6455) via on_ws().
 *
 * Registers a WebSocket endpoint at /ws: each text frame the browser sends is
 * echoed back with an "echo: " prefix. The incoming message is read from
 * ws_pool[ws_id].buf (null-terminated). A tiny test page is served at /.
 *
 * Flash, open Serial @ 115200 for the IP, then browse to http://<ip>/ and type.
 */

#define PROTOCORE_ENABLE_WEBSOCKET 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const char PAGE[] = "<!doctype html><meta charset=utf-8><title>WS echo</title>"
                           "<input id=i autofocus><pre id=o></pre><script>"
                           "var w=new WebSocket('ws://'+location.host+'/ws');"
                           "w.onmessage=function(e){o.textContent+=e.data+'\\n'};"
                           "i.onkeydown=function(e){if(e.key=='Enter'){w.send(i.value);i.value=''}}</script>";

void ws_connect(embed_u8 ws_id)
{
    ws_send_text(ws_id, "connected to /ws - type something");
}

void ws_message(embed_u8 ws_id)
{
    char out[WS_FRAME_SIZE + 8];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("echo: ") - 1u), "echo: "}, MMGR_STR, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)((const char *)ws_pool[ws_id].buf))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(out), .cap = (embed_word)(EMBED_SIZEOF(out)), .spec = spec, .vals = values, .nvals = 1u); }());
    ws_send_text(ws_id, out);
}

void ws_close(embed_u8 ws_id)
{
    (void)ws_id;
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

    on_http("/", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/html", PAGE); });
    on_ws("/ws", ws_connect, ws_message, ws_close);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
