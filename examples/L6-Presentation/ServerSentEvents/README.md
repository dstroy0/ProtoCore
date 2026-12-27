# ServerSentEvents - server push with SSE

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_SSE`

## What this example teaches

Server-Sent Events is the simplest way to push data to a browser. It is a `text/event-stream` response with
a long life, and the server sends named events over it when it wants. This example registers an SSE
endpoint, sends a first message to each subscriber, and broadcasts a counter to all of them once each
second.

**Register the endpoint, and send to one subscriber.** `on_sse(path, cb)` makes `/events` an SSE endpoint.
The connect callback runs for each new subscriber, and there `protocore_sse_send()` pushes to only that
client:

```cpp
void protocore_sse_connect(embed_u8 protocore_sse_id) {
    protocore_sse_send(protocore_sse_id, "subscribed", "tick");   // (data, event-name) to this subscriber
}
on_sse("/events", protocore_sse_connect);
```

**Broadcast to all.** From `loop()`, `protocore_sse_broadcast(path, data, event)`
sends to every subscriber of that endpoint - here a counter every second:

```cpp
char buf[24]; snprintf(buf, sizeof(buf), "%lu", n++);
protocore_sse_broadcast("/events", buf, "tick");
```

The third argument names the event. Thus the browser listens with
`source.addEventListener('tick', ...)`. Each subscriber uses one connection
slot for the life of the stream (with the limit `MAX_SSE_CONNS`). The test page at `/` opens an
`EventSource`, and adds each tick to the page.

For SSE over TLS, see [SecureWebSocket](../SecureWebSocket); for full
bidirectional messaging, see [WebSocket](../WebSocket).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSE=1 -DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/ServerSentEvents/ServerSentEvents.ino
```

Flash, then browse to `http://<ip>/` and watch the counter stream in.

## Annotated source

The complete sketch ([`ServerSentEvents.ino`](ServerSentEvents.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ServerSentEvents.ino
 * @brief Server-Sent Events (text/event-stream) push via on_sse() + protocore_sse_broadcast().
 *
 * Subscribes browsers at /events; the loop pushes a counter to every subscriber
 * once a second with protocore_sse_broadcast(). A test page at / shows the live stream.
 *
 * Flash, open Serial @ 115200 for the IP, then browse to http://<ip>/.
 */

#define PROTOCORE_ENABLE_SSE 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const char PAGE[] = "<!doctype html><meta charset=utf-8><title>SSE</title><pre id=o></pre><script>"
                           "var s=new EventSource('/events');"
                           "s.addEventListener('tick',function(e){o.textContent+=e.data+'\\n'})</script>";

void protocore_sse_connect(embed_u8 protocore_sse_id)
{
    protocore_sse_send(protocore_sse_id, "subscribed", "tick", EMBED_NULL);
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
    on_sse("/events", protocore_sse_connect);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();

    static unsigned long last = 0;
    static unsigned long n = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        char buf[24];
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(n++))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)), .spec = spec, .vals = values, .nvals = 1u); }());
        protocore_sse_broadcast("/events", buf, "tick", EMBED_NULL);
    }
}
```
