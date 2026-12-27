# CoapObserve - CoAP resource observation (server push)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_COAP`, `PROTOCORE_ENABLE_COAP_OBSERVE`

## What this example teaches

CoAP Observe (RFC 7641) turns request and response into publish and subscribe. A client sends a GET with
the Observe option. The server then pushes an update each time that the resource changes. That is the CoAP
equivalent of Server-Sent Events, but over UDP.

This serves an observable `/count` resource. Each second,
it adds one to the counter, and sends a notification to all observers. It builds on the plain CoAP server in
[CoAP](../CoAP).

**Register a usual resource, then send a notification on a change.** The handler has the same shape as
each other CoAP handler. The library holds the list of observers, and you call `protocore_coap_notify()`
when the representation changes. That makes it observable:

```cpp
CoapV.resource.path = "/count";
CoapV.resource.methods = COAP_ALLOW_GET;
CoapV.resource.handler = h_count;
Coap.add_resource(protocore_coap_span());
CoapV.bind.port = 5683;
Coap.begin(protocore_coap_span());
```

```cpp
void loop() {
    handle(); // the service step of the library: it gives each datagram to its handler
    if (/* once a second */) {
        g_count++;
        CoapV.observe.path = "/count";
        Coap.notify(protocore_coap_span()); // push the new value to every observer
    }
}
```

Each notification carries an Observe sequence number that goes up. Thus a client can detect a change of
order. Observe with `coap-client -m get -s 30 coap://<ip>/count` or
`aiocoap-client --observe coap://<ip>/count`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_COAP=1 -DPROTOCORE_ENABLE_COAP_OBSERVE=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/CoapObserve/CoapObserve.ino
```

```sh
coap-client -m get -s 30 coap://<ip>/count   # libcoap, -s = observe for 30s
aiocoap-client --observe coap://<ip>/count
```

## Annotated source

The complete sketch ([`CoapObserve.ino`](CoapObserve.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file CoapObserve.ino
 * @brief CoAP resource observation (RFC 7641): the server pushes updates.
 *
 * Serves an observable "/count" resource over CoAP/UDP. A client that sends a GET
 * with the Observe option is registered as an observer; every second the sketch
 * increments the counter and calls protocore_coap_notify("/count"), pushing the new value to
 * all observers (a CoAP notification from the server port with an increasing
 * Observe sequence). Try it with:
 *     coap-client -m get -s 30 coap://<ip>/count      # libcoap, -s = observe
 *     aiocoap-client --observe coap://<ip>/count
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_COAP=1 -DPROTOCORE_ENABLE_COAP_OBSERVE=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_COAP 1
#define PROTOCORE_ENABLE_COAP_OBSERVE 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/coap/coap/coap.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static embed_u32 g_count = 0;

void h_count(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    int n = ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)g_count))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)resp->payload), .cap = (embed_word)(resp->payload_cap), .spec = spec, .vals = values, .nvals = 1u); }());
    resp->payload_len = (n > 0) ? (embed_word)n : 0;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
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

        Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/count";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_count;
    Coap.add_resource(protocore_coap_span());
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    Serial.println("CoAP server on :5683, observe coap://<ip>/count");
}

void loop()
{
    handle(); // the service step of the library: it gives each datagram to its handler

    static embed_u32 last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        g_count++;
        CoapV.observe.path = "/count";
        Coap.notify(protocore_coap_span()); // push the new value to every observer
    }
}
```
