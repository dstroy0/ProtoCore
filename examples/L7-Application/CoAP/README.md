# CoAP - a zero-heap CoAP server

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_COAP`

## What this example teaches

CoAP (RFC 7252) is a compact request and response protocol for small devices, over UDP. This starts a CoAP
server on UDP/5683 beside the HTTP server. It gives a few resources, and the Uri-Path selects each one. A
callback of the UDP service of the transport layer drives it, with no work on each loop, and each buffer
is static.

**Build a resource table, then bind.** Each resource has a path, a mask of the allowed methods, and a
handler:

```cpp
Coap.reset(protocore_coap_span());

CoapV.resource.path = "/info";
CoapV.resource.methods = COAP_ALLOW_GET;
CoapV.resource.handler = coap_info;
Coap.add_resource(protocore_coap_span());
CoapV.resource.path = "/led";
CoapV.resource.methods = COAP_ALLOW_GET | COAP_ALLOW_PUT;
CoapV.resource.handler = coap_led;
Coap.add_resource(protocore_coap_span());
CoapV.resource.path = "/hello";
CoapV.resource.methods = COAP_ALLOW_GET;
CoapV.resource.handler = coap_hello;
Coap.add_resource(protocore_coap_span());
CoapV.bind.port = 5683;
Coap.begin(protocore_coap_span());
```

**The handler shape.** A handler fills a `CoapResponse` from the `CoapRequest`:
write into `resp->payload` (bounded by `resp->payload_cap`), set `payload_len`,
the `content_format`, and the response `code`. The LED handler shows reading the
method and the request payload:

```cpp
static void coap_led(const CoapRequest *req, CoapResponse *resp) {
    if (req->method == CoapMethod::COAP_PUT) {
        g_led_state = (req->payload_len && req->payload[0] != '0') ? 1 : 0;
        digitalWrite(LED_BUILTIN, g_led_state ? HIGH : LOW);
        resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CHANGED; resp->payload_len = 0; return;
    }
    resp->payload[0] = g_led_state ? '1' : '0';
    resp->payload_len = 1; resp->content_format = CoapContentFormat::COAP_CF_TEXT; resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CONTENT;
}
```

The library answers each CON request with a `piggybacked` ACK, and each NON request with a NON response.
For a push from the server and for large transfers, see
[CoapObserve](../CoapObserve) and [CoapBlock](../CoapBlock).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_COAP=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/CoAP/CoAP.ino
```

```sh
coap-client -m get coap://<ip>/info
coap-client -m put -e 1 coap://<ip>/led
coap-client -m get coap://<ip>/hello
```

## Annotated source

The complete sketch ([`CoAP.ino`](CoAP.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file CoAP.ino
 * @brief Zero-heap CoAP server (RFC 7252) on UDP/5683 alongside the HTTP server.
 *
 * Exposes three resources, dispatched against the request Uri-Path:
 *   GET  /info  -> application/json  (uptime + free heap)
 *   GET  /led   -> text/plain        ("0" or "1")
 *   PUT  /led   -> drive the on-board LED from the request payload ("0"/"1")
 *   GET  /hello -> text/plain        (a constant greeting)
 *
 * CON requests get a piggybacked ACK; NON requests get a NON response. The agent
 * is callback-driven over the transport-layer UDP service - no per-loop servicing
 * - and every buffer is static (no heap), preserving the determinism guarantee.
 *
 * Flash, open Serial @ 115200 for the IP, then from a host with libcoap:
 *   coap-client -m get  coap://<ip>/info
 *   coap-client -m get  coap://<ip>/led
 *   coap-client -m put  -e 1 coap://<ip>/led
 *   coap-client -m get  coap://<ip>/hello
 * (Or any CoAP client - aiocoap, the Firefox "Copper" successor, etc.)
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see. The `#define` below documents intent, but for PlatformIO you must
 * enable it for the whole build, e.g. in platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_COAP=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.) A define in the
 * sketch alone does not reach the separately compiled library .cpp.
 */

#define PROTOCORE_ENABLE_COAP 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/coap/coap/coap.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

#ifndef LED_BUILTIN
#define LED_BUILTIN 2
#endif

static int g_led_state = 0;

// GET /info -> a small JSON document with uptime and free heap.
static void coap_info(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    int n = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"uptime_ms\":") - 1u), "{\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"free_heap\":") - 1u), ",\"free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)millis())), MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)resp->payload), .cap = (embed_word)(resp->payload_cap), .spec = spec, .vals = values, .nvals = 2u); }());
    if (n < 0)
    {
        n = 0;
    }
    resp->payload_len = (embed_word)n;
    resp->content_format = COAP_CF_JSON;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
}

// GET/PUT /led -> read or drive the on-board LED.
static void coap_led(const CoapRequest *req, CoapResponse *resp)
{
    if (req->method == COAP_PUT)
    {
        // Treat any payload beginning with a non-'0' character as "on".
        g_led_state = (req->payload_len && req->payload[0] != '0') ? 1 : 0;
        digitalWrite(LED_BUILTIN, g_led_state ? HIGH : LOW);
        resp->code = (embed_u8)COAP_RSP_CHANGED;
        resp->payload_len = 0;
        return;
    }
    resp->payload[0] = g_led_state ? '1' : '0';
    resp->payload_len = 1;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
}

// GET /hello -> a constant greeting.
static void coap_hello(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    static const char msg[] = "hello from a deterministic CoAP server";
    embed_word n = EMBED_SIZEOF(msg) - 1;
    if (n > resp->payload_cap)
    {
        n = resp->payload_cap;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp->payload), .src = (msg), .bytes = (n));
    resp->payload_len = n;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
}

void setup()
{
    Serial.begin(115200);
    pinMode(LED_BUILTIN, OUTPUT);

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

    // Build the resource table, then bind the server to UDP/5683.
        Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/info";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = coap_info;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/led";
    CoapV.resource.methods = COAP_ALLOW_GET | COAP_ALLOW_PUT;
    CoapV.resource.handler = coap_led;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/hello";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = coap_hello;
    Coap.add_resource(protocore_coap_span());
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    Serial.println("CoAP server listening on UDP/5683 (try: coap-client -m get coap://<ip>/info)");

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
}

void loop()
{
    handle(); // UDP callbacks serve CoAP; this drives the TCP server.
}
```
