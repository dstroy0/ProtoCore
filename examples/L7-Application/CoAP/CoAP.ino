// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
    int n = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"uptime_ms\":") - 1u), "{\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"free_heap\":") - 1u), ",\"free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)((unsigned long)millis())), MMGR_VU64((uint64_t)((unsigned)ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)resp->payload), .cap = (size_t)(resp->payload_cap), .spec = spec, .vals = values, .nvals = 2u); }());
    if (n < 0)
    {
        n = 0;
    }
    resp->payload_len = (size_t)n;
    resp->content_format = COAP_CF_JSON;
    resp->code = (uint8_t)COAP_RSP_CONTENT;
}

// GET/PUT /led -> read or drive the on-board LED.
static void coap_led(const CoapRequest *req, CoapResponse *resp)
{
    if (req->method == COAP_PUT)
    {
        // Treat any payload beginning with a non-'0' character as "on".
        g_led_state = (req->payload_len && req->payload[0] != '0') ? 1 : 0;
        digitalWrite(LED_BUILTIN, g_led_state ? HIGH : LOW);
        resp->code = (uint8_t)COAP_RSP_CHANGED;
        resp->payload_len = 0;
        return;
    }
    resp->payload[0] = g_led_state ? '1' : '0';
    resp->payload_len = 1;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (uint8_t)COAP_RSP_CONTENT;
}

// GET /hello -> a constant greeting.
static void coap_hello(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    static const char msg[] = "hello from a deterministic CoAP server";
    size_t n = sizeof(msg) - 1;
    if (n > resp->payload_cap)
    {
        n = resp->payload_cap;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp->payload), .src = (msg), .bytes = (n));
    resp->payload_len = n;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (uint8_t)COAP_RSP_CONTENT;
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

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

    int32_t result = begin_http(80, NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
}

void loop()
{
    handle(); // CoAP is serviced by lwIP callbacks; this drives the TCP server.
}
