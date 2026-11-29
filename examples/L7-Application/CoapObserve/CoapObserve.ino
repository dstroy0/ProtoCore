// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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

static uint32_t g_count = 0;

void h_count(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    int n = ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)((unsigned long)g_count))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)resp->payload), .cap = (size_t)(resp->payload_cap), .spec = spec, .vals = values, .nvals = 1u); }());
    resp->payload_len = (n > 0) ? (size_t)n : 0;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (uint8_t)COAP_RSP_CONTENT;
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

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
    static uint32_t last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        g_count++;
        CoapV.observe.path = "/count";
        Coap.notify(protocore_coap_span()); // push the new value to every observer
    }
}
