// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file HttpClient.ino
 * @brief Outbound HTTP client: the device sends requests to a remote server.
 *
 * A blocking GET/POST over raw lwIP, for a webhook, a telemetry push, or a REST
 * call from the device. DNS gives the address of the host, or the client uses the host
 * directly when it is an IPv4 address. The response status and body go into a
 * fixed static buffer (no heap).
 *
 * Flash, open Serial at 115200. It gets a URL once at boot, and writes the status
 * and the body. Point URL at your own endpoint.
 *
 * NOTE: the *library* sources must also see the compile flag of an optional
 * service. Thus for PlatformIO, turn it on for the whole build, for example:
 *     build_flags = -DPROTOCORE_ENABLE_HTTP_CLIENT=1
 *     ; to find where a request stops, add: -DPROTOCORE_HTTP_CLIENT_DEBUG
 * (Arduino IDE: the build_opt.h beside this sketch already sets them, and thus
 * it builds as it is.)
 *
 * https:// note: the library has no TLS engine for a client. Thus the client
 * rejects an https:// URL with HTTP_CLIENT_ERR_TLS.
 */

#define PROTOCORE_ENABLE_HTTP_CLIENT 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/net/http_client/http_client.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *URL = "http://example.com/";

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

    HttpClientV.target.url = URL;
    HttpClient.get(protocore_http_client_span());
    const int32_t status = HttpClientV.status;
    if (status < 0)
    {
        Serial.printf("request failed (error %ld)\n", (long)status);
    }
    else
    {
        Serial.printf("HTTP %ld, %u body bytes:\n", (long)status, (unsigned)HttpClientV.body_len);
        Serial.write(HttpClientV.body, HttpClientV.body_len);
        Serial.println();
    }
}

void loop()
{
    delay(1000);
}
