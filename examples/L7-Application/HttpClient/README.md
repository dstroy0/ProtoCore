# HttpClient - the device sends outbound HTTP requests

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HTTP_CLIENT`

## What this example teaches

In the other examples the device is a server. Here it is a **client**. `http_get(url, &r)` does a blocking
GET over TCP, for a webhook, a telemetry push, or a REST call to a remote service. DNS gives the address
of the host, or the client uses the host directly when it is an IPv4 address. The response status and body
go into a fixed static buffer (no heap).

**One blocking call, with the result in a static structure:**

```cpp
HttpClientV.target.url = URL;
HttpClient.get(protocore_http_client_span());
const embed_i32 status = HttpClientV.status;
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
```

The return value is negative when the transport fails. On success, `r.status` holds the HTTP status code,
and `r.body`/`r.body_len` hold the body, which has a bound.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HttpClient/HttpClient.ino
```

`http://` only. The client rejects an `https://` URL with `HTTP_CLIENT_ERR_TLS`, because the library has no
TLS engine for a client. The sketch gets `URL` once at boot, and writes the result to Serial at 115200.

## Annotated source

The complete sketch ([`HttpClient.ino`](HttpClient.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file HttpClient.ino
 * @brief Outbound HTTP client: the device sends requests to a remote server.
 *
 * A blocking GET/POST over TCP, for a webhook, a telemetry push, or a REST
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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    HttpClientV.target.url = URL;
    HttpClient.get(protocore_http_client_span());
    const embed_i32 status = HttpClientV.status;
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
```
