# HttpsClient - an outbound request over TLS 1.3

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HTTP_CLIENT`, `PROTOCORE_ENABLE_TLS`, `PROTOCORE_ENABLE_TLS_CLIENT`

## What this example teaches

The device opens a connection to a server, and the server proves who it is before the request goes out. The sketch
states its trust one time. Then an `https://` URL goes through the same `HttpClient.get` as an `http://`
URL:

```cpp
TlsClientV.trust = {};
TlsClientV.trust.peer_pub = SERVER_PUBLIC_KEY;
TlsClient.trust(protocore_tls_client_span());

HttpClientV.target.url = URL;
HttpClient.get(protocore_http_client_span());
const embed_i32 status = HttpClientV.status;
if (status == HTTP_CLIENT_ERR_TLS)
{
    TlsClient.alert(protocore_tls_client_span());
    Serial.printf("the server did not prove its identity (alert %u)\n", TlsClientV.alert);
}
```

A server that does not prove its identity gets no request. The client then gives `HTTP_CLIENT_ERR_TLS`, and
`TlsClient.alert` gives the TLS alert: 46 is
another key or name, 48 an unknown CA, and 45 a certificate out of its time.

**Two ways to trust a server:**

- `trust.peer_pub` is the Ed25519 public key of one server (RFC 7250). This sketch uses it with the
  [HTTPS](../../L4-Transport/HTTPS) sketch on a second board.
- `trust.ca_der` is the DER certificate of a CA. Up to three other CAs can be between it and the server. Use it for a server on
  the internet. It needs `PROTOCORE_ENABLE_X509=1`, and a clock in `trust.unix_time`, because a certificate has a
  start and an end.

The same trust is for `wss://` (`WsClientV.handshake.secure`), `mqtts://` (`MqttV.server.use_tls`) and encrypted mail
(`SmtpV.session.security`).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_TLS_RPK=1 -DPROTOCORE_ENABLE_TLS_CLIENT=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HttpsClient/HttpsClient.ino
```

Load the HTTPS sketch on one board, and write its address into `URL`. This sketch gets `URL` once at boot, and writes
the result to Serial at 115200.

## Annotated source

The complete sketch ([`HttpsClient.ino`](HttpsClient.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file HttpsClient.ino
 * @brief An outbound https:// request over TLS 1.3, with a check of the identity of the server.
 *
 * The device states its trust one time. Here that is the raw public key of the sketch
 * examples/L4-Transport/HTTPS on a second board (RFC 7250). For a server on the internet, set trust.ca_der to the DER
 * certificate of the CA that signed its certificate, and set trust.unix_time to a clock. That needs the flag
 * PROTOCORE_ENABLE_X509=1 too.
 *
 * Load the HTTPS sketch on the first board, and write its address into URL. Then load this sketch on the second board,
 * and open Serial @ 115200. The sketch gets the URL one time at boot.
 *
 * The same trust is also for wss:// (WsClientV.handshake.secure), mqtts:// (MqttV.server.use_tls) and encrypted mail
 * (SmtpV.session.security).
 *
 * NOTE: the library compiles the TLS client only with its flags in the whole build. For the Arduino IDE, the
 * build_opt.h beside this sketch has them.
 *
 * WARNING: the key below is the public test key of RFC 8032 sec 7.1, TEST 1. Each person can use it as a server.
 */

#define PROTOCORE_ENABLE_HTTP_CLIENT 1
#define PROTOCORE_ENABLE_TLS 1
#define PROTOCORE_ENABLE_TLS_CLIENT 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/tls/tls_client/tls_client.h"
#include "services/net/http_client/http_client.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *URL = "https://192.168.1.50/";

// The Ed25519 public key of the server (RFC 8032 sec 7.1, TEST 1). FOR THE EXAMPLE ONLY.
static const embed_u8 SERVER_PUBLIC_KEY[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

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

    TlsClientV.trust = {};
    TlsClientV.trust.peer_pub = SERVER_PUBLIC_KEY;
    TlsClient.trust(protocore_tls_client_span());

    HttpClientV.target.url = URL;
    HttpClient.get(protocore_http_client_span());
    const embed_i32 status = HttpClientV.status;
    if (status == HTTP_CLIENT_ERR_TLS)
    {
        TlsClient.alert(protocore_tls_client_span());
        Serial.printf("the server did not prove its identity (alert %u)\n", TlsClientV.alert);
    }
    else if (status < 0)
    {
        Serial.printf("request failed (error %ld)\n", (long)status);
    }
    else
    {
        Serial.printf("HTTPS %ld, %u body bytes:\n", (long)status, (unsigned)HttpClientV.body_len);
        Serial.write(HttpClientV.body, HttpClientV.body_len);
        Serial.println();
    }
}

void loop()
{
    delay(1000);
}
```
