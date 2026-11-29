# ForwardedTrust - lock out the real client behind a trusted reverse proxy

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_FORWARDED_TRUST` (requires `PROTOCORE_ENABLE_AUTH_LOCKOUT`, which requires `PROTOCORE_ENABLE_AUTH`)

## What this example teaches

When the device is behind a reverse proxy or a load balancer, each request arrives from the one TCP
address of the proxy. A brute force lockout for each IP, on that address, has no value. One bad client
locks out **each** client at the same time, and the device cannot tell the clients apart.

`PROTOCORE_ENABLE_FORWARDED_TRUST` is the repair. It uses, as the key of the auth lockout, the address of
the **original client** that the proxy reports in `Forwarded` (RFC 7239) or `X-Forwarded-For`. It does this
**only** when the real TCP peer of the request is a proxy that you explicitly trust.

A client can give a false value in that header. Thus the device **ignores** the header from a direct
client that it does not trust. That client cannot escape its own lockout, and cannot cause a lockout of
another address.

```cpp
// Trust the proxy in front of you. Only requests whose real TCP peer is in this
// CIDR have their forwarded client address believed.
protocore_forwarded_trust_add_cidr("192.0.2.0/24");
```

The throttle at accept time and the IP allowlist still use the real TCP source (the proxy), and that is
the design. Only the auth lockout follows the forwarded client.

## Security model

- **Empty trust table = trust nothing.** Before you add a CIDR, no forwarded
  header is ever believed (the lockout keys on the real TCP peer, as without the
  flag).
- **Untrusted peer -> header ignored.** A client that connects directly (not
  through a trusted proxy) cannot set `X-Forwarded-For` to escape its lockout or to lock
  out someone else.
- **Malformed / obfuscated / unspecified token -> fall back to the TCP peer.** An
  RFC 7239 `for=unknown` / `for="_hidden"`, a value that is not an address, or
  `0.0.0.0` is never a key.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_AUTH=1 -DPROTOCORE_ENABLE_AUTH_LOCKOUT=1 -DPROTOCORE_ENABLE_FORWARDED_TRUST=1" \
  --lib="." examples/L6-Presentation/ForwardedTrust/ForwardedTrust.ino
```

From a host in the trusted CIDR (in the place of the proxy):

```sh
# lock out ONE client, keyed on its forwarded address:
curl -u admin:wrong  -H 'X-Forwarded-For: 203.0.113.7'  http://<ip>/secret   # ...x THRESHOLD -> 429
# a DIFFERENT forwarded client is unaffected (per-client keying, not per-proxy):
curl -u admin:wrong  -H 'X-Forwarded-For: 198.51.100.9' http://<ip>/secret   # 401, not 429
# the right password clears that client's lockout:
curl -u admin:s3cret -H 'X-Forwarded-For: 203.0.113.7'  http://<ip>/secret   # 200
```

## Annotated source

The complete sketch ([`ForwardedTrust.ino`](ForwardedTrust.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file ForwardedTrust.ino
 * @brief Key the auth lockout on the real client behind a trusted reverse proxy
 *        (PROTOCORE_ENABLE_FORWARDED_TRUST).
 *
 * When the device sits behind a reverse proxy / load balancer, every request arrives from the proxy's
 * one TCP address. Thus a per-IP brute-force lockout would lock out EVERY client at once (one abuser
 * trips it for all) or be useless. This keys the lockout on the ORIGINAL client address the proxy
 * reports in `Forwarded` (RFC 7239) / `X-Forwarded-For` - but ONLY when the request's real TCP peer is
 * a proxy you have explicitly trusted, because that header is client-spoofable. A direct, untrusted
 * client's header is ignored. Thus it can neither dodge its own lockout nor frame another address.
 *
 * Register each trusted upstream with protocore_forwarded_trust_add_cidr(). The accept-time throttle and the
 * IP allowlist deliberately keep using the real TCP source.
 *
 * NOTE: enable the flags for the whole build (a .ino #define does not reach the separately compiled
 * library). PlatformIO: build_flags = -DPROTOCORE_ENABLE_AUTH_LOCKOUT=1 -DPROTOCORE_ENABLE_FORWARDED_TRUST=1.
 * Arduino IDE: already set in the build_opt.h beside this sketch. Thus it builds as-is.
 *
 * Try (from a host inside the trusted CIDR, standing in for the proxy):
 *   # lock out one client, keyed on its forwarded address:
 *   curl -u admin:wrong -H 'X-Forwarded-For: 203.0.113.7'  http://<ip>/secret   # ...x THRESHOLD -> 429
 *   # a DIFFERENT forwarded client is unaffected (per-client keying, not per-proxy):
 *   curl -u admin:wrong -H 'X-Forwarded-For: 198.51.100.9' http://<ip>/secret   # 401, not 429
 */

#define PROTOCORE_ENABLE_AUTH_LOCKOUT 1
#define PROTOCORE_ENABLE_FORWARDED_TRUST 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/security/forwarded_trust/forwarded_trust.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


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

    // Trust the reverse proxy(ies) in front of this device. Only a request whose real TCP peer falls in
    // one of these CIDRs has its Forwarded / X-Forwarded-For client address believed. Set this to YOUR
    // proxy's address / subnet; the RFC 5737 documentation range below is a placeholder.
    ForwardedTrustV.add_cidr_args.cidr = "192.0.2.0/24";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());

    on_http("/", HTTP_GET,
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "public page"); });

    // Protected route. Behind a trusted proxy the lockout counts failures per ORIGINAL client. Thus one
    // abuser does not lock out everyone sharing the proxy's address.
    on_http_auth(
        "/secret", HTTP_GET,
        [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "authenticated!"); }, "Restricted", "admin",
        "s3cret", EMBED_FALSE);

    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
