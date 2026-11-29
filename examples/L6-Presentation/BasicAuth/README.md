# BasicAuth - per-route HTTP Basic authentication

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_AUTH` (on by default)

## What this example teaches

The library protects a route with credentials through **`on_http_auth()`**. You give a realm, a user name
and a password after the handler. The handler runs only if the credentials pass the check. Else the server
answers `401` with a `WWW-Authenticate` challenge by itself, and you write no authentication code.

**Protect one route.** A public route uses the usual `on()` with three arguments. A protected route adds
the realm, user and password (`digest` is `false` by default, which is Basic):

```cpp
on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "public page"); });

on_http("/secret", HTTP_GET,
          [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "authenticated!"); },
          "Restricted", "admin", "s3cret");   // realm, user, pass
```

The handler body runs only after a valid `Authorization: Basic` header.

> **Basic is base64. It is not encryption.** The credentials are merely base64-encoded
> on the wire. Thus use Basic only over HTTPS or an SSH tunnel on untrusted
> networks. For a scheme where the password never crosses the wire, pass
> `digest=true` - see [DigestAuth](../DigestAuth).

`PROTOCORE_ENABLE_AUTH` is on by default; you only need to set it (to 0) to compile
auth out.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_AUTH=1" \
  --lib="." examples/L6-Presentation/BasicAuth/BasicAuth.ino
```

```sh
curl http://<ip>/                       # public
curl -u admin:s3cret http://<ip>/secret # 200; without -u you get a 401 challenge
```

## Annotated source

The complete sketch ([`BasicAuth.ino`](BasicAuth.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file BasicAuth.ino
 * @brief Per-route HTTP Basic authentication (RFC 7617).
 *
 * The auth-aware on() overload protects a route with a realm + username +
 * password; the handler runs only after the credentials check passes, otherwise
 * the server answers 401 with a WWW-Authenticate challenge. Pass digest=true for
 * Digest auth instead (see the DigestAuth example). Auth is on by default
 * (PROTOCORE_ENABLE_AUTH).
 *
 * NOTE: Basic credentials are base64 (not encryption) - use it over HTTPS or an
 * SSH tunnel on untrusted networks.
 *
 * Flash, open Serial @ 115200 for the IP, then visit http://<ip>/secret
 * (user "admin", password "s3cret").
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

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

    on_http("/", HTTP_GET,
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "public page"); });

    // Basic auth (digest defaults to false): realm, username, password.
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
