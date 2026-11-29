# DigestAuth - HTTP Digest authentication (password never on the wire)

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_AUTH` (on by default)

## What this example teaches

This is [BasicAuth](../BasicAuth) with one change: give `digest=true` to
`on_http_auth()`. Then HTTP Digest (RFC 7616, SHA-256, `qop="auth"`) protects the route, in place of Basic.
With Digest, the password never goes on the wire, only a hash of it with a nonce. A request with no valid
credentials gets a `401` and a `WWW-Authenticate: Digest` challenge by itself.

**One more argument.** The signature is the same as Basic auth, with `true` at the end:

```cpp
// on_http_auth(path, method, handler, realm, user, pass, digest)
on_http_auth("/secret", HTTP_GET, handle_secret, "demo", "admin", "s3cret", EMBED_TRUE);
```

The handler runs only after the client calculates a correct digest response from the nonce of the server.
Thus the server never sees, stores or sends the password as plaintext.

**A warning for tests (Windows curl).** On Windows, `curl --digest` sends Digest through SSPI/SChannel. That
rejects this SHA-256 / `qop="auth"` challenge (`SEC_E_QOP_NOT_SUPPORTED`), and never sends credentials.
That is a limit of curl on Windows, and not a server bug. The challenge is standard RFC 7616, and it works
with a browser, `wget`, or curl on Linux/macOS.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_AUTH=1" \
  --lib="." examples/L6-Presentation/DigestAuth/DigestAuth.ino
```

```sh
curl --digest -u admin:s3cret http://<ip>/secret   # Linux/macOS curl, wget, or a browser
```

## Annotated source

The complete sketch ([`DigestAuth.ino`](DigestAuth.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file DigestAuth.ino
 * @brief Per-route HTTP Digest authentication (RFC 7616, SHA-256, qop="auth").
 *
 * Passing digest=true to the authenticated on() overload protects a route with
 * Digest auth instead of Basic: the password never crosses the wire, only a
 * salted hash. Unauthenticated requests get 401 + a `WWW-Authenticate: Digest`
 * challenge automatically.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl --digest -u admin:s3cret http://<ip>/secret
 *
 *   NOTE: curl on *Windows* routes Digest through SSPI/SChannel, which rejects
 *   this SHA-256 / qop="auth" challenge with SEC_E_QOP_NOT_SUPPORTED and never
 *   sends credentials. That is a limit of curl on Windows, and the server has no fault. The
 *   challenge is standard RFC 7616 and works with a browser, wget, or
 *   Linux/macOS curl.
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// GET /secret - only reached after successful Digest authentication.
void handle_secret(uint8_t slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "authenticated: top secret payload");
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

    // on(path, method, handler, realm, user, pass, digest=true)
    on_http_auth("/secret", HTTP_GET, handle_secret, "demo", "admin", "s3cret", EMBED_TRUE);

    int32_t result = begin_http(80, NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on port 80");
}

void loop()
{
    handle();
}
```
