# Csrf - CSRF protection for state-changing requests

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_CSRF`

## What this example teaches

Cross-Site Request Forgery makes a browser with a login send a request that changes state, which the user
did not want. With `PROTOCORE_ENABLE_CSRF`, each `POST`/`PUT`/`PATCH`/`DELETE` must carry a valid
`X-CSRF-Token` header, or it gets `403`. The safe methods `GET`/`HEAD`/`OPTIONS` do not need it.

The token has no state. It has an HMAC signature, and it checks itself against a secret that `begin()`
makes. Thus there is **no session storage on the server side**.

**The protection is global, and not for each route.** You write usual handler functions. The library
enforces the token check on each method that is not safe, by itself:

```cpp
// Safe method: never requires a token. The built-in GET /csrf hands one out.
on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) {
    send_text(id, 200, "text/plain", "GET /csrf for a token, then POST /submit");
});

// State-changing route: rejected with 403 unless a valid X-CSRF-Token is present.
on_http("/submit", HTTP_POST, [](uint8_t id, HttpReq *) {
    send_text(id, 200, "text/plain", "accepted");
});
```

The `GET /csrf` endpoint of the library gives a token (as JSON, and as the `csrf` cookie). A client gets a
token, then sends it back in the `X-CSRF-Token` header on each request that is not safe.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_CSRF=1" \
  --lib="." examples/L7-Application/Csrf/Csrf.ino
```

```sh
curl -s http://<ip>/csrf                                    # {"token":"..."}
curl -X POST http://<ip>/submit -H "X-CSRF-Token: <token>" # 200 accepted
curl -X POST http://<ip>/submit                            # 403 (missing token)
```

## Annotated source

The complete sketch ([`Csrf.ino`](Csrf.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file Csrf.ino
 * @brief CSRF protection for state-changing requests (PROTOCORE_ENABLE_CSRF).
 *
 * When enabled, every POST / PUT / PATCH / DELETE must carry a valid
 * X-CSRF-Token header (a stateless, HMAC-signed token); requests without one get
 * 403. GET / HEAD / OPTIONS are exempt. The built-in GET /csrf endpoint issues a
 * token (also set as the `csrf` cookie). No server-side session storage - the
 * token self-validates against an HMAC secret seeded at begin().
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_CSRF=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Try:
 *   curl -s http://<ip>/csrf                  returns {"token":"..."}
 *   curl -X POST http://<ip>/submit -H "X-CSRF-Token: <token>"   -> 200
 *   curl -X POST http://<ip>/submit                              -> 403 (missing token)
 */

#define PROTOCORE_ENABLE_CSRF 1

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

    // Safe method: never requires a token. GET /csrf (built-in) hands one out.
    on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) {
        send_text(id, 200, "text/plain", "GET /csrf for a token, then POST /submit");
    });

    // State-changing route: the library rejects it with 403 unless the request
    // carries a valid X-CSRF-Token (no per-route code needed - it is global).
    on_http("/submit", HTTP_POST,
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "accepted"); });

    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
