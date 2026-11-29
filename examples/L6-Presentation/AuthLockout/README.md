# AuthLockout - brute-force lockout for HTTP auth

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_AUTH_LOCKOUT` (requires `PROTOCORE_ENABLE_AUTH`, on by default)

## What this example teaches

This puts a guard for each source IP in front of the authenticated routes. After a few wrong passwords
from one address, the guard locks that address out, with exponential backoff. The address gets
`429 Too Many Requests` and `Retry-After`, and the server does not check the credentials. Thus an attacker
does not get guesses with no limit. A correct login removes the lock at once. State lives in a fixed BSS table - no heap.

**It is transparent to your route.** You protect the route exactly as in
[BasicAuth](../BasicAuth). The flag adds the lockout in front of the credential check by itself:

```cpp
on_http(
    "/secret", HTTP_GET, [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "authenticated!"); },
    "Restricted", "admin", "s3cret");
```

**Settings.** The limits are in `protocore_config.h`:

- `PROTOCORE_AUTH_LOCKOUT_THRESHOLD`: the failures before the lock.
- `PROTOCORE_AUTH_LOCKOUT_BASE_MS` and `PROTOCORE_AUTH_LOCKOUT_MAX_MS`: the backoff window, which doubles on
  each failure after that, up to the maximum.
- `PROTOCORE_AUTH_LOCKOUT_SLOTS`: how many addresses the table holds.

Set them as build flags, beside the flag that turns the feature on.

**Build dependency.** `PROTOCORE_ENABLE_AUTH_LOCKOUT` requires `PROTOCORE_ENABLE_AUTH`
(which is on by default) - enforced by a compile-time `#error`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_AUTH=1 -DPROTOCORE_ENABLE_AUTH_LOCKOUT=1" \
  --lib="." examples/L6-Presentation/AuthLockout/AuthLockout.ino
```

```sh
# repeat until you get 429, then wait out Retry-After and use the right password:
curl -u admin:wrong  http://<ip>/secret    # ...x several -> 429 + Retry-After
curl -u admin:s3cret http://<ip>/secret    # clears the lockout for your IP
```

## Annotated source

The complete sketch ([`AuthLockout.ino`](AuthLockout.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file AuthLockout.ino
 * @brief Brute-force lockout for HTTP auth (PROTOCORE_ENABLE_AUTH_LOCKOUT).
 *
 * Adds a per-source-IP guard in front of authenticated routes: after a few wrong
 * passwords from one address, that address is locked out with an exponential
 * backoff and gets 429 Too Many Requests + Retry-After (no credential check)
 * instead of unlimited guesses. A correct login clears the address immediately.
 * State lives in a fixed BSS table (no heap).
 *
 * NOTE: enable the lockout for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_AUTH_LOCKOUT=1
 * (PROTOCORE_ENABLE_AUTH is on by default. Arduino IDE: the build_opt.h beside this sketch already sets
 * it, and thus it builds as it is.)
 *
 * Try: repeat `curl -u admin:wrong http://<ip>/secret` until you get 429, then
 * `curl -u admin:s3cret http://<ip>/secret` once the Retry-After elapses.
 */

#define PROTOCORE_ENABLE_AUTH_LOCKOUT 1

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

    // Protected route. Repeated wrong passwords from one IP trip the lockout
    // (429) with exponential backoff; the tuning lives in protocore_config.h
    // (PROTOCORE_AUTH_LOCKOUT_THRESHOLD / _BASE_MS / _MAX_MS).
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
