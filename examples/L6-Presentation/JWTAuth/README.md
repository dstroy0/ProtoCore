# JWTAuth - stateless bearer-token auth (JWT HS256)

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_JSON`, `PROTOCORE_ENABLE_JWT`

## What this example teaches

A client gives `Authorization: Bearer <jwt>`. The device verifies the HMAC-SHA-256 signature of the token
against a shared secret, and reads claims from it. There are no sessions, no state for each client, and no
heap, and the verification is a hash check. The library supports only HS256, the deterministic choice with
a shared secret for a small device.

**Verify the signature.** `protocore_jwt_verify_bearer()` checks the whole
`Authorization` header against the secret. The full header is in
`req->authorization` - a JWT is longer than `MAX_VAL_LEN`, and thus the parser
holds the whole authorization header when `PROTOCORE_ENABLE_JWT` is on:

```cpp
JwtV.token.credentials = req->authorization;
JwtV.key.secret = (const embed_u8 *)JWT_SECRET;
JwtV.key.secret_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (JWT_SECRET), .cap = MMGR_CARCER_MAX);
Jwt.verify_bearer(jwt_work);
if (!JwtV.ok)
{
    proto_add_response_header(id, "WWW-Authenticate", "Bearer");
    send_text(id, 401, "text/plain", "invalid or missing token");
    return;
}
```

**Authorize on a claim.** Beyond "is it valid," you can gate on claims. Step past
the `"Bearer "` scheme to get the bare token, then read a claim with
`protocore_jwt_claim_str()`. Here the route needs `role == admin` (else `403`):

```cpp
const char *tok = req->authorization + 7;
while (*tok == ' ')
{
    tok++;
}
char role[16];
JwtV.token.jws = tok;
JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (tok), .cap = MMGR_CARCER_MAX);
JwtV.claim.name = "role";
JwtV.claim.out = role;
JwtV.claim.out_cap = EMBED_SIZEOF(role);
Jwt.claim_str(jwt_work);
if (!JwtV.ok || (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (role), .cap = MMGR_CARCER_MAX, .other = ("admin"), .ci = EMBED_FALSE)) != 0)
{
    send_text(id, 403, "text/plain", "forbidden: admin role required");
    return;
}
```

For OAuth2 scopes with spaces between them, `protocore_jwt_scope_allows(scope, "telemetry:write")`
tests one scope within the `scope` claim (shown commented in the source).

**Make a token.** Sign `{"sub":...,"role":"admin","exp":...}` with HS256 and the example secret
`s3cr3t-key`, with each JWT library or jwt.io. The header comment has a token that you can use for a test.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_JSON=1 -DPROTOCORE_ENABLE_JWT=1 -DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/JWTAuth/JWTAuth.ino
```

```sh
curl -H "Authorization: Bearer $T" http://<ip>/protected   # 200 with a valid admin token
curl http://<ip>/protected                                 # 401
```

## Annotated source

The complete sketch ([`JWTAuth.ino`](JWTAuth.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file JWTAuth.ino
 * @brief Stateless route protection with JWT bearer tokens (HS256).
 *
 * A client presents `Authorization: Bearer <jwt>`; the device verifies the
 * token's HMAC-SHA-256 signature against a shared secret (no sessions, no
 * per-client state, no heap). Reads the `sub` claim... well, here it reads `exp`
 * to show claim access. Only HS256 is supported (the deterministic, shared-secret
 * choice for a constrained device).
 *
 * Flash, open Serial @ 115200 for the IP. With the demo secret "s3cr3t-key",
 * a token for {"sub":"alice","role":"admin","exp":2000000000} is:
 *   T=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiIsImV4cCI6MjAwMDAwMDAwMCwiaWF0IjoxNzAwMDAwMDAwfQ.oaEaMu7USfUlYDaLYQlogmRd_1ZPBr7cKrPIo5lXdxc
 *   curl -H "Authorization: Bearer $T" http://<ip>/protected   # 200
 *   curl http://<ip>/protected                                 # 401
 * Mint your own with any JWT library/jwt.io using HS256 + the secret below.
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_JSON=1 -DPROTOCORE_ENABLE_JWT=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_JSON 1
#define PROTOCORE_ENABLE_JWT 1

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/security/jwt/jwt.h"

static embed_u8 jwt_work[16]; // the borrow an entry takes; Jwt never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// DEMO shared secret - the issuer signs tokens with this; keep it secret in production.
static const char *JWT_SECRET = "s3cr3t-key";


static void protected_handler(embed_u8 id, HttpReq *req)
{
    // req->authorization holds the FULL Authorization header (JWTs exceed
    // MAX_VAL_LEN; the parser captures it whole when PROTOCORE_ENABLE_JWT is set).
    JwtV.token.credentials = req->authorization;
    JwtV.key.secret = (const embed_u8 *)JWT_SECRET;
    JwtV.key.secret_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (JWT_SECRET), .cap = MMGR_CARCER_MAX);
    Jwt.verify_bearer(jwt_work);
    if (!JwtV.ok)
    {
        proto_add_response_header(id, "WWW-Authenticate", "Bearer");
        send_text(id, 401, "text/plain", "invalid or missing token");
        return;
    }

    // Granular authorization from a token claim. Jwt.claim_str / Jwt.scope_allows take the bare
    // token. Thus step past the "Bearer " scheme first.
    const char *tok = req->authorization + 7;
    while (*tok == ' ')
    {
        tok++;
    }
    char role[16];
    JwtV.token.jws = tok;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (tok), .cap = MMGR_CARCER_MAX);
    JwtV.claim.name = "role";
    JwtV.claim.out = role;
    JwtV.claim.out_cap = EMBED_SIZEOF(role);
    Jwt.claim_str(jwt_work);
    if (!JwtV.ok || (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (role), .cap = MMGR_CARCER_MAX, .other = ("admin"), .ci = EMBED_FALSE)) != 0)
    {
        send_text(id, 403, "text/plain", "forbidden: admin role required");
        return;
    }
    // For OAuth2 space-separated scopes, gate on the "scope" claim instead:
    //
    //   char scope[64];
    //   JwtV.claim.name = "scope"; JwtV.claim.out = scope; JwtV.claim.out_cap = EMBED_SIZEOF(scope);
    //   Jwt.claim_str(jwt_work);
    //   JwtV.scope.claim = scope; JwtV.scope.required = "telemetry:write"; Jwt.scope_allows(jwt_work);

    send_text(id, 200, "text/plain", "welcome admin - your token is valid");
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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/protected", HTTP_GET, protected_handler);
    on_http("/", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "public"); });

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
    else
    {
        Serial.println("JWT-protected server on :80 (GET /protected with a Bearer token)");
    }
}

void loop()
{
    handle();
}
```
