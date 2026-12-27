# OidcAuth - OpenID Connect ID-token auth (RS256)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_OIDC`

## What this example teaches

OpenID Connect lets an external identity provider (Google, Auth0, `Azure AD`, ...) state the identity of a
user with a signed ID token. A client gives `Authorization: Bearer <id_token>`. The device verifies the
RS256 signature against the JWKS public key of the issuer, and checks `iss` / `aud` / `exp`. Then it
serves the request as the authenticated subject. `GET /whoami` returns the subject on a
valid token, `401` otherwise.

**Verify the token, then trust its claims:**

```cpp
OidcV.token = token;
OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = MMGR_CARCER_MAX);
OidcV.key.jwks = JWKS;
OidcV.expect.iss = ISSUER;
OidcV.expect.aud = AUDIENCE;
OidcV.expect.now_unix = now;
Oidc.verify(oidc_work);
protocore_oidc_result rc = OidcV.result;
const protocore_oidc_claims &claims = OidcV.claims;
```

**The full Authorization header lives in `req->authorization`.** An ID token is longer
than the usual cap of a header value, and thus it gets its own field. The handler moves past the
`Bearer ` scheme itself:

```cpp
const char *hdr = req->authorization;
if (!hdr || strncasecmp(hdr, "Bearer ", 7) != 0) { /* 401, WWW-Authenticate: Bearer */ }
const char *token = hdr + 7;
```

**Production notes.** Get the JWKS from the discovery document of the issuer
(`<issuer>/.well-known/openid-configuration` -> `jwks_uri`) over HTTPS, away from the hot path of the
request. Hold it in a cache, and get it again on an unknown `kid`. This example puts it in the sketch. Use
a real NTP clock for `now`. This example uses a fixed time, and thus the test token of the example is
valid.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_OIDC=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/OidcAuth/OidcAuth.ino
```

```sh
curl -H "Authorization: Bearer $ID_TOKEN" http://<ip>/whoami
# 200 {"sub":"...","email":"..."} on a valid token, else 401 {"error":<code>}
```

## Annotated source

The complete sketch ([`OidcAuth.ino`](OidcAuth.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file OidcAuth.ino
 * @brief OpenID Connect ID-token auth, RS256 (PROTOCORE_ENABLE_OIDC).
 *
 * A client presents `Authorization: Bearer <id_token>`; the device verifies the
 * RS256 signature against the issuer's JWKS public key and checks iss / aud / exp,
 * then serves the request as the authenticated subject.
 *
 *   curl -H "Authorization: Bearer $ID_TOKEN" http://<ip>/whoami
 *     -> 200 {"sub":"...","email":"..."}   on a valid token
 *     -> 401 {"error":<code>}              otherwise
 *
 * PRODUCTION NOTES:
 *  - Fetch the JWKS from the issuer's discovery document
 *    (`<issuer>/.well-known/openid-configuration` -> `jwks_uri`) over HTTPS with
 *    the HTTP client, off the request hot path, and cache it (re-fetch on an
 *    unknown kid). Here the JWKS is embedded for a self-contained demo.
 *  - Use a real clock (NTP) for `now`; this demo hardcodes a fixed time so the
 *    bundled test token validates.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_OIDC=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_OIDC 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/security/oidc/oidc.h"

static embed_u8 oidc_work[16]; // the borrow an entry takes; Oidc never reads it


static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The issuer's JWKS (normally fetched from <issuer>/.well-known/openid-configuration).
static const char *JWKS = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"your-kid\",\"alg\":\"RS256\","
                          "\"n\":\"<base64url-modulus>\",\"e\":\"AQAB\"}]}";
static const char *ISSUER = "https://issuer.example";
static const char *AUDIENCE = "your-client-id";


void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/whoami", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        // req->authorization holds the FULL Authorization header (ID tokens exceed
        // the normal header value cap). Step past the "Bearer " scheme.
        const char *hdr = req->authorization;
        if (!hdr || (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (hdr), .cap = (7), .other = ("Bearer "), .ci = EMBED_TRUE) < (embed_word)(7)) != 0)
        {
            proto_add_response_header(id, "WWW-Authenticate", "Bearer");
            send_text(id, 401, "application/json", "{\"error\":\"missing token\"}");
            return;
        }
        const char *token = hdr + 7;
        embed_u32 now = 1700000100; // production: read from NTP

        OidcV.token = token;
        OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = MMGR_CARCER_MAX);
        OidcV.key.jwks = JWKS;
        OidcV.expect.iss = ISSUER;
        OidcV.expect.aud = AUDIENCE;
        OidcV.expect.now_unix = now;
        Oidc.verify(oidc_work);
        protocore_oidc_result rc = OidcV.result;
        const protocore_oidc_claims &claims = OidcV.claims;
        if (rc != protocore_oidc_result::PROTOCORE_OIDC_OK)
        {
            char b[40];
            ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"error\":") - 1u), "{\"error\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)((int)rc))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }());
            proto_add_response_header(id, "WWW-Authenticate", "Bearer");
            send_text(id, 401, "application/json", b);
            return;
        }
        char b[192];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"sub\":\"") - 1u), "{\"sub\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"email\":\"") - 1u), "\",\"email\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(claims.sub)), MMGR_VSTR((const char *)(claims.email))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 2u); }());
        send_text(id, 200, "application/json", b);
    });

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
