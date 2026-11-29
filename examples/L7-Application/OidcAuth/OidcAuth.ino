// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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

static uint8_t oidc_work[16]; // the borrow an entry takes; Oidc never reads it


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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    on_http("/whoami", HTTP_GET, [](uint8_t id, HttpReq *req) {
        // req->authorization holds the FULL Authorization header (ID tokens exceed
        // the normal header value cap). Step past the "Bearer " scheme.
        const char *hdr = req->authorization;
        if (!hdr || (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (hdr), .cap = (7), .other = ("Bearer "), .ci = EMBED_TRUE) < (size_t)(7)) != 0)
        {
            proto_add_response_header(id, "WWW-Authenticate", "Bearer");
            send_text(id, 401, "application/json", "{\"error\":\"missing token\"}");
            return;
        }
        const char *token = hdr + 7;
        uint32_t now = 1700000100; // production: read from NTP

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
            ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"error\":") - 1u), "{\"error\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((int64_t)((int)rc))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (size_t)(sizeof(b)), .spec = spec, .vals = values, .nvals = 1u); }());
            proto_add_response_header(id, "WWW-Authenticate", "Bearer");
            send_text(id, 401, "application/json", b);
            return;
        }
        char b[192];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"sub\":\"") - 1u), "{\"sub\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\",\"email\":\"") - 1u), "\",\"email\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(claims.sub)), MMGR_VSTR((const char *)(claims.email))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (size_t)(sizeof(b)), .spec = spec, .vals = values, .nvals = 2u); }());
        send_text(id, 200, "application/json", b);
    });

    begin_http(80, NULL);
}

void loop()
{
    handle();
}
