# OAuth2 - authorization-code exchange

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_OAUTH2`, `PROTOCORE_ENABLE_HTTP_CLIENT`

## What this example teaches

This is the half of an OAuth/OIDC login that the redirect calls. After the user gives authorization at the
provider, the provider sends the browser back to the device with `?code=...`. This handler sends that code
to the token endpoint of the provider, and gets the tokens. Where
[OidcAuth](../OidcAuth) _verified_ a token someone else obtained, this one
_obtains_ the tokens.

**Exchange the code for tokens in one call:**

```cpp
        const char *code = HttpParser.get_query(protocore_http_parser_span(), req, "code");
        if (!code)
        {
            send_text(id, 400, "application/json", "{\"error\":\"missing code\"}");
            return;
        }
        Oauth2Tokens t;
        Oauth2V.request.token_endpoint = TOKEN_URL;
        Oauth2V.code_grant.code = code;
        Oauth2V.code_grant.redirect_uri = REDIRECT_URI;
        Oauth2V.code_grant.code_verifier = nullptr;
        Oauth2V.client.client_id = CLIENT_ID;
        Oauth2V.client.client_secret = CLIENT_SECRET;
        Oauth2V.response.tokens = &t;
        Oauth2.exchange_code(protocore_oauth2_span());
        int st = (int)Oauth2V.i32;
        if (st != 200)
        {
            char b[48];
            // numer.build writes the text here.
            send_text(id, 502, "application/json", b);
            return;
        }
        // t.access_token / t.id_token / t.refresh_token are now populated.
        char b[96];
        // numer.build writes the text here.
        send_text(id, 200, "application/json", b);
    });

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```

`protocore_oauth2_exchange_code()` POSTs the code to the token endpoint through the
outbound HTTP client ([HttpClient](../HttpClient)), and fills a token structure. The `nullptr` argument is
the PKCE `code_verifier`. For a public client that uses PKCE in place of a client secret, give it, and give
`nullptr` for the client secret.

**Next steps.** Pair this with [OidcAuth](../OidcAuth) to verify the returned
`id_token`, and call `protocore_oauth2_refresh()` later with the `refresh_token` for
fresh access tokens. In production use `https://` token URLs and set a CA or pin on
the HTTP client.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_OAUTH2=1 -DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_JSON=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/OAuth2/OAuth2.ino
```

```sh
# the provider redirects the browser here after consent:
curl "http://<ip>/callback?code=<auth_code>"   # {"token_type":"Bearer","expires_in":3600}
```

## Annotated source

The complete sketch ([`OAuth2.ino`](OAuth2.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file OAuth2.ino
 * @brief OAuth2 authorization-code exchange (PROTOCORE_ENABLE_OAUTH2).
 *
 * The redirect-callback half of an OAuth/OIDC login: after the user authorizes at
 * the provider, the browser is redirected back with `?code=...`; this handler
 * exchanges that code at the provider's token endpoint for tokens.
 *
 *   GET /callback?code=<auth_code>
 *     -> exchanges the code, returns {"expires_in":3600,...}
 *
 * Pair it with services/security/oidc to verify the returned id_token, and call
 * protocore_oauth2_refresh() later with the refresh_token to get fresh access tokens.
 * Needs the HTTP(S) client (PROTOCORE_ENABLE_HTTP_CLIENT); use https:// token URLs in
 * production and set a CA / pin on the client.
 *
 * NOTE: enable it, the HTTP client and the JSON codec for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_OAUTH2=1 -DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_JSON=1
 */

#define PROTOCORE_ENABLE_OAUTH2 1
#define PROTOCORE_ENABLE_HTTP_CLIENT 1
#define PROTOCORE_ENABLE_JSON 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/security/oauth2/oauth2.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// From your OAuth provider:
static const char *TOKEN_URL = "https://provider.example/oauth/token";
static const char *CLIENT_ID = "your-client-id";
static const char *CLIENT_SECRET = "your-client-secret"; // or nullptr + PKCE code_verifier
static const char *REDIRECT_URI = "http://device.local/callback";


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

    on_http("/callback", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *code = HttpParser.get_query(protocore_http_parser_span(), req, "code");
        if (!code)
        {
            send_text(id, 400, "application/json", "{\"error\":\"missing code\"}");
            return;
        }
        Oauth2Tokens t;
        Oauth2V.request.token_endpoint = TOKEN_URL;
        Oauth2V.code_grant.code = code;
        Oauth2V.code_grant.redirect_uri = REDIRECT_URI;
        Oauth2V.code_grant.code_verifier = nullptr;
        Oauth2V.client.client_id = CLIENT_ID;
        Oauth2V.client.client_secret = CLIENT_SECRET;
        Oauth2V.response.tokens = &t;
        Oauth2.exchange_code(protocore_oauth2_span());
        int st = (int)Oauth2V.i32;
        if (st != 200)
        {
            char b[48];
            ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"error\":\"exchange failed\",\"status\":") - 1u), "{\"error\":\"exchange failed\",\"status\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(st))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }());
            send_text(id, 502, "application/json", b);
            return;
        }
        // t.access_token / t.id_token / t.refresh_token are now populated.
        char b[96];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"token_type\":\"") - 1u), "{\"token_type\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"expires_in\":") - 1u), "\",\"expires_in\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(t.token_type)), MMGR_VI64((embed_i64)(t.expires_in))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 2u); }());
        send_text(id, 200, "application/json", b);
    });

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
