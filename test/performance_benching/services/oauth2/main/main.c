// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the OAuth2 token-endpoint client core (services/security/oauth2):
// building the application/x-www-form-urlencoded request bodies for the authorization_code and
// refresh_token grants (with proper percent-encoding), and parsing the JSON token response into
// pc_o_auth2_tokens (reusing the library's zero-heap JSON reader). All three are pure - no heap, no
// stdlib, no sockets. A pure protocol codec like performance_benching/device/modbus. Thus every call here exercises
// the real production code path.
//
// Deliberately out of scope: the ESP32 HTTP(S) exchange convenience layer
// (pc_oauth2_exchange_code / pc_oauth2_refresh) is guarded by PROTOCORE_ENABLE_HTTP_CLIENT, which is NOT
// enabled here - it POSTs over a real HTTP client (network I/O), which this rig cannot do. Thus only
// the deterministic CPU-side codec is benched (no transport is compiled in, hence nothing to stub).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/oauth2 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/security/oauth2/oauth2.h"

static embed_u8 oauth2_work[16]; // the borrow an entry takes; Oauth2 never reads it

void dbench_run(void)
{
    // Realistic authorization_code parameters (redirect_uri needs percent-encoding of ':' and '/',
    // client_secret exercises the '!' -> %21 path) - shape copied from test/test_oauth2.
    static const char *kCode = "auth-code-123";
    static const char *kRedirect = "https://app.example/cb";
    static const char *kClientId = "client-42";
    static const char *kSecret = "s3cr!t";
    static const char *kVerifier = "verifier_xyz-123~ABCdef.0987";
    static const char *kRefresh = "rt-token-abcdef0123456789";

    // A spec-conformant token-endpoint JSON response (literal reused from test/test_oauth2).
    static const char *kJson = "{\"access_token\":\"AT123\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
                               "\"refresh_token\":\"RT456\",\"id_token\":\"eyJ.x.y\"}";

    static char body[512];
    static Oauth2Tokens tok;

    for (;;)
    {
        DBENCH_BANNER("oauth2");
        volatile int sinki = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        // Confidential client: build authorization_code form body (percent-encodes redirect_uri + secret).
        Oauth2V.client.client_id = kClientId;
        Oauth2V.client.client_secret = kSecret;
        Oauth2V.code_grant.code = kCode;
        Oauth2V.code_grant.redirect_uri = kRedirect;
        Oauth2V.code_grant.code_verifier = EMBED_NULL;
        Oauth2V.request.out = body;
        Oauth2V.request.cap = EMBED_SIZEOF(body);
        DBENCH_OP("Oauth2.build_code_request", 100000, (Oauth2.build_code_request(oauth2_work), sinki += Oauth2V.i32));
        // Public client with PKCE: no secret, appends &code_verifier.
        Oauth2V.client.client_secret = EMBED_NULL;
        Oauth2V.code_grant.code_verifier = kVerifier;
        DBENCH_OP("Oauth2.build_code_request PKCE", 100000,
                  (Oauth2.build_code_request(oauth2_work), sinki += Oauth2V.i32));
        // refresh_token grant form body.
        Oauth2V.client.client_secret = kSecret;
        Oauth2V.refresh_grant.refresh_token = kRefresh;
        DBENCH_OP("Oauth2.build_refresh_request", 100000,
                  (Oauth2.build_refresh_request(oauth2_work), sinki += Oauth2V.i32));
        // Parse the JSON token response (reuses the zero-heap JSON reader).
        Oauth2V.response.json = kJson;
        Oauth2V.response.tokens = &tok;
        DBENCH_OP("Oauth2.parse_token_response", 50000,
                  (Oauth2.parse_token_response(oauth2_work), sinkb ^= Oauth2V.ok));

        (void)sinki;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("oauth2")
