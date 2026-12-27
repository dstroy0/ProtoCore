// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the JWT HS256 bearer-auth codec (services/security/jwt): the whole
// verifier is pure crypto/codec - Jwt.verify_mac() splits the compact token, checks the
// header "alg", recomputes base64url(HMAC-SHA-256(secret, "header.payload")) and compares it
// constant-time against the signature; the claim parsers base64url-decode the payload and scan the
// JSON. No sockets, no sessions, no heap - every call here runs the real production path (like
// performance_benching/device/modbus, a pure protocol codec, and unlike performance_benching/device/ads1115 where a bus
// transaction is stubbed; JWT touches no peripheral. Thus nothing needs stubbing). The reference token, secret, and
// expected claim values are copied verbatim from test/test_jwt/test_jwt.cpp (known-good, HMAC-signed with Python for
// secret "s3cr3t-key").
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/jwt -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "numeros_scribo/numeros_scribo.h"
#include "services/security/jwt/jwt.h"

static embed_u8 jwt_work[16]; // the borrow an entry takes; Jwt never reads it

// Reference token + secret straight out of test/test_jwt/test_jwt.cpp: HS256 over payload
// {"sub":"alice","role":"admin","exp":2000000000,"iat":1700000000} with secret "s3cr3t-key".
static const char *SECRET = "s3cr3t-key";
static const char *TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                           "eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiIsImV4cCI6MjAwMDAwMDAwMCwiaWF0IjoxNzAwMDAwMDAwfQ."
                           "oaEaMu7USfUlYDaLYQlogmRd_1ZPBr7cKrPIo5lXdxc";

void dbench_run(void)
{
    const embed_u8 *secret = (const embed_u8 *)SECRET;
    const embed_word secret_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (SECRET), .cap = MMGR_CARCER_MAX);
    const embed_word token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (TOKEN), .cap = MMGR_CARCER_MAX);

    // Full Authorization header value for the bearer-path bench.
    static char auth_hdr[PROTOCORE_AUTH_HDR_CAP_JWT];
    ((void)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(auth_hdr), .cap = (embed_word)(EMBED_SIZEOF(auth_hdr)),
                      .spec =
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Bearer ") - 1u), "Bearer "},
                                               MMGR_STR,
                                               MMGR_END},
                      .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(TOKEN))}, .nvals = 1u));

    // A representative space-separated OAuth2 scope claim for the pure-string allow check.
    static const char *scope_claim = "read write admin";

    for (;;)
    {
        DBENCH_BANNER("jwt");
        volatile int sink = 0;
        volatile long lsink = 0;
        char strbuf[32];

        // --- Crypto path: real HMAC-SHA-256 over ~100 bytes + base64url encode/compare (small N). ---
        JwtV.token.jws = TOKEN;
        JwtV.token.jws_len = token_len;
        JwtV.key.secret = secret;
        JwtV.key.secret_len = secret_len;
        DBENCH_OP("Jwt.verify_mac", 2000, Jwt.verify_mac(jwt_work); sink += JwtV.ok ? 1 : 0);

        JwtV.token.credentials = auth_hdr;
        DBENCH_OP("Jwt.verify_bearer", 2000, Jwt.verify_bearer(jwt_work); sink += JwtV.ok ? 1 : 0);

        // --- Codec path: base64url-decode the payload + scan JSON for a claim (medium N). ---
        JwtV.claim.name = "exp";
        DBENCH_OP("Jwt.claim_int", 10000, Jwt.claim_int(jwt_work); lsink = JwtV.num; sink += JwtV.ok ? 1 : 0);

        JwtV.claim.name = "sub";
        JwtV.claim.out = strbuf;
        JwtV.claim.out_cap = EMBED_SIZEOF(strbuf);
        DBENCH_OP("Jwt.claim_str", 10000, Jwt.claim_str(jwt_work); sink += JwtV.ok ? 1 : 0);

        // --- Pure string path: whole-token scope match, no decode (large N). ---
        JwtV.scope.claim = scope_claim;
        JwtV.scope.required = "admin";
        DBENCH_OP("Jwt.scope_allows", 50000, Jwt.scope_allows(jwt_work); sink += JwtV.ok ? 1 : 0);

        (void)sink;
        (void)lsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("jwt")
