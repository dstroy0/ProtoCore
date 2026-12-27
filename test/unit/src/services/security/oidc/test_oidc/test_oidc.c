// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the OpenID Connect RS256 ID Token verifier (services/security/oidc/oidc.h).
//
// RFC 7515 Appendix A.2 prints a complete RSASSA-PKCS1-v1_5 SHA-256 JWS. It also prints the RSA key that signed it,
// as a JWK. In test_rfc7515_a2_signature, the token, the modulus and the exponent all come from that appendix. Thus a
// real 2048-bit RSA verification runs against a signature that this library did not make. OpenSSL signed the tokens
// of oidc_tokens.h with the same key.
//
// The other cases follow OpenID Connect Core 1.0 sec 3.1.3.7: step 7 `alg`, step 2 `iss`, step 3 `aud` and step 9
// `exp`. The scan of the JWK Set follows RFC 7517 sec 5.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/base64/base64.h"
#include "server/core/worker/worker.h"
#include "services/security/oidc/oidc.h"

#include "oidc_tokens.h"

#include <unity.h>

static embed_u8 oidc_work[16]; // the borrow an entry takes; Oidc never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 7515 Appendix A.2, printed there across display lines with the breaks removed.
//   header  {"alg":"RS256"}
//   payload {"iss":"joe",CRLF " "exp":1300819380,CRLF " "http://example.com/is_root":true}
static const char RFC7515_A2[] = "eyJhbGciOiJSUzI1NiJ9"
                                 ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
                                 "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
                                 ".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7"
                                 "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4"
                                 "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K"
                                 "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv"
                                 "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB"
                                 "p0igcN_IoypGlUPQGe77Rw";

// The public half of the same appendix's JWK, in the JWK Set of RFC 7517 sec 5.1. `n` and `e` are the values of the
// appendix. The appendix has no `kid`, and this set adds one, because the selection needs a `kid` (RFC 7517 sec 4.5).
#define A2_N                                                                                                           \
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx"                                                       \
    "HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs"                                                       \
    "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH"                                                       \
    "SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV"                                                       \
    "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8"                                                       \
    "NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
static const char JWKS[] = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"rfc7515-a2\",\"e\":\"AQAB\",\"n\":\"" A2_N "\"}]}";

// The appendix's `exp` is 1300819380. Thus anything before that instant is inside the window.
#define BEFORE_EXP 1300819000u

static protocore_oidc_result verify_a2(const char *token, const char *iss, const char *aud, embed_u32 now)
{
    OidcV.key.jwks = JWKS;
    OidcV.key.kid = EMBED_NULL;
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_TRUE(OidcV.ok);

    OidcV.token = token;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = MMGR_CARCER_MAX);
    OidcV.expect.iss = iss;
    OidcV.expect.aud = aud;
    OidcV.expect.now_unix = now;
    Oidc.verify_with_key(oidc_work);
    return OidcV.result;
}

// The RFC's token against the RFC's key. Nothing else in this file proves the RSA verification.
void test_rfc7515_a2_signature(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "joe", EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT64(1300819380LL, OidcV.claims.exp);
}

// RFC 7517 sec 5.1: the JWK Set is a "keys" array. A find loads `n` and `e` as big-endian octets,
// right-aligned; the appendix's `e` is AQAB, the three octets 01 00 01.
void test_jwks_find_loads_the_rsa_key(void)
{
    OidcV.key.jwks = JWKS;
    OidcV.key.kid = "rfc7515-a2";
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_TRUE(OidcV.ok);
    TEST_ASSERT_TRUE(OidcV.key.rsa.loaded);
    static const embed_u8 E[4] = {0x00, 0x01, 0x00, 0x01};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(E, OidcV.key.rsa.e, 4);
    // The modulus of a 2048-bit key has its top bit set. Thus the leading octet is not zero.
    TEST_ASSERT_TRUE(OidcV.key.rsa.n[0] >= 0x80);

    // A `kid` that is in no JWK selects nothing, and the find loads no key.
    OidcV.key.kid = "not-this-one";
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);
    TEST_ASSERT_FALSE(OidcV.key.rsa.loaded);

    // An empty `kid` takes the first RSA JWK. A token with no `kid` in its header gets that JWK.
    OidcV.key.kid = "";
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_TRUE(OidcV.ok);

    OidcV.key.jwks = EMBED_NULL;
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);

    OidcV.key.jwks = "{\"keys\":[]}";
    OidcV.key.kid = EMBED_NULL;
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);
}

// RFC 7515 sec 4.1.4: `kid` in the JOSE Header names the key that signed. Appendix A.2's header
// carries none.
void test_token_kid(void)
{
    OidcV.token = RFC7515_A2;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);
    Oidc.token_kid(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);
    TEST_ASSERT_EQUAL_STRING("", OidcV.text);

    // {"alg":"RS256","kid":"2011-04-29"} - the `kid` value RFC 7517 Appendix A.1 uses.
    static const char WITH_KID[] = "eyJhbGciOiJSUzI1NiIsImtpZCI6IjIwMTEtMDQtMjkifQ.eyJpc3MiOiJqb2UifQ.AAAA";
    OidcV.token = WITH_KID;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (WITH_KID), .cap = MMGR_CARCER_MAX);
    Oidc.token_kid(oidc_work);
    TEST_ASSERT_TRUE(OidcV.ok);
    TEST_ASSERT_EQUAL_STRING("2011-04-29", OidcV.text);

    OidcV.token = EMBED_NULL;
    OidcV.token_len = 0;
    Oidc.token_kid(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);
}

// A full verify resolves the key from the token's own `kid` and then validates. Appendix A.2's
// header carries no `kid`. Thus the verify uses the sole RSA JWK of the set.
void test_verify_resolves_the_key_itself(void)
{
    OidcV.key.jwks = JWKS;
    OidcV.token = RFC7515_A2;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);
    OidcV.expect.iss = "joe";
    OidcV.expect.aud = EMBED_NULL;
    OidcV.expect.now_unix = BEFORE_EXP;
    Oidc.verify(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, OidcV.result);

    // A JWK Set that does not have the key gives a key failure, and not a signature failure.
    OidcV.key.jwks = "{\"keys\":[]}";
    Oidc.verify(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_KEY, OidcV.result);

    // A header with a `kid` selects the JWK with that `kid` (RFC 7515 sec 4.1.4). A `kid` that no JWK has gives a key
    // failure.
    OidcV.key.jwks = JWKS;
    OidcV.token = TOKEN_KID;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (TOKEN_KID), .cap = MMGR_CARCER_MAX);
    OidcV.expect.now_unix = 1900000000u;
    Oidc.verify(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, OidcV.result);
    TEST_ASSERT_EQUAL_STRING("rfc7515-a2", OidcV.key.kid);
    OidcV.token = TOKEN_KID_UNKNOWN;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (TOKEN_KID_UNKNOWN), .cap = MMGR_CARCER_MAX);
    Oidc.verify(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_KEY, OidcV.result);
}

// Any change to the signing input or the signature breaks the RSASSA-PKCS1-v1_5 check.
void test_tampered_token_fails_the_signature(void)
{
    char bad[640];
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);

    // The last character of the signature segment.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RFC7515_A2), .bytes = (n + 1));
    bad[n - 1] = (bad[n - 1] == 'A') ? 'B' : 'A';
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_SIGNATURE, verify_a2(bad, "joe", EMBED_NULL, BEFORE_EXP));

    // A character of the payload segment: the signing input changes. Thus the digest does.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RFC7515_A2), .bytes = (n + 1));
    bad[30] = (bad[30] == 'A') ? 'B' : 'A';
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_SIGNATURE, verify_a2(bad, "joe", EMBED_NULL, BEFORE_EXP));

    // A signature under a different modulus is not this signature. One flipped bit in the modulus is enough, and the
    // next find restores the key.
    OidcV.key.jwks = JWKS;
    OidcV.key.kid = EMBED_NULL;
    Oidc.jwks_find(oidc_work);
    TEST_ASSERT_TRUE(OidcV.ok);
    OidcV.key.rsa.n[255] = (embed_u8)(OidcV.key.rsa.n[255] ^ 0x01);
    OidcV.token = RFC7515_A2;
    OidcV.token_len = n;
    OidcV.expect.iss = "joe";
    OidcV.expect.aud = EMBED_NULL;
    OidcV.expect.now_unix = BEFORE_EXP;
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_SIGNATURE, OidcV.result);
}

// OIDC Core sec 3.1.3.7 step 7 makes RS256 the default `alg`, and step 8 sends a MAC-based one
// elsewhere. The verify refuses each other `alg` before it decodes the signature.
void test_alg_must_be_rs256(void)
{
    static const char *const HEADERS[] = {
        "eyJhbGciOiJub25lIn0",  // {"alg":"none"}
        "eyJhbGciOiJIUzI1NiJ9", // {"alg":"HS256"}
        "eyJhbGciOiJSUzUxMiJ9", // {"alg":"RS512"}
        "eyJ0eXAiOiJKV1QifQ",   // {"typ":"JWT"}, no alg at all
    };
    const char *rest = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (RFC7515_A2),
                                                          .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('.')));
    for (embed_word i = 0; i < EMBED_SIZEOF(HEADERS) / EMBED_SIZEOF(HEADERS[0]); i++)
    {
        char token[640];
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (token), .src = (HEADERS[i]), .cap = MMGR_CARCER_MAX);
        EMBED_CALL(cellul.copy, CatenaFinitaCfg,
                   .dst = (token) + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = EMBED_SIZEOF(token)),
                   .src = (rest),
                   .cap = EMBED_SIZEOF(token) -
                          EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = EMBED_SIZEOF(token)));
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_OIDC_ERR_ALG, verify_a2(token, "joe", EMBED_NULL, BEFORE_EXP),
                                      HEADERS[i]);
    }
}

// RFC 7515 sec 7.1: three segments, and each must be base64url. The RSA signature must decode to
// exactly the 256 octets a 2048-bit modulus takes (RFC 7518 sec 3.3).
void test_malformed_tokens(void)
{
    static const char *const BAD[] = {
        "",
        "..",
        "eyJhbGciOiJSUzI1NiJ9",                        // one segment
        "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UifQ",     // two segments
        ".e30.AAAA",                                   // an empty header
        "eyJhbGciOiJSUzI1NiJ9..AAAA",                  // an empty payload
        "eyJhbGciOiJSUzI1NiJ9.e30.",                   // an empty signature
        "eyJhbGciOjI1Nn0.e30.AAAA",                    // {"alg":256}
        "e30.e30.AAAA",                                // {}
        "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UifQ.AAA", // a signature far short of 256 octets
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        const protocore_oidc_result r = verify_a2(BAD[i], "joe", EMBED_NULL, BEFORE_EXP);
        TEST_ASSERT_TRUE_MESSAGE(r == PROTOCORE_OIDC_ERR_FORMAT || r == PROTOCORE_OIDC_ERR_ALG, BAD[i]);
    }

    // The verify refuses a token longer than the module accepts on its length alone.
    OidcV.token = RFC7515_A2;
    OidcV.token_len = PROTOCORE_OIDC_MAX_LEN + 1;
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, OidcV.result);

    // With no key, the verify gives a format refusal before it reads the token.
    OidcV.key.rsa.loaded = EMBED_FALSE;
    OidcV.token = RFC7515_A2;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, OidcV.result);
}

// OIDC Core sec 3.1.3.7 step 2: `iss` must equal the Issuer Identifier. The claim here is "joe".
void test_issuer_must_match(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "joe", EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ISS, verify_a2(RFC7515_A2, "Joe", EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ISS, verify_a2(RFC7515_A2, "jo", EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ISS, verify_a2(RFC7515_A2, "joel", EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ISS, verify_a2(RFC7515_A2, "https://example.com", EMBED_NULL, BEFORE_EXP));

    // A null or empty Issuer Identifier states the caller is not checking it.
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, EMBED_NULL, EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "", EMBED_NULL, BEFORE_EXP));
}

// OIDC Core sec 3.1.3.7 step 3: `aud` must contain the client_id. Appendix A.2's token carries no
// `aud`. Thus a client_id gives a refusal.
void test_audience_must_contain_the_client_id(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_AUD, verify_a2(RFC7515_A2, "joe", "client-1", BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "joe", "", BEFORE_EXP));
}

// OIDC Core sec 3.1.3.7 step 9 / RFC 7519 sec 4.1.4: the current time must be before `exp`. The
// appendix's token expires at 1300819380.
void test_expiry(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "joe", EMBED_NULL, 1300819379u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_EXPIRED, verify_a2(RFC7515_A2, "joe", EMBED_NULL, 1300819380u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_EXPIRED, verify_a2(RFC7515_A2, "joe", EMBED_NULL, 1300819381u));
}

// The verify reports the Claims only after each check passes. It clears the buffers before each validation. Thus a
// refused token cannot leave the `sub` of a previous token.
void test_claims_are_cleared_before_each_validation(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "joe", EMBED_NULL, BEFORE_EXP));
    TEST_ASSERT_EQUAL_INT64(1300819380LL, OidcV.claims.exp);
    TEST_ASSERT_EQUAL_STRING("", OidcV.claims.sub);   // the appendix's payload carries no `sub`
    TEST_ASSERT_EQUAL_STRING("", OidcV.claims.email); // nor an `email`
    TEST_ASSERT_EQUAL_INT64(0LL, OidcV.claims.iat);   // nor an `iat`

    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_EXPIRED, verify_a2(RFC7515_A2, "joe", EMBED_NULL, 1300819381u));
    TEST_ASSERT_EQUAL_INT64(0LL, OidcV.claims.exp);
    TEST_ASSERT_EQUAL_STRING("", OidcV.claims.sub);
}

// The octets that a decode gives, and the token that a case builds.
static embed_u8 g_octets[PROTOCORE_OIDC_RSA_BYTES + 8];
static char g_token[640];
static embed_word g_token_n;
static char g_jwks[1200];

// A time before the `exp` of the tokens below that have an `exp` of 2000000000.
#define NOW 1900000000u

// Decode the @p len base64url characters at @p text into g_octets, and give the count of octets.
static embed_word decode_b64_n(const char *text, embed_word len)
{
    Base64V.url_decode_args.src = text;
    Base64V.url_decode_args.src_len = len;
    Base64V.url_decode_args.dst = g_octets;
    Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(g_octets);
    Base64.url_decode(oidc_work);
    return Base64V.n;
}

// Decode the base64url text @p text into g_octets, and give the count of octets.
static embed_word decode_b64(const char *text)
{
    const embed_word n =
        decode_b64_n(text, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(n != 0u);
    return n;
}

// Append @p text to g_token.
static void token_put(const char *text)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(g_token_n + n < EMBED_SIZEOF(g_token));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_token + g_token_n), .src = (text), .bytes = (n + 1u));
    g_token_n += n;
}

// Append the base64url text of the @p len octets at @p src to g_token.
static void token_put_b64(const void *src, embed_word len)
{
    TEST_ASSERT_TRUE(g_token_n + (len + 2u) / 3u * 4u < EMBED_SIZEOF(g_token));
    Base64V.url_encode_args.src = (const embed_u8 *)src;
    Base64V.url_encode_args.src_len = len;
    Base64V.url_encode_args.dst = g_token + g_token_n;
    Base64.url_encode(oidc_work);
    g_token_n += Base64V.n;
}

// Append the base64url text of the JSON text @p json to g_token.
static void token_put_json(const char *json)
{
    token_put_b64(json, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (json), .cap = MMGR_CARCER_MAX));
}

// One token of oidc_tokens.h and the JWS Payload that it carries.
typedef struct
{
    const char *payload;
    const char *token;
} SignedToken;

static const SignedToken SIGNED[] = {
    {PAYLOAD_A2, TOKEN_A2},
    {PAYLOAD_CLAIMS, TOKEN_CLAIMS},
    {PAYLOAD_LONG_CLAIMS, TOKEN_LONG_CLAIMS},
    {PAYLOAD_AUD_STRING, TOKEN_AUD_STRING},
    {PAYLOAD_AUD_ARRAY, TOKEN_AUD_ARRAY},
    {PAYLOAD_AUD_ARRAY_OTHER, TOKEN_AUD_ARRAY_OTHER},
    {PAYLOAD_AUD_ARRAY_EMPTY, TOKEN_AUD_ARRAY_EMPTY},
    {PAYLOAD_AUD_ARRAY_OPEN_STRING, TOKEN_AUD_ARRAY_OPEN_STRING},
    {PAYLOAD_AUD_ARRAY_OPEN, TOKEN_AUD_ARRAY_OPEN},
    {PAYLOAD_AUD_TRUE, TOKEN_AUD_TRUE},
    {PAYLOAD_AUD_NUMBER, TOKEN_AUD_NUMBER},
    {PAYLOAD_AUD_NO_VALUE, TOKEN_AUD_NO_VALUE},
    {PAYLOAD_AUD_OPEN_STRING, TOKEN_AUD_OPEN_STRING},
    {PAYLOAD_AUD_OPEN_ESCAPE, TOKEN_AUD_OPEN_ESCAPE},
    {PAYLOAD_NBF, TOKEN_NBF},
    {PAYLOAD_NBF_NEGATIVE, TOKEN_NBF_NEGATIVE},
    {PAYLOAD_EXP_MAX, TOKEN_EXP_MAX},
    {PAYLOAD_EXP_PAST, TOKEN_EXP_PAST},
    {PAYLOAD_EXP_PAST_LONG, TOKEN_EXP_PAST_LONG},
    {PAYLOAD_EXP_STRING, TOKEN_EXP_STRING},
    {PAYLOAD_KID, TOKEN_KID},
    {PAYLOAD_KID_UNKNOWN, TOKEN_KID_UNKNOWN},
    {PAYLOAD_NESTED_FIRST, TOKEN_NESTED_FIRST},
    {PAYLOAD_NESTED_ONLY, TOKEN_NESTED_ONLY},
    {PAYLOAD_VALUE_IS_A_NAME, TOKEN_VALUE_IS_A_NAME},
    {PAYLOAD_NBF_STRING, TOKEN_NBF_STRING},
    {PAYLOAD_CRIT, TOKEN_CRIT},
};

// RFC 7515 sec 7.1: the second part of each token is the base64url text of its JWS Payload. Thus each PAYLOAD_ macro
// is the payload of its token, and TOKEN_A2 is the token that the suite starts with.
void test_each_token_carries_its_payload(void)
{
    TEST_ASSERT_EQUAL_STRING(RFC7515_A2, TOKEN_A2);
    for (embed_word i = 0; i < EMBED_SIZEOF(SIGNED) / EMBED_SIZEOF(SIGNED[0]); i++)
    {
        const char *const token = SIGNED[i].token;
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = MMGR_CARCER_MAX);
        const char *const d1 =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = (token), .bytes = (len), .val = (embed_u8)('.'));
        TEST_ASSERT_NOT_NULL(d1);
        const char *const d2 =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = (d1 + 1),
                                     .bytes = (len - (embed_word)(d1 + 1 - token)), .val = (embed_u8)('.'));
        TEST_ASSERT_NOT_NULL(d2);
        const embed_word n = decode_b64_n(d1 + 1, (embed_word)(d2 - d1 - 1));
        const embed_word want =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (SIGNED[i].payload), .cap = MMGR_CARCER_MAX);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(want, n, SIGNED[i].payload);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(SIGNED[i].payload, g_octets, want, SIGNED[i].payload);
    }
}

// OIDC Core 1.0 sec 2: the claims of its example ID Token. The `iss` has each '/' as the escape "\/" (RFC 8259 sec 7).
// The `email` is the example of OIDC Core 1.0 sec 5.1.
void test_the_claims_of_a_valid_token(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK,
                          verify_a2(TOKEN_CLAIMS, "https://server.example.com", "s6BhdRkqt3", 1311281000u));
    TEST_ASSERT_EQUAL_STRING("24400320", OidcV.claims.sub);
    TEST_ASSERT_EQUAL_STRING("janedoe@example.com", OidcV.claims.email);
    TEST_ASSERT_EQUAL_INT64(1311280970LL, OidcV.claims.iat);
    TEST_ASSERT_EQUAL_INT64(1311281970LL, OidcV.claims.exp);
}

// A `sub` or an `email` that does not fit its buffer is empty in the claims, and the token still passes. The `sub`
// has 64 octets. The `email` has 95 octets and then an escape.
void test_a_claim_past_its_buffer_is_empty(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_LONG_CLAIMS, EMBED_NULL, EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_STRING("", OidcV.claims.sub);
    TEST_ASSERT_EQUAL_STRING("", OidcV.claims.email);
}

// RFC 7519 sec 4.1.3: `aud` is one string, or strings in an array, and either form must hold the client_id. Each other
// form of the member is a refusal.
void test_audience_in_its_string_and_array_forms(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_AUD_STRING, EMBED_NULL, "client-1", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_AUD, verify_a2(TOKEN_AUD_STRING, EMBED_NULL, "client-", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_AUD_ARRAY, EMBED_NULL, "client-1", NOW));

    static const char *const REFUSED[] = {
        TOKEN_AUD_ARRAY_OTHER, TOKEN_AUD_ARRAY_EMPTY, TOKEN_AUD_ARRAY_OPEN_STRING,
        TOKEN_AUD_ARRAY_OPEN,  TOKEN_AUD_TRUE,        TOKEN_AUD_NUMBER,
        TOKEN_AUD_NO_VALUE,    TOKEN_AUD_OPEN_STRING, TOKEN_AUD_OPEN_ESCAPE,
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_OIDC_ERR_AUD, verify_a2(REFUSED[i], EMBED_NULL, "client-1", NOW),
                                      REFUSED[i]);
    }
}

// RFC 7519 sec 4.1.5: a token is not valid before its `nbf`, and is valid at it. A NumericDate can be negative.
void test_not_before(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_NOT_YET, verify_a2(TOKEN_NBF, EMBED_NULL, EMBED_NULL, 1949999999u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_NBF, EMBED_NULL, EMBED_NULL, 1950000000u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_NBF_NEGATIVE, EMBED_NULL, EMBED_NULL, NOW));
}

// RFC 7519 sec 2: a NumericDate in this module is a signed 64-bit count of seconds. An `exp` past that range, or an
// `exp` that is not a number, is a refusal of the time.
void test_an_exp_past_the_signed_64_bit_range_fails(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_EXP_MAX, EMBED_NULL, EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_INT64(9223372036854775807ll, OidcV.claims.exp);
    static const char *const REFUSED[] = {TOKEN_EXP_PAST, TOKEN_EXP_PAST_LONG, TOKEN_EXP_STRING};
    for (embed_word i = 0; i < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_OIDC_ERR_EXPIRED, verify_a2(REFUSED[i], EMBED_NULL, EMBED_NULL, NOW),
                                      REFUSED[i]);
    }
}

// RFC 7515 sec 7.1: a token with a third '.' has four parts, and a part that is not base64url does not decode. The
// signature of the last token holds, and its payload part does not decode.
void test_parts_that_do_not_decode(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT,
                          verify_a2("eyJhbGciOiJSUzI1NiJ9.e30.AAAA.AAAA", EMBED_NULL, EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, verify_a2("*.e30.AAAA", EMBED_NULL, EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT,
                          verify_a2(TOKEN_PAYLOAD_NOT_BASE64URL, EMBED_NULL, EMBED_NULL, NOW));
}

// Give the JOSE Header @p header to token_kid() in a token, and give the outcome of the call.
static embed_bool kid_of(const char *header)
{
    g_token_n = 0;
    token_put_json(header);
    token_put(".e30.AAAA");
    OidcV.token = g_token;
    OidcV.token_len = g_token_n;
    Oidc.token_kid(oidc_work);
    return OidcV.ok;
}

// RFC 7515 sec 4.1.4: the `kid` is a string. An escape in it gives the octet after the reverse solidus (RFC 8259
// sec 7). A string that does not close, or that holds a raw NUL, gives no `kid`. A name that ends in "kid" is not
// the member `kid`.
void test_token_kid_reads_the_string_member(void)
{
    TEST_ASSERT_TRUE(kid_of("{\"alg\":\"RS256\",\"kid\":\"a\\/b\"}"));
    TEST_ASSERT_EQUAL_STRING("a/b", OidcV.text);
    TEST_ASSERT_TRUE(kid_of("{\"mykid\":\"x\",\"kid\":\"k1\"}"));
    TEST_ASSERT_EQUAL_STRING("k1", OidcV.text);

    TEST_ASSERT_FALSE(kid_of("{\"kid\":\"abc"));
    TEST_ASSERT_FALSE(kid_of("{\"kid\":\"ab\\"));
    TEST_ASSERT_FALSE(kid_of("{\"kid\":"));
    TEST_ASSERT_FALSE(kid_of("{\"kid\":7}"));

    static const char WITH_NUL[] = "{\"kid\":\"a\0b\"}";
    g_token_n = 0;
    token_put_b64(WITH_NUL, EMBED_SIZEOF(WITH_NUL) - 1u);
    token_put(".e30.AAAA");
    OidcV.token = g_token;
    OidcV.token_len = g_token_n;
    Oidc.token_kid(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);

    static const char *const NO_HEADER[] = {"abc", "*.e30.AAAA"};
    for (embed_word i = 0; i < EMBED_SIZEOF(NO_HEADER) / EMBED_SIZEOF(NO_HEADER[0]); i++)
    {
        OidcV.token = NO_HEADER[i];
        OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (NO_HEADER[i]), .cap = MMGR_CARCER_MAX);
        Oidc.token_kid(oidc_work);
        TEST_ASSERT_FALSE_MESSAGE(OidcV.ok, NO_HEADER[i]);
    }
}

// Start g_jwks again with @p text.
static void jwks_start(const char *text)
{
    g_jwks[0] = '\0';
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_jwks), .src = (text), .cap = EMBED_SIZEOF(g_jwks));
}

// Append @p text to g_jwks.
static void jwks_put(const char *text)
{
    const embed_word at = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_jwks), .cap = EMBED_SIZEOF(g_jwks));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_jwks + at), .src = (text), .cap = EMBED_SIZEOF(g_jwks) - at);
}

// Find the key that @p kid names in @p jwks, and give the outcome.
static embed_bool find_in(const char *jwks, const char *kid)
{
    OidcV.key.jwks = jwks;
    OidcV.key.kid = kid;
    Oidc.jwks_find(oidc_work);
    return OidcV.ok;
}

// Build g_jwks as a set of one RSA JWK whose `n` is the A.2 modulus after the octet @p lead.
static void jwks_with_lead(embed_u8 lead)
{
    const embed_word n = decode_b64(A2_N);
    char text[400];
    static embed_u8 longer[PROTOCORE_OIDC_RSA_BYTES + 1];
    longer[0] = lead;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (longer + 1), .src = (g_octets), .bytes = (n));
    Base64V.url_encode_args.src = longer;
    Base64V.url_encode_args.src_len = n + 1u;
    Base64V.url_encode_args.dst = text;
    Base64.url_encode(oidc_work);
    jwks_start("{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"");
    jwks_put(text);
    jwks_put("\"}]}");
}

// RFC 7518 sec 2: a Base64urlUInt has no leading zero octets, and some encoders add one. Thus `n` with one leading
// zero octet loads the same key. A 257th octet that is not zero does not fit a 2048-bit key.
void test_a_modulus_with_one_leading_zero_octet_loads(void)
{
    jwks_with_lead(0x00u);
    TEST_ASSERT_TRUE(find_in(g_jwks, EMBED_NULL));
    OidcV.token = RFC7515_A2;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);
    OidcV.expect.iss = "joe";
    OidcV.expect.aud = EMBED_NULL;
    OidcV.expect.now_unix = BEFORE_EXP;
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, OidcV.result);

    jwks_with_lead(0x01u);
    TEST_ASSERT_FALSE(find_in(g_jwks, EMBED_NULL));
}

// RFC 7517 sec 5.1 and RFC 7518 sec 6.3.1: a JWK Set is an object with a "keys" array, and an RSA JWK has `n` and `e`.
// A set that does not have that form, or a JWK whose `n` or `e` is absent or does not decode, loads no key.
void test_a_jwks_without_a_usable_key_loads_nothing(void)
{
    static const char *const REFUSED[] = {
        "{}",
        "{\"keys\":{}}",
        "{\"keys\":[",
        "{\"keys\":[{\"kid\":\"a\"",
        "{\"keys\":[{\"e\":\"AQAB\"}]}",
        "{\"keys\":[{\"e\":\"AQAB\",\"n\":\"\"}]}",
        "{\"keys\":[{\"n\":\"" A2_N "\"}]}",
        "{\"keys\":[{\"e\":\"\",\"n\":\"" A2_N "\"}]}",
        "{\"keys\":[{\"e\":\"AQIDBAU\",\"n\":\"" A2_N "\"}]}",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(find_in(REFUSED[i], EMBED_NULL), REFUSED[i]);
        TEST_ASSERT_FALSE_MESSAGE(OidcV.key.rsa.loaded, REFUSED[i]);
    }
}

// RFC 7517 sec 4.5: the `kid` selects one JWK. A JWK that the `kid` selects and that does not load ends the find, and
// a later JWK with the same `kid` does not replace it. With no `kid`, the find takes the first JWK that loads. A `kid`
// that fills the capture buffer selects nothing.
void test_the_kid_selects_one_jwk(void)
{
    static const char SET[] = "{\"keys\":[{\"kid\":\"k\",\"e\":\"AQAB\"},"
                              "{\"kid\":\"k\",\"e\":\"AQAB\",\"n\":\"" A2_N "\"}]}";
    TEST_ASSERT_FALSE(find_in(SET, "k"));
    TEST_ASSERT_TRUE(find_in(SET, ""));

    char kid[PROTOCORE_OIDC_KID_LEN + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (kid), .val = (embed_u8)('k'), .bytes = (PROTOCORE_OIDC_KID_LEN));
    kid[PROTOCORE_OIDC_KID_LEN] = '\0';
    jwks_start("{\"keys\":[{\"kid\":\"");
    jwks_put(kid);
    jwks_put("\",\"e\":\"AQAB\",\"n\":\"" A2_N "\"}]}");
    TEST_ASSERT_FALSE(find_in(g_jwks, kid));
}

// The largest single cell that @p take can still give, found by a bisection. Each cell of the bisection goes back at
// once.
static embed_word pool_room(void *(*take)(embed_word, const CellOwner *), void (*give)(void *, const CellOwner *),
                            embed_word (*available)(void), const CellOwner *owner)
{
    embed_word lo = 0;
    embed_word hi = available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = take(mid, owner);
        give(p, owner);
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// A full plaintext cellblock leaves no room for the cell of a find, a header read or a validation. A full secure
// cellblock leaves no room for the RSA borrow. Each call fails closed, and the claims stay empty.
void test_a_full_pool_fails_closed(void)
{
    TEST_ASSERT_TRUE(find_in(JWKS, EMBED_NULL));
    const MinimumSecurityGuard *const plain = protocore_plain_guard();
    void *const plain_hog = plain->temporary_buf_alloc(
        pool_room(plain->temporary_buf_alloc, plain->buf_release, plain->buf_available, protocore_plain_owner()),
        protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(plain_hog);
    OidcV.token = RFC7515_A2;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);
    OidcV.expect.iss = "joe";
    OidcV.expect.aud = EMBED_NULL;
    OidcV.expect.now_unix = BEFORE_EXP;
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, OidcV.result);
    TEST_ASSERT_TRUE(kid_of("{\"kid\":\"k1\"}") == EMBED_FALSE);
    const embed_bool found = find_in(JWKS, EMBED_NULL);
    plain->buf_release(plain_hog, protocore_plain_owner());
    TEST_ASSERT_FALSE(found);

    TEST_ASSERT_TRUE(find_in(JWKS, EMBED_NULL));
    const MaxSecurityGuard *const secure = protocore_secure_guard();
    void *const secure_hog = secure->temporary_buf_alloc(
        pool_room(secure->temporary_buf_alloc, secure->buf_release, secure->buf_available, protocore_secure_owner()),
        protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(secure_hog);
    OidcV.token = RFC7515_A2;
    OidcV.token_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A2), .cap = MMGR_CARCER_MAX);
    Oidc.verify_with_key(oidc_work);
    const protocore_oidc_result result = OidcV.result;
    secure->buf_release(secure_hog, protocore_secure_owner());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_SIGNATURE, result);
    TEST_ASSERT_EQUAL_INT64(0LL, OidcV.claims.exp);
}

// RFC 8259 sec 7: a string holds the eight short escapes and the \u escape of a code point. A code point past the Basic
// Multilingual Plane is a pair of surrogates. The decode gives each code point in UTF-8 (RFC 3629 sec 3).
void test_token_kid_decodes_each_escape(void)
{
    TEST_ASSERT_TRUE(kid_of("{\"kid\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"}"));
    TEST_ASSERT_EQUAL_STRING("\"\\/\b\f\n\r\t", OidcV.text);
    TEST_ASSERT_TRUE(kid_of("{\"kid\":\"\\u0041\\u00e9\\u00E9\\u20AC\"}"));
    TEST_ASSERT_EQUAL_STRING("A\xC3\xA9\xC3\xA9\xE2\x82\xAC", OidcV.text);
    TEST_ASSERT_TRUE(kid_of("{\"kid\":\"\\uD83D\\uDE00\"}"));
    TEST_ASSERT_EQUAL_STRING("\xF0\x9F\x98\x80", OidcV.text);
}

// An escape that RFC 8259 sec 7 does not define, a raw control octet, a surrogate without its pair, a short \u escape
// and \u0000 give no `kid`.
void test_token_kid_refuses_each_bad_escape(void)
{
    static const char *const BAD[] = {
        "{\"kid\":\"\\x41\"}",
        "{\"kid\":\"a\x01"
        "b\"}",
        "{\"kid\":\"\\u0000\"}",
        "{\"kid\":\"\\uDE00\"}",
        "{\"kid\":\"\\uD83D\"}",
        "{\"kid\":\"\\uD83Dxxxxxx\"}",
        "{\"kid\":\"\\uD83D\\u0041\"}",
        "{\"kid\":\"\\uD83D\\uE000\"}",
        "{\"kid\":\"\\uD83D\\uDBFF\"}",
        "{\"kid\":\"\\uD83D\\uDE0\"}",
        "{\"kid\":\"\\u12G4\"}",
        "{\"kid\":\"\\u12\"}",
        "{\"kid\":\"\\uD83D\\n1234\"}",
        "{\"kid\":\"\\uD83D\\uDG00\"}",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(kid_of(BAD[i]), BAD[i]);
        TEST_ASSERT_EQUAL_STRING("", OidcV.text);
    }
}

// The three octets of a UTF-8 sequence and the terminator fit in the `kid` buffer, or the `kid` is empty.
void test_a_kid_escape_past_its_buffer(void)
{
    static char header[PROTOCORE_OIDC_KID_LEN + 32u];
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = header, .src = "{\"kid\":\"", .cap = EMBED_SIZEOF(header));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = header + 8, .val = (embed_u8)'x', .bytes = PROTOCORE_OIDC_KID_LEN - 4u);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = header + 8 + PROTOCORE_OIDC_KID_LEN - 4u, .src = "\\u20AC\"}",
               .cap = 16u);
    TEST_ASSERT_TRUE(kid_of(header));
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_OIDC_KID_LEN - 1u,
                             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = OidcV.text, .cap = PROTOCORE_OIDC_KID_LEN));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = header + 8, .val = (embed_u8)'x', .bytes = PROTOCORE_OIDC_KID_LEN - 3u);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = header + 8 + PROTOCORE_OIDC_KID_LEN - 3u, .src = "\\u20AC\"}",
               .cap = 16u);
    TEST_ASSERT_FALSE(kid_of(header));
    TEST_ASSERT_EQUAL_STRING("", OidcV.text);
}

// The `alg` and the `aud` compare as decoded strings. "RS\u0032\u00356" is RS256, and "client\u002d1" is client-1. A
// string in an `aud` array can hold a ']' and an escaped quotation mark. An escape that RFC 8259 does not define is a
// refusal.
void test_alg_and_aud_compare_decoded_strings(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_ALG_ESCAPED, "joe", EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_AUD_ESCAPED, EMBED_NULL, "client-1", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_AUD_ARRAY_ESCAPED, EMBED_NULL, "client-1", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_AUD_ARRAY_ESCAPED, EMBED_NULL, "a]\"b", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_AUD, verify_a2(TOKEN_AUD_ARRAY_ESCAPED, EMBED_NULL, "a]\\\"b", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_AUD, verify_a2(TOKEN_AUD_BAD_ESCAPE, EMBED_NULL, "client-1", NOW));
}

// The largest cell that leaves room in the plaintext cellblock for one more cell of @p keep octets, found by a
// bisection. Each cell of the bisection goes back at once.
static embed_word plain_room_less(embed_word keep)
{
    const MinimumSecurityGuard *const plain = protocore_plain_guard();
    embed_word lo = 0;
    embed_word hi = plain->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const hog = plain->temporary_buf_alloc(mid, protocore_plain_owner());
        void *kept = EMBED_NULL;
        if (hog)
        {
            kept = plain->temporary_buf_alloc(keep, protocore_plain_owner());
            plain->buf_release(kept, protocore_plain_owner());
        }
        plain->buf_release(hog, protocore_plain_owner());
        if (kept)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// A plaintext cellblock with room for the decode cell of a validation and no room after it fails the `alg` compare.
// The token fails closed with PROTOCORE_OIDC_ERR_ALG.
void test_an_alg_compare_with_no_room_fails_closed(void)
{
    const MinimumSecurityGuard *const plain = protocore_plain_guard();
    void *const hog = plain->temporary_buf_alloc(plain_room_less(PROTOCORE_OIDC_DECODE_LEN), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const protocore_oidc_result result = verify_a2(RFC7515_A2, "joe", EMBED_NULL, BEFORE_EXP);
    plain->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ALG, result);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(RFC7515_A2, "joe", EMBED_NULL, BEFORE_EXP));
}

// RFC 7519 sec 4: a claim is a member of the outer object. A nested object in front of the claims has members with the
// same names, and none of them is a claim. A user can write such an object where an issuer gives a profile.
void test_a_nested_member_is_no_claim(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_NESTED_FIRST, EMBED_NULL, "client-2", NOW));
    TEST_ASSERT_EQUAL_STRING("user-7", OidcV.claims.sub);
    TEST_ASSERT_EQUAL_STRING("", OidcV.claims.email);
    TEST_ASSERT_EQUAL_INT64(2000000000LL, OidcV.claims.exp);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_AUD, verify_a2(TOKEN_NESTED_FIRST, EMBED_NULL, "client-1", NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_EXPIRED,
                          verify_a2(TOKEN_NESTED_FIRST, EMBED_NULL, EMBED_NULL, 2000000000u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_EXPIRED, verify_a2(TOKEN_NESTED_ONLY, EMBED_NULL, EMBED_NULL, NOW));
}

// A string value can have the text of a claim name. It hides no claim.
void test_a_value_with_the_text_of_a_name_is_no_claim(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_OK, verify_a2(TOKEN_VALUE_IS_A_NAME, EMBED_NULL, EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_STRING("exp", OidcV.claims.sub);
    TEST_ASSERT_EQUAL_STRING("nbf", OidcV.claims.email);
}

// An `nbf` that is no number refuses the token. RFC 7515 sec 4.1.11: a `crit` that names an unknown extension does too.
void test_an_nbf_string_and_a_crit_header_are_refused(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_NOT_YET, verify_a2(TOKEN_NBF_STRING, EMBED_NULL, EMBED_NULL, NOW));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, verify_a2(TOKEN_CRIT, EMBED_NULL, EMBED_NULL, NOW));
}

// Each header is no JSON object up to its `kid`. Thus the module does not take that `kid`.
void test_a_header_that_is_no_json_gives_no_kid(void)
{
    static const char *const BAD[] = {
        "[\"kid\",\"k\"]",
        "{",
        "{7:1,\"kid\":\"k\"}",
        "{\"a",
        "{\"a\"",
        "{\"a\" 1,\"kid\":\"k\"}",
        "{\"a\":",
        "{\"a\":}",
        "{\"a\":,\"kid\":\"k\"}",
        "{\"a\":\"x",
        "{\"a\":{\"b\":1",
        "{\"a\":{\"b\":\"x",
        "{\"a\":1 \"kid\":\"k\"}",
        "{\"a\":{\"kid\":\"k\"}}",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(kid_of(BAD[i]), BAD[i]);
    }
    TEST_ASSERT_TRUE(kid_of(" { \"a\" : [ { \"kid\" : \"}\" } , 1 ] , \"b\" : -1.5e3 , \"kid\" : \"k\" } "));
    TEST_ASSERT_EQUAL_STRING("k", OidcV.text);
}

// RFC 7517 sec 5.1: a bracket in a string and a nested array end no JWK. An element that is no object is no key.
void test_a_jwk_ends_where_its_object_ends(void)
{
    TEST_ASSERT_TRUE(
        find_in("{\"keys\":[7,{\"use\":\"}\",\"x5c\":[\"a\"],\"kid\":\"k\",\"e\":\"AQAB\",\"n\":\"" A2_N "\"}]}", "k"));
    TEST_ASSERT_FALSE(find_in("{\"a\":{\"keys\":[{\"e\":\"AQAB\",\"n\":\"" A2_N "\"}]}}", EMBED_NULL));
}

// The reader knows strings, numbers and arrays, and it refuses each other value. A raw NUL ends an array.
void test_a_value_with_no_type_is_refused(void)
{
    static const char *const BAD[] = {"{\"kid\":+1}", "{\"kid\":-}", "{\"kid\":{}}", "{\"kid\":null}"};
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(kid_of(BAD[i]), BAD[i]);
    }
    static const char WITH_NUL[] = "{\"kid\":[\0]}";
    g_token_n = 0;
    token_put_b64(WITH_NUL, EMBED_SIZEOF(WITH_NUL) - 1u);
    token_put(".e30.AAAA");
    OidcV.token = g_token;
    OidcV.token_len = g_token_n;
    Oidc.token_kid(oidc_work);
    TEST_ASSERT_FALSE(OidcV.ok);
    // The first code point after the surrogates is a character.
    TEST_ASSERT_TRUE(kid_of("{\"kid\":\"\\uE000\"}"));
    TEST_ASSERT_EQUAL_STRING("\xEE\x80\x80", OidcV.text);
}

// OIDC Core sec 3.1.3.7 step 2: a token with no `iss` does not match an issuer. An issuer or a `kid` of the caller
// that fills the buffer matches nothing.
void test_a_value_of_the_caller_past_its_buffer_matches_nothing(void)
{
    static char iss[PROTOCORE_OIDC_ISS_LEN + 1];
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ISS, verify_a2(TOKEN_AUD_STRING, "joe", EMBED_NULL, NOW));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (iss), .val = (embed_u8)('i'), .bytes = (PROTOCORE_OIDC_ISS_LEN));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_ISS, verify_a2(TOKEN_A2, iss, EMBED_NULL, BEFORE_EXP));
    iss[PROTOCORE_OIDC_KID_LEN] = '\0';
    TEST_ASSERT_FALSE(find_in(JWKS, iss));

    TEST_ASSERT_TRUE(find_in(JWKS, EMBED_NULL));
    OidcV.token = RFC7515_A2;
    OidcV.token_len = 0u;
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, OidcV.result);
    OidcV.token = EMBED_NULL;
    Oidc.verify_with_key(oidc_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_OIDC_ERR_FORMAT, OidcV.result);
}

// RFC 7518 sec 2: `n` with two octets more than the key does not fit, also when the first one is zero.
void test_a_modulus_with_two_octets_more_is_refused(void)
{
    static embed_u8 longer[PROTOCORE_OIDC_RSA_BYTES + 2];
    static char n_text[400];
    longer[2] = 1u;
    Base64V.url_encode_args.src = longer;
    Base64V.url_encode_args.src_len = EMBED_SIZEOF(longer);
    Base64V.url_encode_args.dst = n_text;
    Base64.url_encode(oidc_work);
    jwks_start("{\"keys\":[{\"e\":\"AQAB\",\"n\":\"");
    jwks_put(n_text);
    jwks_put("\"}]}");
    TEST_ASSERT_FALSE(find_in(g_jwks, EMBED_NULL));
}
