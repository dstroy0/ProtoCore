// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HS256 JWT verifier (services/security/jwt/jwt.h).
//
// RFC 7515 Appendix A.1 prints a complete HS256 JWS: the JOSE Header, the JWS Payload, the key as a JWK, the MAC and
// the Compact Serialization. The case test_rfc7515_a1_example gives that token and that key to the verifier. Thus the
// proof of the MAC comes from the RFC.
//
// The `alg` cases come from RFC 7515 sec 4.1.1 and RFC 8725 sec 3.1, and the Bearer cases from RFC 6750 sec 2.1. The
// time claims come from RFC 7519 sec 4.1.4 and 4.1.5. The syntax of a scope comes from RFC 6749 sec 3.3.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/base64/base64.h"
#include "server/core/worker/worker.h"
#include "services/security/jwt/jwt.h"

#include <unity.h>

static embed_u8 jwt_work[16]; // the borrow an entry takes; Jwt never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 7515 Appendix A.1: the Compact Serialization, printed there across three display lines.
//   header  {"typ":"JWT",CRLF " "alg":"HS256"}
//   payload {"iss":"joe",CRLF " "exp":1300819380,CRLF " "http://example.com/is_root":true}
static const char RFC7515_A1[] = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
                                 ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
                                 "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
                                 ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

// The same appendix's JWK: {"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75
// aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}. These are that `k` value base64url-decoded, 64 octets.
static const embed_u8 RFC7515_A1_KEY[64] = {
    0x03, 0x23, 0x35, 0x4B, 0x2B, 0x0F, 0xA5, 0xBC, 0x83, 0x7E, 0x06, 0x65, 0x77, 0x7B, 0xA6, 0x8F,
    0x5A, 0xB3, 0x28, 0xE6, 0xF0, 0x54, 0xC9, 0x28, 0xA9, 0x0F, 0x84, 0xB2, 0xD2, 0x50, 0x2E, 0xBF,
    0xD3, 0xFB, 0x5A, 0x92, 0xD2, 0x06, 0x47, 0xEF, 0x96, 0x8A, 0xB4, 0xC3, 0x77, 0x62, 0x3D, 0x22,
    0x3D, 0x2E, 0x21, 0x72, 0x05, 0x2E, 0x4F, 0x08, 0xC0, 0xCD, 0x9A, 0xF5, 0x67, 0xD0, 0x80, 0xA3};

static embed_bool verify(const char *jws, const embed_u8 *key, embed_word key_len)
{
    JwtV.token.jws = jws;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (jws), .cap = MMGR_CARCER_MAX);
    JwtV.key.secret = key;
    JwtV.key.secret_len = key_len;
    Jwt.verify_mac(jwt_work);
    return JwtV.ok;
}

// The RFC's token under the RFC's key. Nothing else in this file proves the MAC.
void test_rfc7515_a1_example(void)
{
    TEST_ASSERT_TRUE(verify(RFC7515_A1, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)));
}

// A different key, or a truncated one, computes a different MAC over the same signing input.
void test_wrong_key_is_refused(void)
{
    embed_u8 bad[EMBED_SIZEOF(RFC7515_A1_KEY)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RFC7515_A1_KEY), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = (embed_u8)(bad[0] ^ 0x01);
    TEST_ASSERT_FALSE(verify(RFC7515_A1, bad, EMBED_SIZEOF(bad)));

    TEST_ASSERT_FALSE(verify(RFC7515_A1, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY) - 1));
    TEST_ASSERT_FALSE(verify(RFC7515_A1, EMBED_NULL, EMBED_SIZEOF(RFC7515_A1_KEY)));
}

// RFC 7515 sec 5.2: the signature is over the JWS Signing Input. Thus the verifier must refuse a token with one other
// character in any of its three parts.
void test_any_altered_character_is_refused(void)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A1), .cap = MMGR_CARCER_MAX);
    for (embed_word i = 0; i < n; i++)
    {
        if (RFC7515_A1[i] == '.')
        {
            continue; // moving a delimiter is a different serialization, tested separately
        }
        char bad[256];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RFC7515_A1), .bytes = (n + 1));
        bad[i] = (bad[i] == 'A') ? 'B' : 'A';
        TEST_ASSERT_FALSE_MESSAGE(verify(bad, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)), bad);
    }
}

// RFC 7515 sec 4.1.1 makes `alg` name the algorithm that secures the JWS, and RFC 8725 sec 3.1
// requires the verifier to use that one. The verifier refuses each name other than HS256 before the MAC
// runs. Thus a token with `none` does not pass.
void test_alg_must_name_hs256(void)
{
    static const char *const HEADERS[] = {
        "eyJhbGciOiJub25lIn0",  // {"alg":"none"}
        "eyJhbGciOiJSUzI1NiJ9", // {"alg":"RS256"}, the header of RFC 7515 Appendix A.2
        "eyJhbGciOiJIUzM4NCJ9", // {"alg":"HS384"}
        "eyJ0eXAiOiJKV1QifQ",   // {"typ":"JWT"}, no alg at all
    };
    const char *rest = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (RFC7515_A1),
                                                          .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('.')));
    for (embed_word i = 0; i < EMBED_SIZEOF(HEADERS) / EMBED_SIZEOF(HEADERS[0]); i++)
    {
        char token[256];
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (token), .src = (HEADERS[i]), .cap = MMGR_CARCER_MAX);
        EMBED_CALL(cellul.copy, CatenaFinitaCfg,
                   .dst = (token) + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = EMBED_SIZEOF(token)),
                   .src = (rest),
                   .cap = EMBED_SIZEOF(token) -
                          EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (token), .cap = EMBED_SIZEOF(token)));
        TEST_ASSERT_FALSE_MESSAGE(verify(token, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)), HEADERS[i]);
    }
}

// RFC 7515 sec 7.1: exactly two periods, three segments. Anything else is not this serialization.
void test_malformed_serializations_are_refused(void)
{
    static const char *const BAD[] = {
        "",
        ".",
        "..",
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9",                    // one segment
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ", // two segments
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(verify(BAD[i], RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)), BAD[i]);
    }

    // A fourth segment is the JWE serialization, and not a JWS serialization.
    char four[256];
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (four), .src = (RFC7515_A1), .cap = MMGR_CARCER_MAX);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg,
               .dst = (four) + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (four), .cap = EMBED_SIZEOF(four)),
               .src = (".AAAA"),
               .cap = EMBED_SIZEOF(four) -
                      EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (four), .cap = EMBED_SIZEOF(four)));
    TEST_ASSERT_FALSE(verify(four, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)));

    // A signature segment that is not the 43 characters an unpadded base64url 256-bit MAC takes.
    char short_sig[256];
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A1), .cap = MMGR_CARCER_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (short_sig), .src = (RFC7515_A1), .bytes = (n));
    short_sig[n - 1] = '\0';
    TEST_ASSERT_FALSE(verify(short_sig, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)));

    TEST_ASSERT_FALSE(verify(RFC7515_A1, RFC7515_A1_KEY, 0));
    JwtV.token.jws = EMBED_NULL;
    JwtV.token.jws_len = 0;
    Jwt.verify_mac(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 6750 sec 2.1: credentials = "Bearer" 1*SP b64token. RFC 7235 sec 2.1 makes the scheme name a
// case-insensitive token. Thus upper case and lower case give the same scheme.
void test_bearer_credentials(void)
{
    static const char *const SCHEMES[] = {"Bearer ", "bearer ", "BEARER ", "BeArEr ", "Bearer    "};
    for (embed_word i = 0; i < EMBED_SIZEOF(SCHEMES) / EMBED_SIZEOF(SCHEMES[0]); i++)
    {
        char field[256];
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (field), .src = (SCHEMES[i]), .cap = MMGR_CARCER_MAX);
        EMBED_CALL(cellul.copy, CatenaFinitaCfg,
                   .dst = (field) + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (field), .cap = EMBED_SIZEOF(field)),
                   .src = (RFC7515_A1),
                   .cap = EMBED_SIZEOF(field) -
                          EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (field), .cap = EMBED_SIZEOF(field)));
        JwtV.token.credentials = field;
        JwtV.key.secret = RFC7515_A1_KEY;
        JwtV.key.secret_len = EMBED_SIZEOF(RFC7515_A1_KEY);
        Jwt.verify_bearer(jwt_work);
        TEST_ASSERT_TRUE_MESSAGE(JwtV.ok, SCHEMES[i]);
        // The handle has the address of the token.
        TEST_ASSERT_EQUAL_STRING(RFC7515_A1, JwtV.token.jws);
    }

    static const char *const NOT_BEARER[] = {"Basic czZCaGRSa3F0Mw==", "Bearer", "Token abc", "", "Bear "};
    for (embed_word i = 0; i < EMBED_SIZEOF(NOT_BEARER) / EMBED_SIZEOF(NOT_BEARER[0]); i++)
    {
        JwtV.token.credentials = NOT_BEARER[i];
        JwtV.key.secret = RFC7515_A1_KEY;
        JwtV.key.secret_len = EMBED_SIZEOF(RFC7515_A1_KEY);
        Jwt.verify_bearer(jwt_work);
        TEST_ASSERT_FALSE_MESSAGE(JwtV.ok, NOT_BEARER[i]);
    }

    JwtV.token.credentials = EMBED_NULL;
    Jwt.verify_bearer(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 7519 sec 4: the claims are the members of the JSON object the payload carries. Appendix A.1's
// payload is {"iss":"joe", "exp":1300819380, "http://example.com/is_root":true}.
void test_rfc7515_a1_claims(void)
{
    JwtV.token.jws = RFC7515_A1;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A1), .cap = MMGR_CARCER_MAX);

    JwtV.claim.name = "exp";
    Jwt.claim_int(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_INT32(1300819380L, JwtV.num);

    char out[64];
    JwtV.claim.name = "iss";
    JwtV.claim.out = out;
    JwtV.claim.out_cap = EMBED_SIZEOF(out);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("joe", out);

    // The parse reports an absent claim, and does not make one up.
    JwtV.claim.name = "sub";
    Jwt.claim_int(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    JwtV.claim.name = "sub";
    JwtV.claim.out = out;
    JwtV.claim.out_cap = EMBED_SIZEOF(out);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("", out);

    // A claim whose value is not a string does not read as one.
    JwtV.claim.name = "exp";
    JwtV.claim.out = out;
    JwtV.claim.out_cap = EMBED_SIZEOF(out);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// A payload with each time claim. The check of the time needs no MAC. The claims are sub 1234567890, exp 2000000000,
// nbf 1000000000, iat 1000000001, and scope with three words. The claim role has an escaped quotation mark in it.
static const char TIMED[] = "eyJhbGciOiJIUzI1NiJ9"
                            ".eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjoyMDAwMDAwMDAwLCJuYmYiOjEwMDAwMDAwMDAs"
                            "ImlhdCI6MTAwMDAwMDAwMSwic2NvcGUiOiJyZWFkIHdyaXRlIGFkbWluIiwicm9sZSI6ImFc"
                            "ImIifQ"
                            ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

static embed_bool time_valid(long now, long leeway)
{
    JwtV.token.jws = TIMED;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (TIMED), .cap = MMGR_CARCER_MAX);
    JwtV.time.now = now;
    JwtV.time.leeway_s = leeway;
    Jwt.time_claims_valid(jwt_work);
    return JwtV.ok;
}

// RFC 7519 sec 4.1.4: no one accepts a token on or after `exp`. Sec 4.1.5: no one accepts it before `nbf`.
// Both sections allow a small leeway for clock skew.
void test_time_claims_window(void)
{
    TEST_ASSERT_TRUE(time_valid(1500000000L, 0));
    TEST_ASSERT_TRUE(time_valid(1000000000L, 0));  // Exactly nbf.
    TEST_ASSERT_FALSE(time_valid(999999999L, 0));  // One second before nbf.
    TEST_ASSERT_TRUE(time_valid(999999999L, 1));   // The same time, and one second of skew.
    TEST_ASSERT_TRUE(time_valid(1999999999L, 0));  // One second before exp.
    TEST_ASSERT_FALSE(time_valid(2000000001L, 0)); // One second after exp.
    TEST_ASSERT_FALSE(time_valid(2000000000L, 0)); // Exactly exp.
    TEST_ASSERT_TRUE(time_valid(2000000000L, 1));
    TEST_ASSERT_FALSE(time_valid(2000000001L, 1));

    // now <= 0 states there is no wall clock. The call cannot check the claims of this token. Thus it refuses it.
    TEST_ASSERT_FALSE(time_valid(0, 0));
    TEST_ASSERT_FALSE(time_valid(-1, 0));

    // A claim that a payload does not have sets no limit. RFC 7515 A.1 carries no nbf, and its exp of 1300819380 is in
    // the past. Thus only exp can refuse it.
    JwtV.token.jws = RFC7515_A1;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A1), .cap = MMGR_CARCER_MAX);
    JwtV.time.now = 1300819379L;
    JwtV.time.leeway_s = 0;
    Jwt.time_claims_valid(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    JwtV.time.now = 1300819381L;
    Jwt.time_claims_valid(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// verify_mac_at is the MAC and then the window: a token that fails one of them gets a refusal.
void test_verify_mac_at_needs_both(void)
{
    JwtV.token.jws = RFC7515_A1;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RFC7515_A1), .cap = MMGR_CARCER_MAX);
    JwtV.key.secret = RFC7515_A1_KEY;
    JwtV.key.secret_len = EMBED_SIZEOF(RFC7515_A1_KEY);
    JwtV.time.leeway_s = 0;

    JwtV.time.now = 1300819379L; // one second before exp
    Jwt.verify_mac_at(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);

    JwtV.time.now = 1300819381L; // one second after exp: the MAC still passes, the window does not
    Jwt.verify_mac_at(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);

    char field[256];
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (field), .src = ("Bearer "), .cap = MMGR_CARCER_MAX);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg,
               .dst = (field) + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (field), .cap = EMBED_SIZEOF(field)),
               .src = (RFC7515_A1),
               .cap = EMBED_SIZEOF(field) -
                      EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (field), .cap = EMBED_SIZEOF(field)));
    JwtV.token.credentials = field;
    JwtV.time.now = 1300819379L;
    Jwt.verify_bearer_at(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    JwtV.time.now = 1300819381L;
    Jwt.verify_bearer_at(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 8259 sec 7: the escape of a quotation mark inside a string claim gives the mark. Thus the `role` claim "a\"b"
// reads back as the three characters a " b.
void test_claim_str_escapes_and_bounds(void)
{
    char out[64];
    JwtV.token.jws = TIMED;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (TIMED), .cap = MMGR_CARCER_MAX);
    JwtV.claim.name = "role";
    JwtV.claim.out = out;
    JwtV.claim.out_cap = EMBED_SIZEOF(out);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("a\"b", out);

    JwtV.claim.name = "sub";
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("1234567890", out);

    // A buffer too small for the value reports failure and leaves nothing partial behind.
    char small[4];
    JwtV.claim.name = "sub";
    JwtV.claim.out = small;
    JwtV.claim.out_cap = EMBED_SIZEOF(small);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("", small);

    JwtV.claim.out = EMBED_NULL;
    JwtV.claim.out_cap = EMBED_SIZEOF(out);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);

    // iat is an integer claim as each other one is (RFC 7519 sec 4.1.6).
    JwtV.claim.name = "iat";
    Jwt.claim_int(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_INT32(1000000001L, JwtV.num);
}

// RFC 6749 sec 3.3: a scope has strings with a space between them, and case counts. A prefix of a string is not that
// string. Thus "readonly" does not give "read".
void test_scope_matches_whole_tokens(void)
{
    struct
    {
        const char *claim;
        const char *required;
        embed_bool want;
    } static const CASES[] = {
        {"read write admin", "read", EMBED_TRUE},
        {"read write admin", "write", EMBED_TRUE},
        {"read write admin", "admin", EMBED_TRUE},
        {"read write admin", "rea", EMBED_FALSE},  // a prefix of a token
        {"read write admin", "ead", EMBED_FALSE},  // a suffix of a token
        {"read write admin", "READ", EMBED_FALSE}, // case sensitive
        {"read write admin", "read write", EMBED_FALSE},
        {"readonly", "read", EMBED_FALSE},
        {"read", "read", EMBED_TRUE},
        {"  read   write  ", "write", EMBED_TRUE}, // runs of spaces are still delimiters
        {"", "read", EMBED_FALSE},
        {"read", "", EMBED_FALSE},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        JwtV.scope.claim = CASES[i].claim;
        JwtV.scope.required = CASES[i].required;
        Jwt.scope_allows(jwt_work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(CASES[i].want, JwtV.ok, CASES[i].required);
    }

    JwtV.scope.claim = EMBED_NULL;
    JwtV.scope.required = "read";
    Jwt.scope_allows(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    JwtV.scope.claim = "read";
    JwtV.scope.required = EMBED_NULL;
    Jwt.scope_allows(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// The scope claim read out of a token feeds the scope check: the two calls compose.
void test_scope_claim_then_check(void)
{
    char scope[64];
    JwtV.token.jws = TIMED;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (TIMED), .cap = MMGR_CARCER_MAX);
    JwtV.claim.name = "scope";
    JwtV.claim.out = scope;
    JwtV.claim.out_cap = EMBED_SIZEOF(scope);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("read write admin", scope);

    JwtV.scope.claim = scope;
    JwtV.scope.required = "admin";
    Jwt.scope_allows(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);

    JwtV.scope.required = "delete";
    Jwt.scope_allows(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// ---- tokens that the suite writes ----------------------------------------------------------------------------------

static char g_token[900];
static embed_word g_token_n;

// Append the base64url text of @p json, and then the octet @p after.
static void token_part(const char *json, char after)
{
    Base64V.url_encode_args.src = (const embed_u8 *)json;
    Base64V.url_encode_args.src_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = json, .cap = MMGR_CARCER_MAX);
    Base64V.url_encode_args.dst = g_token + g_token_n;
    Base64.url_encode(jwt_work);
    g_token_n += Base64V.n;
    g_token[g_token_n++] = after;
}

// Put a token with the header and the payload into the operands. Its signature is not right.
static void token_of(const char *header, const char *payload)
{
    g_token_n = 0u;
    token_part(header, '.');
    token_part(payload, '.');
    for (embed_word i = 0u; i < 43u; i++)
    {
        g_token[g_token_n++] = 'A';
    }
    g_token[g_token_n] = '\0';
    JwtV.token.jws = g_token;
    JwtV.token.jws_len = g_token_n;
}

static embed_bool window(const char *payload, long now)
{
    token_of("{}", payload);
    JwtV.time.now = now;
    JwtV.time.leeway_s = 0;
    Jwt.time_claims_valid(jwt_work);
    return JwtV.ok;
}

// RFC 7519 sec 4: a claim is a member of the outer object. A string value with the text of a claim name hides no claim,
// and a member of a nested object is no claim. A user can have the name "exp".
void test_a_claim_is_a_member_of_the_outer_object(void)
{
    static const char USER_IS_EXP[] = "{\"sub\":\"exp\",\"exp\":1000}";
    TEST_ASSERT_TRUE(window(USER_IS_EXP, 999L));
    TEST_ASSERT_FALSE(window(USER_IS_EXP, 1000L));
    static const char NESTED[] =
        "{\"profile\":{\"role\":\"admin\",\"exp\":5000,\"level\":9},\"exp\":1000,\"role\":\"user\"}";
    TEST_ASSERT_FALSE(window(NESTED, 1000L));

    char role[16];
    JwtV.claim.name = "role";
    JwtV.claim.out = role;
    JwtV.claim.out_cap = EMBED_SIZEOF(role);
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    TEST_ASSERT_EQUAL_STRING("user", role);
    JwtV.claim.name = "level";
    Jwt.claim_int(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 7519 sec 2: a NumericDate can have a fraction. A date that is there and is no number refuses the token, and so
// does a payload that is no JSON object.
void test_a_date_that_does_not_read_fails_closed(void)
{
    TEST_ASSERT_TRUE(window("{\"exp\":1000.5}", 1000L));
    TEST_ASSERT_FALSE(window("{\"exp\":1000.5}", 1001L));
    TEST_ASSERT_TRUE(window("{\"nbf\":1e3}", 1000L));
    TEST_ASSERT_FALSE(window("{\"nbf\":1e3}", 999L));
    TEST_ASSERT_TRUE(window("{}", 1000L));
    static const char *const REFUSED[] = {
        "{\"exp\":\"2000\"}", "{\"exp\":null}", "{\"exp\":-1}", "{\"exp\":0}", "{\"nbf\":\"1\"}", "[1]", "{\"sub\":\"a",
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(window(REFUSED[i], 1000L), REFUSED[i]);
    }
    JwtV.token.jws = "a.*.c";
    JwtV.token.jws_len = 5u;
    Jwt.time_claims_valid(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    JwtV.token.jws = EMBED_NULL;
    Jwt.time_claims_valid(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 7519 sec 4.1.4 and sec 4.1.5: a token with `exp` or `nbf` MUST NOT pass outside its time. With no clock, a check
// is not possible, and only a token with neither claim passes.
void test_no_clock_refuses_a_token_with_a_time_claim(void)
{
    TEST_ASSERT_TRUE(window("{}", 0L));
    TEST_ASSERT_TRUE(window("{\"sub\":\"exp\"}", 0L));
    TEST_ASSERT_FALSE(window("{\"exp\":2000000000}", 0L));
    TEST_ASSERT_FALSE(window("{\"nbf\":1}", 0L));
    TEST_ASSERT_FALSE(window("{\"exp\":null}", -1L));
    TEST_ASSERT_FALSE(window("[1]", 0L));
}

// A claim read of a token that is no token gives nothing.
void test_a_claim_of_a_bad_token_is_absent(void)
{
    static const char *const BAD[] = {EMBED_NULL, "abc", "a.b", "a.b.c.d", "a.*.c", "a..c"};
    char out[8];
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        JwtV.token.jws = BAD[i];
        JwtV.token.jws_len =
            BAD[i] != EMBED_NULL ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = BAD[i], .cap = MMGR_CARCER_MAX) : 0u;
        JwtV.claim.name = "sub";
        JwtV.claim.out = out;
        JwtV.claim.out_cap = EMBED_SIZEOF(out);
        out[0] = 'x';
        Jwt.claim_str(jwt_work);
        TEST_ASSERT_FALSE(JwtV.ok);
        TEST_ASSERT_EQUAL_STRING("", out);
        Jwt.claim_int(jwt_work);
        TEST_ASSERT_FALSE(JwtV.ok);
    }
    token_of("{}", "{\"sub\":\"a\"}");
    JwtV.claim.name = EMBED_NULL;
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    JwtV.claim.out_cap = 0u;
    Jwt.claim_str(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 7515 sec 4.1.1 and 4.1.11: the `alg` of the outer header object counts, and an unknown `crit` refuses the token.
void test_each_header_that_is_not_hs256_is_refused(void)
{
    static const char *const REFUSED[] = {
        "{\"x\":{\"alg\":\"HS256\"},\"alg\":\"none\"}",
        "{\"alg\":\"HS2567\"}",
        "{\"alg\":\"HS25\"}",
        "{\"alg\":256}",
        "{\"alg\":\"HS256\",\"crit\":[\"exp\"]}",
        "{\"alg\":\"HS256\"",
        "[]",
    };
    JwtV.key.secret = RFC7515_A1_KEY;
    JwtV.key.secret_len = EMBED_SIZEOF(RFC7515_A1_KEY);
    for (embed_word i = 0u; i < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); i++)
    {
        token_of(REFUSED[i], "{}");
        Jwt.verify_mac(jwt_work);
        TEST_ASSERT_FALSE_MESSAGE(JwtV.ok, REFUSED[i]);
    }
    // The length of the token has a limit, and a header part that is not base64url gives nothing.
    JwtV.token.jws = g_token;
    JwtV.token.jws_len = PROTOCORE_JWT_MAX_LEN + 1u;
    Jwt.verify_mac(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    JwtV.token.jws = "*.e30.AA";
    JwtV.token.jws_len = 8u;
    Jwt.verify_mac(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
    JwtV.token.credentials = "Bearer x";
    Jwt.verify_bearer_at(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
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

// A full secure cellblock leaves no room for the MAC, and a full plain one leaves no room for the header and the
// claims. The verify refuses the token, and accepts it when the room is back.
void test_a_full_pool_refuses_the_token(void)
{
    const MaxSecurityGuard *const secure = protocore_secure_guard();
    void *hog = secure->temporary_buf_alloc(
        pool_room(secure->temporary_buf_alloc, secure->buf_release, secure->buf_available, protocore_secure_owner()),
        protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const embed_bool no_mac = verify(RFC7515_A1, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY));
    secure->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_FALSE(no_mac);

    const MinimumSecurityGuard *const plain = protocore_plain_guard();
    hog = plain->temporary_buf_alloc(
        pool_room(plain->temporary_buf_alloc, plain->buf_release, plain->buf_available, protocore_plain_owner()),
        protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const embed_bool no_header = verify(RFC7515_A1, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY));
    const embed_bool no_claims = time_valid(1000L, 0);
    plain->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_FALSE(no_header);
    TEST_ASSERT_FALSE(no_claims);
    TEST_ASSERT_TRUE(verify(RFC7515_A1, RFC7515_A1_KEY, EMBED_SIZEOF(RFC7515_A1_KEY)));
}

// A required scope has no space in it, and a list can end in a space.
void test_a_scope_with_a_space_at_the_end(void)
{
    JwtV.scope.claim = "read write ";
    JwtV.scope.required = "write";
    Jwt.scope_allows(jwt_work);
    TEST_ASSERT_TRUE(JwtV.ok);
    JwtV.scope.required = "admin";
    Jwt.scope_allows(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}

// RFC 7518 sec 3.2: the key has the size of the hash or more. The MAC of this token is right under a key with no
// octets, and each person can compute it. Thus a server with no key takes no token.
void test_a_key_with_no_octets_refuses_each_token(void)
{
    static const char NO_KEY[] = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9."
                                 "Nv0oVbylDyN4aq-s-Lbf9kSiIOGADuU_K6xsjfQaQ90";
    TEST_ASSERT_FALSE(verify(NO_KEY, RFC7515_A1_KEY, 0u));
    TEST_ASSERT_FALSE(verify(NO_KEY, EMBED_NULL, 0u));
    TEST_ASSERT_FALSE(verify(NO_KEY, EMBED_NULL, 32u));

    // The check of the time does not run for a token with a wrong MAC.
    JwtV.time.now = 1L;
    JwtV.time.leeway_s = 0;
    Jwt.verify_mac_at(jwt_work);
    TEST_ASSERT_FALSE(JwtV.ok);
}
