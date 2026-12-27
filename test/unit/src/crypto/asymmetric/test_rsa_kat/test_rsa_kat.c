// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Data-driven external known-answer tests for RSASSA-PKCS1-v1.5 over RSA-2048, in the RSA of idemIP.
//
// Each expected value comes from rsa_kat_data.inc. tools/crypto/gen_crypto_vectors.py compiles it from the JSON under
// test/vectors. The verify runs the rsa_signature_2048_sha256 and _sha512 files of Project Wycheproof at a pinned
// commit. The sign runs signatures that openssl made with a key for this test alone, and the vector file has the primes
// of it.
//
// PKCS#1 v1.5 verification is a byte-exact comparison with a canonical block. The invalid rows of Wycheproof are the
// encodings that a lax parser accepts. Some have BER lengths of the padding, or a short padding. Some have extra or
// altered ASN.1 in the DigestInfo, or no EMBED_NULL parameter. A verify that parses the block accepts all of them.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "src/crypto/asymmetric/rsa.h"

#include <unity.h>

// --- Vector table row layouts (rsa_kat_data.inc initializes these) ----------
typedef struct
{
    int tc;
    const char *n;
    const char *e;
    const char *msg;
    const char *sig;
    int valid;
} KatRsaVerify;
typedef struct
{
    int tc;
    const char *hash;
    const char *n;
    const char *e;
    const char *d;
    const char *msg;
    const char *sig;
} KatRsaSign;

#include "rsa_kat_data.inc"

#define ROWS(a) (EMBED_SIZEOF(a) / EMBED_SIZEOF((a)[0]))
#define MAXMSG 512 // the widest message in the tables: a 256-octet sign vector

EMBED_ENUM_BYTE(RsaPadding, RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RSA_PSS_SHA256, );

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_work[IDEMIP_RSA_SIGN_BYTES];

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 nib(char c)
{
    return (embed_u8)(c <= '9' ? c - '0' : ((c | 0x20) - 'a' + 10));
}

static embed_word unhex(const char *h, embed_u8 *out)
{
    embed_word n = 0;
    for (; h[0] && h[1]; h += 2)
    {
        out[n++] = (embed_u8)((nib(h[0]) << 4) | nib(h[1]));
    }
    return n;
}

// Wycheproof prints the modulus as a DER INTEGER. Thus a 2048-bit one arrives with the sign byte in
// front. The primitive takes exactly IDEMIP_RSA_LEN_MIN. Thus the leading zeroes come off.
static void unhex_modulus(const char *h, embed_u8 out[IDEMIP_RSA_LEN_MIN])
{
    embed_u8 raw[IDEMIP_RSA_LEN_MIN + 8];
    embed_word n = unhex(h, raw);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(IDEMIP_RSA_LEN_MIN, (unsigned)n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (raw + (n - IDEMIP_RSA_LEN_MIN)),
               .bytes = (IDEMIP_RSA_LEN_MIN));
}

// One verification under a key of the tables, which has its exponent in hex.
static embed_bool verify_with(const KatRsaVerify *v, const embed_u8 *modulus, RsaPadding alg, const embed_u8 *msg,
                              embed_word msg_len, const embed_u8 *sig, embed_word sig_len)
{
    embed_u8 e[8];
    const RsaKey key = {
        .modulus = modulus, .modulus_len = IDEMIP_RSA_LEN_MIN, .exponent = e, .exponent_len = unhex(v->e, e)};
    const RsaMessage message = {
        .text = msg, .len = msg_len, .digest = alg == RSA_PKCS1_SHA512 ? IDEMIP_SHA512_LEN : IDEMIP_SHA256_LEN};
    return alg == RSA_PSS_SHA256 ? rsa.pss_verify(g_work, &key, &message, sig, sig_len)
                                 : rsa.pkcs1_verify(g_work, &key, &message, sig, sig_len);
}

static embed_bool verify_row(const KatRsaVerify *v, RsaPadding alg, const embed_u8 *msg, embed_word msg_len)
{
    embed_u8 n[IDEMIP_RSA_LEN_MIN];
    embed_u8 sig[IDEMIP_RSA_LEN_MIN + 8];
    unhex_modulus(v->n, n);
    const embed_word sig_len = unhex(v->sig, sig);
    return verify_with(v, n, alg, msg, msg_len, sig, sig_len);
}

// FIPS 186-5 sec 5.4: the public exponent of a signature is more than 2^16. The tables have valid rows with the
// exponent 3, and a verify refuses them.
static embed_bool has_exponent_of_the_standard(const KatRsaVerify *v)
{
    embed_u8 e[8];
    const embed_word len = unhex(v->e, e);
    embed_u32 value = 0u;
    TEST_ASSERT_LESS_OR_EQUAL_UINT(4u, (unsigned)len);
    for (embed_word at = 0u; at < len; at++)
    {
        value = (value << 8) | e[at];
    }
    return (embed_bool)(value > 0x10000u);
}

// ---- verify (Project Wycheproof) ------------------------------------------
// A valid row with an exponent of the standard must verify, and each other row must not. The invalid rows are the
// blocks that a hostile peer sends. Each one differs from the canonical encoding.
static void run_verify(const KatRsaVerify *rows, embed_word count, RsaPadding alg)
{
    for (embed_word i = 0; i < count; i++)
    {
        const KatRsaVerify *v = &rows[i];
        embed_u8 msg[MAXMSG];
        embed_word msg_len = unhex(v->msg, msg);
        const embed_bool got = verify_row(v, alg, msg, msg_len);
        if (v->valid && has_exponent_of_the_standard(v))
        {
            TEST_ASSERT_TRUE_MESSAGE(got, v->sig);
        }
        else
        {
            TEST_ASSERT_FALSE_MESSAGE(got, v->sig);
        }
    }
}

void test_rsa_verify_sha256_wycheproof(void)
{
    run_verify(KAT_RSA_SHA256, ROWS(KAT_RSA_SHA256), RSA_PKCS1_SHA256);
}

void test_rsa_verify_sha512_wycheproof(void)
{
    run_verify(KAT_RSA_SHA512, ROWS(KAT_RSA_SHA512), RSA_PKCS1_SHA512);
}

// Each table has a valid row with the exponent 3. Thus the refusal of it has a test.
void test_the_tables_have_a_small_exponent(void)
{
    embed_word small = 0u;
    for (embed_word i = 0u; i < ROWS(KAT_RSA_SHA256); i++)
    {
        small += (embed_word)(KAT_RSA_SHA256[i].valid && !has_exponent_of_the_standard(&KAT_RSA_SHA256[i]));
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)small);
}

// RSASSA-PSS (RFC 8017 sec 8.1.2): openssl signed these, and PSS draws a random salt. Thus only a verify can check
// them.
void test_rsa_verify_pss_sha256_openssl(void)
{
    run_verify(KAT_RSA_PSS, ROWS(KAT_RSA_PSS), RSA_PSS_SHA256);
}

// A PSS signature must not verify as PKCS#1 v1.5, and a v1.5 signature must not verify as PSS.
void test_the_two_padding_modes_do_not_accept_each_other(void)
{
    for (embed_word i = 0; i < ROWS(KAT_RSA_PSS); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_PSS[i];
        if (!v->valid)
        {
            continue;
        }
        embed_u8 msg[MAXMSG];
        const embed_word msg_len = unhex(v->msg, msg);
        TEST_ASSERT_FALSE_MESSAGE(verify_row(v, RSA_PKCS1_SHA256, msg, msg_len),
                                  "a PSS signature verified as PKCS#1 v1.5");
    }
    for (embed_word i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        if (!v->valid)
        {
            continue;
        }
        embed_u8 msg[MAXMSG];
        const embed_word msg_len = unhex(v->msg, msg);
        TEST_ASSERT_FALSE_MESSAGE(verify_row(v, RSA_PSS_SHA256, msg, msg_len),
                                  "a PKCS#1 v1.5 signature verified as PSS");
    }
}

// A SHA-256 row under SHA-512 gives the same block, and the verify expects a different one. Thus no valid vector
// verifies under the other digest.
void test_rsa_verify_rejects_the_wrong_digest(void)
{
    embed_word checked = 0;
    for (embed_word i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        if (!v->valid || !has_exponent_of_the_standard(v))
        {
            continue;
        }
        embed_u8 msg[MAXMSG];
        embed_word msg_len = unhex(v->msg, msg);
        TEST_ASSERT_TRUE(verify_row(v, RSA_PKCS1_SHA256, msg, msg_len));
        TEST_ASSERT_FALSE(verify_row(v, RSA_PKCS1_SHA512, msg, msg_len));
        checked++;
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)checked);
}

// One flipped message octet must break every valid signature.
void test_rsa_verify_rejects_a_tampered_message(void)
{
    embed_word checked = 0;
    for (embed_word i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        embed_u8 msg[MAXMSG];
        embed_word msg_len = unhex(v->msg, msg);
        if (!v->valid || msg_len == 0 || !has_exponent_of_the_standard(v))
        {
            continue;
        }
        msg[msg_len - 1] ^= 0x01;
        TEST_ASSERT_FALSE_MESSAGE(verify_row(v, RSA_PKCS1_SHA256, msg, msg_len), v->sig);
        checked++;
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)checked);
}

// RFC 8017 sec 5.2.2: a signature representative out of range is an error. s + n is congruent to s mod n. Thus a verify
// that reduces it finds the same block and accepts it.
void test_rsa_verify_rejects_a_signature_at_or_above_the_modulus(void)
{
    embed_word checked = 0;
    for (embed_word i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        if (!v->valid || !has_exponent_of_the_standard(v))
        {
            continue;
        }
        embed_u8 n[IDEMIP_RSA_LEN_MIN];
        embed_u8 sig[IDEMIP_RSA_LEN_MIN];
        embed_u8 msg[MAXMSG];
        unhex_modulus(v->n, n);
        unhex(v->sig, sig);
        embed_word msg_len = unhex(v->msg, msg);

        // sig += n, big-endian. A sum that carries out of the buffer is not congruent to sig mod n. Thus the case
        // passes over those rows.
        unsigned carry = 0;
        for (int k = IDEMIP_RSA_LEN_MIN - 1; k >= 0; k--)
        {
            const unsigned t = (unsigned)sig[k] + n[k] + carry;
            sig[k] = (embed_u8)t;
            carry = t >> 8;
        }
        if (carry)
        {
            continue;
        }

        TEST_ASSERT_FALSE_MESSAGE(verify_with(v, n, RSA_PKCS1_SHA256, msg, msg_len, sig, IDEMIP_RSA_LEN_MIN), v->sig);
        checked++;
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)checked);
}

// RFC 8017 sec 8.2.2 step 1: a signature of another length than the modulus is no signature.
void test_rsa_verify_refuses_a_signature_of_another_length(void)
{
    const KatRsaVerify *v = &KAT_RSA_SHA256[0];
    embed_u8 n[IDEMIP_RSA_LEN_MIN];
    embed_u8 sig[IDEMIP_RSA_LEN_MIN + 1] = {0};
    unhex_modulus(v->n, n);
    unhex(v->sig, sig);
    const embed_u8 *const msg = (const embed_u8 *)"x";
    TEST_ASSERT_FALSE(verify_with(v, n, RSA_PKCS1_SHA256, msg, 1u, sig, IDEMIP_RSA_LEN_MIN - 1u));
    TEST_ASSERT_FALSE(verify_with(v, n, RSA_PKCS1_SHA256, msg, 1u, sig, IDEMIP_RSA_LEN_MIN + 1u));
}

// ---- sign (openssl) --------------------------------------------------------
// PKCS#1 v1.5 signing is deterministic in the key, the message and the digest. Thus the signature must be the one
// openssl produced, octet for octet. The verify then takes it, and it takes none with one flipped octet.
void test_rsa_sign_matches_openssl(void)
{
    for (embed_word i = 0; i < ROWS(KAT_RSA_SIGN); i++)
    {
        const KatRsaSign *v = &KAT_RSA_SIGN[i];
        embed_u8 n[IDEMIP_RSA_LEN_MIN];
        embed_u8 e[8];
        embed_u8 d[IDEMIP_RSA_LEN_MIN];
        embed_u8 want[IDEMIP_RSA_LEN_MIN];
        embed_u8 got[IDEMIP_RSA_LEN_MIN];
        embed_u8 msg[MAXMSG];
        unhex_modulus(v->n, n);
        unhex(v->sig, want);
        const RsaKey key = {
            .modulus = n, .modulus_len = IDEMIP_RSA_LEN_MIN, .exponent = d, .exponent_len = unhex(v->d, d)};
        const RsaKey public_key = {
            .modulus = n, .modulus_len = IDEMIP_RSA_LEN_MIN, .exponent = e, .exponent_len = unhex(v->e, e)};
        const embed_bool wide = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = v->hash, .other = "SHA-512",
                                           .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE);
        const RsaMessage message = {
            .text = msg, .len = unhex(v->msg, msg), .digest = wide ? IDEMIP_SHA512_LEN : IDEMIP_SHA256_LEN};
        TEST_ASSERT_TRUE_MESSAGE(rsa.pkcs1_sign(g_work, &key, &message, got), v->hash);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, IDEMIP_RSA_LEN_MIN, v->sig);
        TEST_ASSERT_TRUE(rsa.pkcs1_verify(g_work, &public_key, &message, got, IDEMIP_RSA_LEN_MIN));
        got[IDEMIP_RSA_LEN_MIN - 1u] ^= 0x01u;
        TEST_ASSERT_FALSE(rsa.pkcs1_verify(g_work, &public_key, &message, got, IDEMIP_RSA_LEN_MIN));
    }
}

// The tables have rows of each outcome. Thus no case above passes over an empty table.
void test_vector_tables_are_populated(void)
{
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_RSA_SHA256));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_RSA_SHA512));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_RSA_SIGN));

    // The table has valid rows and invalid rows.
    embed_word valid = 0;
    embed_word invalid = 0;
    for (embed_word i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        if (KAT_RSA_SHA256[i].valid)
        {
            valid++;
        }
        else
        {
            invalid++;
        }
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)valid);
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)invalid);
}
