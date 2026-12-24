// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Data-driven external known-answer tests for RSASSA-PKCS1-v1.5 over RSA-2048 (crypto/asymmetric/rsa.h).
//
// Each expected value comes from rsa_kat_data.inc. tools/crypto/gen_crypto_vectors.py compiles it from the JSON under
// test/vectors. The verify runs the rsa_signature_2048_sha256 and _sha512 files of Project Wycheproof at a pinned
// commit. The sign runs signatures that openssl made with a key for this test alone, and the vector file has the primes
// of it.
//
// PKCS#1 v1.5 verification is a byte-exact comparison with a canonical block. The invalid rows of Wycheproof are the
// encodings that a lax parser accepts. Some have BER lengths of the padding, or a short padding. Some have extra or
// altered ASN.1 in the DigestInfo, or no NULL parameter. A verify that parses the block accepts all of them.
//
// The suite runs on both arms of the modular multiply. The environment native_rsa_kat has the software product. The
// environment native_rsa_kat_hw has the accelerator path on the host arm of the HAL. The two arms answer the same
// contract. Thus the vectors are the same.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "crypto/asymmetric/rsa/rsa.h"
#include "crypto/hash/sha256/sha256.h"
#include "memoria_operor/memoria_operor.h"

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

#define ROWS(a) (sizeof(a) / sizeof((a)[0]))
#define MAXMSG 512 // the widest message in the tables: a 256-octet sign vector

static uint8_t g_work[PROTOCORE_RSA_BORROW] __attribute__((aligned(8)));

void setUp(void)
{
}
void tearDown(void)
{
}

static uint8_t nib(char c)
{
    return (uint8_t)(c <= '9' ? c - '0' : ((c | 0x20) - 'a' + 10));
}

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = 0;
    for (; h[0] && h[1]; h += 2)
    {
        out[n++] = (uint8_t)((nib(h[0]) << 4) | nib(h[1]));
    }
    return n;
}

// Wycheproof prints the modulus as a DER INTEGER. Thus a 2048-bit one arrives with the sign byte in
// front. The primitive takes exactly PROTOCORE_RSA_KEY_BYTES. Thus the leading zeroes come off.
static void unhex_modulus(const char *h, uint8_t out[PROTOCORE_RSA_KEY_BYTES])
{
    uint8_t raw[PROTOCORE_RSA_KEY_BYTES + 8];
    size_t n = unhex(h, raw);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(PROTOCORE_RSA_KEY_BYTES, (unsigned)n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (raw + (n - PROTOCORE_RSA_KEY_BYTES)),
               .bytes = (PROTOCORE_RSA_KEY_BYTES));
}

// The public exponent is four big-endian octets here and one to three hex octets in the tables.
static void unhex_exponent(const char *h, uint8_t out[4])
{
    uint8_t raw[8];
    size_t n = unhex(h, raw);
    TEST_ASSERT_LESS_OR_EQUAL_UINT(4u, (unsigned)n);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (uint8_t)(0), .bytes = (4));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + (4u - n)), .src = (raw), .bytes = (n));
}

static embed_bool verify_row(const KatRsaVerify *v, protocore_rsa_hash alg, const uint8_t *msg, size_t msg_len)
{
    uint8_t n[PROTOCORE_RSA_KEY_BYTES];
    uint8_t e[4];
    uint8_t sig[PROTOCORE_RSA_KEY_BYTES + 8];
    unhex_modulus(v->n, n);
    unhex_exponent(v->e, e);
    size_t sig_len = unhex(v->sig, sig);

    RsaV.verify_args.n = n;
    RsaV.verify_args.e = e;
    RsaV.verify_args.msg = msg;
    RsaV.verify_args.msg_len = msg_len;
    RsaV.verify_args.sig = sig;
    RsaV.verify_args.sig_len = sig_len;
    RsaV.verify_args.hash = alg;
    Rsa.verify(g_work);
    return RsaV.ok;
}

// ---- verify (Project Wycheproof) ------------------------------------------
// A valid row must verify, and each other row must not. The invalid rows are the blocks that a hostile peer sends. Each
// one differs from the canonical encoding.
static void run_verify(const KatRsaVerify *rows, size_t count, protocore_rsa_hash alg)
{
    for (size_t i = 0; i < count; i++)
    {
        const KatRsaVerify *v = &rows[i];
        uint8_t msg[MAXMSG];
        size_t msg_len = unhex(v->msg, msg);
        const embed_bool got = verify_row(v, alg, msg, msg_len);
        if (v->valid)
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
    run_verify(KAT_RSA_SHA256, ROWS(KAT_RSA_SHA256), PROTOCORE_RSA_HASH_SHA256);
}

void test_rsa_verify_sha512_wycheproof(void)
{
    run_verify(KAT_RSA_SHA512, ROWS(KAT_RSA_SHA512), PROTOCORE_RSA_HASH_SHA512);
}

// RSASSA-PSS (RFC 8017 sec 8.1.2): openssl signed these, and PSS draws a random salt. Thus only a verify can check
// them.
void test_rsa_verify_pss_sha256_openssl(void)
{
    run_verify(KAT_RSA_PSS, ROWS(KAT_RSA_PSS), PROTOCORE_RSA_HASH_PSS_SHA256);
}

// A PSS signature must not verify as PKCS#1 v1.5, and a v1.5 signature must not verify as PSS.
void test_the_two_padding_modes_do_not_accept_each_other(void)
{
    for (size_t i = 0; i < ROWS(KAT_RSA_PSS); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_PSS[i];
        if (!v->valid)
        {
            continue;
        }
        uint8_t msg[MAXMSG];
        const size_t msg_len = unhex(v->msg, msg);
        TEST_ASSERT_FALSE_MESSAGE(verify_row(v, PROTOCORE_RSA_HASH_SHA256, msg, msg_len),
                                  "a PSS signature verified as PKCS#1 v1.5");
    }
    for (size_t i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        if (!v->valid)
        {
            continue;
        }
        uint8_t msg[MAXMSG];
        const size_t msg_len = unhex(v->msg, msg);
        TEST_ASSERT_FALSE_MESSAGE(verify_row(v, PROTOCORE_RSA_HASH_PSS_SHA256, msg, msg_len),
                                  "a PKCS#1 v1.5 signature verified as PSS");
    }
}

// A SHA-256 row under SHA-512 gives the same block, and the verify expects a different one. Thus no valid vector
// verifies under the other digest.
void test_rsa_verify_rejects_the_wrong_digest(void)
{
    size_t checked = 0;
    for (size_t i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        if (!v->valid)
        {
            continue;
        }
        uint8_t msg[MAXMSG];
        size_t msg_len = unhex(v->msg, msg);
        TEST_ASSERT_TRUE(verify_row(v, PROTOCORE_RSA_HASH_SHA256, msg, msg_len));
        TEST_ASSERT_FALSE(verify_row(v, PROTOCORE_RSA_HASH_SHA512, msg, msg_len));
        checked++;
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)checked);
}

// One flipped message octet must break every valid signature.
void test_rsa_verify_rejects_a_tampered_message(void)
{
    size_t checked = 0;
    for (size_t i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        uint8_t msg[MAXMSG];
        size_t msg_len = unhex(v->msg, msg);
        if (!v->valid || msg_len == 0)
        {
            continue;
        }
        msg[msg_len - 1] ^= 0x01;
        TEST_ASSERT_FALSE_MESSAGE(verify_row(v, PROTOCORE_RSA_HASH_SHA256, msg, msg_len), v->sig);
        checked++;
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)checked);
}

// RFC 8017 sec 5.2.2: a signature representative out of range is an error. s + n is congruent to s mod n. Thus a verify
// that reduces it finds the same block and accepts it.
void test_rsa_verify_rejects_a_signature_at_or_above_the_modulus(void)
{
    size_t checked = 0;
    for (size_t i = 0; i < ROWS(KAT_RSA_SHA256); i++)
    {
        const KatRsaVerify *v = &KAT_RSA_SHA256[i];
        if (!v->valid)
        {
            continue;
        }
        uint8_t n[PROTOCORE_RSA_KEY_BYTES];
        uint8_t e[4];
        uint8_t sig[PROTOCORE_RSA_KEY_BYTES];
        uint8_t msg[MAXMSG];
        unhex_modulus(v->n, n);
        unhex_exponent(v->e, e);
        unhex(v->sig, sig);
        size_t msg_len = unhex(v->msg, msg);

        // sig += n, big-endian. A sum that carries out of the buffer is not congruent to sig mod n. Thus the case
        // passes over those rows.
        unsigned carry = 0;
        for (int k = PROTOCORE_RSA_KEY_BYTES - 1; k >= 0; k--)
        {
            const unsigned t = (unsigned)sig[k] + n[k] + carry;
            sig[k] = (uint8_t)t;
            carry = t >> 8;
        }
        if (carry)
        {
            continue;
        }

        RsaV.verify_args.n = n;
        RsaV.verify_args.e = e;
        RsaV.verify_args.msg = msg;
        RsaV.verify_args.msg_len = msg_len;
        RsaV.verify_args.sig = sig;
        RsaV.verify_args.sig_len = PROTOCORE_RSA_KEY_BYTES;
        RsaV.verify_args.hash = PROTOCORE_RSA_HASH_SHA256;
        Rsa.verify(g_work);
        TEST_ASSERT_FALSE_MESSAGE(RsaV.ok, v->sig);
        checked++;
    }
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)checked);
}

// The verify refuses a signature of another length than PROTOCORE_RSA_KEY_BYTES, and an absent operand.
void test_rsa_verify_refuses_a_short_signature_and_null_operands(void)
{
    const KatRsaVerify *v = &KAT_RSA_SHA256[0];
    uint8_t n[PROTOCORE_RSA_KEY_BYTES];
    uint8_t e[4];
    uint8_t sig[PROTOCORE_RSA_KEY_BYTES];
    unhex_modulus(v->n, n);
    unhex_exponent(v->e, e);
    unhex(v->sig, sig);

    RsaV.verify_args.n = n;
    RsaV.verify_args.e = e;
    RsaV.verify_args.msg = (const uint8_t *)"x";
    RsaV.verify_args.msg_len = 1;
    RsaV.verify_args.sig = sig;
    RsaV.verify_args.hash = PROTOCORE_RSA_HASH_SHA256;

    RsaV.verify_args.sig_len = PROTOCORE_RSA_KEY_BYTES - 1;
    Rsa.verify(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);

    RsaV.verify_args.sig_len = PROTOCORE_RSA_KEY_BYTES + 1;
    Rsa.verify(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);

    RsaV.verify_args.sig_len = PROTOCORE_RSA_KEY_BYTES;

    RsaV.verify_args.n = NULL;
    Rsa.verify(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
    RsaV.verify_args.n = n;

    RsaV.verify_args.e = NULL;
    Rsa.verify(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
    RsaV.verify_args.e = e;

    RsaV.verify_args.sig = NULL;
    Rsa.verify(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
}

// ---- sign (openssl) --------------------------------------------------------
// PKCS#1 v1.5 signing is deterministic in the key, the message and the digest. Thus the signature must
// be the one openssl produced, octet for octet.
void test_rsa_sign_matches_openssl(void)
{
    for (size_t i = 0; i < ROWS(KAT_RSA_SIGN); i++)
    {
        const KatRsaSign *v = &KAT_RSA_SIGN[i];
        uint8_t n[PROTOCORE_RSA_KEY_BYTES];
        uint8_t d[PROTOCORE_RSA_KEY_BYTES];
        uint8_t want[PROTOCORE_RSA_KEY_BYTES];
        uint8_t got[PROTOCORE_RSA_KEY_BYTES];
        uint8_t msg[MAXMSG];
        unhex_modulus(v->n, n);
        unhex(v->d, d);
        unhex(v->sig, want);
        size_t msg_len = unhex(v->msg, msg);

        RsaV.sign_args.n = n;
        RsaV.sign_args.d = d;
        RsaV.sign_args.msg = msg;
        RsaV.sign_args.msg_len = msg_len;
        RsaV.sign_args.hash = ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (v->hash), .other = ("SHA-512"),
                                            .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
                                  ? PROTOCORE_RSA_HASH_SHA512
                                  : PROTOCORE_RSA_HASH_SHA256;
        RsaV.sign_args.sig = got;
        Rsa.sign(g_work);
        TEST_ASSERT_TRUE_MESSAGE(RsaV.ok, v->hash);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, PROTOCORE_RSA_KEY_BYTES, v->sig);
    }
}

// The two entries are inverses over the same key: what sign produces, verify accepts.
void test_rsa_sign_then_verify_round_trips(void)
{
    for (size_t i = 0; i < ROWS(KAT_RSA_SIGN); i++)
    {
        const KatRsaSign *v = &KAT_RSA_SIGN[i];
        uint8_t n[PROTOCORE_RSA_KEY_BYTES];
        uint8_t d[PROTOCORE_RSA_KEY_BYTES];
        uint8_t e[4];
        uint8_t sig[PROTOCORE_RSA_KEY_BYTES];
        uint8_t msg[MAXMSG];
        unhex_modulus(v->n, n);
        unhex(v->d, d);
        unhex_exponent(v->e, e);
        size_t msg_len = unhex(v->msg, msg);
        const protocore_rsa_hash alg = ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (v->hash), .other = ("SHA-512"),
                                                     .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
                                           ? PROTOCORE_RSA_HASH_SHA512
                                           : PROTOCORE_RSA_HASH_SHA256;

        RsaV.sign_args.n = n;
        RsaV.sign_args.d = d;
        RsaV.sign_args.msg = msg;
        RsaV.sign_args.msg_len = msg_len;
        RsaV.sign_args.hash = alg;
        RsaV.sign_args.sig = sig;
        Rsa.sign(g_work);
        TEST_ASSERT_TRUE(RsaV.ok);

        RsaV.verify_args.n = n;
        RsaV.verify_args.e = e;
        RsaV.verify_args.msg = msg;
        RsaV.verify_args.msg_len = msg_len;
        RsaV.verify_args.sig = sig;
        RsaV.verify_args.sig_len = PROTOCORE_RSA_KEY_BYTES;
        RsaV.verify_args.hash = alg;
        Rsa.verify(g_work);
        TEST_ASSERT_TRUE(RsaV.ok);

        // and one flipped signature octet must break it
        sig[PROTOCORE_RSA_KEY_BYTES - 1] ^= 0x01;
        Rsa.verify(g_work);
        TEST_ASSERT_FALSE(RsaV.ok);
    }
}

void test_rsa_sign_refuses_null_operands(void)
{
    const KatRsaSign *v = &KAT_RSA_SIGN[0];
    uint8_t n[PROTOCORE_RSA_KEY_BYTES];
    uint8_t d[PROTOCORE_RSA_KEY_BYTES];
    uint8_t sig[PROTOCORE_RSA_KEY_BYTES];
    unhex_modulus(v->n, n);
    unhex(v->d, d);

    RsaV.sign_args.n = n;
    RsaV.sign_args.d = d;
    RsaV.sign_args.msg = (const uint8_t *)"x";
    RsaV.sign_args.msg_len = 1;
    RsaV.sign_args.hash = PROTOCORE_RSA_HASH_SHA256;
    RsaV.sign_args.sig = sig;

    RsaV.sign_args.n = NULL;
    Rsa.sign(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
    RsaV.sign_args.n = n;

    RsaV.sign_args.d = NULL;
    Rsa.sign(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
    RsaV.sign_args.d = d;

    RsaV.sign_args.sig = NULL;
    Rsa.sign(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
}

// Each case above passes over an empty table with no check. Thus this one holds each table to one row or more.
void test_vector_tables_are_populated(void)
{
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_RSA_SHA256));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_RSA_SHA512));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_RSA_SIGN));

    // The table has valid rows and invalid rows.
    size_t valid = 0;
    size_t invalid = 0;
    for (size_t i = 0; i < ROWS(KAT_RSA_SHA256); i++)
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

// ---- blocks of this suite ---------------------------------------------------
// With the exponent 1, the verify recovers the signature octets as they are. Thus a case gives the verify each block
// that it wants. The modulus is 2^2048 - 1, and each block with a clear octet is below it.

/** @brief The octets of the data block of PSS: the block less the digest and the trailer (RFC 8017 sec 9.1.1). */
#define PSS_DB_LEN (PROTOCORE_RSA_KEY_BYTES - PROTOCORE_SHA256_DIGEST_LEN - 1u)

/** @brief The octets of zero in front of the octet 0x01 and the salt. */
#define PSS_PS_LEN (PSS_DB_LEN - PROTOCORE_SHA256_DIGEST_LEN - 1u)

static uint8_t g_sha[PROTOCORE_SHA256_BORROW] __attribute__((aligned(8)));

// The PSS block of the message "x" with a salt of 32 octets of 0x5A (RFC 8017 sec 9.1.1).
static void pss_block(uint8_t em[PROTOCORE_RSA_KEY_BYTES])
{
    uint8_t mprime[8u + 2u * PROTOCORE_SHA256_DIGEST_LEN] = {0};
    Sha256.hash(g_sha, (const uint8_t *)"x", 1u, mprime + 8u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = mprime + 8u + PROTOCORE_SHA256_DIGEST_LEN, .val = 0x5Au,
               .bytes = PROTOCORE_SHA256_DIGEST_LEN);
    uint8_t *const h = em + PSS_DB_LEN;
    Sha256.hash(g_sha, mprime, sizeof(mprime), h);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = em, .val = 0u, .bytes = PSS_PS_LEN);
    em[PSS_PS_LEN] = 0x01u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = em + PSS_PS_LEN + 1u, .val = 0x5Au, .bytes = PROTOCORE_SHA256_DIGEST_LEN);
    for (size_t at = 0u; at < PSS_DB_LEN; at++)
    {
        // MGF1 (sec B.2.1): block at / 32 of the mask is the digest of h and that number in 4 octets
        uint8_t seed[PROTOCORE_SHA256_DIGEST_LEN + 4u] = {0};
        uint8_t block[PROTOCORE_SHA256_DIGEST_LEN];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed, .src = h, .bytes = PROTOCORE_SHA256_DIGEST_LEN);
        // Explicit cast narrows the number, which is 6 at most
        seed[sizeof(seed) - 1u] = (uint8_t)(at / PROTOCORE_SHA256_DIGEST_LEN);
        Sha256.hash(g_sha, seed, sizeof(seed), block);
        em[at] ^= block[at % PROTOCORE_SHA256_DIGEST_LEN];
    }
    em[0] &= 0x7Fu;
    em[PROTOCORE_RSA_KEY_BYTES - 1u] = 0xBCu;
}

// The verify of the message "x" with the block @p em as the signature, under the exponent @p exponent.
static embed_bool verify_block(const uint8_t *em, uint8_t exponent, protocore_rsa_hash hash)
{
    uint8_t n[PROTOCORE_RSA_KEY_BYTES];
    const uint8_t e[4] = {0u, 0u, 0u, exponent};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = n, .val = 0xFFu, .bytes = sizeof(n));
    RsaV.verify_args.n = n;
    RsaV.verify_args.e = e;
    RsaV.verify_args.msg = (const uint8_t *)"x";
    RsaV.verify_args.msg_len = 1u;
    RsaV.verify_args.sig = em;
    RsaV.verify_args.sig_len = PROTOCORE_RSA_KEY_BYTES;
    RsaV.verify_args.hash = hash;
    Rsa.verify(g_work);
    return RsaV.ok;
}

// RFC 8017 sec 9.1.2: each step of the PSS check finds one wrong octet.
void test_a_pss_block_with_one_wrong_octet_is_inconsistent(void)
{
    // Step 4 reads the trailer, and step 6 the first bit. Step 10 reads the zero octets and the octet 0x01 behind them.
    // Step 14 compares the digest, which covers the salt.
    static const struct
    {
        size_t at;
        uint8_t flip;
    } wrong[] = {{PROTOCORE_RSA_KEY_BYTES - 1u, 0x01u},
                 {0u, 0x80u},
                 {0u, 0x01u},
                 {PSS_PS_LEN - 1u, 0x01u},
                 {PSS_PS_LEN, 0x02u},
                 {PSS_PS_LEN + 1u, 0x01u}};
    uint8_t em[PROTOCORE_RSA_KEY_BYTES];
    pss_block(em);
    TEST_ASSERT_TRUE(verify_block(em, 1u, PROTOCORE_RSA_HASH_PSS_SHA256));
    for (size_t i = 0u; i < ROWS(wrong); i++)
    {
        em[wrong[i].at] ^= wrong[i].flip;
        TEST_ASSERT_FALSE(verify_block(em, 1u, PROTOCORE_RSA_HASH_PSS_SHA256));
        em[wrong[i].at] ^= wrong[i].flip;
    }
    TEST_ASSERT_TRUE(verify_block(em, 1u, PROTOCORE_RSA_HASH_PSS_SHA256));
}

// Each value to the power 0 is 1, and 1 is no block of a signature.
void test_the_exponent_zero_verifies_nothing(void)
{
    uint8_t em[PROTOCORE_RSA_KEY_BYTES];
    pss_block(em);
    TEST_ASSERT_FALSE(verify_block(em, 0u, PROTOCORE_RSA_HASH_PSS_SHA256));
    TEST_ASSERT_FALSE(verify_block(em, 0u, PROTOCORE_RSA_HASH_SHA256));
}

// RFC 8017 sec 5.2.1: the block that a sign raises is below the modulus. A modulus of 2^2032 + 1 is smaller than each
// block of sec 9.2, which has 0x01 and then 0xFF at its start.
void test_a_modulus_below_the_block_gives_no_signature(void)
{
    uint8_t n[PROTOCORE_RSA_KEY_BYTES] = {0};
    uint8_t d[PROTOCORE_RSA_KEY_BYTES] = {0};
    uint8_t sig[PROTOCORE_RSA_KEY_BYTES] = {0};
    static const uint8_t none[PROTOCORE_RSA_KEY_BYTES];
    n[1] = 1u;
    n[PROTOCORE_RSA_KEY_BYTES - 1u] = 1u;
    d[PROTOCORE_RSA_KEY_BYTES - 1u] = 1u;
    RsaV.sign_args.n = n;
    RsaV.sign_args.d = d;
    RsaV.sign_args.msg = (const uint8_t *)"x";
    RsaV.sign_args.msg_len = 1u;
    RsaV.sign_args.hash = PROTOCORE_RSA_HASH_SHA256;
    RsaV.sign_args.sig = sig;
    Rsa.sign(g_work);
    TEST_ASSERT_FALSE(RsaV.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(none, sig, sizeof(sig));
}
