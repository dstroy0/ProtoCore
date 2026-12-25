// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of ML-DSA (crypto/pqc/mldsa.h). The suite runs every case of the NIST ACVP vectors of FIPS 204, at the
// commit that tools/crypto/acvp_vectors.py pins. That tool writes build/acvp/mldsa.bin. The suite fails without the
// file.
//
// The vectors give 75 key generations, 360 signatures and 180 verifications, in the pure, the pre-hash, the internal
// and the external-mu forms. ACVP pairs each pre-hash with each set. A pre-hash below lambda bits of strength must
// fail through the pre-hash form. Thus the suite builds M' for such a case and signs it through the internal form.
// The other tests change one field of a valid input, and ML-DSA must refuse each change.

#include "crypto/hmac_drbg/hmac_drbg.h"
#include "crypto/pqc/mldsa/mldsa.h"
#include "crypto/pqc/pqc_prehash/pqc_prehash.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"

#include <unity.h>

#include "acvp_reader.h"
#include "test/core_setup/hal/host/host_noise_source.h"

void setUp(void)
{
}
void tearDown(void)
{
    acvp_close();
}

#define MLDSA_VECTORS "build/acvp/mldsa.bin"
#define MLDSA_RFC9881 "build/acvp/mldsa_rfc9881.bin"
#define MLDSA_KEYGEN_CASES 75u
#define MLDSA_SIGGEN_CASES 360u
#define MLDSA_SIGVER_CASES 180u

static uint8_t g_work[PROTOCORE_MLDSA_BORROW] __attribute__((aligned(8)));
static uint8_t g_prehash_work[PROTOCORE_PQC_PREHASH_BORROW] __attribute__((aligned(8)));
static uint8_t g_pk[PROTOCORE_MLDSA87_PK_BYTES];
static uint8_t g_sk[PROTOCORE_MLDSA87_SK_BYTES];
static uint8_t g_sig[PROTOCORE_MLDSA87_SIG_BYTES];
static uint8_t g_mu[PROTOCORE_MLDSA_MU_BYTES];
static uint8_t g_mprime[2u + PROTOCORE_MLDSA_CTX_MAX + PROTOCORE_PQC_PREHASH_MAX];
static char g_name[96];

// lambda of each set (FIPS 204 Table 1).
static const uint16_t LAMBDA[3] = {128u, 192u, 256u};

static const char *name_of(const AcvpRecord *record)
{
    static const mmgr_field SPEC[] = {{MMGR_FK_LIT, 0u, 4u, "set "},
                                      MMGR_U64,
                                      {MMGR_FK_LIT, 0u, 4u, " tg "},
                                      MMGR_U64,
                                      {MMGR_FK_LIT, 0u, 4u, " tc "},
                                      MMGR_U64,
                                      MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64(record->set), MMGR_VU64(record->tg_id), MMGR_VU64(record->tc_id)};
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = g_name, .cap = sizeof(g_name), .spec = SPEC, .vals = values,
                     .nvals = 3u);
    return g_name;
}

static void open_vectors(void)
{
    const char *const refusal = acvp_open(MLDSA_VECTORS);
    TEST_ASSERT_NULL_MESSAGE(refusal, refusal);
}

// The next record of @p kind. The file holds the key generations, then the signatures, then the verifications.
static embed_bool next_of(uint8_t kind, AcvpRecord *record)
{
    while (g_acvp_file.done < g_acvp_file.count)
    {
        const char *const refusal = acvp_next(record);
        TEST_ASSERT_NULL_MESSAGE(refusal, refusal);
        if (record->kind == kind)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static MlDsaMessage message_of(const AcvpRecord *record)
{
    MlDsaMessage message = {.msg = record->field[ACVP_MSG],
                            .msg_len = record->len[ACVP_MSG],
                            .ctx = record->field[ACVP_CTX],
                            .ctx_len = record->len[ACVP_CTX],
                            .form = record->form,
                            .hash = record->hash};
    if (record->form == PROTOCORE_MLDSA_MU)
    {
        message.msg = record->field[ACVP_MU];
        message.msg_len = record->len[ACVP_MU];
    }
    return message;
}

// A pre-hash case whose hash is below lambda of its set.
static embed_bool weak_of(const AcvpRecord *record)
{
    return record->form == PROTOCORE_MLDSA_PREHASH && PqcPrehash.strength(record->hash) < LAMBDA[record->set];
}

// M' = 1 || |ctx| || ctx || OID || PH(M) of a pre-hash case (FIPS 204 Algorithm 4), as an internal message.
static MlDsaMessage internal_of(const AcvpRecord *record)
{
    const size_t ctx_len = record->len[ACVP_CTX];
    g_mprime[0] = 1u;
    g_mprime[1] = (uint8_t)ctx_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_mprime + 2u, .src = record->field[ACVP_CTX], .bytes = ctx_len);
    size_t digest_len = 0u;
    TEST_ASSERT_TRUE(PqcPrehash.digest(g_prehash_work, record->hash, record->field[ACVP_MSG], record->len[ACVP_MSG],
                                       g_mprime + 2u + ctx_len, &digest_len));
    const MlDsaMessage message = {
        .msg = g_mprime, .msg_len = 2u + ctx_len + digest_len, .form = PROTOCORE_MLDSA_INTERNAL};
    return message;
}

static const uint8_t *rnd_of(const AcvpRecord *record)
{
    if (record->deterministic)
    {
        return NULL;
    }
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_MLDSA_RND_BYTES, record->len[ACVP_RND]);
    return record->field[ACVP_RND];
}

static size_t sig_len_of(uint8_t set)
{
    size_t sig_len = 0u;
    TEST_ASSERT_TRUE(MlDsa.sizes(set, NULL, NULL, &sig_len));
    return sig_len;
}

// Each keyGen case: the key pair from its seed equals the pk and the sk of the case.
void test_acvp_keygen(void)
{
    open_vectors();
    AcvpRecord record = {0};
    uint32_t count = 0u;
    while (next_of(ACVP_KIND_KEYGEN, &record))
    {
        TEST_ASSERT_TRUE_MESSAGE(MlDsa.keygen_internal(g_work, record.set, record.field[ACVP_SEED], g_pk, g_sk),
                                 name_of(&record));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_PK], g_pk, record.len[ACVP_PK], name_of(&record));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_SK], g_sk, record.len[ACVP_SK], name_of(&record));
        count++;
    }
    TEST_ASSERT_EQUAL_UINT32(MLDSA_KEYGEN_CASES, count);
}

// Each sigGen case: the signature equals the signature of the case. A weak pre-hash fails through the pre-hash form,
// and its M' signs through the internal form. A pure or a pre-hash case also signs through mu of the public key.
void test_acvp_siggen(void)
{
    open_vectors();
    AcvpRecord record = {0};
    uint32_t count = 0u;
    uint32_t weak = 0u;
    while (next_of(ACVP_KIND_SIGGEN, &record))
    {
        const uint8_t *const rnd = rnd_of(&record);
        const size_t sig_len = sig_len_of(record.set);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(sig_len, record.len[ACVP_SIG], name_of(&record));
        MlDsaMessage message = message_of(&record);
        if (weak_of(&record))
        {
            TEST_ASSERT_FALSE_MESSAGE(
                MlDsa.sign_internal(g_work, record.set, record.field[ACVP_SK], &message, rnd, g_sig), name_of(&record));
            TEST_ASSERT_FALSE_MESSAGE(MlDsa.sign(g_work, record.set, record.field[ACVP_SK], &message, g_sig),
                                      name_of(&record));
            message = internal_of(&record);
            weak++;
        }
        else if (record.form == PROTOCORE_MLDSA_PURE || record.form == PROTOCORE_MLDSA_PREHASH)
        {
            TEST_ASSERT_TRUE_MESSAGE(
                MlDsa.mu(g_work, record.set, record.field[ACVP_PK], record.len[ACVP_PK], &message, g_mu),
                name_of(&record));
            const MlDsaMessage by_mu = {.msg = g_mu, .msg_len = sizeof(g_mu), .form = PROTOCORE_MLDSA_MU};
            TEST_ASSERT_TRUE_MESSAGE(MlDsa.sign_internal(g_work, record.set, record.field[ACVP_SK], &by_mu, rnd, g_sig),
                                     name_of(&record));
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_SIG], g_sig, sig_len, name_of(&record));
        }
        TEST_ASSERT_TRUE_MESSAGE(MlDsa.sign_internal(g_work, record.set, record.field[ACVP_SK], &message, rnd, g_sig),
                                 name_of(&record));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_SIG], g_sig, sig_len, name_of(&record));
        count++;
    }
    TEST_ASSERT_EQUAL_UINT32(MLDSA_SIGGEN_CASES, count);
    TEST_ASSERT_TRUE(weak > 0u);
}

// Each sigVer case: the result equals the result of the case. A weak pre-hash fails through the pre-hash form, and
// its M' gives the result of the case through the internal form.
void test_acvp_sigver(void)
{
    open_vectors();
    AcvpRecord record = {0};
    uint32_t count = 0u;
    uint32_t weak = 0u;
    while (next_of(ACVP_KIND_SIGVER, &record))
    {
        MlDsaMessage message = message_of(&record);
        if (weak_of(&record))
        {
            TEST_ASSERT_FALSE_MESSAGE(MlDsa.verify(g_work, record.set, record.field[ACVP_PK], record.len[ACVP_PK],
                                                   &message, record.field[ACVP_SIG], record.len[ACVP_SIG]),
                                      name_of(&record));
            message = internal_of(&record);
            weak++;
        }
        const embed_bool valid = MlDsa.verify(g_work, record.set, record.field[ACVP_PK], record.len[ACVP_PK], &message,
                                              record.field[ACVP_SIG], record.len[ACVP_SIG]);
        TEST_ASSERT_EQUAL_MESSAGE(record.expect, valid, name_of(&record));
        count++;
    }
    TEST_ASSERT_EQUAL_UINT32(MLDSA_SIGVER_CASES, count);
    TEST_ASSERT_TRUE(weak > 0u);
}

// RFC 9881 Appendix C. C.1 and C.2: the seed 000102...1f gives the expanded key and the public key of each set. The
// check of the parts of that key passes and gives the same public key. C.3: each self-signed certificate verifies
// under its own key, with the empty context of sec 3. C.4: the seed of the first key does not give its expanded key.
// The check of the parts fails for the other two.
void test_rfc9881_examples(void)
{
    const char *const refusal = acvp_open(MLDSA_RFC9881);
    TEST_ASSERT_NULL_MESSAGE(refusal, refusal);
    AcvpRecord record = {0};
    uint32_t kinds[5] = {0u};
    while (g_acvp_file.done < g_acvp_file.count)
    {
        const char *const bad = acvp_next(&record);
        TEST_ASSERT_NULL_MESSAGE(bad, bad);
        TEST_ASSERT_TRUE(record.kind < 5u);
        kinds[record.kind]++;
        if (record.kind == ACVP_KIND_KEYGEN)
        {
            TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, record.set, record.field[ACVP_SEED], g_pk, g_sk));
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_PK], g_pk, record.len[ACVP_PK], name_of(&record));
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_SK], g_sk, record.len[ACVP_SK], name_of(&record));
        }
        else if (record.kind == ACVP_KIND_SIGVER)
        {
            const MlDsaMessage message = message_of(&record);
            TEST_ASSERT_TRUE_MESSAGE(MlDsa.verify(g_work, record.set, record.field[ACVP_PK], record.len[ACVP_PK],
                                                  &message, record.field[ACVP_SIG], record.len[ACVP_SIG]),
                                     name_of(&record));
        }
        else if (record.len[ACVP_SEED] > 0u)
        {
            size_t sk_len = 0u;
            TEST_ASSERT_TRUE(MlDsa.sizes(record.set, NULL, &sk_len, NULL));
            TEST_ASSERT_EQUAL_UINT(sk_len, record.len[ACVP_SK]);
            TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, record.set, record.field[ACVP_SEED], g_pk, g_sk));
            const int differs =
                EMBED_CALL(memor.cmp, MemoriaCfg, .src = g_sk, .other = record.field[ACVP_SK], .bytes = sk_len);
            TEST_ASSERT_EQUAL_MESSAGE(record.expect, differs == 0, name_of(&record));
        }
        else
        {
            const embed_bool agree = MlDsa.key_check(g_work, record.set, record.field[ACVP_SK], g_pk);
            TEST_ASSERT_EQUAL_MESSAGE(record.expect, agree, name_of(&record));
            if (record.expect)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[ACVP_PK], g_pk, record.len[ACVP_PK],
                                                     name_of(&record));
            }
        }
    }
    TEST_ASSERT_EQUAL_UINT32(3u, kinds[ACVP_KIND_KEYGEN]);
    TEST_ASSERT_EQUAL_UINT32(3u, kinds[ACVP_KIND_SIGVER]);
    TEST_ASSERT_EQUAL_UINT32(6u, kinds[ACVP_KIND_KEYCHECK]);
}

// The first valid pure sigVer case, with its pk and sig copied out of the reader.
static AcvpRecord first_valid_pure(void)
{
    open_vectors();
    AcvpRecord record = {0};
    while (next_of(ACVP_KIND_SIGVER, &record))
    {
        if (record.expect && record.form == PROTOCORE_MLDSA_PURE)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_pk, .src = record.field[ACVP_PK], .bytes = record.len[ACVP_PK]);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sig, .src = record.field[ACVP_SIG],
                       .bytes = record.len[ACVP_SIG]);
            return record;
        }
    }
    TEST_FAIL_MESSAGE("no valid pure sigVer case");
    return record;
}

static embed_bool verify_copy(const AcvpRecord *record, size_t pk_len, size_t sig_len)
{
    const MlDsaMessage message = message_of(record);
    return MlDsa.verify(g_work, record->set, g_pk, pk_len, &message, g_sig, sig_len);
}

// FIPS 204 sec 6.3: a pk or a sig of another length is false.
void test_verify_refuses_other_lengths(void)
{
    const AcvpRecord record = first_valid_pure();
    TEST_ASSERT_TRUE(verify_copy(&record, record.len[ACVP_PK], record.len[ACVP_SIG]));
    TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK] - 1u, record.len[ACVP_SIG]));
    TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK] + 1u, record.len[ACVP_SIG]));
    TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK], record.len[ACVP_SIG] - 1u));
    TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK], record.len[ACVP_SIG] + 1u));
}

// FIPS 204 Algorithm 21: each malformed hint encoding is false. The hint octets are the last omega + k of the sig.
void test_verify_refuses_malformed_hints(void)
{
    static const uint8_t OMEGA[3] = {80u, 55u, 75u};
    static const uint8_t K[3] = {4u, 6u, 8u};
    const AcvpRecord record = first_valid_pure();
    const size_t sig_len = record.len[ACVP_SIG];
    uint8_t *const hints = g_sig + sig_len - OMEGA[record.set] - K[record.set];
    const uint8_t omega = OMEGA[record.set];
    const uint8_t total = hints[omega + K[record.set] - 1u];
    TEST_ASSERT_TRUE_MESSAGE(total >= 2u, "the case needs two hints");

    // A count above omega.
    const uint8_t first_count = hints[omega];
    hints[omega] = (uint8_t)(omega + 1u);
    TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK], sig_len));
    hints[omega] = first_count;

    // A count below the count of the row before it.
    const uint8_t last_count = hints[omega + K[record.set] - 1u];
    hints[omega + K[record.set] - 1u] = 0u;
    if (hints[omega + K[record.set] - 2u] > 0u)
    {
        TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK], sig_len));
    }
    hints[omega + K[record.set] - 1u] = last_count;

    // An octet past the last index that is not zero.
    if (total < omega)
    {
        hints[total] = 1u;
        TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK], sig_len));
        hints[total] = 0u;
    }
    TEST_ASSERT_TRUE(verify_copy(&record, record.len[ACVP_PK], sig_len));
}

// A context of 256 octets fails in the sign, the verify and the mu (FIPS 204 Algorithms 2 to 5).
void test_long_context_refused(void)
{
    const AcvpRecord record = first_valid_pure();
    static uint8_t context[PROTOCORE_MLDSA_CTX_MAX + 1u];
    const MlDsaMessage message = {.msg = record.field[ACVP_MSG],
                                  .msg_len = record.len[ACVP_MSG],
                                  .ctx = context,
                                  .ctx_len = sizeof(context),
                                  .form = PROTOCORE_MLDSA_PURE};
    TEST_ASSERT_FALSE(
        MlDsa.verify(g_work, record.set, g_pk, record.len[ACVP_PK], &message, g_sig, record.len[ACVP_SIG]));
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, record.set, g_pk, record.len[ACVP_PK], &message, g_mu));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, record.set, record.field[ACVP_SK], &message, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(g_work, record.set, record.field[ACVP_SK], &message, g_sig));
}

// The strength of each pre-hash: the lower of its collision and second preimage strengths (SP 800-107, FIPS 202).
void test_prehash_strengths(void)
{
    static const uint16_t STRENGTH[PROTOCORE_PQC_HASH_COUNT] = {0u,   112u, 128u, 192u, 256u, 112u, 128u,
                                                                112u, 128u, 192u, 256u, 128u, 256u};
    for (uint8_t hash = 0u; hash < PROTOCORE_PQC_HASH_COUNT; hash++)
    {
        TEST_ASSERT_EQUAL_UINT16(STRENGTH[hash], PqcPrehash.strength(hash));
    }
    TEST_ASSERT_EQUAL_UINT16(0u, PqcPrehash.strength(PROTOCORE_PQC_HASH_COUNT));
}

// An unknown set, an unknown form and a mu of the wrong length each fail.
void test_unknown_inputs_refused(void)
{
    const AcvpRecord record = first_valid_pure();
    MlDsaMessage message = message_of(&record);
    TEST_ASSERT_FALSE(MlDsa.verify(g_work, 3u, g_pk, record.len[ACVP_PK], &message, g_sig, record.len[ACVP_SIG]));
    message.form = 4u;
    TEST_ASSERT_FALSE(
        MlDsa.verify(g_work, record.set, g_pk, record.len[ACVP_PK], &message, g_sig, record.len[ACVP_SIG]));
    message.form = PROTOCORE_MLDSA_MU;
    message.msg_len = PROTOCORE_MLDSA_MU_BYTES - 1u;
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, record.set, record.field[ACVP_SK], &message, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(g_work, record.set, record.field[ACVP_SK], &message, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(g_work, 3u, record.field[ACVP_SK], &message, g_sig));
    message.form = PROTOCORE_MLDSA_INTERNAL;
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, record.set, g_pk, record.len[ACVP_PK], &message, g_mu));
    TEST_ASSERT_FALSE(MlDsa.keygen_internal(g_work, 3u, g_mu, g_pk, g_sk));
    TEST_ASSERT_FALSE(MlDsa.keygen(g_work, 3u, g_pk, g_sk, NULL));
    TEST_ASSERT_FALSE(MlDsa.sizes(3u, NULL, NULL, NULL));
}

// The public key generation and signature draw xi and rnd from the generator of hmac_drbg.h. For each set: the seed
// out gives the same key pair through the internal form. A signature verifies, and two signatures of one message
// differ, because each takes a new rnd.
void test_generator_keys_and_signatures(void)
{
    static uint8_t seed[PROTOCORE_MLDSA_SEED_BYTES];
    static uint8_t again_pk[PROTOCORE_MLDSA87_PK_BYTES];
    static uint8_t again_sk[PROTOCORE_MLDSA87_SK_BYTES];
    static uint8_t first_sig[PROTOCORE_MLDSA87_SIG_BYTES];
    static const uint8_t TEXT[] = "message";
    const MlDsaMessage message = {.msg = TEXT, .msg_len = sizeof(TEXT) - 1u, .form = PROTOCORE_MLDSA_PURE};
    for (uint8_t set = PROTOCORE_MLDSA_44; set <= PROTOCORE_MLDSA_87; set++)
    {
        size_t pk_len = 0u;
        size_t sk_len = 0u;
        size_t sig_len = 0u;
        TEST_ASSERT_TRUE(MlDsa.sizes(set, &pk_len, &sk_len, &sig_len));
        TEST_ASSERT_TRUE(MlDsa.keygen(g_work, set, g_pk, g_sk, seed));
        TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, set, seed, again_pk, again_sk));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pk, again_pk, pk_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sk, again_sk, sk_len);
        TEST_ASSERT_TRUE(MlDsa.sign(g_work, set, g_sk, &message, first_sig));
        TEST_ASSERT_TRUE(MlDsa.verify(g_work, set, g_pk, pk_len, &message, first_sig, sig_len));
        TEST_ASSERT_TRUE(MlDsa.sign(g_work, set, g_sk, &message, g_sig));
        TEST_ASSERT_TRUE(MlDsa.verify(g_work, set, g_pk, pk_len, &message, g_sig, sig_len));
        TEST_ASSERT_NOT_EQUAL(0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = first_sig, .other = g_sig, .bytes = sig_len));
    }
    TEST_ASSERT_TRUE(MlDsa.keygen(g_work, PROTOCORE_MLDSA_44, g_pk, g_sk, NULL));
}

// Each pointer that a call needs. A NULL in any place gives EMBED_FALSE.
void test_absent_buffers_refused(void)
{
    static uint8_t seed[PROTOCORE_MLDSA_SEED_BYTES];
    const MlDsaMessage message = {.msg = seed, .msg_len = sizeof(seed), .form = PROTOCORE_MLDSA_PURE};
    const uint8_t set = PROTOCORE_MLDSA_44;
    TEST_ASSERT_FALSE(MlDsa.keygen_internal(NULL, set, seed, g_pk, g_sk));
    TEST_ASSERT_FALSE(MlDsa.keygen_internal(g_work, set, NULL, g_pk, g_sk));
    TEST_ASSERT_FALSE(MlDsa.keygen_internal(g_work, set, seed, NULL, g_sk));
    TEST_ASSERT_FALSE(MlDsa.keygen_internal(g_work, set, seed, g_pk, NULL));
    TEST_ASSERT_FALSE(MlDsa.keygen(NULL, set, g_pk, g_sk, NULL));
    TEST_ASSERT_FALSE(MlDsa.keygen(g_work, set, NULL, g_sk, NULL));
    TEST_ASSERT_FALSE(MlDsa.keygen(g_work, set, g_pk, NULL, NULL));
    TEST_ASSERT_FALSE(MlDsa.key_check(NULL, set, g_sk, g_pk));
    TEST_ASSERT_FALSE(MlDsa.key_check(g_work, set, NULL, g_pk));
    TEST_ASSERT_FALSE(MlDsa.key_check(g_work, set, g_sk, NULL));
    TEST_ASSERT_FALSE(MlDsa.key_check(g_work, 3u, g_sk, g_pk));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(NULL, set, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, set, NULL, &message, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, set, g_sk, NULL, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, set, g_sk, &message, NULL, NULL));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, 3u, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(NULL, set, g_sk, &message, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(g_work, set, NULL, &message, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(g_work, set, g_sk, NULL, g_sig));
    TEST_ASSERT_FALSE(MlDsa.sign(g_work, set, g_sk, &message, NULL));
    TEST_ASSERT_FALSE(MlDsa.mu(NULL, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES, &message, g_mu));
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, set, NULL, PROTOCORE_MLDSA44_PK_BYTES, &message, g_mu));
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES, NULL, g_mu));
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES, &message, NULL));
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, 3u, g_pk, PROTOCORE_MLDSA44_PK_BYTES, &message, g_mu));
    TEST_ASSERT_FALSE(MlDsa.mu(g_work, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES - 1u, &message, g_mu));
    TEST_ASSERT_FALSE(
        MlDsa.verify(NULL, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES, &message, g_sig, PROTOCORE_MLDSA44_SIG_BYTES));
    TEST_ASSERT_FALSE(
        MlDsa.verify(g_work, set, NULL, PROTOCORE_MLDSA44_PK_BYTES, &message, g_sig, PROTOCORE_MLDSA44_SIG_BYTES));
    TEST_ASSERT_FALSE(
        MlDsa.verify(g_work, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES, NULL, g_sig, PROTOCORE_MLDSA44_SIG_BYTES));
    TEST_ASSERT_FALSE(
        MlDsa.verify(g_work, set, g_pk, PROTOCORE_MLDSA44_PK_BYTES, &message, NULL, PROTOCORE_MLDSA44_SIG_BYTES));
}

// A length with no message, and a length with no context. An empty message needs no pointer.
void test_a_length_with_no_buffer_refused(void)
{
    static const uint8_t SEED[PROTOCORE_MLDSA_SEED_BYTES] = {1u};
    MlDsaMessage message = {.msg = NULL, .msg_len = 1u, .form = PROTOCORE_MLDSA_PURE};
    TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, PROTOCORE_MLDSA_44, SEED, g_pk, g_sk));
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, PROTOCORE_MLDSA_44, g_sk, &message, NULL, g_sig));
    message.msg_len = 0u;
    message.ctx_len = 1u;
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, PROTOCORE_MLDSA_44, g_sk, &message, NULL, g_sig));
    message.ctx_len = 0u;
    TEST_ASSERT_TRUE(MlDsa.sign_internal(g_work, PROTOCORE_MLDSA_44, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_TRUE(MlDsa.verify(g_work, PROTOCORE_MLDSA_44, g_pk, PROTOCORE_MLDSA44_PK_BYTES, &message, g_sig,
                                  PROTOCORE_MLDSA44_SIG_BYTES));
}

// FIPS 204 Algorithm 8 line 13: a z at the bound gamma1 or above is false. The octets 0 of a z give gamma1.
void test_verify_refuses_a_large_z(void)
{
    static const uint8_t CTILDE[3] = {32u, 48u, 64u};
    const AcvpRecord record = first_valid_pure();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_sig + CTILDE[record.set], .val = 0u, .bytes = 3u);
    TEST_ASSERT_FALSE(verify_copy(&record, record.len[ACVP_PK], record.len[ACVP_SIG]));
}

// FIPS 204 Algorithm 25: s1 and s2 have coefficients of -eta to eta. The octets 0xFF give one below -eta. The two
// vectors start behind rho, K and tr. With eta 2, a polynomial of them has 96 octets, and s1 has four.
void test_key_check_refuses_a_large_secret(void)
{
    static const uint8_t SEED[PROTOCORE_MLDSA_SEED_BYTES] = {2u};
    static uint8_t again[PROTOCORE_MLDSA87_PK_BYTES];
    const size_t s1 = 32u + 32u + 64u;
    const size_t s2 = s1 + 4u * 96u;
    TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, PROTOCORE_MLDSA_44, SEED, g_pk, g_sk));
    TEST_ASSERT_TRUE(MlDsa.key_check(g_work, PROTOCORE_MLDSA_44, g_sk, again));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pk, again, PROTOCORE_MLDSA44_PK_BYTES);
    const uint8_t first = g_sk[s1];
    g_sk[s1] = 0xFFu;
    TEST_ASSERT_FALSE(MlDsa.key_check(g_work, PROTOCORE_MLDSA_44, g_sk, again));
    g_sk[s1] = first;
    g_sk[s2] = 0xFFu;
    TEST_ASSERT_FALSE(MlDsa.key_check(g_work, PROTOCORE_MLDSA_44, g_sk, again));
}

// SP 800-90C: with no entropy there is no key and no signature. The state of the generator goes away first. Thus the
// next draw needs its noise source.
void test_no_entropy_gives_no_key(void)
{
    static const uint8_t SEED[PROTOCORE_MLDSA_SEED_BYTES] = {3u};
    const MlDsaMessage message = {.msg = SEED, .msg_len = sizeof(SEED), .form = PROTOCORE_MLDSA_PURE};
    TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, PROTOCORE_MLDSA_44, SEED, g_pk, g_sk));
    HmacDrbg.uninstantiate(protocore_hmac_drbg_span());
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SILENT);
    const embed_bool key = MlDsa.keygen(g_work, PROTOCORE_MLDSA_44, g_pk, g_sk, NULL);
    const embed_bool signature = MlDsa.sign(g_work, PROTOCORE_MLDSA_44, g_sk, &message, g_sig);
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_FALSE(key);
    TEST_ASSERT_FALSE(signature);
}

/** @brief The octets of the private key of ML-DSA-44 in front of t0: rho, K, tr, and s1 and s2 with 8 polynomials. */
#define MLDSA44_T0_AT (32u + 32u + 64u + 8u * 96u)

/** @brief The bits of one coefficient of t0 (FIPS 204 Algorithm 24). */
#define MLDSA44_T0_BITS 13u

// FIPS 204 Algorithm 7 step 28: an attempt fails with a large c * t0, or with more than omega hints. The nonce has 16
// bits, and the call ends with no signature after the last one. Each coefficient of this t0 is 4096 or -4095. With this
// start of the generator, each attempt fails.
void test_a_key_with_extreme_coefficients_gives_no_signature(void)
{
    static const uint8_t SEED[PROTOCORE_MLDSA_SEED_BYTES] = {2u};
    static const uint8_t none[PROTOCORE_MLDSA44_SIG_BYTES];
    const MlDsaMessage message = {.msg = SEED, .msg_len = sizeof(SEED), .form = PROTOCORE_MLDSA_PURE};
    TEST_ASSERT_TRUE(MlDsa.keygen_internal(g_work, PROTOCORE_MLDSA_44, SEED, g_pk, g_sk));
    TEST_ASSERT_TRUE(MlDsa.sign_internal(g_work, PROTOCORE_MLDSA_44, g_sk, &message, NULL, g_sig));

    uint8_t *const t0 = g_sk + MLDSA44_T0_AT;
    const size_t bits = (PROTOCORE_MLDSA44_SK_BYTES - MLDSA44_T0_AT) * 8u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = t0, .val = 0u, .bytes = bits / 8u);
    uint32_t state = 40u; // a xorshift generator, whose top bit gives the sign of each coefficient
    for (size_t at = 0u; at < bits; at++)
    {
        if (at % MLDSA44_T0_BITS == 0u)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
        }
        // Explicit cast narrows one bit in its place of an octet
        t0[at / 8u] |= (uint8_t)((state >> 31) << (at % 8u));
    }
    TEST_ASSERT_FALSE(MlDsa.sign_internal(g_work, PROTOCORE_MLDSA_44, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(none, g_sig, sizeof(none));
}
