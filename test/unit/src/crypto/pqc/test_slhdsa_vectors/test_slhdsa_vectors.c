// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of SLH-DSA (crypto/pqc/slhdsa/slhdsa.h). The suite runs every case of the NIST ACVP vectors of FIPS 205,
// at the commit that tools/crypto/acvp_vectors.py pins. That tool writes build/acvp/slhdsa.bin. The suite fails
// without the file.
//
// The vectors give 10 key generations, 52 signatures and 42 verifications for each of the 12 sets, in the pure, the
// pre-hash and the internal forms. One env runs the cases of one set, and PROTOCORE_TEST_SLHDSA_SET names it. Thus the
// 12 envs run in parallel, and together they run every case.
//
// ACVP pairs each pre-hash with each set. A pre-hash below
// 8n bits of strength must fail through the pre-hash form. Thus the suite builds M' for such a case and signs it
// through the internal form. The other tests change one field of a valid input, and SLH-DSA must refuse each change.

#include "crypto/pqc/pqc_prehash/pqc_prehash.h"
#include "crypto/pqc/slhdsa/slhdsa.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"

#include <unity.h>

#include "acvp_reader.h"

void setUp(void)
{
}
void tearDown(void)
{
    acvp_close();
}

#define SLHDSA_VECTORS "build/acvp/slhdsa.bin"
#define SLHDSA_KEYGEN_CASES 10u
#define SLHDSA_SIGGEN_CASES 52u
#define SLHDSA_SIGVER_CASES 42u

#ifndef PROTOCORE_TEST_SLHDSA_SET
#error "PROTOCORE_TEST_SLHDSA_SET names the set of the env - add it to the flags of the env in test/test_matrix.json"
#endif
EMBED_STATIC_ASSERT(PROTOCORE_TEST_SLHDSA_SET < PROTOCORE_SLHDSA_SET_COUNT, "PROTOCORE_TEST_SLHDSA_SET is not a set");

// The fields of an SLH-DSA record, in the order of the file.
#define SLHDSA_SK_SEED 0u
#define SLHDSA_SK_PRF 1u
#define SLHDSA_PK_SEED 2u
#define SLHDSA_PK 3u
#define SLHDSA_SK 4u
#define SLHDSA_MSG 5u
#define SLHDSA_CTX 6u
#define SLHDSA_RND 7u
#define SLHDSA_SIG 8u

static uint8_t g_work[PROTOCORE_SLHDSA_BORROW] __attribute__((aligned(8)));
static uint8_t g_prehash_work[PROTOCORE_PQC_PREHASH_BORROW] __attribute__((aligned(8)));
static uint8_t g_pk[PROTOCORE_SLHDSA_PK_MAX];
static uint8_t g_sk[PROTOCORE_SLHDSA_SK_MAX];
static uint8_t g_sig[PROTOCORE_SLHDSA_SIG_MAX];
static uint8_t g_other[PROTOCORE_SLHDSA_SIG_MAX];
static uint8_t g_mprime[2u + PROTOCORE_SLHDSA_CTX_MAX + PROTOCORE_PQC_PREHASH_MAX];
static char g_name[96];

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
    const char *const refusal = acvp_open(SLHDSA_VECTORS);
    TEST_ASSERT_NULL_MESSAGE(refusal, refusal);
}

// The next record of @p kind in the set of the env. The file holds the key generations, then the signatures, then the
// verifications.
static embed_bool next_of(uint8_t kind, AcvpRecord *record)
{
    while (g_acvp_file.done < g_acvp_file.count)
    {
        const char *const refusal = acvp_next(record);
        TEST_ASSERT_NULL_MESSAGE(refusal, refusal);
        TEST_ASSERT_TRUE(record->set < PROTOCORE_SLHDSA_SET_COUNT);
        if (record->kind == kind && record->set == PROTOCORE_TEST_SLHDSA_SET)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static SlhDsaMessage message_of(const AcvpRecord *record)
{
    const SlhDsaMessage message = {.msg = record->field[SLHDSA_MSG],
                                   .msg_len = record->len[SLHDSA_MSG],
                                   .ctx = record->field[SLHDSA_CTX],
                                   .ctx_len = record->len[SLHDSA_CTX],
                                   .form = record->form,
                                   .hash = record->hash};
    return message;
}

// n of a set, in octets.
static size_t n_of(uint8_t set)
{
    size_t pk_len = 0u;
    TEST_ASSERT_TRUE(SlhDsa.sizes(set, &pk_len, NULL, NULL));
    return pk_len / 2u;
}

static size_t sig_len_of(uint8_t set)
{
    size_t sig_len = 0u;
    TEST_ASSERT_TRUE(SlhDsa.sizes(set, NULL, NULL, &sig_len));
    return sig_len;
}

// A pre-hash case whose hash is below 8n bits of strength (FIPS 205 sec 10.2.2).
static embed_bool weak_of(const AcvpRecord *record)
{
    return record->form == PROTOCORE_SLHDSA_PREHASH && PqcPrehash.strength(record->hash) < 8u * n_of(record->set);
}

// M' = 1 || |ctx| || ctx || OID || PH(M) of a pre-hash case (FIPS 205 Algorithm 23), as an internal message.
static SlhDsaMessage internal_of(const AcvpRecord *record)
{
    const size_t ctx_len = record->len[SLHDSA_CTX];
    g_mprime[0] = 1u;
    g_mprime[1] = (uint8_t)ctx_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_mprime + 2u, .src = record->field[SLHDSA_CTX], .bytes = ctx_len);
    size_t digest_len = 0u;
    TEST_ASSERT_TRUE(PqcPrehash.digest(g_prehash_work, record->hash, record->field[SLHDSA_MSG], record->len[SLHDSA_MSG],
                                       g_mprime + 2u + ctx_len, &digest_len));
    const SlhDsaMessage message = {
        .msg = g_mprime, .msg_len = 2u + ctx_len + digest_len, .form = PROTOCORE_SLHDSA_INTERNAL};
    return message;
}

// opt_rand of a case: NULL for the deterministic variant.
static const uint8_t *rnd_of(const AcvpRecord *record)
{
    if (record->deterministic)
    {
        return NULL;
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(n_of(record->set), record->len[SLHDSA_RND], name_of(record));
    return record->field[SLHDSA_RND];
}

// Each keyGen case: the key pair from its three seeds equals the pk and the sk of the case.
void test_acvp_keygen(void)
{
    open_vectors();
    AcvpRecord record = {0};
    uint32_t count = 0u;
    while (next_of(ACVP_KIND_KEYGEN, &record))
    {
        TEST_ASSERT_TRUE_MESSAGE(SlhDsa.keygen_internal(g_work, record.set, record.field[SLHDSA_SK_SEED],
                                                        record.field[SLHDSA_SK_PRF], record.field[SLHDSA_PK_SEED], g_pk,
                                                        g_sk),
                                 name_of(&record));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[SLHDSA_PK], g_pk, record.len[SLHDSA_PK], name_of(&record));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[SLHDSA_SK], g_sk, record.len[SLHDSA_SK], name_of(&record));
        count++;
    }
    TEST_ASSERT_EQUAL_UINT32(SLHDSA_KEYGEN_CASES, count);
}

// Each sigGen case: the signature equals the signature of the case. A weak pre-hash fails through the pre-hash form,
// and its M' signs through the internal form.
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
        TEST_ASSERT_EQUAL_UINT_MESSAGE(sig_len, record.len[SLHDSA_SIG], name_of(&record));
        SlhDsaMessage message = message_of(&record);
        if (weak_of(&record))
        {
            TEST_ASSERT_FALSE_MESSAGE(
                SlhDsa.sign_internal(g_work, record.set, record.field[SLHDSA_SK], &message, rnd, g_sig),
                name_of(&record));
            TEST_ASSERT_FALSE_MESSAGE(SlhDsa.sign(g_work, record.set, record.field[SLHDSA_SK], &message, g_sig),
                                      name_of(&record));
            message = internal_of(&record);
            weak++;
        }
        TEST_ASSERT_TRUE_MESSAGE(
            SlhDsa.sign_internal(g_work, record.set, record.field[SLHDSA_SK], &message, rnd, g_sig), name_of(&record));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[SLHDSA_SIG], g_sig, sig_len, name_of(&record));
        count++;
    }
    TEST_ASSERT_EQUAL_UINT32(SLHDSA_SIGGEN_CASES, count);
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
    uint32_t refused = 0u;
    while (next_of(ACVP_KIND_SIGVER, &record))
    {
        SlhDsaMessage message = message_of(&record);
        if (weak_of(&record))
        {
            TEST_ASSERT_FALSE_MESSAGE(SlhDsa.verify(g_work, record.set, record.field[SLHDSA_PK], record.len[SLHDSA_PK],
                                                    &message, record.field[SLHDSA_SIG], record.len[SLHDSA_SIG]),
                                      name_of(&record));
            message = internal_of(&record);
            weak++;
        }
        const embed_bool valid = SlhDsa.verify(g_work, record.set, record.field[SLHDSA_PK], record.len[SLHDSA_PK],
                                               &message, record.field[SLHDSA_SIG], record.len[SLHDSA_SIG]);
        TEST_ASSERT_EQUAL_MESSAGE(record.expect, valid, name_of(&record));
        refused += (uint32_t)(record.expect == 0u);
        count++;
    }
    TEST_ASSERT_EQUAL_UINT32(SLHDSA_SIGVER_CASES, count);
    TEST_ASSERT_TRUE(weak > 0u);
    TEST_ASSERT_TRUE(refused > 0u);
}

// A key from fixed seeds of SLH-DSA-SHAKE-128f, the fastest set, for the tests of the refusals.
static void fixed_key(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_other, .val = 0x5A, .bytes = 48u);
    TEST_ASSERT_TRUE(
        SlhDsa.keygen_internal(g_work, PROTOCORE_SLHDSA_SHAKE_128F, g_other, g_other + 16u, g_other + 32u, g_pk, g_sk));
}

// An unknown set, an unknown form, a long context, a NULL pointer, a wrong length and a changed signature each fail.
void test_bad_inputs_refused(void)
{
    static const uint8_t message_octets[3] = {0x61u, 0x62u, 0x63u};
    const uint8_t set = PROTOCORE_SLHDSA_SHAKE_128F;
    fixed_key();
    const size_t sig_len = sig_len_of(set);
    SlhDsaMessage message = {.msg = message_octets, .msg_len = sizeof(message_octets), .form = PROTOCORE_SLHDSA_PURE};
    TEST_ASSERT_TRUE(SlhDsa.sign_internal(g_work, set, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_TRUE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));

    TEST_ASSERT_FALSE(SlhDsa.sign_internal(g_work, PROTOCORE_SLHDSA_SET_COUNT, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_FALSE(SlhDsa.sign_internal(g_work, set, NULL, &message, NULL, g_sig));
    TEST_ASSERT_FALSE(SlhDsa.sign_internal(g_work, set, g_sk, NULL, NULL, g_sig));
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 31u, &message, g_sig, sig_len));
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len - 1u));
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, PROTOCORE_SLHDSA_SET_COUNT, g_pk, 32u, &message, g_sig, sig_len));
    TEST_ASSERT_FALSE(SlhDsa.keygen_internal(g_work, set, NULL, g_other, g_other, g_pk, g_sk));
    TEST_ASSERT_FALSE(SlhDsa.sizes(PROTOCORE_SLHDSA_SET_COUNT, NULL, NULL, NULL));

    message.form = 3u;
    TEST_ASSERT_FALSE(SlhDsa.sign_internal(g_work, set, g_sk, &message, NULL, g_other));
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));
    message.form = PROTOCORE_SLHDSA_PURE;
    message.ctx = g_mprime;
    message.ctx_len = PROTOCORE_SLHDSA_CTX_MAX + 1u;
    TEST_ASSERT_FALSE(SlhDsa.sign_internal(g_work, set, g_sk, &message, NULL, g_other));
    message.ctx = NULL;
    message.ctx_len = 1u;
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));
    message.ctx_len = 0u;
    message.form = PROTOCORE_SLHDSA_PREHASH;
    message.hash = PROTOCORE_PQC_HASH_NONE;
    TEST_ASSERT_FALSE(SlhDsa.sign_internal(g_work, set, g_sk, &message, NULL, g_other));
    message.form = PROTOCORE_SLHDSA_INTERNAL;
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));

    message.form = PROTOCORE_SLHDSA_PURE;
    const size_t places[4] = {0u, 16u, sig_len / 2u, sig_len - 1u};
    for (size_t at = 0u; at < 4u; at++)
    {
        g_sig[places[at]] ^= 0x01u;
        TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));
        g_sig[places[at]] ^= 0x01u;
    }
    g_pk[31] ^= 0x01u;
    TEST_ASSERT_FALSE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));
}

// The sizes of FIPS 205 Table 2.
void test_sizes(void)
{
    static const uint16_t SIG_BYTES[6] = {7856u, 17088u, 16224u, 35664u, 29792u, 49856u};
    for (uint8_t set = 0u; set < PROTOCORE_SLHDSA_SET_COUNT; set++)
    {
        size_t pk_len = 0u;
        size_t sk_len = 0u;
        size_t sig_len = 0u;
        TEST_ASSERT_TRUE(SlhDsa.sizes(set, &pk_len, &sk_len, &sig_len));
        TEST_ASSERT_EQUAL_UINT(2u * sk_len, 4u * pk_len);
        TEST_ASSERT_EQUAL_UINT(SIG_BYTES[set % 6u], sig_len);
    }
}

// The public entries draw the seeds and opt_rand from the approved generator. Two signatures of one message differ,
// and each verifies. The deterministic variant gives one signature for one message.
void test_generator_keys_and_signatures(void)
{
    static const uint8_t message_octets[3] = {0x61u, 0x62u, 0x63u};
    const uint8_t set = PROTOCORE_SLHDSA_SHAKE_128F;
    const size_t sig_len = sig_len_of(set);
    const SlhDsaMessage message = {
        .msg = message_octets, .msg_len = sizeof(message_octets), .form = PROTOCORE_SLHDSA_PURE};
    TEST_ASSERT_TRUE(SlhDsa.keygen(g_work, set, g_pk, g_sk));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sk + 32u, g_pk, 32u);
    TEST_ASSERT_TRUE(SlhDsa.sign(g_work, set, g_sk, &message, g_sig));
    TEST_ASSERT_TRUE(SlhDsa.sign(g_work, set, g_sk, &message, g_other));
    TEST_ASSERT_NOT_EQUAL(0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = g_sig, .other = g_other, .bytes = sig_len));
    TEST_ASSERT_TRUE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_sig, sig_len));
    TEST_ASSERT_TRUE(SlhDsa.verify(g_work, set, g_pk, 32u, &message, g_other, sig_len));
    TEST_ASSERT_TRUE(SlhDsa.sign_internal(g_work, set, g_sk, &message, NULL, g_sig));
    TEST_ASSERT_TRUE(SlhDsa.sign_internal(g_work, set, g_sk, &message, NULL, g_other));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sig, g_other, sig_len);
}
