// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of HMAC_DRBG with SHA-512 (crypto/hmac_drbg/hmac_drbg.h). The suite runs each SHA-512 case of the ACVP
// hmacDRBG vectors. It also runs each SHA-512 case of the CAVP DRBG vectors of SP 800-90A.
// tools/crypto/acvp_vectors.py writes them to build/acvp/hmac_drbg.bin. The suite fails without the file.
//
// One case instantiates, reseeds when the case has a reseed, and generates twice. With prediction resistance, each
// generate reseeds first from its own entropy input and its additional input, as SP 800-90A sec 9.3.1 does. The second
// output must equal the returned bits. The env sets PROTOCORE_HMAC_DRBG_RESEED_INTERVAL to 4. Thus a test can reach
// the end of the interval.
//
// The draw takes its entropy from the SP 800-90B source over the host model of host_noise_source.h. The model counts
// the samples that it gives. Thus a test sees each seed and each reseed.

#include "crypto/entropy_source/entropy_source.h"
#include "crypto/hmac_drbg/hmac_drbg.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "test/core_setup/hal/host/host_noise_source.h"

#include <unity.h>

#include "acvp_reader.h"

void setUp(void)
{
}
void tearDown(void)
{
    acvp_close();
}

#define DRBG_VECTORS "build/acvp/hmac_drbg.bin"
#define DRBG_ACVP_CASES 30u
#define DRBG_CAVP_CASES 720u
#define DRBG_SOURCE_ACVP 0u
#define DRBG_SOURCE_CAVP 1u

// The fields of an HMAC_DRBG record, in the order of the file.
#define DRBG_ENTROPY 0u
#define DRBG_NONCE 1u
#define DRBG_PERSONALIZATION 2u
#define DRBG_RESEED_ENTROPY 3u
#define DRBG_RESEED_ADDITIONAL 4u
#define DRBG_FIRST_ADDITIONAL 5u
#define DRBG_FIRST_ENTROPY 6u
#define DRBG_SECOND_ADDITIONAL 7u
#define DRBG_SECOND_ENTROPY 8u
#define DRBG_RETURNED 9u

#define DRBG_OUT_MAX 512u
// The output since the last seed that makes the draw reseed: 2^17 bits.
#define DRBG_BIG 16384u

static uint8_t g_work[PROTOCORE_HMAC_DRBG_BORROW] __attribute__((aligned(8)));
static uint8_t g_big[PROTOCORE_HMAC_DRBG_REQUEST_MAX];
static uint8_t g_out[DRBG_OUT_MAX];
static uint8_t g_other[DRBG_OUT_MAX];
static uint8_t g_input[PROTOCORE_HMAC_DRBG_ENTROPY_MIN + PROTOCORE_HMAC_DRBG_NONCE_MIN];
static char g_name[64];

static const char *name_of(const AcvpRecord *record)
{
    static const mmgr_field SPEC[] = {{MMGR_FK_LIT, 0u, 7u, "source "},
                                      MMGR_U64,
                                      {MMGR_FK_LIT, 0u, 4u, " tg "},
                                      MMGR_U64,
                                      {MMGR_FK_LIT, 0u, 4u, " tc "},
                                      MMGR_U64,
                                      {MMGR_FK_LIT, 0u, 4u, " pr "},
                                      MMGR_U64,
                                      MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64(record->set), MMGR_VU64(record->tg_id), MMGR_VU64(record->tc_id),
                                MMGR_VU64(record->form)};
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = g_name, .cap = sizeof(g_name), .spec = SPEC, .vals = values,
                     .nvals = 4u);
    return g_name;
}

// One generate step. With prediction resistance it reseeds first, and then generates with no additional input.
static void generate_step(const AcvpRecord *record, uint32_t entropy, uint32_t additional, size_t len)
{
    if (record->form)
    {
        TEST_ASSERT_TRUE_MESSAGE(HmacDrbg.reseed(g_work, record->field[entropy], record->len[entropy],
                                                 record->field[additional], record->len[additional]),
                                 name_of(record));
        TEST_ASSERT_TRUE_MESSAGE(HmacDrbg.generate(g_work, g_out, len, NULL, 0u), name_of(record));
        return;
    }
    TEST_ASSERT_TRUE_MESSAGE(HmacDrbg.generate(g_work, g_out, len, record->field[additional], record->len[additional]),
                             name_of(record));
}

// Run every case of one source. The result is the count of cases.
static uint32_t run_source(uint8_t source)
{
    const char *const refusal = acvp_open(DRBG_VECTORS);
    TEST_ASSERT_NULL_MESSAGE(refusal, refusal);
    AcvpRecord record = {0};
    uint32_t count = 0u;
    while (g_acvp_file.done < g_acvp_file.count)
    {
        const char *const bad = acvp_next(&record);
        TEST_ASSERT_NULL_MESSAGE(bad, bad);
        TEST_ASSERT_EQUAL_UINT8(ACVP_KIND_DRBG, record.kind);
        if (record.set != source)
        {
            continue;
        }
        const size_t len = record.len[DRBG_RETURNED];
        TEST_ASSERT_TRUE_MESSAGE(len > 0u && len <= DRBG_OUT_MAX, name_of(&record));
        HmacDrbg.uninstantiate(g_work);
        TEST_ASSERT_TRUE_MESSAGE(HmacDrbg.instantiate(g_work, record.field[DRBG_ENTROPY], record.len[DRBG_ENTROPY],
                                                      record.field[DRBG_NONCE], record.len[DRBG_NONCE],
                                                      record.field[DRBG_PERSONALIZATION],
                                                      record.len[DRBG_PERSONALIZATION]),
                                 name_of(&record));
        if (record.len[DRBG_RESEED_ENTROPY] > 0u)
        {
            TEST_ASSERT_TRUE_MESSAGE(
                HmacDrbg.reseed(g_work, record.field[DRBG_RESEED_ENTROPY], record.len[DRBG_RESEED_ENTROPY],
                                record.field[DRBG_RESEED_ADDITIONAL], record.len[DRBG_RESEED_ADDITIONAL]),
                name_of(&record));
        }
        generate_step(&record, DRBG_FIRST_ENTROPY, DRBG_FIRST_ADDITIONAL, len);
        generate_step(&record, DRBG_SECOND_ENTROPY, DRBG_SECOND_ADDITIONAL, len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(record.field[DRBG_RETURNED], g_out, len, name_of(&record));
        count++;
    }
    return count;
}

// An instantiated state from fixed inputs, for the tests of the limits.
static void instantiate_fixed(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_input, .val = 0x5A, .bytes = sizeof(g_input));
    HmacDrbg.uninstantiate(g_work);
    TEST_ASSERT_TRUE(HmacDrbg.instantiate(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN,
                                          g_input + PROTOCORE_HMAC_DRBG_ENTROPY_MIN, PROTOCORE_HMAC_DRBG_NONCE_MIN,
                                          NULL, 0u));
}

// Each SHA2-512 case of the ACVP hmacDRBG file: 15 with prediction resistance, 15 with a reseed.
void test_acvp_vectors(void)
{
    TEST_ASSERT_EQUAL_UINT32(DRBG_ACVP_CASES, run_source(DRBG_SOURCE_ACVP));
}

// Each SHA-512 case of HMAC_DRBG.rsp in the CAVP archives: no reseed, a reseed, and prediction resistance. Each
// archive has an empty and a full personalization string, and an empty and a full additional input.
void test_cavp_vectors(void)
{
    TEST_ASSERT_EQUAL_UINT32(DRBG_CAVP_CASES, run_source(DRBG_SOURCE_CAVP));
}

// A short entropy input, a short nonce, a NULL input with a length, and a state with no instantiate each fail.
void test_bad_inputs_refused(void)
{
    HmacDrbg.uninstantiate(g_work);
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.reseed(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN - 1u, g_input,
                                           PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, g_input,
                                           PROTOCORE_HMAC_DRBG_NONCE_MIN - 1u, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, NULL, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, g_input,
                                           PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, g_input,
                                           PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 1u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));

    instantiate_fixed();
    TEST_ASSERT_FALSE(HmacDrbg.reseed(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN - 1u, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.reseed(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, NULL, 1u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 0u, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, PROTOCORE_HMAC_DRBG_REQUEST_MAX + 1u, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, NULL, 1u, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 1u));
    TEST_ASSERT_TRUE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
}

// After PROTOCORE_HMAC_DRBG_RESEED_INTERVAL requests, a generate fails and leaves the output as it was. A reseed
// gives the generator back.
void test_reseed_interval(void)
{
    instantiate_fixed();
    for (uint64_t request = 0u; request < PROTOCORE_HMAC_DRBG_RESEED_INTERVAL; request++)
    {
        TEST_ASSERT_TRUE(HmacDrbg.generate(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN, NULL, 0u));
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_other, .src = g_out, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN, NULL, 0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_other, g_out, PROTOCORE_HMAC_DRBG_OUTLEN);
    TEST_ASSERT_TRUE(HmacDrbg.reseed(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, NULL, 0u));
    TEST_ASSERT_TRUE(HmacDrbg.generate(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN, NULL, 0u));
}

// The uninstantiate writes zeros over each octet of the borrow, and a generate then fails.
void test_uninstantiate_wipes(void)
{
    instantiate_fixed();
    HmacDrbg.uninstantiate(g_work);
    for (size_t at = 0u; at < sizeof(g_work); at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, g_work[at]);
    }
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
}

// A source that passed its startup test, and a model that starts its count at 0.
static void source_ready(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_TRUE(EntropySource.test());
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
}

// The draw runs the known-answer test, then instantiates a new borrow from 384 bits of the entropy source. It reseeds
// from 256 bits at the end of the interval. Two draws differ.
void test_draw_seeds_and_reseeds(void)
{
    source_ready();
    HmacDrbg.uninstantiate(g_work);
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, NULL, 1u));
    TEST_ASSERT_FALSE(HmacDrbg.draw(NULL, g_out, 1u));
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_REQUEST_MAX + 1u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_EMPTY, HmacDrbg.state(g_work));
    for (uint64_t request = 0u; request < PROTOCORE_HMAC_DRBG_RESEED_INTERVAL; request++)
    {
        TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_other, PROTOCORE_HMAC_DRBG_OUTLEN));
        TEST_ASSERT_NOT_EQUAL(
            0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = g_out, .other = g_other, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_out, .src = g_other, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    }
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_SEEDED, HmacDrbg.state(g_work));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_SAMPLES(384u), protocore_host_noise_samples());
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_SAMPLES(384u) + PROTOCORE_ENTROPY_SAMPLES(256u),
                             protocore_host_noise_samples());
    TEST_ASSERT_TRUE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
}

// When the output since the last seed is 2^17 bits or more, the next draw reseeds first (SP 800-90C sec 5.3 item 6).
// The request that passes the bound runs to its end.
void test_draw_reseeds_after_output_bound(void)
{
    source_ready();
    HmacDrbg.uninstantiate(g_work);
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_big, DRBG_BIG / 2u - 1u));
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_big, DRBG_BIG / 2u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_SAMPLES(384u), protocore_host_noise_samples());
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_big, 1u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_SAMPLES(384u), protocore_host_noise_samples());
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_big, 1u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_SAMPLES(384u) + PROTOCORE_ENTROPY_SAMPLES(256u),
                             protocore_host_noise_samples());
}

// A source that gives no samples gives the draw no seed, and no reseed. The draw then fails, and leaves the output
// and the state as they were.
void test_draw_without_entropy(void)
{
    source_ready();
    HmacDrbg.uninstantiate(g_work);
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SILENT);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xA5, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_other, .val = 0xA5, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_other, g_out, PROTOCORE_HMAC_DRBG_OUTLEN);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_EMPTY, HmacDrbg.state(g_work));

    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    for (uint64_t request = 0u; request < PROTOCORE_HMAC_DRBG_RESEED_INTERVAL; request++)
    {
        TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
    }
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SILENT);
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_SEEDED, HmacDrbg.state(g_work));
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
}

// A source whose health test failed gives no entropy until its on-demand test passes (SP 800-90B sec 4.3).
void test_draw_after_source_failure(void)
{
    HmacDrbg.uninstantiate(g_work);
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_STUCK);
    TEST_ASSERT_FALSE(EntropySource.test());
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_FALSE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_noise_samples());
    TEST_ASSERT_TRUE(EntropySource.test());
    TEST_ASSERT_TRUE(HmacDrbg.draw(g_work, g_out, PROTOCORE_HMAC_DRBG_OUTLEN));
}

// The known-answer test passes, and leaves a borrow with no state: each octet is zero.
void test_self_test(void)
{
    instantiate_fixed();
    TEST_ASSERT_TRUE(HmacDrbg.self_test(g_work));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_EMPTY, HmacDrbg.state(g_work));
    for (size_t at = 0u; at < sizeof(g_work); at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, g_work[at]);
    }
    TEST_ASSERT_FALSE(HmacDrbg.self_test(NULL));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_HMAC_DRBG_EMPTY, HmacDrbg.state(NULL));
}

// The span of the program is one span, and a draw over it gives octets.
void test_program_span(void)
{
    source_ready();
    uint8_t *const span = protocore_hmac_drbg_span();
    TEST_ASSERT_NOT_NULL(span);
    TEST_ASSERT_EQUAL_PTR(span, protocore_hmac_drbg_span());
    TEST_ASSERT_TRUE(HmacDrbg.draw(span, g_big, PROTOCORE_HMAC_DRBG_REQUEST_MAX));
}

// An input past 2^32 octets is out of range (SP 800-90A sec 10.1 Table 2), and a call with no borrow does nothing.
void test_an_input_out_of_range_is_refused(void)
{
    instantiate_fixed();
#if SIZE_MAX > UINT32_MAX
    const size_t past = (size_t)PROTOCORE_HMAC_DRBG_INPUT_MAX + 1u;
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, g_input, past, g_input, PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, g_input, past, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.reseed(g_work, g_input, past, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(g_work, g_out, 1u, g_input, past));
#endif
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(g_work, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, NULL,
                                           PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.instantiate(NULL, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, g_input,
                                           PROTOCORE_HMAC_DRBG_NONCE_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.reseed(NULL, g_input, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.reseed(g_work, NULL, PROTOCORE_HMAC_DRBG_ENTROPY_MIN, NULL, 0u));
    TEST_ASSERT_FALSE(HmacDrbg.generate(NULL, g_out, 1u, NULL, 0u));
    HmacDrbg.uninstantiate(NULL);
    TEST_ASSERT_TRUE(HmacDrbg.generate(g_work, g_out, 1u, NULL, 0u));
}
